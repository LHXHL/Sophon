package handler

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"sophon/internal/database"
	fingerprintpkg "sophon/internal/fingerprint"
	"sophon/internal/middleware"

	"github.com/gin-gonic/gin"
)

type fingerprintHTTPTriageRequester interface {
	RequestAssetHTTPTriage(context.Context, string, string) error
}

type fingerprintRematchState struct {
	Running        bool      `json:"running"`
	ProjectID      string    `json:"projectId,omitempty"`
	Total          int       `json:"total"`
	Processed      int       `json:"processed"`
	Matched        int       `json:"matched"`
	Requeued       int       `json:"requeued"`
	RerunRequested bool      `json:"rerunRequested,omitempty"`
	Error          string    `json:"error,omitempty"`
	StartedAt      time.Time `json:"startedAt,omitempty"`
	FinishedAt     time.Time `json:"finishedAt,omitempty"`
	rerunProjectID string
	rerunGlobal    bool
}

type FingerprintHandler struct {
	db        *database.DB
	service   *fingerprintpkg.Service
	rematcher fingerprintHTTPTriageRequester

	rematchMu sync.Mutex
	rematches map[string]fingerprintRematchState
}

func NewFingerprintHandler(
	db *database.DB,
	service *fingerprintpkg.Service,
	rematcher fingerprintHTTPTriageRequester,
) *FingerprintHandler {
	return &FingerprintHandler{
		db: db, service: service, rematcher: rematcher,
		rematches: map[string]fingerprintRematchState{},
	}
}

func (h *FingerprintHandler) List(c *gin.Context) {
	if h == nil || h.service == nil {
		internalError(c, "fingerprint_unavailable", "指纹服务不可用")
		return
	}
	page := clampQueryInt(c.Query("page"), 1, 1, 1000000)
	pageSize := clampQueryInt(c.Query("page_size"), 20, 1, 200)
	items, total := h.service.List(fingerprintpkg.ListOptions{
		Page:     page,
		PageSize: pageSize,
		Query:    c.Query("query"),
		Enabled:  c.Query("enabled"),
		Category: c.Query("category"),
	})
	totalPages := 1
	if total > 0 {
		totalPages = (total + pageSize - 1) / pageSize
	}
	c.JSON(http.StatusOK, gin.H{
		"items":      items,
		"total":      total,
		"page":       page,
		"pageSize":   pageSize,
		"totalPages": totalPages,
		"categories": h.service.Categories(),
	})
}

func (h *FingerprintHandler) Create(c *gin.Context) {
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	var request fingerprintDefinitionRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		badRequest(c, "invalid_fingerprint", "指纹参数不正确")
		return
	}
	item := request.definition()
	if err := h.service.Upsert(item); err != nil {
		badRequest(c, "invalid_fingerprint", err.Error())
		return
	}
	if err := h.audit(c, user, "fingerprint.create", "success", item.Name, "created"); err != nil {
		internalError(c, "fingerprint_audit_failed", "指纹已保存，但审计写入失败")
		return
	}
	h.startRematch(user, "", false)
	saved, _ := h.service.Get(item.Name)
	c.JSON(http.StatusCreated, gin.H{"item": saved})
}

func (h *FingerprintHandler) Update(c *gin.Context) {
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	name := strings.TrimSpace(c.Param("name"))
	current, ok := h.service.Get(name)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"code": "fingerprint_not_found", "message": "指纹不存在"})
		return
	}
	var request fingerprintDefinitionRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		badRequest(c, "invalid_fingerprint", "指纹参数不正确")
		return
	}
	item := request.definition()
	if item.Name == "" {
		item.Name = current.Name
	}
	if !strings.EqualFold(item.Name, current.Name) {
		badRequest(c, "fingerprint_rename_unsupported", "指纹不支持直接改名，请新建后再删除旧规则")
		return
	}
	if err := h.service.Upsert(item); err != nil {
		badRequest(c, "invalid_fingerprint", err.Error())
		return
	}
	if err := h.audit(c, user, "fingerprint.update", "success", item.Name, "updated"); err != nil {
		internalError(c, "fingerprint_audit_failed", "指纹已保存，但审计写入失败")
		return
	}
	h.startRematch(user, "", false)
	saved, _ := h.service.Get(item.Name)
	c.JSON(http.StatusOK, gin.H{"item": saved})
}

func (h *FingerprintHandler) Delete(c *gin.Context) {
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	name := strings.TrimSpace(c.Param("name"))
	if err := h.service.Delete(name); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"code": "fingerprint_not_found", "message": err.Error()})
		return
	}
	if err := h.db.MarkFingerprintUnavailable(c.Request.Context(), name); err != nil {
		internalError(c, "fingerprint_history_update_failed", "指纹已删除，但历史命中状态更新失败")
		return
	}
	if err := h.audit(c, user, "fingerprint.delete", "success", name, "deleted"); err != nil {
		internalError(c, "fingerprint_audit_failed", "指纹已删除，但审计写入失败")
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (h *FingerprintHandler) Import(c *gin.Context) {
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	var request struct {
		YAML    string `json:"yaml"`
		Replace bool   `json:"replace"`
	}
	if err := c.ShouldBindJSON(&request); err != nil {
		badRequest(c, "invalid_fingerprint_import", "导入参数不正确")
		return
	}
	result, err := h.service.ImportYAML([]byte(request.YAML), request.Replace)
	if err != nil {
		badRequest(c, "invalid_fingerprint_import", err.Error())
		return
	}
	if err := h.audit(
		c,
		user,
		"fingerprint.import",
		"success",
		"finger.yaml",
		fmt.Sprintf(
			"count=%d skipped_rules=%d replace=%t",
			result.Fingerprints,
			result.SkippedRules,
			request.Replace,
		),
	); err != nil {
		internalError(c, "fingerprint_audit_failed", "指纹已导入，但审计写入失败")
		return
	}
	h.startRematch(user, "", false)
	c.JSON(http.StatusOK, gin.H{
		"imported":     result.Fingerprints,
		"skippedRules": result.SkippedRules,
		"replace":      request.Replace,
	})
}

func (h *FingerprintHandler) Export(c *gin.Context) {
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	raw, err := h.service.ExportYAML()
	if err != nil {
		internalError(c, "fingerprint_export_failed", "导出指纹失败")
		return
	}
	if err := h.audit(c, user, "fingerprint.export", "success", "finger.yaml", "exported"); err != nil {
		internalError(c, "fingerprint_audit_failed", "导出已取消：审计写入失败")
		return
	}
	c.Header("Content-Disposition", `attachment; filename="finger.yaml"`)
	c.Data(http.StatusOK, "text/yaml; charset=utf-8", raw)
}

func (h *FingerprintHandler) Test(c *gin.Context) {
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	var request struct {
		Name        string               `json:"name"`
		Rules       []string             `json:"rules"`
		Enabled     *bool                `json:"enabled"`
		Priority    int                  `json:"priority"`
		Category    string               `json:"category"`
		Observation fingerprintTestInput `json:"observation"`
	}
	if err := c.ShouldBindJSON(&request); err != nil {
		badRequest(c, "invalid_fingerprint_test", "测试参数不正确")
		return
	}
	definition := fingerprintpkg.Definition{
		Name:     strings.TrimSpace(request.Name),
		Rules:    request.Rules,
		Enabled:  true,
		Priority: request.Priority,
		Category: request.Category,
	}
	if request.Enabled != nil {
		definition.Enabled = *request.Enabled
	}
	if len(definition.Rules) == 0 && definition.Name != "" {
		saved, ok := h.service.Get(definition.Name)
		if !ok {
			c.JSON(http.StatusNotFound, gin.H{"code": "fingerprint_not_found", "message": "指纹不存在"})
			return
		}
		definition = saved
	}
	if definition.Name == "" {
		definition.Name = "test"
	}
	match, matched, err := h.service.TestRules(definition, request.Observation.observation())
	if err != nil {
		badRequest(c, "invalid_fingerprint_test", err.Error())
		return
	}
	if err := h.audit(c, user, "fingerprint.test", "success", definition.Name, "tested"); err != nil {
		internalError(c, "fingerprint_audit_failed", "测试已完成，但审计写入失败")
		return
	}
	c.JSON(http.StatusOK, gin.H{"matched": matched, "match": match})
}

func (h *FingerprintHandler) StartRematch(c *gin.Context) {
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	var request struct {
		ProjectID string `json:"project_id"`
	}
	if c.Request != nil && c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&request); err != nil {
			badRequest(c, "invalid_fingerprint_rematch", "重新匹配参数不正确")
			return
		}
	}
	projectID := strings.TrimSpace(request.ProjectID)
	if projectID != "" {
		if _, err := h.db.GetProject(c.Request.Context(), projectID, user.ID); err != nil {
			badRequest(c, "invalid_project", "项目不存在")
			return
		}
	}
	if err := h.audit(c, user, "asset.fingerprint.rematch", "success", projectID, "requested"); err != nil {
		internalError(c, "fingerprint_audit_failed", "重新匹配已取消：审计写入失败")
		return
	}
	if !h.startRematch(user, projectID, true) {
		c.JSON(http.StatusConflict, gin.H{"code": "fingerprint_rematch_running", "message": "指纹重新匹配正在进行"})
		return
	}
	c.JSON(http.StatusAccepted, h.rematchStatus(user.ID))
}

func (h *FingerprintHandler) RematchStatus(c *gin.Context) {
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	state := h.rematchStatus(user.ID)
	if state.StartedAt.IsZero() {
		c.JSON(http.StatusOK, nil)
		return
	}
	c.JSON(http.StatusOK, state)
}

func (h *FingerprintHandler) startRematch(
	user *database.User,
	projectID string,
	force bool,
) bool {
	if h == nil || h.service == nil || user == nil {
		return false
	}
	h.rematchMu.Lock()
	if h.rematches == nil {
		h.rematches = map[string]fingerprintRematchState{}
	}
	projectID = strings.TrimSpace(projectID)
	if state := h.rematches[user.ID]; state.Running {
		if state.RerunRequested && projectID != state.rerunProjectID {
			state.rerunGlobal = true
		}
		state.RerunRequested = true
		if projectID == "" {
			state.rerunGlobal = true
			state.rerunProjectID = ""
		} else if !state.rerunGlobal {
			state.rerunProjectID = projectID
		}
		h.rematches[user.ID] = state
		h.rematchMu.Unlock()
		return true
	}
	if !force && projectID != "" {
		h.rematchMu.Unlock()
		return false
	}
	h.rematches[user.ID] = fingerprintRematchState{
		Running:   true,
		ProjectID: projectID,
		StartedAt: time.Now().UTC(),
	}
	h.rematchMu.Unlock()
	go h.runRematch(user, projectID)
	return true
}

func (h *FingerprintHandler) runRematch(user *database.User, projectID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	requeryProjects := map[string]bool{}
	processed := 0
	matchedCount := 0
	requeued := 0
	var runErr error
	backfillTargets, err := h.db.ListHTTPProfilesMissingObservations(ctx, user.ID, projectID)
	if err != nil {
		runErr = err
	}
	for _, target := range backfillTargets {
		requeryProjects[target.ProjectID] = true
	}
	if runErr == nil {
		marked, markErr := h.db.MarkHTTPProfilesMissingObservationsStale(
			ctx,
			user.ID,
			projectID,
			"导入或更新指纹后需要重建 HTTP Observation，已安排重新探测",
		)
		requeued = int(marked)
		runErr = markErr
	}
	if runErr == nil {
		const (
			observationRefPageSize = 200
			observationDetailBatch = 10
		)
		for offset := 0; ; {
			refs, total, err := h.db.ListLatestHTTPObservationRefs(ctx, database.HTTPObservationFilter{
				OwnerUserID: user.ID,
				ProjectID:   projectID,
				Limit:       observationRefPageSize,
				Offset:      offset,
			})
			if err != nil {
				runErr = err
				break
			}
			if offset == 0 {
				h.setRematchTotal(user.ID, total)
			}
			if len(refs) == 0 {
				break
			}
			for batchStart := 0; batchStart < len(refs); batchStart += observationDetailBatch {
				batchEnd := batchStart + observationDetailBatch
				if batchEnd > len(refs) {
					batchEnd = len(refs)
				}
				ids := make([]string, 0, batchEnd-batchStart)
				for _, ref := range refs[batchStart:batchEnd] {
					ids = append(ids, ref.ID)
				}
				observations, loadErr := h.db.GetHTTPObservationsByIDs(ctx, user.ID, ids)
				if loadErr != nil {
					runErr = loadErr
					break
				}
				for _, ref := range refs[batchStart:batchEnd] {
					observation, ok := observations[ref.ID]
					if !ok {
						continue
					}
					matches := h.service.Match(httpObservationForFingerprint(observation))
					dbMatches := make([]database.AssetFingerprintMatch, 0, len(matches))
					for _, match := range matches {
						dbMatches = append(dbMatches, database.AssetFingerprintMatch{
							Name:          match.Name,
							Category:      match.Category,
							Priority:      match.Priority,
							RuleVersion:   match.Version,
							MatchedFields: match.MatchedFields,
							Evidence:      "字段命中: " + strings.Join(match.MatchedFields, ", "),
						})
					}
					if err := h.db.UpsertAssetFingerprints(ctx, observation, dbMatches); err != nil {
						runErr = err
						break
					}
					processed++
					matchedCount += len(matches)
					if observation.BodyPreviewTruncated {
						if err := h.db.MarkAssetHTTPProfileStale(
							ctx,
							observation.ProjectID,
							observation.AssetID,
							"指纹重新匹配需要完整 Body，已安排重新探测",
						); err == nil || errors.Is(err, sql.ErrNoRows) {
							requeued++
							requeryProjects[observation.ProjectID] = true
						}
					}
				}
				h.updateRematchProgress(user.ID, processed, matchedCount, requeued)
				if runErr != nil {
					break
				}
			}
			if runErr != nil || offset+len(refs) >= total {
				break
			}
			offset += len(refs)
		}
	}
	if runErr == nil && h.rematcher != nil {
		runErr = h.wakeRematchProjects(ctx, user.ID, requeryProjects)
	}
	h.rematchMu.Lock()
	state := h.rematches[user.ID]
	rerunRequested := state.RerunRequested
	rerunProjectID := state.rerunProjectID
	rerunGlobal := state.rerunGlobal
	state.Running = false
	state.Processed = processed
	state.Matched = matchedCount
	state.Requeued = requeued
	state.FinishedAt = time.Now().UTC()
	state.RerunRequested = false
	state.rerunProjectID = ""
	state.rerunGlobal = false
	if runErr != nil {
		state.Error = runErr.Error()
	}
	h.rematches[user.ID] = state
	h.rematchMu.Unlock()
	if rerunRequested {
		nextProjectID := rerunProjectID
		if rerunGlobal {
			nextProjectID = ""
		}
		h.startRematch(user, nextProjectID, true)
	}
}

func (h *FingerprintHandler) wakeRematchProjects(
	ctx context.Context,
	userID string,
	projects map[string]bool,
) error {
	if h == nil || h.rematcher == nil {
		return nil
	}
	wakeErrors := make([]error, 0)
	for project := range projects {
		if err := h.rematcher.RequestAssetHTTPTriage(ctx, userID, project); err != nil {
			wakeErrors = append(wakeErrors, fmt.Errorf("project %s: %w", project, err))
		}
	}
	return errors.Join(wakeErrors...)
}

func (h *FingerprintHandler) setRematchTotal(userID string, total int) {
	h.rematchMu.Lock()
	state := h.rematches[userID]
	state.Total = total
	h.rematches[userID] = state
	h.rematchMu.Unlock()
}

func (h *FingerprintHandler) updateRematchProgress(
	userID string,
	processed, matched, requeued int,
) {
	h.rematchMu.Lock()
	state := h.rematches[userID]
	state.Processed = processed
	state.Matched = matched
	state.Requeued = requeued
	h.rematches[userID] = state
	h.rematchMu.Unlock()
}

func (h *FingerprintHandler) rematchStatus(userID string) fingerprintRematchState {
	h.rematchMu.Lock()
	defer h.rematchMu.Unlock()
	return h.rematches[userID]
}

func (h *FingerprintHandler) audit(
	c *gin.Context,
	user *database.User,
	action string,
	result string,
	resourceID string,
	detail string,
) error {
	return h.db.AddAuditLog(c.Request.Context(), database.AuditLog{
		UserID:       user.ID,
		Username:     user.Username,
		Action:       action,
		ResourceType: "fingerprint",
		ResourceID:   resourceID,
		Result:       result,
		Detail:       detail,
	})
}

type fingerprintDefinitionRequest struct {
	Name     string   `json:"name"`
	Rules    []string `json:"rules"`
	Enabled  *bool    `json:"enabled"`
	Priority int      `json:"priority"`
	Category string   `json:"category"`
}

func (r fingerprintDefinitionRequest) definition() fingerprintpkg.Definition {
	enabled := true
	if r.Enabled != nil {
		enabled = *r.Enabled
	}
	return fingerprintpkg.Definition{
		Name:     strings.TrimSpace(r.Name),
		Rules:    r.Rules,
		Enabled:  enabled,
		Priority: r.Priority,
		Category: strings.TrimSpace(r.Category),
	}
}

type fingerprintTestInput struct {
	Type         string   `json:"type"`
	Title        string   `json:"title"`
	Header       string   `json:"header"`
	Body         string   `json:"body"`
	Server       string   `json:"server"`
	StatusCode   int      `json:"status_code"`
	ContentType  string   `json:"content_type"`
	Protocol     string   `json:"protocol"`
	Path         string   `json:"path"`
	Port         int      `json:"port"`
	BodyHash     string   `json:"body_hash"`
	IconHash     string   `json:"icon_hash"`
	Cert         string   `json:"cert"`
	Banner       string   `json:"banner"`
	Technologies []string `json:"technologies"`
}

func (i fingerprintTestInput) observation() fingerprintpkg.Observation {
	return fingerprintpkg.Observation{
		Type:         i.Type,
		Title:        i.Title,
		Header:       i.Header,
		Body:         i.Body,
		Server:       i.Server,
		StatusCode:   i.StatusCode,
		ContentType:  i.ContentType,
		Protocol:     i.Protocol,
		Path:         i.Path,
		Port:         i.Port,
		BodyHash:     i.BodyHash,
		IconHash:     i.IconHash,
		Cert:         i.Cert,
		Banner:       i.Banner,
		Technologies: i.Technologies,
	}
}

func httpObservationForFingerprint(observation database.HTTPObservation) fingerprintpkg.Observation {
	parsed, _ := url.Parse(observation.FinalURL)
	path := ""
	port := 0
	protocol := ""
	if parsed != nil {
		protocol = parsed.Scheme
		path = parsed.EscapedPath()
		port, _ = strconv.Atoi(parsed.Port())
		if port == 0 {
			switch strings.ToLower(protocol) {
			case "https":
				port = 443
			case "http":
				port = 80
			}
		}
	}
	return fingerprintpkg.Observation{
		Type:         "service",
		Title:        observation.Title,
		Header:       observation.HeaderSanitized,
		Body:         observation.BodyPreview,
		Server:       observation.Server,
		StatusCode:   observation.StatusCode,
		ContentType:  observation.ContentType,
		Protocol:     protocol,
		Path:         path,
		Port:         port,
		BodyHash:     observation.BodyMMH3,
		IconHash:     observation.FaviconMMH3,
		Cert:         observation.CertText,
		Technologies: observation.Technologies,
	}
}
