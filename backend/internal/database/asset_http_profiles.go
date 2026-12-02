package database

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	AssetHTTPProbeRuleVersion = "http-profile-v2"
	AssetHTTPProbePending     = "pending"
	AssetHTTPProbeStale       = "stale"
	AssetHTTPProbeReady       = "triage_ready"
	AssetHTTPProbeFailed      = "triage_failed"
)

var (
	highRiskTitlePattern   = regexp.MustCompile(`(?i)\b(login|admin|dashboard|console|portal)\b`)
	mediumRiskTitlePattern = regexp.MustCompile(`(?i)\b(test|dev|staging|api|upload|debug)\b`)
)

type AssetHTTPProfile struct {
	ProjectID        string    `json:"projectId"`
	AssetID          string    `json:"assetId"`
	OwnerUserID      string    `json:"ownerUserId"`
	InputURL         string    `json:"inputUrl"`
	FinalURL         string    `json:"finalUrl"`
	Scheme           string    `json:"scheme"`
	Host             string    `json:"host"`
	Port             int       `json:"port"`
	StatusCode       int       `json:"statusCode"`
	Title            string    `json:"title"`
	BodyLength       int64     `json:"bodyLength"`
	BodyHash         string    `json:"bodyHash"`
	EvidenceRefs     []string  `json:"evidenceRefs"`
	Server           string    `json:"server"`
	ContentType      string    `json:"contentType"`
	RedirectLocation string    `json:"redirectLocation"`
	ProbeState       string    `json:"probeState"`
	ProbeError       string    `json:"probeError"`
	Fingerprint      string    `json:"fingerprint"`
	DuplicateOfAsset string    `json:"duplicateOfAssetId"`
	PriorityScore    int       `json:"priorityScore"`
	PriorityReason   string    `json:"priorityReason"`
	ProbeRuleVersion string    `json:"probeRuleVersion"`
	ProbedAt         time.Time `json:"probedAt"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

type ProjectHTTPTriageTarget struct {
	ProjectID   string
	OwnerUserID string
}

func (db *DB) ListProjectsWithPendingHTTPTriage(
	ctx context.Context,
	afterProjectID string,
	limit int,
) ([]ProjectHTTPTriageTarget, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT DISTINCT p.id, p.owner_user_id
		 FROM projects p
		 JOIN assets a ON a.project_id = p.id AND a.owner_user_id = p.owner_user_id
		 LEFT JOIN asset_http_profiles h
		   ON h.project_id = a.project_id AND h.asset_id = a.id
		 WHERE LOWER(TRIM(p.status)) = 'active'
		   AND p.id > ?
		   AND LOWER(TRIM(a.kind)) IN ('url', 'domain', 'ip')
		   AND LOWER(TRIM(a.status)) IN ('active', 'unknown')
		   AND (h.asset_id IS NULL OR h.probe_state IN (?, ?))
		 ORDER BY p.id ASC
		 LIMIT ?`,
		strings.TrimSpace(afterProjectID),
		AssetHTTPProbePending,
		AssetHTTPProbeStale,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectHTTPTriageTarget, 0)
	for rows.Next() {
		var item ProjectHTTPTriageTarget
		if err := rows.Scan(&item.ProjectID, &item.OwnerUserID); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) UpsertAssetHTTPProfile(
	ctx context.Context,
	profile AssetHTTPProfile,
) (*AssetHTTPProfile, error) {
	profile.ProjectID = strings.TrimSpace(profile.ProjectID)
	profile.AssetID = strings.TrimSpace(profile.AssetID)
	profile.OwnerUserID = strings.TrimSpace(profile.OwnerUserID)
	if profile.ProjectID == "" || profile.AssetID == "" || profile.OwnerUserID == "" {
		return nil, fmt.Errorf("项目、资产和用户不能为空")
	}
	asset, err := db.GetAsset(ctx, profile.AssetID, profile.OwnerUserID)
	if err != nil {
		return nil, err
	}
	if asset == nil || asset.ProjectID != profile.ProjectID {
		return nil, fmt.Errorf("资产不属于当前项目")
	}
	profile.InputURL = strings.TrimSpace(firstNonEmptyString(profile.InputURL, asset.Value))
	profile.FinalURL = strings.TrimSpace(profile.FinalURL)
	if profile.FinalURL == "" {
		profile.FinalURL = profile.InputURL
	}
	profile.InputURL = truncateHTTPProfileText(profile.InputURL, 4096)
	profile.FinalURL = truncateHTTPProfileText(profile.FinalURL, 4096)
	applyHTTPProfileURL(&profile)
	profile.Title = truncateHTTPProfileText(normalizeHTTPTitle(profile.Title), 500)
	profile.Server = truncateHTTPProfileText(profile.Server, 200)
	profile.ContentType = truncateHTTPProfileText(profile.ContentType, 200)
	profile.RedirectLocation = truncateHTTPProfileText(profile.RedirectLocation, 4096)
	profile.BodyHash = strings.ToLower(strings.TrimSpace(profile.BodyHash))
	profile.BodyHash = truncateHTTPProfileText(profile.BodyHash, 128)
	if profile.BodyLength < 0 {
		profile.BodyLength = 0
	}
	if profile.StatusCode < 0 || profile.StatusCode > 599 {
		profile.StatusCode = 0
	}
	profile.ProbeError = truncateHTTPProfileText(profile.ProbeError, 2000)
	evidenceRefs, err := encodeEvidenceRefs(profile.EvidenceRefs)
	if err != nil {
		return nil, err
	}
	profile.ProbeRuleVersion = firstNonEmptyString(
		strings.TrimSpace(profile.ProbeRuleVersion),
		AssetHTTPProbeRuleVersion,
	)
	profile.ProbeState = strings.ToLower(strings.TrimSpace(profile.ProbeState))
	if profile.ProbeState == "" {
		if profile.ProbeError != "" {
			profile.ProbeState = "triage_failed"
		} else {
			profile.ProbeState = "triage_ready"
		}
	}
	if err := validateHTTPProfileAssetScope(asset, profile); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if profile.ProbedAt.IsZero() {
		profile.ProbedAt = now
	}
	if profile.CreatedAt.IsZero() {
		profile.CreatedAt = now
	}
	profile.UpdatedAt = now
	if profile.ProbeState == AssetHTTPProbeReady {
		profile.Fingerprint = AssetHTTPFingerprint(profile)
		profile.PriorityScore, profile.PriorityReason = scoreAssetHTTPProfile(profile)
	} else if profile.ProbeState == AssetHTTPProbePending || profile.ProbeState == AssetHTTPProbeStale {
		profile.Fingerprint = ""
		profile.DuplicateOfAsset = ""
		profile.PriorityScore = 0
		profile.PriorityReason = "等待 HTTP 探测"
	} else {
		profile.Fingerprint = ""
		profile.DuplicateOfAsset = ""
		profile.PriorityScore = 0
		profile.PriorityReason = "HTTP 探测失败，按未知优先级排队"
	}
	_, err = db.ExecContext(
		ctx,
		`INSERT INTO asset_http_profiles (
			project_id, asset_id, owner_user_id, input_url, final_url, scheme, host, port,
				status_code, title, body_length, body_hash, evidence_refs, server, content_type,
			redirect_location, probe_state, probe_error, fingerprint, duplicate_of_asset_id,
			priority_score, priority_reason, probe_rule_version, probed_at, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(project_id, asset_id) DO UPDATE SET
			owner_user_id = excluded.owner_user_id,
			input_url = excluded.input_url,
			final_url = excluded.final_url,
			scheme = excluded.scheme,
			host = excluded.host,
			port = excluded.port,
			status_code = excluded.status_code,
			title = excluded.title,
			body_length = excluded.body_length,
			body_hash = excluded.body_hash,
			evidence_refs = excluded.evidence_refs,
			server = excluded.server,
			content_type = excluded.content_type,
			redirect_location = excluded.redirect_location,
			probe_state = excluded.probe_state,
			probe_error = excluded.probe_error,
			fingerprint = excluded.fingerprint,
			duplicate_of_asset_id = excluded.duplicate_of_asset_id,
			priority_score = excluded.priority_score,
			priority_reason = excluded.priority_reason,
			probe_rule_version = excluded.probe_rule_version,
			screenshot_state = CASE
				WHEN excluded.probe_state = 'triage_ready'
				 AND asset_http_profiles.screenshot_state IN ('ready', 'failed', 'stale')
				THEN 'pending'
				WHEN excluded.probe_state <> 'triage_ready'
				 AND asset_http_profiles.screenshot_state IN ('ready', 'pending', 'stale')
				THEN 'failed'
				ELSE asset_http_profiles.screenshot_state
			END,
			screenshot_error = CASE
				WHEN excluded.probe_state = 'triage_ready' THEN ''
				WHEN excluded.probe_state <> 'triage_ready' THEN 'HTTP 探测未完成，暂不生成截图'
				ELSE asset_http_profiles.screenshot_error
			END,
			screenshot_retry_at = CASE
				WHEN excluded.probe_state = 'triage_ready' THEN 0
				ELSE asset_http_profiles.screenshot_retry_at
			END,
			screenshot_attempts = CASE
				WHEN excluded.probe_state = 'triage_ready' THEN 0
				ELSE asset_http_profiles.screenshot_attempts
			END,
			probed_at = excluded.probed_at,
			updated_at = excluded.updated_at`,
		profile.ProjectID,
		profile.AssetID,
		profile.OwnerUserID,
		profile.InputURL,
		profile.FinalURL,
		profile.Scheme,
		profile.Host,
		profile.Port,
		profile.StatusCode,
		profile.Title,
		profile.BodyLength,
		profile.BodyHash,
		evidenceRefs,
		profile.Server,
		profile.ContentType,
		profile.RedirectLocation,
		profile.ProbeState,
		profile.ProbeError,
		profile.Fingerprint,
		profile.DuplicateOfAsset,
		profile.PriorityScore,
		profile.PriorityReason,
		profile.ProbeRuleVersion,
		profile.ProbedAt.Unix(),
		profile.CreatedAt.Unix(),
		profile.UpdatedAt.Unix(),
	)
	if err != nil {
		return nil, err
	}
	if profile.ProbeState == AssetHTTPProbeReady {
		if _, err := db.ExecContext(
			ctx,
			`UPDATE asset_http_profiles
			 SET screenshot_state = ?,
			     screenshot_error = '',
			     screenshot_retry_at = 0,
			     screenshot_attempts = 0,
			     screenshot_captured_at = 0,
			     updated_at = ?
			 WHERE project_id = ? AND duplicate_of_asset_id = ?`,
			AssetScreenshotPending,
			now.Unix(),
			profile.ProjectID,
			profile.AssetID,
		); err != nil {
			return nil, err
		}
		if _, err := db.ExecContext(
			ctx,
			`UPDATE assets
			 SET status = 'active', updated_at = ?
			 WHERE id = ? AND project_id = ? AND owner_user_id = ?
			   AND LOWER(TRIM(status)) = 'unknown'`,
			now.Unix(),
			profile.AssetID,
			profile.ProjectID,
			profile.OwnerUserID,
		); err != nil {
			return nil, err
		}
		var representativeID string
		_ = db.QueryRowContext(
			ctx,
			`SELECT asset_id FROM asset_http_profiles
			 WHERE project_id = ? AND fingerprint = ? AND asset_id <> ?
			 ORDER BY created_at ASC, asset_id ASC LIMIT 1`,
			profile.ProjectID,
			profile.Fingerprint,
			profile.AssetID,
		).Scan(&representativeID)
		if representativeID != "" {
			profile.DuplicateOfAsset = representativeID
			profile.PriorityScore -= 20
			profile.PriorityReason = appendPriorityReason(profile.PriorityReason, "重复页面入口")
			if _, err := db.ExecContext(
				ctx,
				`UPDATE asset_http_profiles
				 SET duplicate_of_asset_id = ?, priority_score = ?, priority_reason = ?, updated_at = ?
				 WHERE project_id = ? AND asset_id = ?`,
				profile.DuplicateOfAsset,
				profile.PriorityScore,
				profile.PriorityReason,
				now.Unix(),
				profile.ProjectID,
				profile.AssetID,
			); err != nil {
				return nil, err
			}
			var representativeScreenshotState string
			var representativeScreenshotError string
			var representativeCapturedAt int64
			if err := db.QueryRowContext(
				ctx,
				`SELECT screenshot_state, screenshot_error, screenshot_captured_at
				 FROM asset_http_profiles
				 WHERE project_id = ? AND asset_id = ?`,
				profile.ProjectID,
				representativeID,
			).Scan(
				&representativeScreenshotState,
				&representativeScreenshotError,
				&representativeCapturedAt,
			); err == nil {
				if _, err := db.ExecContext(
					ctx,
					`UPDATE asset_http_profiles
					 SET screenshot_state = ?,
					     screenshot_file = '',
					     screenshot_size = 0,
					     screenshot_error = ?,
					     screenshot_retry_at = 0,
					     screenshot_attempts = 0,
					     screenshot_captured_at = ?,
					     updated_at = ?
					 WHERE project_id = ? AND asset_id = ?`,
					representativeScreenshotState,
					representativeScreenshotError,
					representativeCapturedAt,
					now.Unix(),
					profile.ProjectID,
					profile.AssetID,
				); err != nil {
					return nil, err
				}
			}
		}
	}
	_, _ = db.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET priority = MAX(priority, ?), updated_at = ?
		 WHERE project_id = ? AND owner_user_id = ? AND asset_id = ?`,
		profile.PriorityScore,
		now.Unix(),
		profile.ProjectID,
		profile.OwnerUserID,
		profile.AssetID,
	)
	return db.GetAssetHTTPProfile(ctx, profile.ProjectID, profile.AssetID)
}

func (db *DB) GetAssetHTTPProfile(
	ctx context.Context,
	projectID string,
	assetID string,
) (*AssetHTTPProfile, error) {
	row := db.QueryRowContext(
		ctx,
		`SELECT project_id, asset_id, owner_user_id, input_url, final_url, scheme, host, port,
		        status_code, title, body_length, body_hash, evidence_refs, server, content_type,
		        redirect_location, probe_state, probe_error, fingerprint, duplicate_of_asset_id,
		        priority_score, priority_reason, probe_rule_version, probed_at, created_at, updated_at
		 FROM asset_http_profiles
		 WHERE project_id = ? AND asset_id = ?`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
	)
	item, err := scanAssetHTTPProfile(row)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (db *DB) ListAssetHTTPProfiles(
	ctx context.Context,
	projectID string,
	limit int,
	offset int,
) ([]AssetHTTPProfile, int, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, 0, fmt.Errorf("项目不能为空")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM asset_http_profiles WHERE project_id = ?`,
		projectID,
	).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT project_id, asset_id, owner_user_id, input_url, final_url, scheme, host, port,
		        status_code, title, body_length, body_hash, evidence_refs, server, content_type,
		        redirect_location, probe_state, probe_error, fingerprint, duplicate_of_asset_id,
		        priority_score, priority_reason, probe_rule_version, probed_at, created_at, updated_at
		 FROM asset_http_profiles
		 WHERE project_id = ?
		 ORDER BY priority_score DESC, updated_at DESC, asset_id ASC
		 LIMIT ? OFFSET ?`,
		projectID,
		limit,
		offset,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := make([]AssetHTTPProfile, 0, limit)
	for rows.Next() {
		item, scanErr := scanAssetHTTPProfile(rows)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

func (db *DB) ListAssetsNeedingHTTPTriage(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	limit int,
) ([]Asset, error) {
	project, err := db.GetProject(ctx, projectID, ownerUserID)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT a.id, a.project_id, a.owner_user_id, a.name, a.kind, a.value,
		        a.normalized_value, a.quality_status, a.status, a.source,
		        a.criticality, a.risk_score, a.created_at, a.updated_at
		 FROM assets a
		 LEFT JOIN asset_http_profiles p
		   ON p.project_id = a.project_id AND p.asset_id = a.id
		 WHERE a.project_id = ? AND a.owner_user_id = ?
		   AND LOWER(TRIM(a.kind)) IN ('url', 'domain', 'ip')
		   AND LOWER(TRIM(a.status)) IN ('active', 'unknown')
		   AND (p.asset_id IS NULL OR p.probe_state IN (?, ?))
		 ORDER BY a.created_at ASC, a.id ASC
		 LIMIT ?`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(ownerUserID),
		AssetHTTPProbePending,
		AssetHTTPProbeStale,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]Asset, 0, limit)
	for rows.Next() {
		var item Asset
		var createdAt, updatedAt int64
		if err := rows.Scan(
			&item.ID,
			&item.ProjectID,
			&item.OwnerUserID,
			&item.Name,
			&item.Kind,
			&item.Value,
			&item.NormalizedValue,
			&item.QualityStatus,
			&item.Status,
			&item.Source,
			&item.Criticality,
			&item.RiskScore,
			&createdAt,
			&updatedAt,
		); err != nil {
			return nil, err
		}
		item.CreatedAt = unixTimeOrZero(createdAt)
		item.UpdatedAt = unixTimeOrZero(updatedAt)
		if assetHTTPTriageEligible(project.Scope, item) {
			items = append(items, item)
		}
	}
	return items, rows.Err()
}

func assetHTTPTriageEligible(projectScope string, asset Asset) bool {
	if !isActionableAssetKind(asset.Kind) {
		return false
	}
	status := strings.ToLower(strings.TrimSpace(asset.Status))
	if status != "" && status != "active" && status != "unknown" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(asset.QualityStatus)) {
	case AssetQualityDuplicate,
		AssetQualityCrossTypeDuplicate,
		AssetQualityInvalid,
		AssetQualityLegacyUnsupported,
		AssetQualitySuspicious:
		return false
	}
	return assetAuthorizationState(projectScope, asset) == AssetAuthorizationAuthorized
}

func AssetHTTPTriageEligible(projectScope string, asset Asset) bool {
	return assetHTTPTriageEligible(projectScope, asset)
}

func (db *DB) listProjectHTTPProfileMap(
	ctx context.Context,
	projectID string,
) (map[string]AssetHTTPProfile, error) {
	rows, err := db.QueryContext(
		ctx,
		`SELECT project_id, asset_id, owner_user_id, input_url, final_url, scheme, host, port,
		        status_code, title, body_length, body_hash, evidence_refs, server, content_type,
		        redirect_location, probe_state, probe_error, fingerprint, duplicate_of_asset_id,
		        priority_score, priority_reason, probe_rule_version, probed_at, created_at, updated_at
		 FROM asset_http_profiles
		 WHERE project_id = ?`,
		strings.TrimSpace(projectID),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := map[string]AssetHTTPProfile{}
	for rows.Next() {
		item, scanErr := scanAssetHTTPProfile(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items[item.AssetID] = item
	}
	return items, rows.Err()
}

func AssetHTTPFingerprint(profile AssetHTTPProfile) string {
	value := strings.Join([]string{
		strings.ToLower(strings.TrimSpace(profile.Host)),
		strconv.Itoa(profile.Port),
		strconv.Itoa(profile.StatusCode),
		normalizeHTTPTitle(profile.Title),
		strconv.FormatInt(profile.BodyLength, 10),
		strings.ToLower(strings.TrimSpace(profile.BodyHash)),
		strings.TrimSpace(profile.ProbeRuleVersion),
	}, "|")
	sum := sha256.Sum256([]byte(value))
	return fmt.Sprintf("%x", sum[:])
}

func validateHTTPProfileAssetScope(asset *Asset, profile AssetHTTPProfile) error {
	if asset == nil {
		return fmt.Errorf("资产不能为空")
	}
	if profile.ProbeState != "triage_ready" {
		return nil
	}
	finalHost := strings.ToLower(strings.TrimSpace(profile.Host))
	if finalHost == "" {
		return fmt.Errorf("HTTP Profile 缺少最终 Host")
	}
	expectedHost := ""
	expectedPort := 0
	switch strings.ToLower(strings.TrimSpace(asset.Kind)) {
	case "url":
		parsed, err := url.Parse(strings.TrimSpace(firstNonEmptyString(asset.NormalizedValue, asset.Value)))
		if err != nil {
			return fmt.Errorf("资产 URL 不合法")
		}
		expectedHost = strings.ToLower(parsed.Hostname())
		expectedPort = httpURLPort(parsed)
	case "domain", "host":
		expectedHost = strings.ToLower(strings.TrimSpace(firstNonEmptyString(asset.NormalizedValue, asset.Value)))
	case "ip":
		expectedHost = strings.ToLower(strings.TrimSpace(firstNonEmptyString(asset.NormalizedValue, asset.Value)))
	default:
		return fmt.Errorf("该资产类型不支持 HTTP Profile")
	}
	if expectedHost == "" || finalHost != expectedHost {
		return fmt.Errorf("HTTP Profile 最终 Host 与授权资产不一致")
	}
	if expectedPort > 0 && profile.Port > 0 && profile.Port != expectedPort {
		return fmt.Errorf("HTTP Profile 最终端口与授权资产不一致")
	}
	return nil
}

func httpURLPort(parsed *url.URL) int {
	if parsed == nil {
		return 0
	}
	if value := strings.TrimSpace(parsed.Port()); value != "" {
		if port, err := strconv.Atoi(value); err == nil {
			return port
		}
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		return 443
	case "http":
		return 80
	default:
		return 0
	}
}

func applyHTTPProfileURL(profile *AssetHTTPProfile) {
	if profile == nil {
		return
	}
	parsed, err := url.Parse(profile.FinalURL)
	if err != nil {
		return
	}
	profile.Scheme = strings.ToLower(strings.TrimSpace(parsed.Scheme))
	if host := strings.TrimSpace(parsed.Hostname()); host != "" {
		profile.Host = strings.ToLower(host)
	}
	if port := strings.TrimSpace(parsed.Port()); port != "" {
		if number, err := strconv.Atoi(port); err == nil {
			profile.Port = number
		}
	} else if profile.Port == 0 {
		switch profile.Scheme {
		case "https":
			profile.Port = 443
		case "http":
			profile.Port = 80
		}
	}
}

func normalizeHTTPTitle(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), " "))
}

func scoreAssetHTTPProfile(profile AssetHTTPProfile) (int, string) {
	title := normalizeHTTPTitle(profile.Title)
	server := normalizeHTTPTitle(profile.Server)
	score := 0
	reasons := make([]string, 0, 10)

	statusScore, statusReason := scoreHTTPStatus(profile.StatusCode)
	score += statusScore
	if statusReason != "" {
		reasons = append(reasons, statusReason)
	}
	if title != "" {
		score += 10
		reasons = append(reasons, "Title 非空 +10")
	} else {
		score -= 10
		reasons = append(reasons, "Title 为空 -10")
	}
	if titleMatches(title, highRiskTitlePattern, "登录", "管理", "后台", "系统", "监控", "运维") {
		score += 30
		reasons = append(reasons, "Title 高危关键字 +30")
	}
	if titleMatches(title, mediumRiskTitlePattern, "测试", "调试") {
		score += 8
		reasons = append(reasons, "Title 中危关键字 +8")
	}
	if isDefaultServerPage(title) {
		score -= 15
		reasons = append(reasons, "服务器默认欢迎页 -15")
	}
	if titleContainsAny(title, "not found", "404", "error") {
		score -= 15
		reasons = append(reasons, "Title 错误页 -15")
	}
	if strings.Contains(title, "welcome to") && server != "" && strings.Contains(title, server) {
		score -= 10
		reasons = append(reasons, "Welcome to 默认安装页 -10")
	}
	if len(reasons) == 0 {
		reasons = append(reasons, "未命中特殊信号")
	}
	return score, strings.Join(reasons, "；")
}

func scoreHTTPStatus(status int) (int, string) {
	switch {
	case status == 200:
		return 20, "HTTP 200 +20"
	case status >= 200 && status < 300:
		return 10, fmt.Sprintf("HTTP %d +10", status)
	case status >= 300 && status < 400:
		return 5, fmt.Sprintf("HTTP %d 重定向 +5", status)
	case status >= 500 && status < 600:
		return -5, fmt.Sprintf("HTTP %d 服务端异常 -5", status)
	case status == 401:
		return 8, "HTTP 401 认证入口 +8"
	case status == 403:
		return -10, "HTTP 403 禁止访问 -10"
	case status == 404:
		return -15, "HTTP 404 不存在 -15"
	default:
		return 0, ""
	}
}

func titleMatches(title string, pattern *regexp.Regexp, cjkKeywords ...string) bool {
	if pattern.MatchString(title) {
		return true
	}
	return titleContainsAny(title, cjkKeywords...)
}

func titleContainsAny(title string, keywords ...string) bool {
	for _, keyword := range keywords {
		if strings.Contains(title, strings.ToLower(strings.TrimSpace(keyword))) {
			return true
		}
	}
	return false
}

func isDefaultServerPage(title string) bool {
	return strings.Contains(title, "welcome to nginx") ||
		strings.Contains(title, "apache2 default page") ||
		strings.Contains(title, "apache2 ubuntu default page") ||
		strings.Contains(title, "iis windows server")
}

func (db *DB) rescoreLegacyAssetHTTPProfiles(ctx context.Context) error {
	rows, err := db.QueryContext(
		ctx,
		`SELECT project_id, asset_id, owner_user_id, input_url, final_url, scheme, host, port,
		        status_code, title, body_length, body_hash, evidence_refs, server, content_type,
		        redirect_location, probe_state, probe_error, fingerprint, duplicate_of_asset_id,
		        priority_score, priority_reason, probe_rule_version, probed_at, created_at, updated_at
		 FROM asset_http_profiles
		 WHERE probe_rule_version <> ?`,
		AssetHTTPProbeRuleVersion,
	)
	if err != nil {
		return err
	}
	defer rows.Close()
	items := make([]AssetHTTPProfile, 0)
	for rows.Next() {
		item, scanErr := scanAssetHTTPProfile(rows)
		if scanErr != nil {
			return scanErr
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, item := range items {
		score := 0
		reason := "HTTP 探测失败，按未知优先级排队"
		if item.ProbeState == "triage_ready" {
			score, reason = scoreAssetHTTPProfile(item)
			if item.DuplicateOfAsset != "" {
				score -= 20
				reason = appendPriorityReason(reason, "重复页面入口 -20")
			}
		}
		if _, err := db.ExecContext(
			ctx,
			`UPDATE asset_http_profiles
			 SET priority_score = ?, priority_reason = ?, probe_rule_version = ?, updated_at = ?
			 WHERE project_id = ? AND asset_id = ?`,
			score,
			reason,
			AssetHTTPProbeRuleVersion,
			now.Unix(),
			item.ProjectID,
			item.AssetID,
		); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) syncHTTPProfileAssetWork(ctx context.Context) error {
	rows, err := db.QueryContext(
		ctx,
		`SELECT DISTINCT p.id, p.owner_user_id
		 FROM projects p
		 JOIN asset_http_profiles h ON h.project_id = p.id`,
	)
	if err != nil {
		return err
	}
	defer rows.Close()
	type projectOwner struct {
		projectID string
		ownerID   string
	}
	projects := make([]projectOwner, 0)
	for rows.Next() {
		var item projectOwner
		if err := rows.Scan(&item.projectID, &item.ownerID); err != nil {
			return err
		}
		projects = append(projects, item)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, project := range projects {
		if err := db.SyncProjectAssetWork(ctx, project.projectID, project.ownerID); err != nil {
			return fmt.Errorf("同步 HTTP 资产优先级失败: %w", err)
		}
	}
	return nil
}

func appendPriorityReason(existing, addition string) string {
	existing = strings.TrimSpace(existing)
	addition = strings.TrimSpace(addition)
	if existing == "" {
		return addition
	}
	if addition == "" || strings.Contains(existing, addition) {
		return existing
	}
	return existing + "；" + addition
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func truncateHTTPProfileText(value string, max int) string {
	runes := []rune(strings.TrimSpace(value))
	if max <= 0 || len(runes) <= max {
		return string(runes)
	}
	return string(runes[:max])
}

func scanAssetHTTPProfile(scanner interface{ Scan(...interface{}) error }) (AssetHTTPProfile, error) {
	var item AssetHTTPProfile
	var probedAt, createdAt, updatedAt int64
	var evidenceRefs string
	err := scanner.Scan(
		&item.ProjectID,
		&item.AssetID,
		&item.OwnerUserID,
		&item.InputURL,
		&item.FinalURL,
		&item.Scheme,
		&item.Host,
		&item.Port,
		&item.StatusCode,
		&item.Title,
		&item.BodyLength,
		&item.BodyHash,
		&evidenceRefs,
		&item.Server,
		&item.ContentType,
		&item.RedirectLocation,
		&item.ProbeState,
		&item.ProbeError,
		&item.Fingerprint,
		&item.DuplicateOfAsset,
		&item.PriorityScore,
		&item.PriorityReason,
		&item.ProbeRuleVersion,
		&probedAt,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		return item, err
	}
	item.EvidenceRefs = decodeEvidenceRefs(evidenceRefs)
	item.ProbedAt = unixTimeOrZero(probedAt)
	item.CreatedAt = unixTimeOrZero(createdAt)
	item.UpdatedAt = unixTimeOrZero(updatedAt)
	return item, nil
}
