package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"reflect"
	"strings"
	"sync"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
)

const (
	assetHTTPTriageInterval = 15 * time.Second
	assetHTTPTriageLimit    = 200
	assetHTTPTriageTimeout  = 10 * time.Minute
	assetHTTPTriageMaxDelay = 30 * time.Minute
	assetHTTPTriageDefer    = 5 * time.Minute
	assetHTTPTriageWorkers  = 2
)

type assetTriageState struct {
	nextAttempt time.Time
	failures    int
}

type AssetIntakeInput struct {
	Name        string
	Kind        string
	Value       string
	Status      string
	Criticality string
	RiskScore   int
	Source      string
}

type AssetIntakeResult struct {
	Created   int              `json:"created"`
	Duplicate int              `json:"duplicate"`
	Invalid   int              `json:"invalid"`
	Failed    int              `json:"failed"`
	Assets    []database.Asset `json:"assets"`
	Existing  []database.Asset `json:"existing"`
}

// IngestProjectAssets is the single write path for user, Agent and external
// asset discovery. It normalizes before deduplication and wakes project
// orchestrations after the queue has been synchronized.
func (s *Service) IngestProjectAssets(
	ctx context.Context,
	userID string,
	projectID string,
	inputs []AssetIntakeInput,
) (*AssetIntakeResult, error) {
	userID = strings.TrimSpace(userID)
	projectID = strings.TrimSpace(projectID)
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("资产写入服务不可用")
	}
	if userID == "" || projectID == "" {
		return nil, fmt.Errorf("用户和项目不能为空")
	}
	if len(inputs) == 0 {
		return nil, fmt.Errorf("资产不能为空")
	}
	project, err := s.db.GetProject(ctx, projectID, userID)
	if err != nil {
		return nil, err
	}
	existingAssets, err := s.db.ListProjectAssets(ctx, projectID, userID)
	if err != nil {
		return nil, fmt.Errorf("读取项目资产失败: %w", err)
	}
	existingByValue := make(map[string]database.Asset, len(existingAssets))
	for _, item := range existingAssets {
		key := assetIntakeKey(item.Kind, firstNonEmpty(item.NormalizedValue, item.Value))
		existingByValue[key] = item
	}
	result := &AssetIntakeResult{
		Assets:   make([]database.Asset, 0, len(inputs)),
		Existing: make([]database.Asset, 0),
	}
	now := time.Now().UTC()
	for _, input := range inputs {
		value := truncateProjectText(strings.TrimSpace(input.Value), projectToolShortText*2)
		if value == "" {
			result.Invalid++
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(input.Kind))
		if !database.IsSupportedAssetKind(kind) {
			result.Invalid++
			continue
		}
		normalized, err := database.NormalizeAssetValue(kind, value)
		if err != nil {
			result.Invalid++
			continue
		}
		key := assetIntakeKey(kind, normalized)
		if existing, ok := existingByValue[key]; ok {
			result.Duplicate++
			result.Existing = append(result.Existing, existing)
			continue
		}
		name := truncateProjectText(strings.TrimSpace(input.Name), projectToolShortText)
		if name == "" {
			name = value
		}
		status := strings.TrimSpace(input.Status)
		if status == "" {
			status = "active"
		}
		criticality := strings.TrimSpace(input.Criticality)
		if criticality == "" {
			criticality = "medium"
		}
		riskScore := input.RiskScore
		if riskScore < 0 {
			riskScore = 0
		}
		if riskScore > 100 {
			riskScore = 100
		}
		item := database.Asset{
			ID:          randomID(),
			ProjectID:   project.ID,
			OwnerUserID: userID,
			Name:        name,
			Kind:        kind,
			Value:       value,
			Status:      status,
			Source:      database.NormalizeAssetSource(input.Source),
			Criticality: criticality,
			RiskScore:   riskScore,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := s.db.CreateAsset(ctx, item); err != nil {
			if errors.Is(err, database.ErrAssetDuplicate) {
				result.Duplicate++
				continue
			}
			result.Failed++
			continue
		}
		result.Created++
		result.Assets = append(result.Assets, item)
		existingByValue[key] = item
	}
	if result.Created > 0 {
		if err := s.db.SyncProjectAssetWork(ctx, projectID, userID); err != nil {
			return nil, fmt.Errorf("同步资产工作队列失败: %w", err)
		}
		s.syncProjectGraph(ctx, projectID, userID)
	}
	if result.Created > 0 || result.Duplicate > 0 {
		if err := s.requestAssetHTTPTriageWake(userID, projectID); err != nil {
			log.Printf("asset HTTP triage schedule failed: project=%s err=%v", projectID, err)
		}
	}
	return result, nil
}

func (s *Service) RequestAssetHTTPTriage(
	ctx context.Context,
	userID string,
	projectID string,
) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("资产 HTTP Triage 服务不可用")
	}
	userID = strings.TrimSpace(userID)
	projectID = strings.TrimSpace(projectID)
	if userID == "" || projectID == "" {
		return fmt.Errorf("资产 HTTP Triage 缺少用户或项目")
	}
	if err := s.db.SyncProjectAssetWork(ctx, projectID, userID); err != nil {
		return fmt.Errorf("同步资产工作队列失败: %w", err)
	}
	return s.requestAssetHTTPTriageWake(userID, projectID)
}

func (s *Service) requestAssetHTTPTriageWake(userID string, projectID string) error {
	if s == nil {
		return fmt.Errorf("资产 HTTP Triage 服务不可用")
	}
	userID = strings.TrimSpace(userID)
	projectID = strings.TrimSpace(projectID)
	if userID == "" || projectID == "" {
		return fmt.Errorf("资产 HTTP Triage 缺少用户或项目")
	}
	key := assetTriageProjectKey(userID, projectID)
	s.assetTriageRunMu.Lock()
	if s.assetTriageState == nil {
		s.assetTriageState = map[string]assetTriageState{}
	}
	state := s.assetTriageState[key]
	state.nextAttempt = time.Time{}
	s.assetTriageState[key] = state
	s.assetTriageRunMu.Unlock()
	s.signalAssetHTTPTriage()
	s.WakeProjectOrchestrations(projectID)
	return nil
}

func (s *Service) StartAssetHTTPTriageWorker(ctx context.Context) {
	if s == nil || s.db == nil {
		return
	}
	s.assetTriageOnce.Do(func() {
		s.assetTriageWG.Add(1)
		go func() {
			defer s.assetTriageWG.Done()
			s.runAssetHTTPTriageWorker(ctx)
		}()
	})
}

func (s *Service) WaitForAssetHTTPTriageWorker(ctx context.Context) error {
	if s == nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		s.assetTriageWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) runAssetHTTPTriageWorker(ctx context.Context) {
	ticker := time.NewTicker(assetHTTPTriageInterval)
	defer ticker.Stop()
	for {
		s.runAssetHTTPTriagePass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-s.assetTriageWakeChannel():
		case <-ticker.C:
		}
	}
}

func (s *Service) runAssetHTTPTriagePass(ctx context.Context) {
	const pageSize = 100
	sem := make(chan struct{}, assetHTTPTriageWorkers)
	var wg sync.WaitGroup
	cursor := ""
	for {
		targets, err := s.db.ListProjectsWithPendingHTTPTriage(ctx, cursor, pageSize)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("asset HTTP triage scan failed: %v", err)
			}
			break
		}
		if len(targets) == 0 {
			break
		}
		for _, target := range targets {
			cursor = target.ProjectID
			if ctx.Err() != nil {
				break
			}
			key := assetTriageProjectKey(target.OwnerUserID, target.ProjectID)
			if !s.assetHTTPTriageDue(key) {
				continue
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				wg.Wait()
				return
			}
			wg.Add(1)
			go func(target database.ProjectHTTPTriageTarget, key string) {
				defer wg.Done()
				defer func() { <-sem }()
				s.runAssetHTTPTriageTarget(ctx, target, key)
			}(target, key)
		}
		if ctx.Err() != nil || len(targets) < pageSize {
			break
		}
	}
	wg.Wait()
}

func (s *Service) runAssetHTTPTriageTarget(
	ctx context.Context,
	target database.ProjectHTTPTriageTarget,
	key string,
) {
	mission, missionErr := s.db.GetMissionForProject(ctx, target.ProjectID, target.OwnerUserID)
	if missionErr != nil {
		s.recordAssetHTTPTriageResult(key, missionErr)
		return
	}
	if mission != nil &&
		mission.Status != database.MissionStatusActive &&
		mission.Status != database.MissionStatusCompleting {
		s.deferAssetHTTPTriage(key)
		return
	}
	triageCtx, cancelTriage := context.WithCancel(ctx)
	s.setAssetHTTPTriageCancel(target.ProjectID, cancelTriage)
	defer func() {
		s.clearAssetHTTPTriageCancel(target.ProjectID, cancelTriage)
		cancelTriage()
	}()
	assets, err := s.db.ListAssetsNeedingHTTPTriage(
		triageCtx,
		target.ProjectID,
		target.OwnerUserID,
		assetHTTPTriageLimit,
	)
	if err != nil {
		s.recordAssetHTTPTriageResult(key, err)
		return
	}
	if len(assets) == 0 {
		s.deferAssetHTTPTriage(key)
		return
	}
	err = s.runProjectAssetHTTPTriage(triageCtx, target.ProjectID, target.OwnerUserID, assets)
	if err != nil && ctx.Err() == nil && triageCtx.Err() == nil {
		log.Printf(
			"asset HTTP triage failed: project=%s assets=%d err=%v",
			target.ProjectID,
			len(assets),
			err,
		)
	}
	if err != nil && triageCtx.Err() != nil {
		s.deferAssetHTTPTriage(key)
		return
	}
	if err != nil {
		s.recordAssetHTTPTriageResult(key, err)
		return
	}
	if len(assets) >= assetHTTPTriageLimit {
		s.recordAssetHTTPTriageResult(key, nil)
		return
	}
	remaining, remainingErr := s.db.ListAssetsNeedingHTTPTriage(
		triageCtx,
		target.ProjectID,
		target.OwnerUserID,
		assetHTTPTriageLimit,
	)
	if remainingErr != nil || len(remaining) > 0 {
		s.deferAssetHTTPTriage(key)
		return
	}
	s.recordAssetHTTPTriageResult(key, nil)
}

func (s *Service) runProjectAssetHTTPTriage(
	ctx context.Context,
	projectID string,
	userID string,
	assets []database.Asset,
) error {
	conversation, err := s.db.EnsureProjectAssetTriageConversation(ctx, projectID, userID)
	if err != nil {
		return fmt.Errorf("准备 Triage 会话失败: %w", err)
	}
	if conversation == nil {
		return fmt.Errorf("Triage 会话创建失败")
	}
	triageCtx, cancel := context.WithTimeout(ctx, assetHTTPTriageTimeout)
	defer cancel()
	triageCtx = execctx.WithConversationID(triageCtx, conversation.ID)
	triageCtx = execctx.WithUserID(triageCtx, userID)
	triageCtx = execctx.WithProjectID(triageCtx, projectID)
	triageCtx = execctx.WithRunID(triageCtx, "asset-http-triage-"+randomID())
	triageCtx = execctx.WithRunMode(triageCtx, agentModeDeep)
	return s.runAssetHTTPTriageBatch(triageCtx, projectID, assets)
}

func (s *Service) assetHTTPTriageDue(key string) bool {
	s.assetTriageRunMu.Lock()
	defer s.assetTriageRunMu.Unlock()
	state := s.assetTriageState[key]
	return state.nextAttempt.IsZero() || !time.Now().UTC().Before(state.nextAttempt)
}

func (s *Service) deferAssetHTTPTriage(key string) {
	s.assetTriageRunMu.Lock()
	defer s.assetTriageRunMu.Unlock()
	if s.assetTriageState == nil {
		s.assetTriageState = map[string]assetTriageState{}
	}
	state := s.assetTriageState[key]
	state.nextAttempt = time.Now().UTC().Add(assetHTTPTriageDefer)
	s.assetTriageState[key] = state
}

func (s *Service) recordAssetHTTPTriageResult(key string, err error) {
	s.assetTriageRunMu.Lock()
	defer s.assetTriageRunMu.Unlock()
	if s.assetTriageState == nil {
		s.assetTriageState = map[string]assetTriageState{}
	}
	state := s.assetTriageState[key]
	if err == nil {
		state.failures = 0
		state.nextAttempt = time.Time{}
		s.assetTriageState[key] = state
		return
	}
	state.failures++
	exponent := state.failures - 1
	if exponent > 6 {
		exponent = 6
	}
	delay := assetHTTPTriageInterval * time.Duration(1<<exponent)
	if delay > assetHTTPTriageMaxDelay {
		delay = assetHTTPTriageMaxDelay
	}
	state.nextAttempt = time.Now().UTC().Add(delay)
	s.assetTriageState[key] = state
}

func (s *Service) signalAssetHTTPTriage() {
	if s == nil {
		return
	}
	s.assetTriageRunMu.Lock()
	if s.assetTriageWake == nil {
		s.assetTriageWake = make(chan struct{}, 1)
	}
	wake := s.assetTriageWake
	s.assetTriageRunMu.Unlock()
	select {
	case wake <- struct{}{}:
	default:
	}
}

func (s *Service) assetTriageWakeChannel() <-chan struct{} {
	s.assetTriageRunMu.Lock()
	defer s.assetTriageRunMu.Unlock()
	if s.assetTriageWake == nil {
		s.assetTriageWake = make(chan struct{}, 1)
	}
	return s.assetTriageWake
}

func assetTriageProjectKey(userID, projectID string) string {
	return strings.TrimSpace(userID) + "\x00" + strings.TrimSpace(projectID)
}

func (s *Service) reserveAssetHTTPTriage(projectID string) bool {
	if s == nil {
		return false
	}
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return false
	}
	s.assetTriageRunMu.Lock()
	defer s.assetTriageRunMu.Unlock()
	if s.assetTriageRuns == nil {
		s.assetTriageRuns = map[string]bool{}
	}
	if s.assetTriageRuns[projectID] {
		return false
	}
	s.assetTriageRuns[projectID] = true
	return true
}

func (s *Service) releaseAssetHTTPTriage(projectID string) {
	if s == nil {
		return
	}
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return
	}
	s.assetTriageRunMu.Lock()
	delete(s.assetTriageRuns, projectID)
	s.assetTriageRunMu.Unlock()
}

func (s *Service) setAssetHTTPTriageCancel(projectID string, cancel context.CancelFunc) {
	if s == nil || cancel == nil {
		return
	}
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return
	}
	s.assetTriageRunMu.Lock()
	if s.assetTriageCancels == nil {
		s.assetTriageCancels = map[string]context.CancelFunc{}
	}
	s.assetTriageCancels[projectID] = cancel
	s.assetTriageRunMu.Unlock()
}

func (s *Service) clearAssetHTTPTriageCancel(projectID string, cancel context.CancelFunc) {
	if s == nil {
		return
	}
	projectID = strings.TrimSpace(projectID)
	s.assetTriageRunMu.Lock()
	current := s.assetTriageCancels[projectID]
	if current != nil && reflect.ValueOf(current).Pointer() == reflect.ValueOf(cancel).Pointer() {
		delete(s.assetTriageCancels, projectID)
	}
	s.assetTriageRunMu.Unlock()
}

func (s *Service) CancelAssetHTTPTriage(projectID string) bool {
	if s == nil {
		return false
	}
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return false
	}
	s.assetTriageRunMu.Lock()
	cancel := s.assetTriageCancels[projectID]
	delete(s.assetTriageCancels, projectID)
	s.assetTriageRunMu.Unlock()
	if cancel == nil {
		return false
	}
	cancel()
	return true
}

func assetIntakeKey(kind, value string) string {
	return strings.ToLower(strings.TrimSpace(kind)) + "\x00" +
		strings.ToLower(strings.TrimSpace(value))
}

func (s *Service) ensureMissionTargetAssets(
	ctx context.Context,
	userID string,
	projectID string,
	targets []string,
) {
	inputs := make([]AssetIntakeInput, 0, len(targets))
	for _, target := range targets {
		kind, value, ok := normalizeMissionTargetAsset(target)
		if !ok {
			continue
		}
		inputs = append(inputs, AssetIntakeInput{
			Name:        target,
			Kind:        kind,
			Value:       value,
			Status:      "active",
			Criticality: "medium",
			Source:      database.AssetSourceManual,
		})
	}
	if len(inputs) == 0 {
		return
	}
	if _, err := s.IngestProjectAssets(ctx, userID, projectID, inputs); err != nil {
		log.Printf("ensure mission target assets failed: project=%s err=%v", projectID, err)
	}
}

func normalizeMissionTargetAsset(target string) (string, string, bool) {
	target = strings.TrimSpace(target)
	if target == "" || strings.ContainsAny(target, " \t\r\n") {
		return "", "", false
	}
	if strings.Contains(target, "://") {
		value, err := database.NormalizeAssetValue("url", target)
		return "url", value, err == nil
	}
	if ip := net.ParseIP(strings.Trim(target, "[]")); ip != nil {
		return "ip", ip.String(), true
	}
	if strings.Contains(target, "/") || strings.HasPrefix(target, "*.") {
		return "", "", false
	}
	if host, port, err := net.SplitHostPort(target); err == nil &&
		strings.TrimSpace(host) != "" && strings.TrimSpace(port) != "" {
		value, normalizeErr := database.NormalizeAssetValue("url", "http://"+target)
		return "url", value, normalizeErr == nil
	}
	value, err := database.NormalizeAssetValue("domain", target)
	return "domain", value, err == nil
}
