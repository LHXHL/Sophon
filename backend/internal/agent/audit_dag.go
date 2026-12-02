package agent

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
	"sophon/internal/workprofile"
)

const (
	auditFactArtifactInventory       = "infra/artifact/inventory"
	maxAuditFactDependencies         = 16
	minAuditDependencyFactConfidence = 70
)

type auditDependencyDecision struct {
	Phase          string
	Requires       []string
	Produces       []string
	InventoryReady bool
	Blocked        bool
	Reason         string
}

type auditDependencyRelease struct {
	HypothesisID         string
	IntentID             string
	AssetID              string
	OriginConversationID string
	Requires             []string
}

func normalizeAuditFactKeys(values []string) ([]string, error) {
	if len(values) > maxAuditFactDependencies {
		return nil, fmt.Errorf("依赖 Fact key 不能超过 %d 个", maxAuditFactDependencies)
	}
	result := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		value = strings.TrimPrefix(value, "fact:")
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		key, err := normalizeProjectFactKey(value, "general", "")
		if err != nil {
			return nil, err
		}
		if !strings.Contains(key, "/") {
			return nil, fmt.Errorf("Fact key %q 必须使用受支持的分类前缀", value)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, key)
	}
	return result, nil
}

func isAuditWorkProfile(profile workprofile.Definition) bool {
	switch profile.ID {
	case workprofile.SourceAudit, workprofile.BinaryStatic, workprofile.BinaryDynamic:
		return true
	default:
		return false
	}
}

func (s *Service) resolveAuditDependencyDecision(
	ctx context.Context,
	projectID string,
	assetID string,
	profile workprofile.Definition,
	phase string,
	requires []string,
	produces []string,
) (auditDependencyDecision, error) {
	decision := auditDependencyDecision{
		Phase: strings.ToLower(strings.TrimSpace(phase)),
	}
	switch decision.Phase {
	case "", "inventory", "mapping", "analysis", "verification":
	default:
		return decision, fmt.Errorf("analysis_phase 必须是 inventory/mapping/analysis/verification")
	}
	var err error
	decision.Requires, err = normalizeAuditFactKeys(requires)
	if err != nil {
		return decision, fmt.Errorf("requires 无效: %w", err)
	}
	decision.Produces, err = normalizeAuditFactKeys(produces)
	if err != nil {
		return decision, fmt.Errorf("produces 无效: %w", err)
	}
	if !isAuditWorkProfile(profile) {
		return decision, nil
	}
	facts, err := s.db.ListAuditDependencyFactsByAsset(ctx, projectID, assetID)
	if err != nil {
		return decision, fmt.Errorf("读取审计依赖事实失败: %w", err)
	}
	factKeys := make(map[string]bool, len(facts))
	for _, fact := range facts {
		if auditFactSatisfiesDependency(fact) {
			factKeys[strings.TrimSpace(fact.Key)] = true
		}
	}
	hasInventory := factKeys[auditFactArtifactInventory]
	decision.InventoryReady = hasInventory
	if decision.Phase == "" {
		if hasInventory {
			decision.Phase = "mapping"
		} else {
			decision.Phase = "inventory"
		}
	}
	if decision.Phase == "inventory" {
		decision.Requires = nil
		return decision, nil
	}
	if len(decision.Requires) == 0 {
		decision.Requires = []string{auditFactArtifactInventory}
	}
	missing := make([]string, 0)
	for _, key := range decision.Requires {
		if !factKeys[key] {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		decision.Blocked = true
		decision.Reason = "dependency_wait:" + strings.Join(missing, ",")
	}
	return decision, nil
}

func (s *Service) releaseDependentAuditHypotheses(
	ctx context.Context,
	projectID string,
	trigger database.ProjectFact,
) ([]auditDependencyRelease, error) {
	triggerKey := strings.TrimSpace(trigger.Key)
	if triggerKey == "" {
		return nil, nil
	}
	blocked, err := s.db.ListDependencyBlockedProjectHypotheses(
		ctx,
		projectID,
		trigger.AssetID,
		triggerKey,
	)
	if err != nil {
		return nil, err
	}
	if len(blocked) == 0 {
		return nil, nil
	}
	factsByAsset := map[string]map[string]bool{}
	released := make([]auditDependencyRelease, 0)
	for _, item := range blocked {
		assetID := strings.TrimSpace(item.AssetID)
		factKeys, ok := factsByAsset[assetID]
		if !ok {
			facts, loadErr := s.db.ListAuditDependencyFactsByAsset(ctx, projectID, assetID)
			if loadErr != nil {
				return released, loadErr
			}
			factKeys = make(map[string]bool, len(facts))
			for _, fact := range facts {
				if auditFactSatisfiesDependency(fact) {
					factKeys[strings.TrimSpace(fact.Key)] = true
				}
			}
			factsByAsset[assetID] = factKeys
		}
		ready := true
		for _, key := range item.Requires {
			if !factKeys[strings.TrimSpace(key)] {
				ready = false
				break
			}
		}
		if !ready {
			continue
		}
		changed, releaseErr := s.db.ReleaseProjectHypothesisDependencies(
			ctx,
			projectID,
			item.ID,
			item.IntentID,
		)
		if releaseErr != nil {
			return released, releaseErr
		}
		if changed {
			released = append(released, auditDependencyRelease{
				HypothesisID:         item.ID,
				IntentID:             item.IntentID,
				AssetID:              item.AssetID,
				OriginConversationID: item.OriginConversationID,
				Requires:             append([]string(nil), item.Requires...),
			})
			s.auditAuditDAG(
				ctx,
				"audit_dag.dependency_released",
				projectID,
				item.AssetID,
				fmt.Sprintf(
					"hypothesis=%s phase=%s requires=%s fact=%s key=%s",
					item.ID,
					item.AnalysisPhase,
					strings.Join(item.Requires, ","),
					trigger.ID,
					triggerKey,
				),
			)
		}
	}
	return released, nil
}

func auditFactSatisfiesDependency(fact database.ProjectFact) bool {
	if strings.TrimSpace(fact.Key) == "" ||
		strings.TrimSpace(fact.Evidence) == "" ||
		strings.TrimSpace(fact.Body) == "" ||
		fact.Confidence < minAuditDependencyFactConfidence ||
		fact.Tainted ||
		strings.TrimSpace(fact.ContradictedBy) != "" ||
		strings.TrimSpace(fact.ConflictReason) != "" {
		return false
	}
	return true
}

func (s *Service) auditAuditDAG(
	ctx context.Context,
	action string,
	projectID string,
	assetID string,
	detail string,
) {
	if s == nil || s.db == nil {
		return
	}
	userID := strings.TrimSpace(execctx.UserID(ctx))
	if userID == "" {
		return
	}
	username := userID
	if user, err := s.db.GetUserByID(ctx, userID); err == nil && user != nil {
		username = user.Username
	}
	resourceType := "project_asset_work"
	resourceID := strings.TrimSpace(assetID)
	if resourceID == "" {
		resourceType = "project"
		resourceID = strings.TrimSpace(projectID)
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := s.db.AddAuditLog(auditCtx, database.AuditLog{
		UserID:       userID,
		Username:     username,
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Result:       "success",
		Detail:       detail,
	}); err != nil {
		log.Printf("agent: 写入审计 DAG 审计日志失败 action=%s project=%s: %v", action, projectID, err)
	}
}

func auditDependencyStatus(
	decision auditDependencyDecision,
) (hypothesisStatus string, intentStatus string, executionState string, stateReason string) {
	if decision.Blocked {
		return "blocked", "blocked", database.ProjectExecutionBlocked, decision.Reason
	}
	return "untested", "open", database.ProjectExecutionOpen, ""
}

func auditExecutionStateFromIntentStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "blocked", "capacity_blocked":
		return database.ProjectExecutionBlocked
	case "running":
		return database.ProjectExecutionRunning
	case "paused":
		return database.ProjectExecutionPaused
	case "done":
		return database.ProjectExecutionDone
	case "stopped":
		return database.ProjectExecutionStopped
	case "exhausted":
		return database.ProjectExecutionExhausted
	default:
		return database.ProjectExecutionOpen
	}
}
