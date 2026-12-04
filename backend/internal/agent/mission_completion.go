package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
)

const (
	missionOutcomeClean        = "clean"
	missionOutcomeFindings     = "findings"
	missionOutcomeBlocked      = "blocked"
	missionOutcomeAcceptedRisk = "accepted_risk"
)

type missionCompletionPolicy struct {
	MaxEvidenceGaps     int  `json:"maxEvidenceGaps"`
	AllowAbandonedGoals bool `json:"allowAbandonedGoals"`
	RequirePendingClear bool `json:"requirePendingTriggersClear"`
	RequireWorkersClear bool `json:"requireWorkersClear"`
}

type missionCompletionDecision struct {
	MissionID         string    `json:"missionId"`
	Ready             bool      `json:"ready"`
	ProposedStatus    string    `json:"proposedStatus"`
	Outcome           string    `json:"outcome"`
	Reasons           []string  `json:"reasons"`
	MissingChecks     []string  `json:"missingChecks"`
	EvidenceRefs      []string  `json:"evidenceRefs"`
	MissionVersion    int       `json:"missionVersion"`
	LastEventSequence int64     `json:"lastEventSequence"`
	SourceVersion     string    `json:"sourceVersion,omitempty"`
	EvaluatedAt       time.Time `json:"evaluatedAt"`
}

// EvaluateMissionCompletion computes the deterministic completion contract.
// It never mutates the Mission by itself.
func (s *Service) EvaluateMissionCompletion(
	ctx context.Context,
	projectID string,
	userID string,
) (*missionCompletionDecision, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("Mission Completion 服务不可用")
	}
	projectID = strings.TrimSpace(projectID)
	userID = strings.TrimSpace(userID)
	if projectID == "" || userID == "" {
		return nil, fmt.Errorf("Mission Completion 缺少项目或用户")
	}
	if _, err := s.db.GetActiveProject(ctx, projectID, userID); err != nil {
		return nil, err
	}
	mission, err := s.db.GetMissionForProject(ctx, projectID, userID)
	if err != nil {
		return nil, fmt.Errorf("读取 Mission 失败: %w", err)
	}
	if mission == nil {
		return nil, fmt.Errorf("Mission 不存在")
	}
	decision := &missionCompletionDecision{
		MissionID:         mission.ID,
		ProposedStatus:    database.MissionStatusCompleting,
		Outcome:           missionOutcomeClean,
		Reasons:           []string{},
		MissingChecks:     []string{},
		EvidenceRefs:      []string{},
		MissionVersion:    mission.Version,
		LastEventSequence: mission.LastEventSequence,
		EvaluatedAt:       time.Now().UTC(),
	}
	switch mission.Status {
	case database.MissionStatusCompleted:
		decision.Ready = true
		decision.ProposedStatus = database.MissionStatusCompleted
		decision.Reasons = append(decision.Reasons, "Mission 已完成")
		return decision, nil
	case database.MissionStatusFailed,
		database.MissionStatusCancelled:
		decision.Outcome = missionOutcomeBlocked
		decision.MissingChecks = append(decision.MissingChecks, "Mission 已处于终态: "+mission.Status)
		return decision, nil
	case database.MissionStatusActive,
		database.MissionStatusPaused,
		database.MissionStatusWaitingUser,
		database.MissionStatusWaitingResource,
		database.MissionStatusCompleting:
	default:
		decision.MissingChecks = append(decision.MissingChecks, "Mission 状态不允许完成评估: "+mission.Status)
		return decision, nil
	}

	policy := defaultMissionCompletionPolicy()
	if strings.TrimSpace(mission.CompletionPolicyJSON) != "" &&
		strings.TrimSpace(mission.CompletionPolicyJSON) != "{}" {
		if err := json.Unmarshal([]byte(mission.CompletionPolicyJSON), &policy); err != nil {
			decision.MissingChecks = append(decision.MissingChecks, "Mission completion_policy 无法解析")
		}
	}

	nodes, err := s.db.ListProjectGraphNodes(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("读取 Goal 失败: %w", err)
	}
	goalCount := 0
	openGoals := make([]string, 0)
	for _, node := range nodes {
		if node.Kind != "goal" {
			continue
		}
		goalCount++
		switch strings.ToLower(strings.TrimSpace(node.Status)) {
		case "met":
		case "abandoned":
			if !policy.AllowAbandonedGoals {
				openGoals = append(openGoals, node.Title+"（已放弃但未允许作为完成条件）")
			}
		default:
			openGoals = append(openGoals, node.Title)
		}
	}
	if goalCount == 0 {
		decision.MissingChecks = append(decision.MissingChecks, "Mission 没有可验证的 Goal")
	} else if len(openGoals) > 0 {
		decision.MissingChecks = append(decision.MissingChecks, "仍有未完成 Goal: "+strings.Join(openGoals, "、"))
	}

	active, err := s.db.ListActiveProjectHypotheses(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("读取活跃 Hypothesis 失败: %w", err)
	}
	openRequired := make([]string, 0)
	for _, item := range active {
		if item.Required {
			openRequired = append(openRequired, item.Dimension)
		}
	}
	if len(openRequired) > 0 {
		decision.MissingChecks = append(
			decision.MissingChecks,
			fmt.Sprintf("仍有 %d 个必需 Hypothesis 未终结: %s", len(openRequired), strings.Join(openRequired, "、")),
		)
	}

	coverage, err := s.db.ProjectCoverage(ctx, projectID, userID)
	if err != nil {
		return nil, fmt.Errorf("读取完成覆盖率失败: %w", err)
	}
	if coverage != nil {
		requiredBlocked := 0
		requiredExhausted := 0
		requiredSuspicious := 0
		for _, item := range coverage.AssetCoverage {
			requiredBlocked += item.RequiredBlocked
			requiredExhausted += item.RequiredExhausted
			requiredSuspicious += item.RequiredSuspicious
		}
		if coverage.TestsOpenRequired > 0 {
			decision.MissingChecks = append(
				decision.MissingChecks,
				fmt.Sprintf("仍有 %d 个必需测试未终结", coverage.TestsOpenRequired),
			)
		}
		if requiredBlocked > 0 || requiredExhausted > 0 {
			decision.MissingChecks = append(
				decision.MissingChecks,
				fmt.Sprintf("仍有必需测试阻塞或耗尽: blocked=%d exhausted=%d", requiredBlocked, requiredExhausted),
			)
		}
		if requiredSuspicious > 0 {
			decision.MissingChecks = append(
				decision.MissingChecks,
				fmt.Sprintf("仍有 %d 个必需测试处于 suspicious", requiredSuspicious),
			)
		}
		evidenceGaps := coverage.FactsWithoutEvidence + coverage.FindingsWithoutEvidence
		if maxGaps := policy.MaxEvidenceGaps; maxGaps >= 0 && evidenceGaps > maxGaps {
			decision.MissingChecks = append(
				decision.MissingChecks,
				fmt.Sprintf("证据缺口 %d 超过允许上限 %d", evidenceGaps, maxGaps),
			)
		}
		if coverage.FindingsConfirmed > 0 {
			decision.Outcome = missionOutcomeFindings
		}
	}

	findings, _, err := s.db.ListVulnerabilitiesFiltered(ctx, database.VulnerabilityFilter{
		OwnerUserID: userID,
		ProjectID:   projectID,
		Status:      "confirmed",
		Limit:       200,
	})
	if err != nil {
		return nil, fmt.Errorf("读取最终 Finding 失败: %w", err)
	}
	for _, item := range findings {
		decision.EvidenceRefs = append(decision.EvidenceRefs, item.EvidenceRefs...)
	}
	decision.EvidenceRefs = missionCompletionEvidenceRefs(decision.EvidenceRefs)

	conversationID := strings.TrimSpace(execctx.ConversationID(ctx))
	if policy.RequirePendingClear {
		pendingTriggers, err := s.db.CountPendingAgentTriggersForProject(ctx, projectID)
		if err != nil {
			return nil, fmt.Errorf("读取项目 Pending Trigger 失败: %w", err)
		}
		if pendingTriggers > 0 {
			decision.MissingChecks = append(
				decision.MissingChecks,
				fmt.Sprintf("项目仍有 %d 个 Pending Trigger 未消费", pendingTriggers),
			)
		}
	}
	if policy.RequireWorkersClear {
		activeWorkers, err := s.db.CountActiveAgentOrchestrationsForProject(
			ctx,
			projectID,
			conversationID,
		)
		if err != nil {
			return nil, fmt.Errorf("读取项目运行中编排失败: %w", err)
		}
		if currentWorkers := len(s.workerControlsSnapshot(conversationID)); currentWorkers > activeWorkers {
			activeWorkers = currentWorkers
		}
		if activeWorkers > 0 {
			decision.MissingChecks = append(
				decision.MissingChecks,
				fmt.Sprintf("仍有 %d 个运行中 Worker 或编排", activeWorkers),
			)
		}
	}
	sourceVersion, err := s.db.MissionCompletionSourceVersion(
		ctx,
		projectID,
		conversationID,
	)
	if err != nil {
		return nil, fmt.Errorf("读取 Mission 完成来源版本失败: %w", err)
	}
	decision.SourceVersion = sourceVersion

	decision.Ready = len(decision.MissingChecks) == 0
	if decision.Ready {
		decision.ProposedStatus = database.MissionStatusCompleted
		decision.Reasons = append(decision.Reasons, "Mission 完成条件全部通过")
		if decision.Outcome == missionOutcomeClean {
			decision.Reasons = append(decision.Reasons, "未记录确认漏洞")
		}
	} else {
		decision.ProposedStatus = database.MissionStatusActive
		decision.Reasons = append(decision.Reasons, "Mission 尚未满足完成条件")
		if len(findings) == 0 && len(openGoals) > 0 {
			decision.Outcome = missionOutcomeBlocked
		}
	}
	return decision, nil
}

func defaultMissionCompletionPolicy() missionCompletionPolicy {
	return missionCompletionPolicy{
		MaxEvidenceGaps:     0,
		AllowAbandonedGoals: false,
		RequirePendingClear: true,
		RequireWorkersClear: true,
	}
}

func missionCompletionBlockerKey(decision *missionCompletionDecision) string {
	if decision == nil {
		return ""
	}
	payload := decision.Outcome + "\n" + strings.Join(decision.MissingChecks, "\n")
	return fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
}

func missionCompletionEvidenceRefs(values []string) []string {
	values = normalizeUniqueStrings(values)
	if len(values) > 50 {
		values = values[:50]
	}
	for index, value := range values {
		values[index] = truncateProjectText(value, 512)
	}
	return values
}

func (s *Service) TryCompleteMission(
	ctx context.Context,
	projectID string,
	userID string,
) (*missionCompletionDecision, error) {
	decision, err := s.EvaluateMissionCompletion(ctx, projectID, userID)
	if err != nil {
		return nil, err
	}
	if !decision.Ready {
		return decision, nil
	}
	mission, err := s.db.GetMissionForProject(ctx, projectID, userID)
	if err != nil {
		return nil, err
	}
	if mission == nil {
		return nil, fmt.Errorf("Mission 不存在")
	}
	conversationID := strings.TrimSpace(execctx.ConversationID(ctx))
	if mission.Status == database.MissionStatusCompleted {
		decision.MissionVersion = mission.Version
		decision.LastEventSequence = mission.LastEventSequence
		return decision, nil
	}
	if mission.Version != decision.MissionVersion {
		decision.Ready = false
		decision.ProposedStatus = database.MissionStatusActive
		decision.MissingChecks = append(
			decision.MissingChecks,
			"Mission 完成评估后版本已变化，需要重新评估",
		)
		decision.Reasons = append(decision.Reasons, "完成请求因 Mission 版本变化被拒绝")
		return decision, nil
	}
	updated, _, err := s.db.CompleteMissionWithEvent(
		ctx,
		mission.ID,
		userID,
		mission.Version,
		decision.SourceVersion,
		conversationID,
		database.MissionEvent{
			MissionID:     mission.ID,
			Kind:          "mission.completed",
			AggregateType: "mission",
			AggregateID:   mission.ID,
			Payload: map[string]interface{}{
				"outcome":      decision.Outcome,
				"evidenceRefs": decision.EvidenceRefs,
			},
			DedupeKey: fmt.Sprintf(
				"mission.completed:%s:%d",
				mission.ID,
				mission.Version,
			),
			ProcessedAt: time.Now().UTC(),
		},
	)
	if err != nil {
		if errors.Is(err, database.ErrMissionCompletionSourceChanged) ||
			errors.Is(err, database.ErrMissionVersionChanged) {
			message := "Mission 完成评估后项目状态发生变化，需要重新评估"
			if errors.Is(err, database.ErrMissionVersionChanged) {
				message = "Mission 完成评估后 Mission 状态发生变化，需要重新评估"
			}
			decision.Ready = false
			decision.ProposedStatus = database.MissionStatusActive
			decision.MissingChecks = append(decision.MissingChecks, message)
			decision.Reasons = append(decision.Reasons, "完成请求因并发状态变化被拒绝")
			return decision, nil
		}
		return nil, err
	}
	decision.MissionVersion = updated.Version
	decision.LastEventSequence = updated.LastEventSequence
	return decision, nil
}
