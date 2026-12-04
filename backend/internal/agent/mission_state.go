package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

const (
	projectMissionStateToolName = "project_mission_state"
	missionStateSchemaVersion   = 1
)

// missionStateSnapshot is a read-only projection over the existing Project,
// Graph, AssetWork, Hypothesis and Orchestration data. It is deliberately not
// persisted as another source of truth.
type missionStateSnapshot struct {
	SchemaVersion    int                        `json:"schemaVersion"`
	Version          string                     `json:"version"`
	ProjectionHash   string                     `json:"projectionHash"`
	GeneratedAt      time.Time                  `json:"generatedAt"`
	Project          missionProjectState        `json:"project"`
	Mission          missionExecutionState      `json:"mission"`
	Goals            []missionGoalState         `json:"goals"`
	Constraints      []string                   `json:"constraints"`
	Progress         missionStateProgress       `json:"progress"`
	Assets           missionAssetState          `json:"assets"`
	Budget           missionBudgetState         `json:"budget"`
	ActiveHypotheses []missionWorkState         `json:"activeHypotheses"`
	PendingTriggers  int                        `json:"pendingTriggers"`
	PlannerTodos     int                        `json:"plannerTodos"`
	Workers          []map[string]interface{}   `json:"workers"`
	Orchestration    map[string]interface{}     `json:"orchestration,omitempty"`
	Completion       *missionCompletionDecision `json:"completion,omitempty"`
	LastProgressAt   time.Time                  `json:"lastProgressAt,omitempty"`
	Warnings         []string                   `json:"warnings,omitempty"`
}

// MissionStateView is the read-only MissionState projection exposed to HTTP
// handlers. It carries no mutation methods.
type MissionStateView = missionStateSnapshot

type missionProjectState struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Scope   string `json:"scope"`
	Goals   string `json:"goals"`
	Updated string `json:"updatedAt"`
}

type missionExecutionState struct {
	ID                 string   `json:"id,omitempty"`
	LifecycleStatus    string   `json:"lifecycleStatus,omitempty"`
	StateVersion       int      `json:"stateVersion,omitempty"`
	LastEventSequence  int64    `json:"lastEventSequence,omitempty"`
	WaitingReason      string   `json:"waitingReason,omitempty"`
	Mode               string   `json:"mode,omitempty"`
	Phase              string   `json:"phase,omitempty"`
	AgentMode          string   `json:"agentMode,omitempty"`
	Objective          string   `json:"objective,omitempty"`
	CompletionCriteria string   `json:"completionCriteria,omitempty"`
	Tasks              []string `json:"tasks,omitempty"`
	Stages             []string `json:"stages,omitempty"`
	Targets            []string `json:"targets,omitempty"`
	SourceRoots        []string `json:"sourceRoots,omitempty"`
}

type missionGoalState struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Status  string `json:"status"`
	AssetID string `json:"assetId,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Updated string `json:"updatedAt"`
}

type missionStateProgress struct {
	AssetsTotal             int     `json:"assetsTotal"`
	AssetsTested            int     `json:"assetsTested"`
	AssetsCovered           int     `json:"assetsCovered"`
	AssetsPartial           int     `json:"assetsPartial"`
	AssetsBlocked           int     `json:"assetsBlocked"`
	AssetsUntested          int     `json:"assetsUntested"`
	TestsTotal              int     `json:"testsTotal"`
	TestsCovered            int     `json:"testsCovered"`
	TestsOpen               int     `json:"testsOpen"`
	TestsOpenRequired       int     `json:"testsOpenRequired"`
	TestsBlocked            int     `json:"testsBlocked"`
	TestsSuspicious         int     `json:"testsSuspicious"`
	TestsConfirmed          int     `json:"testsConfirmed"`
	FactsTotal              int     `json:"factsTotal"`
	FactsWithoutEvidence    int     `json:"factsWithoutEvidence"`
	FindingsTotal           int     `json:"findingsTotal"`
	FindingsConfirmed       int     `json:"findingsConfirmed"`
	FindingsWithoutEvidence int     `json:"findingsWithoutEvidence"`
	EvidenceGaps            int     `json:"evidenceGaps"`
	TestCoverageRatio       float64 `json:"testCoverageRatio"`
	FullCoverageRatio       float64 `json:"fullCoverageRatio"`
}

type missionAssetState struct {
	Total      int                     `json:"total"`
	Authorized int                     `json:"authorized"`
	Focus      *missionAssetFocusState `json:"focus,omitempty"`
}

type missionAssetFocusState struct {
	AssetID         string    `json:"assetId"`
	Name            string    `json:"name"`
	Kind            string    `json:"kind"`
	Value           string    `json:"value"`
	Authorization   string    `json:"authorizationState"`
	WorkState       string    `json:"workState"`
	Priority        int       `json:"priority"`
	StateReason     string    `json:"stateReason,omitempty"`
	LeaseOwner      string    `json:"leaseOwner,omitempty"`
	LeaseUntil      time.Time `json:"leaseUntil,omitempty"`
	FocusStartedAt  time.Time `json:"focusStartedAt,omitempty"`
	BudgetExhausted bool      `json:"budgetExhausted"`
	BudgetReason    string    `json:"budgetReason,omitempty"`
}

type missionBudgetState struct {
	WorkProfile      string `json:"workProfile,omitempty"`
	Minutes          int    `json:"minutes,omitempty"`
	Hypotheses       int    `json:"hypotheses,omitempty"`
	ActiveHypotheses int    `json:"activeHypotheses,omitempty"`
	WorkerMinutes    int    `json:"workerMinutes,omitempty"`
	WorkerToolCalls  int    `json:"workerToolCalls,omitempty"`
	Exhausted        bool   `json:"exhausted"`
	Reason           string `json:"reason,omitempty"`
}

type missionWorkState struct {
	ID             string `json:"id"`
	AssetID        string `json:"assetId,omitempty"`
	IntentID       string `json:"intentId,omitempty"`
	Dimension      string `json:"dimension"`
	Technique      string `json:"technique,omitempty"`
	Status         string `json:"status"`
	ExecutionState string `json:"executionState"`
	OutcomeState   string `json:"outcomeState"`
	Priority       int    `json:"priority"`
	Attempts       int    `json:"attempts"`
	StateReason    string `json:"stateReason,omitempty"`
	UpdatedAt      string `json:"updatedAt"`
}

func (s *Service) projectMissionStateTool() tool.BaseTool {
	return &jsonTool{
		name:   projectMissionStateToolName,
		desc:   "只读查询当前项目的 MissionState 投影，汇总目标、约束、进度、覆盖、资产焦点、活跃假设、预算和编排状态。该工具不修改任务或项目数据。",
		params: map[string]*schema.ParameterInfo{},
		run: func(ctx context.Context, raw string) (string, error) {
			if err := decodeToolArgs(raw, &struct{}{}); err != nil {
				return "", err
			}
			conversation, userID, projectID, err := s.currentProject(ctx)
			if err != nil {
				return "", err
			}
			state, err := s.buildMissionStateWithCompletion(
				ctx,
				projectID,
				userID,
				s.orchestrationFor(conversation.ID),
			)
			if err != nil {
				return "", err
			}
			encoded, err := json.MarshalIndent(state, "", "  ")
			if err != nil {
				return "", fmt.Errorf("编码 MissionState 失败: %w", err)
			}
			return string(encoded), nil
		},
	}
}

func (s *Service) ProjectMissionState(
	ctx context.Context,
	projectID string,
	userID string,
) (*MissionStateView, error) {
	return s.buildMissionStateWithCompletion(
		ctx,
		projectID,
		userID,
		s.orchestrationFor(execctx.ConversationID(ctx)),
	)
}

func (s *Service) buildMissionStateWithCompletion(
	ctx context.Context,
	projectID string,
	userID string,
	handle *backgroundOrchestration,
) (*missionStateSnapshot, error) {
	state, err := s.buildMissionState(
		ctx,
		projectID,
		userID,
		handle,
	)
	if err != nil || state == nil || state.Mission.ID == "" {
		return state, err
	}
	completion, completionErr := s.EvaluateMissionCompletion(ctx, projectID, userID)
	if completionErr != nil {
		state.addWarning("评估 Mission 完成条件失败: " + completionErr.Error())
	} else {
		state.Completion = completion
	}
	state.ProjectionHash = missionStateProjectionHash(state)
	if state.Version == "" {
		state.Version = state.ProjectionHash
	}
	return state, nil
}

func (s *Service) buildMissionState(
	ctx context.Context,
	projectID string,
	userID string,
	handle *backgroundOrchestration,
) (*missionStateSnapshot, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("MissionState 服务不可用")
	}
	projectID = strings.TrimSpace(projectID)
	userID = strings.TrimSpace(userID)
	if projectID == "" || userID == "" {
		return nil, fmt.Errorf("MissionState 缺少项目或用户")
	}
	project, err := s.db.GetProject(ctx, projectID, userID)
	if err != nil {
		return nil, fmt.Errorf("读取 Mission 项目失败: %w", err)
	}
	state := &missionStateSnapshot{
		SchemaVersion: missionStateSchemaVersion,
		GeneratedAt:   time.Now().UTC(),
		Project: missionProjectState{
			ID:      project.ID,
			Name:    project.Name,
			Status:  project.Status,
			Scope:   project.Scope,
			Goals:   project.Goals,
			Updated: project.UpdatedAt.Format(time.RFC3339),
		},
		Constraints: splitProjectConstraints(project),
		Workers:     []map[string]interface{}{},
	}
	state.LastProgressAt = project.UpdatedAt
	mission, missionErr := s.db.GetMissionForProject(ctx, project.ID, userID)
	if missionErr != nil {
		state.addWarning("读取 Mission 记录失败: " + missionErr.Error())
	} else if mission == nil {
		state.addWarning("Mission 记录不存在，请运行 Mission 回填")
	} else {
		state.Mission.ID = mission.ID
		state.Mission.LifecycleStatus = mission.Status
		state.Mission.StateVersion = mission.Version
		state.Mission.LastEventSequence = mission.LastEventSequence
		state.Mission.WaitingReason = strings.TrimPrefix(
			strings.TrimSpace(mission.WaitingReason),
			database.MissionControlReasonPrefix,
		)
		state.Version = fmt.Sprintf("mission-v%d-e%d", mission.Version, mission.LastEventSequence)
		if mission.LastProgressAt.After(state.LastProgressAt) {
			state.LastProgressAt = mission.LastProgressAt
		}
	}

	if execution, ok := missionExecutionFromContext(ctx); ok {
		state.Mission.Mode = execution.Plan.Mode
		state.Mission.Phase = execution.Phase
		state.Mission.AgentMode = execution.AgentMode
		state.Mission.Objective = execution.Plan.Objective
		state.Mission.CompletionCriteria = execution.Plan.CompletionCriteria
		state.Mission.Tasks = append([]string(nil), execution.Plan.Tasks...)
		state.Mission.Stages = append([]string(nil), execution.Plan.missionStages()...)
		state.Mission.Targets = append([]string(nil), execution.Plan.PentestTargets...)
		state.Mission.SourceRoots = append([]string(nil), execution.Plan.SourceRoots...)
	}

	coverage, coverageErr := s.db.ProjectCoverage(ctx, projectID, userID)
	if coverageErr != nil {
		state.addWarning("读取覆盖率失败: " + coverageErr.Error())
	} else if coverage != nil {
		state.Progress = missionStateProgress{
			AssetsTotal:             coverage.AssetsTotal,
			AssetsTested:            coverage.AssetsTested,
			AssetsCovered:           coverage.AssetsCovered,
			AssetsPartial:           coverage.AssetsPartial,
			AssetsBlocked:           coverage.AssetsBlocked,
			AssetsUntested:          coverage.AssetsUntested,
			TestsTotal:              coverage.TestsTotal,
			TestsCovered:            coverage.TestsCovered,
			TestsOpen:               coverage.TestsOpen,
			TestsOpenRequired:       coverage.TestsOpenRequired,
			TestsBlocked:            coverage.TestsBlocked,
			TestsSuspicious:         coverage.TestsSuspicious,
			TestsConfirmed:          coverage.TestsConfirmed,
			FactsTotal:              coverage.FactsTotal,
			FactsWithoutEvidence:    coverage.FactsWithoutEvidence,
			FindingsTotal:           coverage.FindingsTotal,
			FindingsConfirmed:       coverage.FindingsConfirmed,
			FindingsWithoutEvidence: coverage.FindingsWithoutEvidence,
			EvidenceGaps:            coverage.FactsWithoutEvidence + coverage.FindingsWithoutEvidence,
			TestCoverageRatio:       coverage.TestCoverageRatio,
			FullCoverageRatio:       coverage.FullCoverageRatio,
		}
		state.Assets.Total = coverage.AssetsTotal
	}
	authorizedAssets, authorizedErr := s.db.ListAuthorizedProjectAssets(ctx, projectID, userID)
	if authorizedErr != nil {
		state.addWarning("读取授权资产失败: " + authorizedErr.Error())
	} else {
		state.Assets.Authorized = len(authorizedAssets)
	}

	active, activeErr := s.db.ListActiveProjectHypotheses(ctx, projectID)
	if activeErr != nil {
		state.addWarning("读取活跃假设失败: " + activeErr.Error())
	} else {
		sort.SliceStable(active, func(i, j int) bool {
			if active[i].Priority != active[j].Priority {
				return active[i].Priority > active[j].Priority
			}
			return active[i].UpdatedAt.After(active[j].UpdatedAt)
		})
		state.ActiveHypotheses = missionWorkStates(active, 20)
		for _, item := range active {
			if item.UpdatedAt.After(state.LastProgressAt) {
				state.LastProgressAt = item.UpdatedAt
			}
		}
	}

	nodes, nodeErr := s.db.ListProjectGraphNodes(ctx, projectID)
	if nodeErr != nil {
		state.addWarning("读取任务图失败: " + nodeErr.Error())
	} else {
		for _, node := range nodes {
			if node.Kind != "goal" {
				continue
			}
			state.Goals = append(state.Goals, missionGoalState{
				ID:      node.ID,
				Title:   node.Title,
				Status:  node.Status,
				AssetID: node.AssetID,
				Detail:  node.Detail,
				Updated: node.UpdatedAt.Format(time.RFC3339),
			})
			if node.UpdatedAt.After(state.LastProgressAt) {
				state.LastProgressAt = node.UpdatedAt
			}
		}
		sort.SliceStable(state.Goals, func(i, j int) bool {
			return state.Goals[i].Updated > state.Goals[j].Updated
		})
		if len(state.Goals) > 20 {
			state.Goals = state.Goals[:20]
		}
	}

	conversationID := strings.TrimSpace(execctx.ConversationID(ctx))
	if conversationID != "" {
		if todos, todoErr := s.db.ListAgentPlannerTodos(ctx, conversationID); todoErr != nil {
			state.addWarning("读取 Planner Todo 失败: " + todoErr.Error())
		} else {
			state.PlannerTodos = len(todos)
		}
		if pending, triggerErr := s.db.CountPendingAgentTriggers(ctx, conversationID); triggerErr != nil {
			state.addWarning("读取 Pending Trigger 失败: " + triggerErr.Error())
		} else {
			state.PendingTriggers = pending
		}
		focus, focusErr := s.db.GetActiveProjectAssetWorkForConversation(ctx, projectID, userID, conversationID)
		if focusErr != nil {
			state.addWarning("读取资产焦点失败: " + focusErr.Error())
		} else if focus != nil {
			focusState := &missionAssetFocusState{
				AssetID:        focus.AssetID,
				Name:           focus.AssetName,
				Kind:           focus.AssetKind,
				Value:          focus.AssetValue,
				Authorization:  focus.AuthorizationState,
				WorkState:      focus.WorkState,
				Priority:       focus.Priority,
				StateReason:    focus.StateReason,
				LeaseOwner:     focus.LeaseOwner,
				LeaseUntil:     focus.LeaseUntil,
				FocusStartedAt: focus.FocusStartedAt,
			}
			profile := s.resolveWorkProfileForWork(focus)
			state.Budget = missionBudgetState{
				WorkProfile:      profile.ID,
				Minutes:          profile.Budget.Minutes,
				Hypotheses:       profile.Budget.Hypotheses,
				ActiveHypotheses: profile.Budget.ActiveHypotheses,
				WorkerMinutes:    profile.Budget.WorkerMinutes,
				WorkerToolCalls:  profile.Budget.WorkerToolCalls,
			}
			exhausted, reason, budgetErr := s.assetFocusBudgetStatus(ctx, projectID, focus.AssetID)
			if budgetErr != nil {
				state.addWarning("读取资产预算失败: " + budgetErr.Error())
			} else {
				focusState.BudgetExhausted = exhausted
				focusState.BudgetReason = reason
				state.Budget.Exhausted = exhausted
				state.Budget.Reason = reason
			}
			state.Assets.Focus = focusState
			if focus.UpdatedAt.After(state.LastProgressAt) {
				state.LastProgressAt = focus.UpdatedAt
			}
		}
	}

	state.Orchestration = s.missionOrchestrationState(ctx, conversationID, handle)
	if readError := strings.TrimSpace(fmt.Sprint(state.Orchestration["readError"])); readError != "" && readError != "<nil>" {
		state.addWarning("读取编排状态失败: " + readError)
	}
	if updated := parseMissionStateTime(state.Orchestration["updatedAt"]); updated.After(state.LastProgressAt) {
		state.LastProgressAt = updated
	}
	state.Workers = append(state.Workers, s.workerControlsSnapshot(conversationID)...)
	state.ProjectionHash = missionStateProjectionHash(state)
	if state.Version == "" {
		state.Version = state.ProjectionHash
	}
	return state, nil
}

func (s *Service) missionOrchestrationState(
	ctx context.Context,
	conversationID string,
	handle *backgroundOrchestration,
) map[string]interface{} {
	result := map[string]interface{}{}
	conversationID = strings.TrimSpace(conversationID)
	if s != nil && s.db != nil && conversationID != "" {
		record, err := s.db.GetAgentOrchestration(ctx, conversationID)
		if err == nil && record != nil {
			result["status"] = record.Status
			result["phase"] = record.Phase
			result["agentMode"] = record.AgentMode
			result["lastError"] = record.LastError
			result["controlVersion"] = record.ControlVersion
			result["startedAt"] = record.StartedAt
			result["updatedAt"] = record.UpdatedAt
		} else if err != nil && !database.NoRows(err) {
			result["readError"] = err.Error()
		}
	}
	if handle != nil {
		for key, value := range handle.snapshot() {
			result[key] = value
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func missionWorkStates(items []database.ProjectTestResult, limit int) []missionWorkState {
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	result := make([]missionWorkState, 0, len(items))
	for _, item := range items {
		result = append(result, missionWorkState{
			ID:             item.ID,
			AssetID:        item.AssetID,
			IntentID:       item.IntentID,
			Dimension:      item.Dimension,
			Technique:      item.Technique,
			Status:         item.Status,
			ExecutionState: item.ExecutionState,
			OutcomeState:   item.OutcomeState,
			Priority:       item.Priority,
			Attempts:       item.Attempts,
			StateReason:    item.StateReason,
			UpdatedAt:      item.UpdatedAt.Format(time.RFC3339),
		})
	}
	return result
}

func (state *missionStateSnapshot) addWarning(message string) {
	if state == nil {
		return
	}
	message = strings.TrimSpace(message)
	if message != "" {
		state.Warnings = append(state.Warnings, message)
	}
}

func missionStateProjectionHash(state *missionStateSnapshot) string {
	if state == nil {
		return ""
	}
	snapshot := *state
	snapshot.Version = ""
	snapshot.ProjectionHash = ""
	snapshot.GeneratedAt = time.Time{}
	if snapshot.Completion != nil {
		completion := *snapshot.Completion
		completion.EvaluatedAt = time.Time{}
		snapshot.Completion = &completion
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:12])
}

func parseMissionStateTime(value interface{}) time.Time {
	switch item := value.(type) {
	case time.Time:
		return item
	case string:
		parsed, _ := time.Parse(time.RFC3339Nano, strings.TrimSpace(item))
		return parsed
	default:
		return time.Time{}
	}
}
