package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
)

func TestMissionStateAggregatesExistingProjectState(t *testing.T) {
	service := newSubAgentTestService(t)
	ctx := t.Context()
	now := time.Now().UTC()
	if err := service.db.CreateProject(ctx, database.Project{
		ID:          "mission-project",
		OwnerUserID: "mission-user",
		Name:        "长期任务",
		Goals:       "完成风险评估\n安全红线：禁止删除",
		Scope:       "mission.example.com",
		Status:      "active",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := service.db.CreateConversation(ctx, database.Conversation{
		ID:          "mission-conversation",
		OwnerUserID: "mission-user",
		ProjectID:   "mission-project",
		Title:       "Mission",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID:          "mission-asset",
		ProjectID:   "mission-project",
		OwnerUserID: "mission-user",
		Name:        "mission.example.com",
		Kind:        "domain",
		Value:       "mission.example.com",
		Status:      "active",
		Source:      database.AssetSourceManual,
		Criticality: "high",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建授权资产失败: %v", err)
	}
	if err := service.db.CreateProjectGraphNode(ctx, database.GraphNode{
		ID:         "mission-goal",
		ProjectID:  "mission-project",
		Kind:       "goal",
		Title:      "完成风险评估",
		Status:     "open",
		Confidence: 80,
		CreatedAt:  now,
		UpdatedAt:  now,
	}); err != nil {
		t.Fatalf("创建 Goal 失败: %v", err)
	}
	if _, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID:      "mission-project",
		Dimension:      "验证登录入口",
		Technique:      "auth-review",
		Status:         "running",
		ExecutionState: database.ProjectExecutionRunning,
		OutcomeState:   database.ProjectOutcomeUnknown,
		Priority:       80,
		CreatedAt:      now,
	}); err != nil {
		t.Fatalf("创建 Hypothesis 失败: %v", err)
	}
	if _, err := service.db.ReplaceAgentPlannerTodos(
		ctx,
		"mission-conversation",
		"mission-project",
		[]database.AgentPlannerTodo{{Content: "继续验证登录入口", Status: database.PlannerTodoPending}},
	); err != nil {
		t.Fatalf("写入 Planner Todo 失败: %v", err)
	}
	if _, err := service.db.EnqueueAgentTrigger(ctx, database.AgentTrigger{
		ConversationID: "mission-conversation",
		ProjectID:      "mission-project",
		Kind:           database.AgentTriggerHeartbeat,
		DedupeKey:      "mission-state-test",
	}); err != nil {
		t.Fatalf("写入 Trigger 失败: %v", err)
	}
	if err := service.db.UpsertAgentOrchestration(ctx, database.AgentOrchestration{
		ConversationID: "mission-conversation",
		ProjectID:      "mission-project",
		OwnerUserID:    "mission-user",
		Status:         database.AgentOrchestrationRunning,
		Phase:          missionPhasePentest,
		AgentMode:      agentModeDeep,
		PlanJSON:       "{}",
		StartedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("创建编排记录失败: %v", err)
	}

	ctx = execctx.WithConversationID(ctx, "mission-conversation")
	ctx = execctx.WithUserID(ctx, "mission-user")
	ctx = execctx.WithProjectID(ctx, "mission-project")
	ctx = withMissionExecution(ctx, missionExecution{
		Plan: missionPlan{
			Mode:               missionModePentest,
			Tasks:              []string{missionModePentest},
			Stages:             []string{missionPhasePentest},
			Objective:          "完成风险评估",
			CompletionCriteria: "所有必测项闭环",
			PentestTargets:     []string{"mission.example.com"},
		},
		Phase:     missionPhasePentest,
		AgentMode: agentModeDeep,
	})
	state, err := service.buildMissionState(ctx, "mission-project", "mission-user", nil)
	if err != nil {
		t.Fatalf("构建 MissionState 失败: %v", err)
	}
	if state.Project.ID != "mission-project" ||
		state.Mission.Mode != missionModePentest ||
		state.Mission.AgentMode != agentModeDeep {
		t.Fatalf("MissionState 基础信息错误: %+v", state)
	}
	if state.Assets.Total != 1 || state.Assets.Authorized != 1 {
		t.Fatalf("资产投影错误: %+v", state.Assets)
	}
	if len(state.Goals) != 1 || state.Goals[0].ID != "mission-goal" {
		t.Fatalf("Goal 投影错误: %+v", state.Goals)
	}
	if len(state.ActiveHypotheses) != 1 ||
		state.ActiveHypotheses[0].ExecutionState != database.ProjectExecutionRunning {
		t.Fatalf("活跃 Hypothesis 投影错误: %+v", state.ActiveHypotheses)
	}
	if state.PlannerTodos != 1 || state.PendingTriggers != 1 {
		t.Fatalf("Planner Todo 或 Trigger 计数错误: todos=%d triggers=%d", state.PlannerTodos, state.PendingTriggers)
	}
	if state.Orchestration == nil || state.Orchestration["status"] != database.AgentOrchestrationRunning {
		t.Fatalf("Orchestration 投影错误: %+v", state.Orchestration)
	}
	if state.Version == "" {
		t.Fatal("MissionState 缺少版本")
	}
	if !strings.Contains(strings.Join(state.Constraints, "\n"), "禁止删除") {
		t.Fatalf("约束投影错误: %+v", state.Constraints)
	}
	status := service.orchestrationStatus(ctx, nil)
	if _, ok := status["missionState"].(*missionStateSnapshot); !ok {
		t.Fatalf("Orchestrator status 未包含 MissionState: %+v", status)
	}
}

func TestProjectMissionStateToolIsReadOnlyAndPlannerVisible(t *testing.T) {
	service := newSubAgentTestService(t)
	ctx := t.Context()
	now := time.Now().UTC()
	if err := service.db.CreateProject(ctx, database.Project{
		ID:          "mission-tool-project",
		OwnerUserID: "mission-tool-user",
		Name:        "Mission Tool",
		Goals:       "保持任务连续",
		Scope:       "tool.example.com",
		Status:      "active",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := service.db.CreateConversation(ctx, database.Conversation{
		ID:          "mission-tool-conversation",
		OwnerUserID: "mission-tool-user",
		ProjectID:   "mission-tool-project",
		Title:       "Mission Tool",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	ctx = execctx.WithConversationID(ctx, "mission-tool-conversation")
	ctx = execctx.WithUserID(ctx, "mission-tool-user")
	ctx = execctx.WithProjectID(ctx, "mission-tool-project")
	toolItem := findSubAgentTool(t, newProjectContextTools(service), projectMissionStateToolName)
	raw, err := toolItem.InvokableRun(ctx, `{}`)
	if err != nil {
		t.Fatalf("调用 MissionState 工具失败: %v", err)
	}
	var state missionStateSnapshot
	if err := json.Unmarshal([]byte(raw), &state); err != nil {
		t.Fatalf("MissionState 工具返回非 JSON: %v\n%s", err, raw)
	}
	if state.Project.ID != "mission-tool-project" {
		t.Fatalf("MissionState 工具项目错误: %+v", state.Project)
	}
	if !plannerRoleToolAllowed(projectMissionStateToolName) {
		t.Fatal("Planner 应可读取 MissionState")
	}
}
