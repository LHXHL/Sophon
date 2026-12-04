package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
	"sophon/internal/planning"
)

func TestSubmitPlanningDecisionToolDelegatesToRegistry(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-planning-registry-tool"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "registry tool", Kind: "url", Value: "https://registry-tool.example/",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	scope := database.PlanningAssetScope(assetID)
	lease, err := service.db.AcquirePlanningLease(
		ctx,
		"project-tools",
		scope,
		"planner-tool-test",
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	planningState := execctx.NewPlanningState(scope, "planner-tool-test", lease.Version)
	planningCtx := execctx.WithAssetID(ctx, assetID)
	planningCtx = execctx.WithPlanningState(planningCtx, planningState)
	decision := planning.PlanningDecision{
		SchemaVersion: planning.CurrentSchemaVersion,
		Disposition:   planning.DispositionExplore,
		Reasoning:     "probe a reachable endpoint",
		CandidateDirections: []planning.CandidateDirection{
			{
				AssetID:          assetID,
				Objective:        "probe anonymous endpoint",
				WhyNow:           "the endpoint is reachable",
				ExpectedEvidence: []string{"anonymous response"},
				SuccessCondition: "data is returned",
				StopCondition:    "access is denied",
				Priority:         80,
				Required:         true,
			},
		},
	}
	decisionJSON, err := json.Marshal(decision)
	if err != nil {
		t.Fatal(err)
	}
	brief, err := NewPlanningBriefBuilder(service).BuildBrief(planningCtx, planning.BriefRequest{
		UserID: "user-1", ConversationID: "conv-tools",
		ProjectID: "project-tools", AssetID: assetID, ScopeKind: planning.ScopeAsset,
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := invokeProjectTool(t, service, planningCtx, planningDecisionToolName, map[string]interface{}{
		"planning_decision_json":       string(decisionJSON),
		"planning_brief_state_version": brief.Scope.StateVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	var result planning.PlanningRegistrationResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("PlanningDecision 工具输出不是 JSON: %q err=%v", out, err)
	}
	if result.Status != planning.RegistrationAccepted ||
		len(result.DirectionResults) != 1 ||
		result.DirectionResults[0].Status != planning.RegistrationAccepted {
		t.Fatalf("PlanningDecision 工具注册结果错误: %+v", result)
	}
	_, _, version := planningState.Snapshot()
	if version <= lease.Version {
		t.Fatalf("PlanningState 版本未更新: before=%d after=%d", lease.Version, version)
	}
	items, err := service.db.ListProjectTestResultsByAsset(ctx, "project-tools", assetID, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("PlanningDecision 工具未创建 Hypothesis: %+v err=%v", items, err)
	}
}

func TestSubmitPlanningDecisionToolRejectsStaleBriefState(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-planning-registry-stale-tool"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "stale tool", Kind: "url", Value: "https://stale-tool.example/",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	scope := database.PlanningAssetScope(assetID)
	lease, err := service.db.AcquirePlanningLease(
		ctx,
		"project-tools",
		scope,
		"planner-tool-stale",
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	planningState := execctx.NewPlanningState(scope, "planner-tool-stale", lease.Version)
	planningCtx := execctx.WithAssetID(ctx, assetID)
	planningCtx = execctx.WithPlanningState(planningCtx, planningState)
	out, err := invokeProjectTool(t, service, planningCtx, planningDecisionToolName, map[string]interface{}{
		"planning_decision_json":       `{"schema_version":1,"disposition":"stop","reasoning":"stale","candidate_directions":[]}`,
		"planning_brief_state_version": "stale-version",
	})
	if err != nil {
		t.Fatal(err)
	}
	var result planning.PlanningRegistrationResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != planning.RegistrationRejected ||
		!strings.Contains(result.Message, "planning_brief_state_changed") {
		t.Fatalf("过期 PlanningBrief 应拒绝: %+v", result)
	}
}

func TestSubmitPlanningDecisionToolRequiresPlanningState(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	out, err := invokeProjectTool(t, service, ctx, planningDecisionToolName, map[string]interface{}{
		"planning_decision_json": `{"schema_version":1,"disposition":"stop","reasoning":"no lease","candidate_directions":[]}`,
	})
	if err == nil || out != "" {
		t.Fatalf("缺少规划租约应失败: out=%q err=%v", out, err)
	}
}
