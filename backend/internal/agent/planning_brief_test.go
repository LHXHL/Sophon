package agent

import (
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
	"sophon/internal/planning"
)

func TestPlannerContextBriefUsesStructuredBrief(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-planner-context-brief"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "brief context", Kind: "url", Value: "https://brief-context.example/",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	assetCtx := execctx.WithAssetID(ctx, assetID)
	brief := service.plannerContextBrief(assetCtx, "conv-tools", "user-1")
	if !strings.Contains(brief, "Planner PlanningBrief") ||
		!strings.Contains(brief, `"schema_version": 1`) ||
		!strings.Contains(brief, `"asset_id": "`+assetID+`"`) {
		t.Fatalf("Planner 未使用结构化 PlanningBrief: %s", brief)
	}
}

func TestPlanningBriefBuilderBuildsAssetBrief(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-planning-brief"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "planning target", Kind: "url", Value: "https://brief.example/",
		Status: "active", Criticality: "high", RiskScore: 85,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.db.CreateProjectGraphNode(ctx, database.GraphNode{
		ID: "goal-planning-brief", ProjectID: "project-tools", Kind: "goal",
		Title: "确认管理面影响", Status: "open", AssetID: assetID,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	confirmed, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: "fact-brief-confirmed", ProjectID: "project-tools", AssetID: assetID,
		FactType: "general", Key: "auth/confirmed-session",
		Summary: "confirmed session", Body: "session can read management data",
		Evidence: "HTTP 200 with management response", Confidence: 92,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: "fact-brief-provisional", ProjectID: "project-tools", AssetID: assetID,
		FactType: "general", Key: "infra/provisional-service",
		Summary: "provisional service", Body: "service identity is inferred",
		Evidence: "weak banner", Confidence: 50,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: "fact-brief-disputed", ProjectID: "project-tools", AssetID: assetID,
		FactType: "general", Key: "target/disputed-version",
		Summary: "disputed version", Body: "conflicting version evidence",
		Evidence: "two contradictory responses", Confidence: 70,
		ContradictedBy: "fact-other-version", ConflictReason: "version conflict",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	finding := database.Vulnerability{
		ID: "finding-planning-brief", ProjectID: "project-tools", AssetID: assetID,
		OwnerUserID: "user-1", Title: "管理接口未授权访问",
		Severity: "high", Status: "confirmed", VerificationState: "verified",
		VulnerabilityType: "Unauthorized Access", Target: "https://brief.example/admin",
		Evidence:     "anonymous response contains management data",
		EvidenceRefs: []string{"fact:" + confirmed.ID},
		Impact:       "management data disclosure", Confidence: 95,
		CreatedAt: now, UpdatedAt: now,
	}
	finding.Fingerprint = database.VulnerabilityFingerprint(finding)
	if _, _, err := service.db.CreateOrMergeVulnerability(ctx, finding); err != nil {
		t.Fatal(err)
	}

	if _, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ID: "hypothesis-brief-active", ProjectID: "project-tools", AssetID: assetID,
		Dimension: "active management chain", Technique: "authorization",
		Status: "untested", ExecutionState: database.ProjectExecutionOpen,
		Priority: 90, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ID: "hypothesis-brief-dead-end", ProjectID: "project-tools", AssetID: assetID,
		Dimension: "legacy upload endpoint", Technique: "clean review",
		Status: "tested_clean", ExecutionState: database.ProjectExecutionDone,
		OutcomeState: database.ProjectOutcomeClean, Result: "entry removed from deployed build",
		Evidence:     "route table and 404 evidence",
		EvidenceRefs: []string{"fact:" + confirmed.ID},
		Confidence:   88, CreatedAt: now, UpdatedAt: now,
		LastFinishedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	builder := NewPlanningBriefBuilder(service)
	brief, err := builder.BuildBrief(ctx, planning.BriefRequest{
		UserID: "user-1", ConversationID: "conv-tools",
		ProjectID: "project-tools", AssetID: assetID, ScopeKind: planning.ScopeAsset,
	})
	if err != nil {
		t.Fatal(err)
	}
	if brief.Scope.StateVersion == "" || brief.AssetContext == nil ||
		brief.AssetContext.ID != assetID {
		t.Fatalf("资产级 PlanningBrief 基本信息错误: %+v", brief)
	}
	if len(brief.ProjectContext.Goals) != 1 ||
		brief.ProjectContext.Goals[0].ID != "goal-planning-brief" {
		t.Fatalf("Goal 未进入 PlanningBrief: %+v", brief.ProjectContext.Goals)
	}
	if len(brief.Evidence.Confirmed) == 0 ||
		len(brief.Evidence.Provisional) == 0 ||
		len(brief.Evidence.Disputed) == 0 {
		t.Fatalf("Evidence 生命周期分类错误: %+v", brief.Evidence)
	}
	if len(brief.Findings) != 1 || brief.Findings[0].ID != finding.ID {
		t.Fatalf("Finding 未进入 PlanningBrief: %+v", brief.Findings)
	}
	if len(brief.ActiveWork) != 1 || brief.ActiveWork[0].HypothesisID != "hypothesis-brief-active" {
		t.Fatalf("ActiveWork 错误: %+v", brief.ActiveWork)
	}
	if len(brief.RecentOutcomes) == 0 ||
		len(brief.DeadEnds) == 0 ||
		len(brief.Unknowns) == 0 {
		t.Fatalf("RecentOutcome、DeadEnd 或 Unknown 缺失: outcomes=%+v dead=%+v unknown=%+v",
			brief.RecentOutcomes, brief.DeadEnds, brief.Unknowns)
	}
	if brief.EstimatedTokens <= 0 {
		t.Fatal("PlanningBrief 缺少 Token 估算")
	}
	if err := brief.Validate(); err != nil {
		t.Fatalf("PlanningBrief 校验失败: %v", err)
	}

	firstVersion := brief.Scope.StateVersion
	if _, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: confirmed.ID, ProjectID: "project-tools", AssetID: assetID,
		FactType: "general", Key: confirmed.Key,
		Summary: "confirmed session updated", Body: "session can read management and audit data",
		Evidence: "HTTP 200 with broader management response", Confidence: 95,
		CreatedAt: now, UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	updatedBrief, err := builder.BuildBrief(ctx, planning.BriefRequest{
		UserID: "user-1", ConversationID: "conv-tools",
		ProjectID: "project-tools", AssetID: assetID, ScopeKind: planning.ScopeAsset,
	})
	if err != nil {
		t.Fatal(err)
	}
	if updatedBrief.Scope.StateVersion == firstVersion {
		t.Fatal("来源数据更新后 PlanningBrief state_version 应变化")
	}
}

func TestPlanningBriefBuilderProjectScopeRejectsAsset(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	builder := NewPlanningBriefBuilder(service)
	if _, err := builder.BuildBrief(ctx, planning.BriefRequest{
		UserID: "user-1", ProjectID: "project-tools",
		AssetID: "asset-not-allowed", ScopeKind: planning.ScopeProject,
	}); err == nil {
		t.Fatal("项目级 PlanningBrief 不应接受 asset_id")
	}
	brief, err := builder.BuildBrief(ctx, planning.BriefRequest{
		UserID: "user-1", ProjectID: "project-tools",
	})
	if err != nil {
		t.Fatal(err)
	}
	if brief.Scope.Kind != planning.ScopeProject ||
		brief.Scope.AssetID != "" ||
		brief.AssetContext != nil {
		t.Fatalf("项目级 PlanningBrief scope 错误: %+v", brief.Scope)
	}
}

func TestPlanningBriefBuilderMarksTruncatedLists(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-brief-truncated"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "truncated", Kind: "url", Value: "https://truncated.example/",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < planningBriefActiveWorkLimit+1; index++ {
		if _, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
			ID:        "hypothesis-truncated-" + string(rune('a'+index)),
			ProjectID: "project-tools", AssetID: assetID,
			Dimension: "active direction", Technique: "case-" + string(rune('a'+index)),
			Status: "untested", ExecutionState: database.ProjectExecutionOpen,
			Priority: index, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	brief, err := NewPlanningBriefBuilder(service).BuildBrief(ctx, planning.BriefRequest{
		UserID: "user-1", ProjectID: "project-tools",
		AssetID: assetID, ScopeKind: planning.ScopeAsset,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !brief.Truncated {
		t.Fatal("超过列表上限时 PlanningBrief 必须设置 truncated")
	}
	if len(brief.ActiveWork) != planningBriefActiveWorkLimit {
		t.Fatalf("ActiveWork 应裁剪到 %d 条，实际 %d", planningBriefActiveWorkLimit, len(brief.ActiveWork))
	}
}

func TestPlanningBriefBuilderCapsGoals(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-brief-goal-cap"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "goal cap", Kind: "url", Value: "https://goal-cap.example/",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < planningBriefGoalLimit+1; index++ {
		if err := service.db.CreateProjectGraphNode(ctx, database.GraphNode{
			ID:        "goal-brief-cap-" + string(rune('a'+index)),
			ProjectID: "project-tools", Kind: "goal",
			Title:  "goal " + string(rune('a'+index)),
			Status: "open", AssetID: assetID,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	brief, err := NewPlanningBriefBuilder(service).BuildBrief(ctx, planning.BriefRequest{
		UserID: "user-1", ProjectID: "project-tools",
		AssetID: assetID, ScopeKind: planning.ScopeAsset,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !brief.Truncated || len(brief.ProjectContext.Goals) != planningBriefGoalLimit {
		t.Fatalf("Goal 未按上限裁剪: truncated=%t goals=%d", brief.Truncated, len(brief.ProjectContext.Goals))
	}
}
