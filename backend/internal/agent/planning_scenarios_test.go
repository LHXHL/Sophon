package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
	"sophon/internal/planning"
)

func TestPlanningScenarioANewAssetExplore(t *testing.T) {
	service, ctx, assetID := newPlanningScenario(t, "scenario-a", "https://scenario-a.example/")
	decision := planning.PlanningDecision{
		SchemaVersion: planning.CurrentSchemaVersion,
		Disposition:   planning.DispositionExplore,
		Reasoning:     "new asset has no service profile",
		CandidateDirections: []planning.CandidateDirection{
			{
				AssetID:          assetID,
				Objective:        "collect HTTP service profile",
				WhyNow:           "only the URL is known",
				ExpectedEvidence: []string{"status code", "title", "body length"},
				SuccessCondition: "the service profile is recorded",
				StopCondition:    "the target is unreachable",
				Priority:         80,
				Required:         true,
			},
		},
	}
	result := submitPlanningScenario(t, service, ctx, assetID, "planner-scenario-a", decision)
	if result.Status != planning.RegistrationAccepted || len(result.DirectionResults) != 1 {
		t.Fatalf("场景 A 注册失败: %+v", result)
	}
	assertScenarioHypothesisCount(t, service, ctx, assetID, 1)
}

func TestPlanningScenarioBFindingDeepen(t *testing.T) {
	service, ctx, assetID := newPlanningScenario(t, "scenario-b", "https://scenario-b.example/")
	finding := createScenarioFinding(t, service, ctx, assetID, "finding-scenario-b", "confirmed")
	decision := planning.PlanningDecision{
		SchemaVersion: planning.CurrentSchemaVersion,
		Disposition:   planning.DispositionDeepen,
		Reasoning:     "confirmed finding still has an impact gap",
		CandidateDirections: []planning.CandidateDirection{
			{
				AssetID:          assetID,
				Objective:        "verify management data impact",
				WhyNow:           "the finding confirms an authentication bypass",
				EvidenceRefs:     []planning.Reference{{Type: planning.ReferenceFinding, ID: finding.ID}},
				ExpectedEvidence: []string{"management data response"},
				SuccessCondition: "impact is confirmed",
				StopCondition:    "access is denied",
				Priority:         95,
				Required:         true,
			},
		},
	}
	result := submitPlanningScenario(t, service, ctx, assetID, "planner-scenario-b", decision)
	if result.Status != planning.RegistrationAccepted || len(result.DirectionResults) != 1 {
		t.Fatalf("场景 B 注册失败: %+v", result)
	}
	items, err := service.db.ListProjectTestResultsByAsset(ctx, "project-tools", assetID, 10)
	if err != nil || len(items) != 1 || len(items[0].Requires) != 0 {
		t.Fatalf("已确认 Finding 应作为 lineage 而不是任务依赖: %+v err=%v", items, err)
	}
}

func TestPlanningScenarioCConfirmedFindingStop(t *testing.T) {
	service, ctx, assetID := newPlanningScenario(t, "scenario-c", "https://scenario-c.example/")
	decision := planning.PlanningDecision{
		SchemaVersion: planning.CurrentSchemaVersion,
		Disposition:   planning.DispositionStop,
		Reasoning:     "the current impact is fully evidenced",
	}
	result := submitPlanningScenario(t, service, ctx, assetID, "planner-scenario-c", decision)
	if result.Status != planning.RegistrationAccepted || len(result.DirectionResults) != 0 {
		t.Fatalf("场景 C 应停止且不创建任务: %+v", result)
	}
	assertScenarioHypothesisCount(t, service, ctx, assetID, 0)
}

func TestPlanningScenarioDNegativeConclusionNoRepeat(t *testing.T) {
	service, ctx, assetID := newPlanningScenario(t, "scenario-d", "https://scenario-d.example/")
	existing, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ID: "hypothesis-scenario-d-existing", ProjectID: "project-tools", AssetID: assetID,
		Dimension: "validate legacy upload path", Technique: "planning_direction",
		Status: "tested_clean", ExecutionState: database.ProjectExecutionDone,
		OutcomeState: database.ProjectOutcomeClean,
		Result:       "route removed from deployed build", Evidence: "route table and 404 evidence",
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	decision := planning.PlanningDecision{
		SchemaVersion: planning.CurrentSchemaVersion,
		Disposition:   planning.DispositionExplore,
		Reasoning:     "retry the same negative direction",
		CandidateDirections: []planning.CandidateDirection{
			{
				AssetID:          assetID,
				Objective:        "validate legacy upload path",
				WhyNow:           "no new evidence",
				ExpectedEvidence: []string{"route evidence"},
				SuccessCondition: "a route exists",
				StopCondition:    "the route is absent",
				Priority:         50,
			},
		},
	}
	result := submitPlanningScenario(t, service, ctx, assetID, "planner-scenario-d", decision)
	if len(result.DirectionResults) != 1 ||
		result.DirectionResults[0].Status != planning.RegistrationDuplicate ||
		result.DirectionResults[0].HypothesisID != existing.ID {
		t.Fatalf("场景 D 应复用已有负向方向: %+v", result)
	}
	assertScenarioHypothesisCount(t, service, ctx, assetID, 1)
}

func TestPlanningScenarioEFactDependency(t *testing.T) {
	service, ctx, assetID := newPlanningScenario(t, "scenario-e", "https://scenario-e.example/")
	decision := planning.PlanningDecision{
		SchemaVersion: planning.CurrentSchemaVersion,
		Disposition:   planning.DispositionDeepen,
		Reasoning:     "second step depends on first step output",
		CandidateDirections: []planning.CandidateDirection{
			{
				LocalKey:         "first",
				AssetID:          assetID,
				Objective:        "discover management routes",
				WhyNow:           "bundle analysis found candidate routes",
				ExpectedEvidence: []string{"route inventory"},
				SuccessCondition: "routes are recorded",
				StopCondition:    "no route is reachable",
				Priority:         90,
			},
			{
				LocalKey:         "second",
				AssetID:          assetID,
				Objective:        "verify route authorization",
				WhyNow:           "the route inventory is required first",
				ExpectedEvidence: []string{"authorization result"},
				SuccessCondition: "an unauthorized route is confirmed",
				StopCondition:    "all routes require authentication",
				Prerequisites: []planning.Prerequisite{
					{Kind: planning.PrerequisiteDirection, Ref: "first"},
				},
				Priority: 80,
			},
		},
	}
	result := submitPlanningScenario(t, service, ctx, assetID, "planner-scenario-e", decision)
	if len(result.DirectionResults) != 2 {
		t.Fatalf("场景 E 注册结果错误: %+v", result)
	}
	items, err := service.db.ListProjectTestResultsByAsset(ctx, "project-tools", assetID, 10)
	if err != nil || len(items) != 2 {
		t.Fatalf("场景 E Hypothesis 数量错误: %+v err=%v", items, err)
	}
	blocked := 0
	for _, item := range items {
		if item.Dimension == "verify route authorization" {
			if item.Status != "blocked" || len(item.Requires) != 1 {
				t.Fatalf("依赖未生成的第二步应 blocked: %+v", item)
			}
			blocked++
		}
	}
	if blocked != 1 {
		t.Fatalf("场景 E 未保留 blocked 依赖任务: %+v", items)
	}
}

func TestPlanningScenarioFBudgetWait(t *testing.T) {
	service, ctx, assetID := newPlanningScenario(t, "scenario-f", "https://scenario-f.example/")
	if _, err := service.db.ExecContext(
		ctx,
		`UPDATE projects SET scope = ? WHERE id = ?`,
		"scenario-f.example",
		"project-tools",
	); err != nil {
		t.Fatal(err)
	}
	if err := service.db.SyncProjectAssetWork(ctx, "project-tools", "user-1"); err != nil {
		t.Fatal(err)
	}
	work, err := service.db.ClaimNextProjectAssetWork(
		ctx,
		"project-tools",
		"user-1",
		"conv-tools",
		"scenario-f-asset-lease",
		time.Minute,
	)
	if err != nil || work == nil {
		t.Fatalf("领取场景 F 资产失败: %+v err=%v", work, err)
	}
	if _, err := service.db.ExecContext(
		ctx,
		`UPDATE project_asset_work
		 SET focus_started_at = ?
		 WHERE project_id = ? AND asset_id = ?`,
		time.Now().UTC().Add(-121*time.Minute).Unix(),
		"project-tools",
		assetID,
	); err != nil {
		t.Fatal(err)
	}
	brief, err := NewPlanningBriefBuilder(service).BuildBrief(ctx, planning.BriefRequest{
		UserID: "user-1", ConversationID: "conv-tools",
		ProjectID: "project-tools", AssetID: assetID, ScopeKind: planning.ScopeAsset,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(brief.Runtime.BudgetStatus, "耗尽") {
		t.Fatalf("场景 F 未形成真实预算耗尽状态: %s", brief.Runtime.BudgetStatus)
	}
	decision := planning.PlanningDecision{
		SchemaVersion: planning.CurrentSchemaVersion,
		Disposition:   planning.DispositionWait,
		Reasoning:     "asset budget is exhausted",
	}
	result := submitPlanningScenario(t, service, ctx, assetID, "planner-scenario-f", decision)
	if result.Status != planning.RegistrationAccepted || len(result.DirectionResults) != 0 {
		t.Fatalf("场景 F 应等待且不创建任务: %+v", result)
	}
	assertScenarioHypothesisCount(t, service, ctx, assetID, 0)
	invalid := decision
	invalid.CandidateDirections = []planning.CandidateDirection{
		{
			AssetID:          assetID,
			Objective:        "invalid budget expansion",
			WhyNow:           "budget exhausted",
			ExpectedEvidence: []string{"none"},
			SuccessCondition: "never",
			StopCondition:    "immediate",
		},
	}
	invalid.Normalize()
	if err := invalid.Validate(); err == nil {
		t.Fatal("wait 带候选方向必须被拒绝")
	}
}

func TestPlanningScenarioGMultiAssetIsolation(t *testing.T) {
	service, ctx, assetA := newPlanningScenario(t, "scenario-g-a", "https://scenario-g-a.example/")
	assetB := createScenarioAsset(t, service, ctx, "scenario-g-b", "https://scenario-g-b.example/")
	for index, assetID := range []string{assetA, assetB} {
		decision := planning.PlanningDecision{
			SchemaVersion: planning.CurrentSchemaVersion,
			Disposition:   planning.DispositionExplore,
			Reasoning:     "per-asset exploration",
			CandidateDirections: []planning.CandidateDirection{
				{
					AssetID:          assetID,
					Objective:        "probe " + assetID,
					WhyNow:           "asset isolated",
					ExpectedEvidence: []string{"probe result"},
					SuccessCondition: "result observed",
					StopCondition:    "target unreachable",
					Priority:         60 + index,
				},
			},
		}
		submitPlanningScenario(t, service, ctx, assetID, "planner-scenario-g-"+assetID, decision)
	}
	assertScenarioHypothesisCount(t, service, ctx, assetA, 1)
	assertScenarioHypothesisCount(t, service, ctx, assetB, 1)
}

func TestPlanningScenarioHStalePlannerState(t *testing.T) {
	service, ctx, assetID := newPlanningScenario(t, "scenario-h", "https://scenario-h.example/")
	decision := planning.PlanningDecision{
		SchemaVersion: planning.CurrentSchemaVersion,
		Disposition:   planning.DispositionExplore,
		Reasoning:     "first submission",
		CandidateDirections: []planning.CandidateDirection{
			{
				AssetID:          assetID,
				Objective:        "first unique direction",
				WhyNow:           "first",
				ExpectedEvidence: []string{"first"},
				SuccessCondition: "first",
				StopCondition:    "first",
				Priority:         60,
			},
		},
	}
	leaseOwner := "planner-scenario-h"
	scope := database.PlanningAssetScope(assetID)
	lease, err := service.db.AcquirePlanningLease(ctx, "project-tools", scope, leaseOwner, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	first := submitPlanningScenarioWithControl(t, service, ctx, planning.DecisionRequest{
		UserID: "user-1", ConversationID: "conv-tools",
		Scope:    planning.Scope{Kind: planning.ScopeAsset, ProjectID: "project-tools", AssetID: assetID},
		Decision: decision,
		Control: planning.RegistryControl{
			LeaseOwner: leaseOwner, ScopeKey: scope, ExpectedVersion: lease.Version,
		},
	})
	if len(first.DirectionResults) != 1 || first.DirectionResults[0].Status != planning.RegistrationAccepted {
		t.Fatalf("场景 H 首次提交失败: %+v", first)
	}
	stale := decision
	stale.Reasoning = "stale submission"
	stale.CandidateDirections[0].Objective = "second unique direction"
	stale.CandidateDirections[0].WhyNow = "second"
	result := submitPlanningScenarioWithControl(t, service, ctx, planning.DecisionRequest{
		UserID: "user-1", ConversationID: "conv-tools",
		Scope:    planning.Scope{Kind: planning.ScopeAsset, ProjectID: "project-tools", AssetID: assetID},
		Decision: stale,
		Control: planning.RegistryControl{
			LeaseOwner: leaseOwner, ScopeKey: scope, ExpectedVersion: lease.Version,
		},
	})
	if result.Status != planning.RegistrationRejected ||
		len(result.DirectionResults) != 1 ||
		result.DirectionResults[0].Reason != "planning_state_changed" {
		t.Fatalf("场景 H 旧版本提交应冲突: %+v", result)
	}
	assertScenarioHypothesisCount(t, service, ctx, assetID, 1)
}

func TestPlanningScenarioIGoalComplete(t *testing.T) {
	service, ctx, assetID := newPlanningScenario(t, "scenario-i", "https://scenario-i.example/")
	if err := service.db.CreateProjectGraphNode(ctx, database.GraphNode{
		ID: "goal-scenario-i", ProjectID: "project-tools", Kind: "goal",
		Title: "prove impact", Status: "open", AssetID: assetID,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	fact, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: "fact-scenario-i", ProjectID: "project-tools", AssetID: assetID,
		FactType: "general", Key: "business/scenario-impact",
		Summary: "impact confirmed", Body: "confirmed impact",
		Evidence: "verified response", Confidence: 95,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.materializeIntentFactNode(ctx, "project-tools", fact); err != nil {
		t.Fatal(err)
	}
	decision := planning.PlanningDecision{
		SchemaVersion: planning.CurrentSchemaVersion,
		Disposition:   planning.DispositionComplete,
		Reasoning:     "confirmed fact proves the goal",
		GoalAssessment: planning.GoalAssessment{
			MetGoals: []planning.GoalAssessmentItem{
				{
					GoalID:       "goal-scenario-i",
					EvidenceRefs: []planning.Reference{{Type: planning.ReferenceFact, ID: fact.ID}},
					Reason:       "the confirmed fact proves impact",
				},
			},
		},
	}
	result := submitPlanningScenario(t, service, ctx, assetID, "planner-scenario-i", decision)
	if result.Status != planning.RegistrationAccepted ||
		len(result.GoalResults) != 1 ||
		result.GoalResults[0].Status != planning.RegistrationAccepted {
		t.Fatalf("场景 I Goal 完成失败: %+v", result)
	}
	goal, err := service.db.GetProjectGraphNode(ctx, "goal-scenario-i", "project-tools")
	if err != nil || goal.Status != "met" {
		t.Fatalf("场景 I Goal 状态错误: %+v err=%v", goal, err)
	}
}

func TestPlanningScenarioJDeadEndPivot(t *testing.T) {
	service, ctx, assetID := newPlanningScenario(t, "scenario-j", "https://scenario-j.example/")
	fact, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: "fact-scenario-j-dead-end", ProjectID: "project-tools", AssetID: assetID,
		FactType: "general", Key: "infra/legacy-upload-absent",
		Summary: "legacy route is absent", Body: "deployed route table has no legacy upload route",
		Evidence: "route table and 404 response", Confidence: 95,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	decision := planning.PlanningDecision{
		SchemaVersion: planning.CurrentSchemaVersion,
		Disposition:   planning.DispositionStop,
		Reasoning:     "the only remaining path has conclusive negative evidence",
		ClosedDirections: []planning.ClosedDirection{
			{
				AssetID:      assetID,
				Direction:    "legacy upload exploitation",
				Reason:       "the route is absent from the deployed build",
				Confidence:   90,
				EvidenceRefs: []planning.Reference{{Type: planning.ReferenceFact, ID: fact.ID}},
			},
		},
	}
	result := submitPlanningScenario(t, service, ctx, assetID, "planner-scenario-j", decision)
	if result.Status != planning.RegistrationAccepted || len(result.DirectionResults) != 0 {
		t.Fatalf("场景 J 停止结果错误: %+v", result)
	}
	facts, err := service.db.ListProjectFactsByAsset(ctx, "project-tools", assetID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, fact := range facts {
		if strings.HasPrefix(fact.Key, "note/planning-dead-end-") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("场景 J 未记录 DeadEnd: %+v", facts)
	}
	assertScenarioHypothesisCount(t, service, ctx, assetID, 0)
}

func newPlanningScenario(
	t *testing.T,
	id string,
	value string,
) (*Service, context.Context, string) {
	t.Helper()
	service, ctx := openProjectToolService(t, true)
	assetID := createScenarioAsset(t, service, ctx, id, value)
	return service, ctx, assetID
}

func createScenarioAsset(
	t *testing.T,
	service *Service,
	ctx context.Context,
	id string,
	value string,
) string {
	t.Helper()
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: id, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: id, Kind: "url", Value: value,
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func submitPlanningScenario(
	t *testing.T,
	service *Service,
	ctx context.Context,
	assetID string,
	leaseOwner string,
	decision planning.PlanningDecision,
) *planning.PlanningRegistrationResult {
	t.Helper()
	scope := database.PlanningAssetScope(assetID)
	lease, err := service.db.AcquirePlanningLease(
		ctx,
		"project-tools",
		scope,
		leaseOwner,
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	return submitPlanningScenarioWithControl(t, service, ctx, planning.DecisionRequest{
		UserID: "user-1", ConversationID: "conv-tools",
		Scope: planning.Scope{
			Kind: planning.ScopeAsset, ProjectID: "project-tools", AssetID: assetID,
		},
		Decision: decision,
		Control: planning.RegistryControl{
			LeaseOwner: leaseOwner, ScopeKey: scope, ExpectedVersion: lease.Version,
		},
	})
}

func submitPlanningScenarioWithControl(
	t *testing.T,
	service *Service,
	ctx context.Context,
	request planning.DecisionRequest,
) *planning.PlanningRegistrationResult {
	t.Helper()
	result, err := NewPlanningRegistry(service).SubmitDecision(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func assertScenarioHypothesisCount(
	t *testing.T,
	service *Service,
	ctx context.Context,
	assetID string,
	want int,
) {
	t.Helper()
	items, err := service.db.ListProjectTestResultsByAsset(
		ctx,
		"project-tools",
		assetID,
		100,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != want {
		t.Fatalf("Hypothesis 数量错误 asset=%s got=%d want=%d items=%+v", assetID, len(items), want, items)
	}
}

func createScenarioFinding(
	t *testing.T,
	service *Service,
	ctx context.Context,
	assetID string,
	id string,
	status string,
) database.Vulnerability {
	t.Helper()
	now := time.Now().UTC()
	item := database.Vulnerability{
		ID: id, ProjectID: "project-tools", AssetID: assetID,
		OwnerUserID: "user-1", Title: "confirmed finding",
		Severity: "high", Status: status, VerificationState: "verified",
		VulnerabilityType: "Unauthorized Access",
		Target:            "https://scenario.example/admin",
		Evidence:          "confirmed response", Confidence: 90,
		CreatedAt: now, UpdatedAt: now,
	}
	item.Fingerprint = database.VulnerabilityFingerprint(item)
	saved, _, err := service.db.CreateOrMergeVulnerability(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	return *saved
}
