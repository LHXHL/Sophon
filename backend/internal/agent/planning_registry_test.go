package agent

import (
	"testing"
	"time"

	"sophon/internal/database"
	"sophon/internal/planning"
)

func TestPlanningRegistryRegistersDirectionsWithDependencyAndIdempotency(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-planning-registry"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "registry", Kind: "url", Value: "https://registry.example/",
		Status: "active", Criticality: "high", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	scope := database.PlanningAssetScope(assetID)
	leaseOwner := "planner-registry-test"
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
	decision := planning.PlanningDecision{
		SchemaVersion: planning.CurrentSchemaVersion,
		Disposition:   planning.DispositionDeepen,
		Reasoning:     "two-stage runtime chain",
		CandidateDirections: []planning.CandidateDirection{
			{
				LocalKey:         "probe",
				AssetID:          assetID,
				Objective:        "probe anonymous management API",
				WhyNow:           "the endpoint is reachable",
				ExpectedEvidence: []string{"anonymous response"},
				SuccessCondition: "sensitive data is returned",
				StopCondition:    "the endpoint requires authentication",
				Priority:         90,
				Required:         true,
			},
			{
				LocalKey:         "deepen",
				AssetID:          assetID,
				Objective:        "read management records",
				WhyNow:           "the anonymous probe may expose a data path",
				ExpectedEvidence: []string{"management record"},
				SuccessCondition: "records are returned",
				StopCondition:    "access is denied",
				Prerequisites: []planning.Prerequisite{
					{Kind: planning.PrerequisiteDirection, Ref: "probe"},
				},
				TestSurface: &planning.TestSurface{
					Endpoint:      "https://registry.example/api/records",
					Method:        "GET",
					AuthContext:   "anonymous",
					TestCase:      "single",
					TestDimension: "unauthorized_data_access",
				},
				Priority: 80,
				Required: false,
			},
		},
	}
	registry := NewPlanningRegistry(service)
	result, err := registry.SubmitDecision(ctx, planning.DecisionRequest{
		UserID: "user-1", ConversationID: "conv-tools",
		Scope: planning.Scope{
			Kind: planning.ScopeAsset, ProjectID: "project-tools", AssetID: assetID,
		},
		Decision: decision,
		Control: planning.RegistryControl{
			LeaseOwner: leaseOwner, ScopeKey: scope, ExpectedVersion: lease.Version,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != planning.RegistrationAccepted ||
		len(result.DirectionResults) != 2 ||
		result.DirectionResults[0].Status != planning.RegistrationAccepted ||
		result.DirectionResults[1].Status != planning.RegistrationAccepted {
		t.Fatalf("Registry 两阶段注册结果错误: %+v", result)
	}
	items, err := service.db.ListProjectTestResultsByAsset(ctx, "project-tools", assetID, 20)
	if err != nil || len(items) != 2 {
		t.Fatalf("Registry 写入 Hypothesis 数量错误: %+v err=%v", items, err)
	}
	byDimension := make(map[string]database.ProjectTestResult, len(items))
	for _, item := range items {
		byDimension[item.Dimension] = item
	}
	producer := byDimension["probe anonymous management API"]
	consumer := byDimension["read management records"]
	if producer.Status != "untested" ||
		consumer.Status != "blocked" ||
		len(consumer.Requires) != 1 ||
		len(producer.Produces) != 1 ||
		consumer.Requires[0] != producer.Produces[0] {
		t.Fatalf("Registry 依赖状态错误: producer=%+v consumer=%+v", producer, consumer)
	}
	if consumer.Required {
		t.Fatalf("显式 required=false 不应被数据库改为 true: %+v", consumer)
	}
	edges, err := service.db.ListProjectGraphEdges(ctx, "project-tools")
	if err != nil {
		t.Fatal(err)
	}
	dependsOnFound := false
	for _, edge := range edges {
		if edge.Rel == "depends_on" &&
			edge.SrcID == producer.IntentID &&
			edge.DstID == consumer.IntentID {
			dependsOnFound = true
			break
		}
	}
	if !dependsOnFound {
		t.Fatalf("缺少 direction depends_on 边: %+v", edges)
	}

	secondLease, err := service.db.AcquirePlanningLease(
		ctx,
		"project-tools",
		scope,
		leaseOwner,
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := registry.SubmitDecision(ctx, planning.DecisionRequest{
		UserID: "user-1", ConversationID: "conv-tools",
		Scope: planning.Scope{
			Kind: planning.ScopeAsset, ProjectID: "project-tools", AssetID: assetID,
		},
		Decision: decision,
		Control: planning.RegistryControl{
			LeaseOwner:      leaseOwner,
			ScopeKey:        scope,
			ExpectedVersion: secondLease.Version,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if duplicate.Status != planning.RegistrationAccepted {
		t.Fatalf("重复提交应幂等成功: %+v", duplicate)
	}
	for _, item := range duplicate.DirectionResults {
		if item.Status != planning.RegistrationDuplicate {
			t.Fatalf("重复方向应返回 duplicate: %+v", duplicate.DirectionResults)
		}
	}
	after, err := service.db.ListProjectTestResultsByAsset(ctx, "project-tools", assetID, 20)
	if err != nil || len(after) != 2 {
		t.Fatalf("重复提交不应创建新 Hypothesis: count=%d err=%v", len(after), err)
	}
}

func TestPlanningRegistryCompletesGoalWithResolvedEvidence(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-registry-goal"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "goal registry", Kind: "url", Value: "https://goal.example/",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.db.CreateProjectGraphNode(ctx, database.GraphNode{
		ID: "goal-registry-proof", ProjectID: "project-tools", Kind: "goal",
		Title: "prove management impact", Status: "open", AssetID: assetID,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	fact, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: "fact-registry-goal", ProjectID: "project-tools", AssetID: assetID,
		FactType: "general", Key: "business/management-impact",
		Summary: "management impact", Body: "confirmed management data",
		Evidence: "verified response", Confidence: 95,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.materializeIntentFactNode(ctx, "project-tools", fact); err != nil {
		t.Fatal(err)
	}
	scope := database.PlanningAssetScope(assetID)
	leaseOwner := "planner-registry-goal-test"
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
	decision := planning.PlanningDecision{
		SchemaVersion: planning.CurrentSchemaVersion,
		Disposition:   planning.DispositionComplete,
		Reasoning:     "confirmed fact proves the goal",
		GoalAssessment: planning.GoalAssessment{
			MetGoals: []planning.GoalAssessmentItem{
				{
					GoalID: "goal-registry-proof",
					EvidenceRefs: []planning.Reference{
						{Type: planning.ReferenceFact, ID: fact.ID},
					},
					Reason: "confirmed management data proves the goal",
				},
			},
		},
	}
	result, err := NewPlanningRegistry(service).SubmitDecision(ctx, planning.DecisionRequest{
		UserID: "user-1", ConversationID: "conv-tools",
		Scope: planning.Scope{
			Kind: planning.ScopeAsset, ProjectID: "project-tools", AssetID: assetID,
		},
		Decision: decision,
		Control: planning.RegistryControl{
			LeaseOwner: leaseOwner, ScopeKey: scope, ExpectedVersion: lease.Version,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != planning.RegistrationAccepted ||
		len(result.GoalResults) != 1 ||
		result.GoalResults[0].Status != planning.RegistrationAccepted {
		t.Fatalf("Goal 证明注册结果错误: %+v", result)
	}
	goal, err := service.db.GetProjectGraphNode(ctx, "goal-registry-proof", "project-tools")
	if err != nil || goal.Status != "met" {
		t.Fatalf("Goal 未更新为 met: %+v err=%v", goal, err)
	}
}

func TestPlanningRegistrySemanticDedupeReturnsExistingHypothesis(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-registry-semantic-dedupe"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "dedupe", Kind: "url", Value: "https://dedupe.example/",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	existing, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ID: "hypothesis-semantic-existing", ProjectID: "project-tools", AssetID: assetID,
		Dimension: "probe anonymous management endpoint for data exposure",
		Technique: "planning_direction", Status: "untested",
		ExecutionState: database.ProjectExecutionOpen,
		CreatedAt:      now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := database.PlanningAssetScope(assetID)
	leaseOwner := "planner-semantic-dedupe"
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
	decision := planning.PlanningDecision{
		SchemaVersion: planning.CurrentSchemaVersion,
		Disposition:   planning.DispositionExplore,
		Reasoning:     "semantic duplicate",
		CandidateDirections: []planning.CandidateDirection{
			{
				LocalKey:         "similar",
				AssetID:          assetID,
				Objective:        "probe anonymous management endpoint for data exposure now",
				WhyNow:           "same endpoint",
				ExpectedEvidence: []string{"data"},
				SuccessCondition: "data is returned",
				StopCondition:    "access is denied",
				Priority:         70,
			},
		},
	}
	result, err := NewPlanningRegistry(service).SubmitDecision(ctx, planning.DecisionRequest{
		UserID: "user-1", ConversationID: "conv-tools",
		Scope: planning.Scope{
			Kind: planning.ScopeAsset, ProjectID: "project-tools", AssetID: assetID,
		},
		Decision: decision,
		Control: planning.RegistryControl{
			LeaseOwner: leaseOwner, ScopeKey: scope, ExpectedVersion: lease.Version,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.DirectionResults) != 1 ||
		result.DirectionResults[0].Status != planning.RegistrationDuplicate ||
		result.DirectionResults[0].HypothesisID != existing.ID {
		t.Fatalf("Semantic Dedupe 未返回已有 Hypothesis: %+v", result)
	}
	items, err := service.db.ListProjectTestResultsByAsset(ctx, "project-tools", assetID, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("Semantic Dedupe 不应创建新 Hypothesis: %+v err=%v", items, err)
	}
}

func TestPlanningRegistryRestoresSourceAuditPhaseProgression(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-registry-source-phases"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "source phases", Kind: "source", Value: "/workspace/source",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	registry := NewPlanningRegistry(service)
	leaseOwner := "planner-source-phases"
	scope := database.PlanningAssetScope(assetID)
	submit := func(objective string, phase string) database.ProjectTestResult {
		t.Helper()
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
		decision := planning.PlanningDecision{
			SchemaVersion: planning.CurrentSchemaVersion,
			Disposition:   planning.DispositionDeepen,
			Reasoning:     "source audit phase progression",
			CandidateDirections: []planning.CandidateDirection{
				{
					AssetID:          assetID,
					Objective:        objective,
					WhyNow:           "current source audit stage",
					ExpectedEvidence: []string{"phase evidence"},
					SuccessCondition: "phase evidence is recorded",
					StopCondition:    "the phase cannot progress",
					Priority:         80,
					AnalysisPhase:    phase,
				},
			},
		}
		result, err := registry.SubmitDecision(ctx, planning.DecisionRequest{
			UserID: "user-1", ConversationID: "conv-tools",
			Scope: planning.Scope{
				Kind: planning.ScopeAsset, ProjectID: "project-tools", AssetID: assetID,
			},
			Decision: decision,
			Control: planning.RegistryControl{
				LeaseOwner: leaseOwner, ScopeKey: scope, ExpectedVersion: lease.Version,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.DirectionResults) != 1 ||
			result.DirectionResults[0].HypothesisID == "" {
			t.Fatalf("源码阶段任务注册失败: %+v", result)
		}
		item, err := service.db.GetProjectTestResultByID(
			ctx,
			"project-tools",
			result.DirectionResults[0].HypothesisID,
		)
		if err != nil {
			t.Fatal(err)
		}
		return *item
	}

	inventory := submit("source inventory", "inventory")
	if inventory.AnalysisPhase != "inventory" {
		t.Fatalf("首个源码任务必须是 inventory: %+v", inventory)
	}
	if _, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: "fact-source-phase-inventory", ProjectID: "project-tools", AssetID: assetID,
		FactType: "general", Key: auditFactArtifactInventory,
		Summary: "inventory complete", Body: "source inventory",
		Evidence: "artifact inventory", Confidence: 90,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	mapping := submit("source mapping", "mapping")
	if mapping.AnalysisPhase != "mapping" {
		t.Fatalf("Inventory 后应进入 mapping: %+v", mapping)
	}
	if _, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: "fact-source-phase-routes", ProjectID: "project-tools", AssetID: assetID,
		FactType: "general", Key: "business/route/inventory",
		Summary: "route inventory complete", Body: "route map",
		Evidence: "route and auth map", Confidence: 90,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	analysis := submit("source analysis", "analysis")
	if analysis.AnalysisPhase != "analysis" {
		t.Fatalf("Route Inventory 后应进入 analysis: %+v", analysis)
	}
}
