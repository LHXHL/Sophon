package database

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestProjectHypothesisDependencyRejectsSelfOrphanProducerAndCycle(t *testing.T) {
	db, projectID := openPlanningTestDB(t)
	assetID := "asset-dependency-graph"
	if err := db.CreateAsset(t.Context(), Asset{
		ID: assetID, ProjectID: projectID, OwnerUserID: "user-1",
		Name: "graph", Kind: "source", Value: "/workspace/graph",
		Status: "active", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	create := func(id, requires, produces string) error {
		_, err := db.CreateProjectIntentWithHypothesis(
			t.Context(),
			GraphNode{
				ID: "intent-" + id, ProjectID: projectID, Kind: "intent",
				Title: id, Status: "open", AssetID: assetID,
				CreatedAt: now, UpdatedAt: now,
			},
			nil,
			ProjectTestResult{
				ID: id, ProjectID: projectID, AssetID: assetID,
				Dimension: id, Technique: "test",
				Status: "untested", ExecutionState: ProjectExecutionOpen,
				Requires:  dependencyTestKeys(requires),
				Produces:  dependencyTestKeys(produces),
				CreatedAt: now, UpdatedAt: now,
			},
		)
		return err
	}

	if err := create("self", "infra/a", "infra/a"); !errors.Is(err, ErrProjectHypothesisDependency) {
		t.Fatalf("自依赖应被拒绝: %v", err)
	}
	if err := create("orphan", "infra/a", "infra/b"); !errors.Is(err, ErrProjectHypothesisDependency) {
		t.Fatalf("无生产者 requires 应被拒绝: %v", err)
	}

	if _, err := db.UpsertProjectTestResult(t.Context(), ProjectTestResult{
		ID: "legacy-a", ProjectID: projectID, AssetID: assetID,
		Dimension: "legacy-a", Technique: "test", Status: "untested",
		Requires: []string{"infra/b"}, Produces: []string{"infra/a"},
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := create("cycle-b", "infra/a", "infra/b"); !errors.Is(err, ErrProjectHypothesisDependency) ||
		!strings.Contains(err.Error(), "循环依赖") {
		t.Fatalf("循环依赖应被拒绝: %v", err)
	}
}

func TestProjectHypothesisDependencyRejectsDuplicateProducer(t *testing.T) {
	db, projectID := openPlanningTestDB(t)
	assetID := "asset-dependency-producer"
	now := time.Now().UTC()
	if err := db.CreateAsset(t.Context(), Asset{
		ID: assetID, ProjectID: projectID, OwnerUserID: "user-1",
		Name: "producer", Kind: "source", Value: "/workspace/producer",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertProjectTestResult(t.Context(), ProjectTestResult{
		ID: "producer-a", ProjectID: projectID, AssetID: assetID,
		Dimension: "producer-a", Technique: "test", Status: "untested",
		Produces: []string{"infra/inventory"}, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	_, err := db.CreateProjectIntentWithHypothesis(
		t.Context(),
		GraphNode{
			ID: "intent-producer-b", ProjectID: projectID, Kind: "intent",
			Title: "producer-b", Status: "open", AssetID: assetID,
			CreatedAt: now, UpdatedAt: now,
		},
		nil,
		ProjectTestResult{
			ID: "producer-b", ProjectID: projectID, AssetID: assetID,
			Dimension: "producer-b", Technique: "test", Status: "untested",
			Produces: []string{"infra/inventory"}, CreatedAt: now, UpdatedAt: now,
		},
	)
	if !errors.Is(err, ErrProjectHypothesisDependency) ||
		!strings.Contains(err.Error(), "已有生产者") {
		t.Fatalf("重复生产任务应被拒绝: %v", err)
	}
}

func TestProjectIntentFactProducerMustBeUnique(t *testing.T) {
	db, projectID := openPlanningTestDB(t)
	assetID := "asset-producer-unique"
	now := time.Now().UTC()
	if err := db.CreateAsset(t.Context(), Asset{
		ID: assetID, ProjectID: projectID, OwnerUserID: "user-1",
		Name: "producer", Kind: "source", Value: "/workspace/producer",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for _, item := range []ProjectTestResult{
		{
			ID: "producer-one", ProjectID: projectID, AssetID: assetID,
			Dimension: "one", Technique: "test", IntentID: "intent-one",
			Status: "untested", Produces: []string{"infra/inventory"},
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "producer-two", ProjectID: projectID, AssetID: assetID,
			Dimension: "two", Technique: "test", IntentID: "intent-two",
			Status: "untested", Produces: []string{"infra/inventory"},
			CreatedAt: now, UpdatedAt: now,
		},
	} {
		if _, err := db.UpsertProjectTestResult(t.Context(), item); err != nil {
			t.Fatal(err)
		}
	}
	owned, err := db.ProjectIntentProducesFactKey(
		t.Context(),
		projectID,
		assetID,
		"intent-one",
		"infra/inventory",
	)
	if err != nil {
		t.Fatal(err)
	}
	if owned {
		t.Fatal("存在多个生产者时不得允许任一任务覆盖 Fact")
	}
}

func TestInvalidFactReblocksOnlyUnexecutedDependents(t *testing.T) {
	db, projectID := openPlanningTestDB(t)
	assetID := "asset-fact-lifecycle"
	now := time.Now().UTC()
	if err := db.CreateAsset(t.Context(), Asset{
		ID: assetID, ProjectID: projectID, OwnerUserID: "user-1",
		Name: "lifecycle", Kind: "source", Value: "/workspace/lifecycle",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	fact, err := db.UpsertProjectFact(t.Context(), ProjectFact{
		ID: "fact-lifecycle", ProjectID: projectID, AssetID: assetID,
		FactType: "general", Key: "infra/inventory",
		Summary: "inventory", Body: "inventory body", Evidence: "inventory evidence",
		Confidence: 90, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil || fact.LifecycleStatus != ProjectFactLifecycleConfirmed {
		t.Fatalf("有效 Fact 未进入 confirmed: %+v err=%v", fact, err)
	}
	for _, item := range []ProjectTestResult{
		{
			ID: "dependent-open", ProjectID: projectID, AssetID: assetID,
			Dimension: "dependent-open", Technique: "test", Status: "untested",
			Requires: []string{"infra/inventory"}, CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "dependent-paused", ProjectID: projectID, AssetID: assetID,
			Dimension: "dependent-paused", Technique: "test", Status: "paused",
			StateReason: "budget_exhausted", Requires: []string{"infra/inventory"},
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "dependent-user-paused", ProjectID: projectID, AssetID: assetID,
			Dimension: "dependent-user-paused", Technique: "test", Status: "paused",
			StateReason: "user_paused", Requires: []string{"infra/inventory"},
			CreatedAt: now, UpdatedAt: now,
		},
	} {
		if _, err := db.UpsertProjectTestResult(t.Context(), item); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SupersedeProjectFact(t.Context(), fact.ID, "fact-replacement"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"dependent-open", "dependent-paused"} {
		item, err := db.GetProjectTestResultByID(t.Context(), projectID, id)
		if err != nil || item == nil {
			t.Fatalf("读取依赖任务 %s 失败: %+v err=%v", id, item, err)
		}
		if item.Status != "blocked" ||
			!strings.HasPrefix(item.StateReason, "dependency_reevaluation:") {
			t.Fatalf("失效 Fact 应重阻断未执行任务 %s: %+v", id, item)
		}
	}
	userPaused, err := db.GetProjectTestResultByID(t.Context(), projectID, "dependent-user-paused")
	if err != nil || userPaused.Status != "paused" || userPaused.StateReason != "user_paused" {
		t.Fatalf("用户主动暂停不应被覆盖: %+v err=%v", userPaused, err)
	}
}

func TestProjectFactLifecycleStatus(t *testing.T) {
	base := ProjectFact{
		Key: "infra/inventory", Body: "body", Evidence: "evidence", Confidence: 80,
	}
	if got := ProjectFactLifecycleStatus(base); got != ProjectFactLifecycleConfirmed {
		t.Fatalf("有效 Fact 生命周期错误: %s", got)
	}
	disputed := base
	disputed.ConflictReason = "conflict"
	if got := ProjectFactLifecycleStatus(disputed); got != ProjectFactLifecycleDisputed {
		t.Fatalf("争议 Fact 生命周期错误: %s", got)
	}
	provisional := base
	provisional.Evidence = ""
	if got := ProjectFactLifecycleStatus(provisional); got != ProjectFactLifecycleProvisional {
		t.Fatalf("暂定 Fact 生命周期错误: %s", got)
	}
	invalidated := base
	invalidated.Tainted = true
	if got := ProjectFactLifecycleStatus(invalidated); got != ProjectFactLifecycleInvalidated {
		t.Fatalf("失效 Fact 生命周期错误: %s", got)
	}
	superseded := base
	superseded.SupersededBy = "fact-next"
	if got := ProjectFactLifecycleStatus(superseded); got != ProjectFactLifecycleSuperseded {
		t.Fatalf("替代 Fact 生命周期错误: %s", got)
	}
}

func TestUpdateProjectFactKeepsHistoryAndIncrementsVersion(t *testing.T) {
	db, projectID := openPlanningTestDB(t)
	assetID := "asset-fact-update-history"
	now := time.Now().UTC()
	if err := db.CreateAsset(t.Context(), Asset{
		ID: assetID, ProjectID: projectID, OwnerUserID: "user-1",
		Name: "history", Kind: "source", Value: "/workspace/history",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	fact, err := db.UpsertProjectFact(t.Context(), ProjectFact{
		ID: "fact-update-history", ProjectID: projectID, AssetID: assetID,
		FactType: "general", Key: "infra/inventory",
		Summary: "old summary", Body: "old body", Evidence: "old evidence",
		Confidence: 80, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	fact.Summary = "new summary"
	fact.Body = "new body"
	fact.Evidence = "new evidence"
	fact.Confidence = 90
	fact.UpdatedAt = time.Now().UTC()
	if err := db.UpdateProjectFact(t.Context(), *fact); err != nil {
		t.Fatal(err)
	}
	updated, err := db.GetProjectFactByID(t.Context(), projectID, fact.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Version != fact.Version+1 || updated.Summary != "new summary" {
		t.Fatalf("Fact 更新未递增版本或保存内容: %+v", updated)
	}
	versions, err := db.ListProjectFactVersions(t.Context(), projectID, fact.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 1 ||
		versions[0].Summary != "old summary" ||
		versions[0].Reason != "update-project-fact" {
		t.Fatalf("Fact 更新前历史快照缺失: %+v", versions)
	}
}

func TestUpsertProjectFactAlsoKeepsHistory(t *testing.T) {
	db, projectID := openPlanningTestDB(t)
	now := time.Now().UTC()
	first, err := db.UpsertProjectFact(t.Context(), ProjectFact{
		ID: "fact-upsert-history-first", ProjectID: projectID,
		FactType: "general", Key: "infra/inventory",
		Summary: "old", Body: "old body", Evidence: "old evidence",
		Confidence: 80, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := db.UpsertProjectFact(t.Context(), ProjectFact{
		ID: "fact-upsert-history-second", ProjectID: projectID,
		FactType: "general", Key: "infra/inventory",
		Summary: "new", Body: "new body", Evidence: "new evidence",
		Confidence: 90, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID || second.Summary != "new" || second.Version != first.Version+1 {
		t.Fatalf("Upsert 更新结果错误: first=%+v second=%+v", first, second)
	}
	versions, err := db.ListProjectFactVersions(t.Context(), projectID, first.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 1 ||
		versions[0].Summary != "old" ||
		versions[0].Reason != "upsert-project-fact" {
		t.Fatalf("Upsert 更新未保存历史快照: %+v", versions)
	}
}

func TestProjectIntentGraphScopeValidation(t *testing.T) {
	db, projectID := openPlanningTestDB(t)
	now := time.Now().UTC()
	for _, asset := range []Asset{
		{
			ID: "asset-graph-scope-a", ProjectID: projectID, OwnerUserID: "user-1",
			Name: "a", Kind: "source", Value: "/workspace/a",
			Status: "active", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-graph-scope-b", ProjectID: projectID, OwnerUserID: "user-1",
			Name: "b", Kind: "source", Value: "/workspace/b",
			Status: "active", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(t.Context(), asset); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.CreateProject(t.Context(), Project{
		ID: "project-graph-scope-other", OwnerUserID: "user-1",
		Name: "other", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	_, err := db.CreateProjectIntentWithHypothesisGraph(
		t.Context(),
		GraphNode{
			ID: "intent-graph-scope", ProjectID: projectID, Kind: "intent",
			Title: "scope", Status: "open", AssetID: "asset-graph-scope-a",
			CreatedAt: now, UpdatedAt: now,
		},
		[]GraphNode{
			{
				ID: "lineage-cross-project", ProjectID: "project-graph-scope-other",
				Kind: "fact", Title: "cross project", Status: "confirmed",
				CreatedAt: now, UpdatedAt: now,
			},
		},
		nil,
		ProjectTestResult{
			ProjectID: projectID, AssetID: "asset-graph-scope-a",
			Dimension: "scope", Technique: "scope", Status: "untested",
			ExecutionState: ProjectExecutionOpen, CreatedAt: now, UpdatedAt: now,
		},
	)
	if err == nil || !strings.Contains(err.Error(), "项目") {
		t.Fatalf("跨项目 lineage 必须拒绝: %v", err)
	}
	_, err = db.CreateProjectIntentWithHypothesisGraph(
		t.Context(),
		GraphNode{
			ID: "intent-graph-asset-scope", ProjectID: projectID, Kind: "intent",
			Title: "asset scope", Status: "open", AssetID: "asset-graph-scope-a",
			CreatedAt: now, UpdatedAt: now,
		},
		[]GraphNode{
			{
				ID: "lineage-cross-asset", ProjectID: projectID, Kind: "fact",
				Title: "cross asset", Status: "confirmed", AssetID: "asset-graph-scope-b",
				CreatedAt: now, UpdatedAt: now,
			},
		},
		nil,
		ProjectTestResult{
			ProjectID: projectID, AssetID: "asset-graph-scope-a",
			Dimension: "asset scope", Technique: "scope", Status: "untested",
			ExecutionState: ProjectExecutionOpen, CreatedAt: now, UpdatedAt: now,
		},
	)
	if err == nil || !strings.Contains(err.Error(), "资产范围") {
		t.Fatalf("跨资产 lineage 必须拒绝: %v", err)
	}
}

func dependencyTestKeys(value string) []string {
	if value == "" {
		return nil
	}
	return strings.Split(value, ",")
}
