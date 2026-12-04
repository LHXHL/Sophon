package database

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestPlanningLeaseIsExclusiveAndRenewable(t *testing.T) {
	db, projectID := openPlanningTestDB(t)
	scope := PlanningProjectScope(projectID)
	first, err := db.AcquirePlanningLease(
		t.Context(),
		projectID,
		scope,
		"planner-a",
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AcquirePlanningLease(
		t.Context(),
		projectID,
		scope,
		"planner-b",
		time.Minute,
	); !errors.Is(err, ErrPlanningLeaseBusy) {
		t.Fatalf("第二个 Planner 应被租约阻塞: %v", err)
	}
	if err := db.RenewPlanningLease(t.Context(), *first, 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := db.ReleasePlanningLease(t.Context(), *first); err != nil {
		t.Fatal(err)
	}
	second, err := db.AcquirePlanningLease(
		t.Context(),
		projectID,
		scope,
		"planner-b",
		time.Minute,
	)
	if err != nil || second.Owner != "planner-b" {
		t.Fatalf("租约释放后应允许接管: %+v err=%v", second, err)
	}
}

func TestGuardedPlanningWritesVersionAndDeduplicates(t *testing.T) {
	db, projectID := openPlanningTestDB(t)
	assetID := "asset-planning-guard"
	if err := db.CreateAsset(t.Context(), Asset{
		ID: assetID, ProjectID: projectID, OwnerUserID: "user-1",
		Name: "target", Kind: "url", Value: "https://target.example",
		Status: "active", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	scope := PlanningAssetScope(assetID)
	lease, err := db.AcquirePlanningLease(
		t.Context(),
		projectID,
		scope,
		"planner-a",
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	node := GraphNode{
		ID: "intent-guarded", ProjectID: projectID, Kind: "intent",
		Title: "SQL 注入", Status: "open", AssetID: assetID,
		Source: "planner", CreatedAt: now, UpdatedAt: now,
	}
	result := ProjectTestResult{
		ProjectID: projectID, AssetID: assetID, Dimension: "SQL 注入",
		Technique: "time-based", Status: "untested", ExecutionState: ProjectExecutionOpen,
		CreatedAt: now, UpdatedAt: now,
	}
	dedupeKey := ProjectHypothesisDedupeKey(
		projectID,
		assetID,
		result.Dimension,
		result.Technique,
		"",
		"",
	)
	first, err := db.CreateProjectIntentWithHypothesisGuarded(
		t.Context(),
		*lease,
		lease.Version,
		dedupeKey,
		node,
		nil,
		result,
	)
	if err != nil || first.Duplicate || first.Hypothesis.ID == "" {
		t.Fatalf("首次规划写入失败: %+v err=%v", first, err)
	}
	if first.CurrentVersion <= lease.Version {
		t.Fatalf("规划写入后版本应递增: before=%d after=%d", lease.Version, first.CurrentVersion)
	}
	second, err := db.CreateProjectIntentWithHypothesisGuarded(
		t.Context(),
		*lease,
		first.CurrentVersion,
		dedupeKey,
		GraphNode{
			ID: "intent-guarded-duplicate", ProjectID: projectID, Kind: "intent",
			Title: "SQL 注入", Status: "open", AssetID: assetID,
			Source: "planner", CreatedAt: now, UpdatedAt: now,
		},
		nil,
		result,
	)
	if err != nil || !second.Duplicate || second.Hypothesis.ID != first.Hypothesis.ID {
		t.Fatalf("重复假设应幂等复用: %+v err=%v", second, err)
	}
	total, err := db.CountProjectHypotheses(t.Context(), projectID)
	if err != nil || total != 1 {
		t.Fatalf("重复规划不应新增 Hypothesis: total=%d err=%v", total, err)
	}
}

func TestGuardedPlanningRejectsStaleVersion(t *testing.T) {
	db, projectID := openPlanningTestDB(t)
	assetID := "asset-planning-version"
	if err := db.CreateAsset(t.Context(), Asset{
		ID: assetID, ProjectID: projectID, OwnerUserID: "user-1",
		Name: "target", Kind: "url", Value: "https://target.example",
		Status: "active", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	scope := PlanningAssetScope(assetID)
	lease, err := db.AcquirePlanningLease(
		t.Context(),
		projectID,
		scope,
		"planner-a",
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertProjectFact(t.Context(), ProjectFact{
		ID: "fact-version-bump", ProjectID: projectID, AssetID: assetID,
		FactType: "general", Key: "state/change", Value: "changed",
		Summary: "状态变化", Confidence: 90,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	_, err = db.CreateProjectIntentWithHypothesisGuarded(
		t.Context(),
		*lease,
		lease.Version,
		ProjectHypothesisDedupeKey(projectID, assetID, "版本测试", "test", "", ""),
		GraphNode{
			ID: "intent-version", ProjectID: projectID, Kind: "intent",
			Title: "版本测试", Status: "open", AssetID: assetID,
			Source: "planner", CreatedAt: now, UpdatedAt: now,
		},
		nil,
		ProjectTestResult{
			ProjectID: projectID, AssetID: assetID, Dimension: "版本测试",
			Technique: "test", Status: "untested", ExecutionState: ProjectExecutionOpen,
			CreatedAt: now, UpdatedAt: now,
		},
	)
	var conflict *PlanningVersionConflictError
	if !errors.As(err, &conflict) || conflict.Current <= lease.Version {
		t.Fatalf("旧快照写入应返回版本冲突: %v", err)
	}
}

func openPlanningTestDB(t *testing.T) (*DB, string) {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "agent-planning.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	projectID := "project-planning"
	now := time.Now().UTC()
	if err := db.CreateProject(context.Background(), Project{
		ID: projectID, OwnerUserID: "user-1", Name: "规划锁测试",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	return db, projectID
}
