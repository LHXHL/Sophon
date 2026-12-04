package database

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

func TestProjectTestCoverageCaseIdentityIsStableAndExplicit(t *testing.T) {
	raw := `{"kind":"http","method":"GET","endpoint":"https://case.example/api/getkeys","authContext":"anonymous","parameter":"keys","caseKind":"batch"}`
	firstKey, firstSpec, err := NormalizeProjectTestCoverage(raw, "keys")
	if err != nil {
		t.Fatal(err)
	}
	const expectedLegacyKey = "24d10c3f184988798c728a78028f1034d0f430c9aa7b5769b5b3de137d764db5"
	if firstKey != expectedLegacyKey {
		t.Fatalf("旧 coverage_spec 的去重 key 发生变化: got=%s want=%s", firstKey, expectedLegacyKey)
	}
	normalizedKey, _, err := NormalizeProjectTestCoverage(firstSpec, "keys")
	if err != nil || normalizedKey != firstKey {
		t.Fatalf("规范化 coverage_spec 回写后 key 应保持稳定: got=%s want=%s err=%v", normalizedKey, firstKey, err)
	}
	secondKey, secondSpec, err := NormalizeProjectTestCoverage(raw, "keys")
	if err != nil {
		t.Fatal(err)
	}
	if firstKey != secondKey || firstSpec != secondSpec {
		t.Fatal("相同覆盖身份必须生成稳定结果")
	}
	var spec ProjectTestCoverageSpec
	if err := json.Unmarshal([]byte(firstSpec), &spec); err != nil {
		t.Fatal(err)
	}
	if spec.CaseID == "" || spec.TestCase != "batch" || spec.TestDimension != "keys" {
		t.Fatalf("覆盖单元缺少显式身份字段: %+v", spec)
	}
	other := `{"kind":"http","method":"GET","endpoint":"https://case.example/api/getkeys","authContext":"anonymous","parameter":"ids","caseKind":"batch"}`
	_, otherSpec, err := NormalizeProjectTestCoverage(other, "keys")
	if err != nil {
		t.Fatal(err)
	}
	var otherCase ProjectTestCoverageSpec
	if err := json.Unmarshal([]byte(otherSpec), &otherCase); err != nil {
		t.Fatal(err)
	}
	if spec.CaseID == otherCase.CaseID {
		t.Fatal("不同 parameter 不得合并为同一 case_id")
	}
}

func TestParameterCoverageCaseDoesNotTreatEmptyAsBatch(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "coverage-case.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-case", OwnerUserID: "user-1", Name: "参数覆盖",
		Scope: "case.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-case", ProjectID: "project-case", OwnerUserID: "user-1",
		Name: "参数资产", Kind: "url", Value: "https://case.example.com/",
		Status: "active", Source: AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	empty := `{"kind":"http","method":"GET","endpoint":"https://case.example.com/api/getkeys","authContext":"anonymous","parameter":"keys","caseKind":"empty"}`
	batch := `{"kind":"http","method":"GET","endpoint":"https://case.example.com/api/getkeys","authContext":"anonymous","parameter":"keys","caseKind":"batch"}`
	for index, spec := range []string{empty, batch} {
		status := "tested_clean"
		if index == 1 {
			status = "untested"
		}
		if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
			ProjectID: "project-case", AssetID: "asset-case",
			Dimension: "getkeys", Technique: "keys",
			CoverageSpec: spec, Status: status,
			Result: "参数 case 已测试", Evidence: "工具执行证据",
			EvidenceRefs: []string{"tool:test-" + string(rune('a'+index))},
			Required:     true, CreatedAt: now,
		}); err != nil {
			t.Fatalf("写入 coverage case 失败: %v", err)
		}
	}
	coverage, err := db.ProjectCoverage(ctx, "project-case", "user-1")
	if err != nil {
		t.Fatalf("读取覆盖失败: %v", err)
	}
	if coverage.TestsTotal != 2 || coverage.TestsCovered != 1 || coverage.TestsOpen != 1 {
		t.Fatalf("参数 case 覆盖统计错误: %+v", coverage)
	}
	if len(coverage.NextTargets) != 1 || coverage.NextTargets[0].Reason == "" {
		t.Fatalf("未执行 batch case 应进入待办队列: %+v", coverage.NextTargets)
	}
}

func TestExhaustedCoverageCaseBlocksAssetCloseout(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "coverage-exhausted.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-exhausted", OwnerUserID: "user-1", Name: "预算覆盖",
		Scope: "exhausted.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-exhausted", ProjectID: "project-exhausted", OwnerUserID: "user-1",
		Name: "预算资产", Kind: "url", Value: "https://exhausted.example.com/",
		Status: "active", Source: AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	spec := `{"kind":"http","method":"GET","endpoint":"https://exhausted.example.com/api/getkeys","authContext":"anonymous","parameter":"keys","caseKind":"batch"}`
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-exhausted", AssetID: "asset-exhausted",
		Dimension: "getkeys", Technique: "keys-batch",
		CoverageSpec: spec, Status: "exhausted",
		StateReason: "budget_exhausted", Result: "预算耗尽",
		EvidenceRefs: []string{"tool:test-batch"}, Required: true,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("写入 exhausted case 失败: %v", err)
	}
	closeout, err := db.AssetCloseoutStatus(
		ctx,
		"project-exhausted",
		"user-1",
		"asset-exhausted",
	)
	if err != nil {
		t.Fatalf("读取关闭状态失败: %v", err)
	}
	if closeout.CanClose || closeout.TestsExhausted != 1 || closeout.RequiredExhausted != 1 {
		t.Fatalf("exhausted coverage case 必须阻止关闭: %+v", closeout)
	}
}

func TestProjectTestCoverageCaseMigrationAndIndexes(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "coverage-case-migration.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, column := range []string{"coverage_key", "coverage_spec"} {
		var count int
		if err := db.QueryRow(
			`SELECT COUNT(*) FROM pragma_table_info('project_test_results') WHERE name = ?`,
			column,
		).Scan(&count); err != nil || count != 1 {
			t.Fatalf("缺少字段 %s: count=%d err=%v", column, count, err)
		}
	}
	for _, index := range []string{
		"idx_project_test_results_legacy_unique",
		"idx_project_test_results_coverage_unique",
	} {
		var count int
		if err := db.QueryRow(
			`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name = ?`,
			index,
		).Scan(&count); err != nil || count != 1 {
			t.Fatalf("缺少索引 %s: count=%d err=%v", index, count, err)
		}
	}
}

func TestBudgetPausedCoverageCaseResumesWithSameCoverageKey(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "coverage-case-paused.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-paused", OwnerUserID: "user-1", Name: "预算债务",
		Scope: "paused.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-paused", ProjectID: "project-paused", OwnerUserID: "user-1",
		Name: "债务资产", Kind: "url", Value: "https://paused.example.com/",
		Status: "active", Source: AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	spec := `{"kind":"http","method":"GET","endpoint":"https://paused.example.com/api/getkeys","authContext":"anonymous","parameter":"keys","caseKind":"batch"}`
	item, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-paused", AssetID: "asset-paused",
		Dimension: "getkeys 批量", Technique: "keys-batch",
		CoverageSpec: spec, Status: "running",
		OriginConversationID: "conv-paused", CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建运行 case 失败: %v", err)
	}
	if _, err := db.PauseRunningProjectHypothesesForConversation(
		ctx,
		"project-paused",
		"conv-paused",
		"budget_exhausted: paused",
	); err != nil {
		t.Fatalf("暂停预算债务失败: %v", err)
	}
	paused, err := db.GetProjectTestResultByCoverageKey(
		ctx,
		"project-paused",
		"asset-paused",
		item.CoverageKey,
	)
	if err != nil || paused.Status != "paused" || paused.CoverageSpec == "" {
		t.Fatalf("预算债务未保留: %+v err=%v", paused, err)
	}
	closeout, err := db.AssetCloseoutStatus(ctx, "project-paused", "user-1", "asset-paused")
	if err != nil || closeout.CanClose {
		t.Fatalf("预算暂停必须阻止完成: %+v err=%v", closeout, err)
	}
	if _, err := db.ResumePausedProjectHypothesesForConversation(
		ctx,
		"project-paused",
		"conv-paused",
		"budget_exhausted",
	); err != nil {
		t.Fatalf("恢复预算债务失败: %v", err)
	}
	resumed, err := db.GetProjectTestResultByCoverageKey(
		ctx,
		"project-paused",
		"asset-paused",
		item.CoverageKey,
	)
	if err != nil || resumed.ExecutionState != ProjectExecutionOpen ||
		resumed.CoverageKey != item.CoverageKey {
		t.Fatalf("预算债务恢复错误: %+v err=%v", resumed, err)
	}
}

func TestUserStopClosesBlockedSuspiciousAndExhaustedTests(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "coverage-user-stop.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-user-stop", OwnerUserID: "user-1", Name: "用户停止",
		Scope: "stop.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-user-stop", ProjectID: "project-user-stop", OwnerUserID: "user-1",
		Name: "停止资产", Kind: "url", Value: "https://stop.example.com/",
		Status: "active", Source: AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	for index, status := range []string{"paused", "blocked", "suspicious", "exhausted"} {
		if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
			ProjectID: "project-user-stop", AssetID: "asset-user-stop",
			Dimension: "待处理测试 " + status, Technique: "case",
			Status: status, StateReason: "asset_access_blocked: waf",
			Result: "保留原始结果", Required: true, CreatedAt: now.Add(time.Duration(index) * time.Second),
		}); err != nil {
			t.Fatalf("创建 %s 测试失败: %v", status, err)
		}
	}
	if _, err := db.StopProjectAssetWork(
		ctx,
		"project-user-stop",
		"user-1",
		"asset-user-stop",
		"用户停止资产探测",
	); err != nil {
		t.Fatalf("用户停止资产失败: %v", err)
	}
	items, err := db.ListProjectTestResultsByAsset(ctx, "project-user-stop", "asset-user-stop", 20)
	if err != nil || len(items) != 4 {
		t.Fatalf("读取停止后测试失败: %+v err=%v", items, err)
	}
	for _, item := range items {
		if item.Status != "stopped" || item.StateReason != AssetUserStopReason {
			t.Fatalf("用户停止后测试未终止: %+v", item)
		}
	}
	closeout, err := db.AssetCloseoutStatus(ctx, "project-user-stop", "user-1", "asset-user-stop")
	if err != nil {
		t.Fatalf("读取关闭状态失败: %v", err)
	}
	if !closeout.CanClose {
		t.Fatalf("用户停止后不应因已停止测试阻止关闭: %+v", closeout)
	}
}

func TestAssetAccessBlockedTestsAreNotCoverageDebt(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "coverage-asset-blocked.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-asset-blocked", OwnerUserID: "user-1", Name: "资产阻断",
		Scope: "blocked.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-blocked", ProjectID: "project-asset-blocked", OwnerUserID: "user-1",
		Name: "阻断资产", Kind: "url", Value: "https://blocked.example.com/",
		Status: "active", Source: AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	for _, status := range []string{"untested", "paused", "exhausted"} {
		if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
			ProjectID: "project-asset-blocked", AssetID: "asset-blocked",
			Dimension: "阻断前测试 " + status, Technique: "case",
			Status: status, Required: true, CreatedAt: now,
		}); err != nil {
			t.Fatalf("创建 %s 测试失败: %v", status, err)
		}
	}
	if _, err := db.BlockProjectAssetForAccessFailure(
		ctx,
		"project-asset-blocked",
		"user-1",
		"asset-blocked",
		"资产连续访问受阻",
	); err != nil {
		t.Fatalf("资产阻断失败: %v", err)
	}
	closeout, err := db.AssetCloseoutStatus(
		ctx,
		"project-asset-blocked",
		"user-1",
		"asset-blocked",
	)
	if err != nil {
		t.Fatalf("读取关闭状态失败: %v", err)
	}
	if !closeout.CanClose ||
		closeout.TestsBlocked != 3 ||
		closeout.TestsBlockedDebt != 0 ||
		closeout.RequiredBlockedDebt != 0 {
		t.Fatalf("资产级外部阻断不应计普通覆盖债: %+v", closeout)
	}
}
