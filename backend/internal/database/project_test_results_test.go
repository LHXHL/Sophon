package database

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestNormalizeProjectTestCoverageRequiresExactCase(t *testing.T) {
	for _, spec := range []string{
		`{"kind":"http","method":"GET","endpoint":"/rc-pub/front/{endpoint}","parameter":"id","caseKind":"single"}`,
		`{"kind":"http","method":"GET","endpoint":"/a 与 /b","parameter":"id","caseKind":"single"}`,
		`{"kind":"http","method":"GET","endpoint":"/api/item","parameter":"id/userId","caseKind":"single"}`,
	} {
		if _, _, err := NormalizeProjectTestCoverage(spec, "http"); err == nil {
			t.Fatalf("模糊 coverage_spec 应被拒绝: %s", spec)
		}
	}
	spec := `{"kind":"http","method":"GET","endpoint":"/api/item","parameter":"id","caseKind":"single"}`
	if key, normalized, err := NormalizeProjectTestCoverage(spec, "http"); err != nil ||
		key == "" || normalized == "" {
		t.Fatalf("精确 coverage_spec 应通过: key=%q normalized=%q err=%v", key, normalized, err)
	}
}

func TestNormalizeProjectTestResultStatusAliases(t *testing.T) {
	for input, want := range map[string]string{
		"":            "untested",
		"open":        "untested",
		"pending":     "untested",
		"todo":        "untested",
		"queued":      "untested",
		"working":     "running",
		"in_progress": "running",
		"in-progress": "running",
	} {
		got, ok := NormalizeProjectTestResultStatus(input)
		if !ok || got != want {
			t.Fatalf("状态别名 %q 应归一为 %q，实际 %q ok=%v", input, want, got, ok)
		}
	}
	if got, ok := NormalizeProjectTestResultStatus("invalid"); ok || got != "invalid" {
		t.Fatalf("非法状态必须拒绝，实际 %q ok=%v", got, ok)
	}
}

func TestProjectExecutionScopeInferenceAndBackfill(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "project-execution-scope.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-execution-scope", OwnerUserID: "user-1", Name: "执行域",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, asset := range []Asset{
		{
			ID: "asset-execution-web", ProjectID: "project-execution-scope",
			OwnerUserID: "user-1", Name: "Web", Kind: "url",
			Value: "https://example.test", Status: "active", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-execution-source", ProjectID: "project-execution-scope",
			OwnerUserID: "user-1", Name: "源码", Kind: "source",
			Value: "/workspace/source", Status: "active", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, asset); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	items := []ProjectTestResult{
		{
			ProjectID: "project-execution-scope", AssetID: "asset-execution-web",
			Dimension: "Web 注入", Technique: "http", Status: "untested",
			OriginConversationID: "conv-scope", CreatedAt: now,
		},
		{
			ProjectID: "project-execution-scope", AssetID: "asset-execution-source",
			Dimension: "源码映射", Technique: "source", WorkProfile: "source_audit",
			Status: "untested", OriginConversationID: "conv-scope", CreatedAt: now,
		},
		{
			ProjectID: "project-execution-scope", Dimension: "项目级源码审计",
			Technique: "source-review", WorkProfile: "source_audit",
			AnalysisPhase: "mapping", Status: "untested",
			OriginConversationID: "conv-scope", CreatedAt: now,
		},
		{
			ProjectID: "project-execution-scope", Dimension: "项目关联",
			Technique: "correlation", Status: "untested",
			OriginConversationID: "conv-scope", CreatedAt: now,
		},
	}
	wants := []struct {
		scope string
		key   string
	}{
		{ProjectExecutionScopeWebAsset, "asset:asset-execution-web"},
		{ProjectExecutionScopeArtifact, "asset:asset-execution-source"},
		{ProjectExecutionScopeArtifact, "artifact:project:project-execution-scope"},
		{ProjectExecutionScopeProject, "project:project-execution-scope"},
	}
	for index := range items {
		saved, err := db.UpsertProjectTestResult(ctx, items[index])
		if err != nil {
			t.Fatalf("创建任务失败: %v", err)
		}
		if saved.ExecutionScope != wants[index].scope || saved.ScopeKey != wants[index].key {
			t.Fatalf("执行域推断错误: got=%+v want=%+v", saved, wants[index])
		}
		items[index] = *saved
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET execution_scope = '', scope_key = ''
		 WHERE project_id = ?`,
		"project-execution-scope",
	); err != nil {
		t.Fatalf("重置执行域失败: %v", err)
	}
	updated, err := db.backfillProjectExecutionScopes(ctx)
	if err != nil || updated != len(items) {
		t.Fatalf("执行域回填失败: updated=%d err=%v", updated, err)
	}
	for index, item := range items {
		current, err := db.GetProjectTestResultByID(
			ctx,
			"project-execution-scope",
			item.ID,
		)
		if err != nil || current.ExecutionScope != wants[index].scope ||
			current.ScopeKey != wants[index].key {
			t.Fatalf("执行域回填错误: got=%+v want=%+v err=%v", current, wants[index], err)
		}
	}
}

func TestNonWebClaimSkipsWebTasksAndCompletedAssetHistory(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "non-web-claim.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-non-web-claim", OwnerUserID: "user-1", Name: "非 Web 领取",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, asset := range []Asset{
		{
			ID: "asset-non-web-claim-web", ProjectID: "project-non-web-claim",
			OwnerUserID: "user-1", Name: "Web", Kind: "url",
			Value: "https://example.test", Status: "active", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-non-web-claim-source", ProjectID: "project-non-web-claim",
			OwnerUserID: "user-1", Name: "源码", Kind: "source",
			Value: "/workspace/source", Status: "active", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, asset); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	if err := db.SyncProjectAssetWork(ctx, "project-non-web-claim", "user-1"); err != nil {
		t.Fatalf("同步资产工作失败: %v", err)
	}
	if err := db.UpdateProjectAssetWorkState(
		ctx,
		"project-non-web-claim",
		"user-1",
		"asset-non-web-claim-web",
		AssetWorkComplete,
		"已完成",
	); err != nil {
		t.Fatalf("完成资产工作失败: %v", err)
	}
	webTask, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-non-web-claim", AssetID: "asset-non-web-claim-web",
		Dimension: "Web 高优先级", Technique: "http", Status: "untested",
		Priority: 100, OriginConversationID: "conv-non-web", CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建 Web 任务失败: %v", err)
	}
	artifactTask, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-non-web-claim", AssetID: "asset-non-web-claim-source",
		Dimension: "源码审计", Technique: "source", WorkProfile: "source_audit",
		Status: "untested", Priority: 80,
		OriginConversationID: "conv-non-web", CreatedAt: now.Add(time.Second),
	})
	if err != nil {
		t.Fatalf("创建源码任务失败: %v", err)
	}
	claimed, err := db.ClaimNextNonWebProjectHypothesisForConversation(
		ctx,
		"project-non-web-claim",
		"conv-non-web",
	)
	if err != nil || claimed == nil || claimed.ID != artifactTask.ID {
		t.Fatalf("非 Web Claim 应领取源码任务: %+v err=%v", claimed, err)
	}
	webCurrent, err := db.GetProjectTestResultByID(ctx, "project-non-web-claim", webTask.ID)
	if err != nil || webCurrent.Status != "untested" {
		t.Fatalf("非 Web Claim 不应领取 Web 任务: %+v err=%v", webCurrent, err)
	}
}

func TestAdoptProjectAssetWorkLeaseForRecoveredConversation(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "adopt-asset-lease.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-adopt-asset-lease", OwnerUserID: "user-1", Name: "租约恢复",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-adopt-asset-lease", ProjectID: "project-adopt-asset-lease",
		OwnerUserID: "user-1", Name: "Web", Kind: "url",
		Value: "https://example.test", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	claimed, err := db.ClaimNextProjectAssetWork(
		ctx,
		"project-adopt-asset-lease",
		"user-1",
		"conv-adopt-asset-lease",
		"conv-adopt-asset-lease:old-run",
		time.Hour,
	)
	if err != nil || claimed == nil {
		t.Fatalf("领取资产工作失败: %+v err=%v", claimed, err)
	}
	if err := db.AdoptProjectAssetWorkLease(
		ctx,
		"project-adopt-asset-lease",
		"user-1",
		claimed.AssetID,
		"conv-adopt-asset-lease",
		"conv-adopt-asset-lease:old-run",
		"conv-adopt-asset-lease:new-run",
		time.Hour,
	); err != nil {
		t.Fatalf("接管资产租约失败: %v", err)
	}
	current, err := db.GetProjectAssetWork(
		ctx,
		"project-adopt-asset-lease",
		"user-1",
		claimed.AssetID,
	)
	if err != nil || current == nil ||
		current.LeaseOwner != "conv-adopt-asset-lease:new-run" {
		t.Fatalf("资产租约接管结果错误: %+v err=%v", current, err)
	}
}

func TestReopenProjectHypothesisForRecheck(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "recheck-hypothesis.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-recheck", OwnerUserID: "user-1", Name: "复核",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	item, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-recheck", AssetID: "asset-recheck",
		Dimension: "遗留 suspicious", Technique: "http",
		Status: "suspicious", ExecutionState: ProjectExecutionDone,
		OutcomeState: ProjectOutcomeSuspicious, Attempts: 2,
		Evidence: "原证据", OriginConversationID: "conv-recheck",
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建测试失败: %v", err)
	}
	reopened, err := db.ReopenProjectHypothesisForRecheck(
		ctx,
		"project-recheck",
		"conv-recheck",
		item.ID,
		"[recheck] closeout 复核",
	)
	if err != nil {
		t.Fatalf("复用原 hypothesis 失败: %v", err)
	}
	if reopened.ID != item.ID || reopened.Status != "untested" ||
		reopened.ExecutionState != ProjectExecutionOpen ||
		reopened.Attempts != 2 || reopened.Evidence != "原证据" ||
		reopened.StateReason != "[recheck] closeout 复核" {
		t.Fatalf("复核后的 hypothesis 状态错误: %+v", reopened)
	}
}

func TestProjectTestResultsUpsertAndCoverageState(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "test-results.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-tests", OwnerUserID: "user-1", Name: "测试矩阵",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-tests", AssetID: "asset-1", Dimension: "SQL注入",
		Technique: "boolean", Status: "running", CreatedAt: now,
	}); err != nil {
		t.Fatalf("创建测试结果失败: %v", err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-tests", AssetID: "asset-1", Dimension: "SQL注入",
		Technique: "boolean", Status: "tested_clean", Result: "布尔对照无差异",
		Evidence: "响应长度一致", Confidence: 90, CreatedAt: now,
	}); err != nil {
		t.Fatalf("更新测试结果失败: %v", err)
	}
	items, err := db.ListProjectTestResults(ctx, "project-tests", 20)
	if err != nil || len(items) != 1 {
		t.Fatalf("相同测试维度应按唯一键更新: %+v err=%v", items, err)
	}
	if items[0].Status != "tested_clean" || !IsProjectTestResultCovered(items[0].Status) {
		t.Fatalf("测试状态更新错误: %+v", items[0])
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-tests", AssetID: "asset-1", Dimension: "SQL注入",
		Technique: "boolean", Status: "untested",
	}); err != nil {
		t.Fatalf("重复规划失败: %v", err)
	}
	items, err = db.ListProjectTestResults(ctx, "project-tests", 20)
	if err != nil || len(items) != 1 || items[0].Status != "tested_clean" {
		t.Fatalf("已完成假设不应被降级: %+v err=%v", items, err)
	}
	if IsProjectTestResultCovered("running") || IsProjectTestResultCovered("blocked") {
		t.Fatalf("running/blocked 不应算作覆盖")
	}
}

func TestUserStoppedProjectTestResultCannotBeOverwritten(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "test-result-user-stop.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-test-user-stop", OwnerUserID: "user-1", Name: "停止测试终态",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	original, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ID:          "user-stop-terminal",
		ProjectID:   "project-test-user-stop",
		AssetID:     "asset-user-stop-terminal",
		Dimension:   "停止后并发写回",
		Technique:   "http",
		Status:      "stopped",
		StateReason: AssetUserStopReason,
		Result:      "用户停止探测",
		Evidence:    "停止时证据",
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	if err != nil {
		t.Fatalf("创建停止结果失败: %v", err)
	}
	updated, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-test-user-stop",
		AssetID:   "asset-user-stop-terminal",
		Dimension: "停止后并发写回",
		Technique: "http",
		Status:    "tested_clean",
		Result:    "Worker 后写回完成",
		Evidence:  "HTTP 200",
		CreatedAt: now.Add(time.Second),
		UpdatedAt: now.Add(time.Second),
	})
	if err != nil {
		t.Fatalf("并发写回失败: %v", err)
	}
	if updated.ID != original.ID || updated.Status != "stopped" ||
		updated.ExecutionState != ProjectExecutionStopped ||
		updated.StateReason != AssetUserStopReason ||
		updated.Result != "用户停止探测" ||
		updated.Evidence != "停止时证据" {
		t.Fatalf("用户停止终态被覆盖: %+v", updated)
	}
}

func TestClaimNextProjectHypothesisIsAtomic(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "claim-results.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-claim", OwnerUserID: "user-1", Name: "领取测试",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for index, candidate := range []struct {
		assetID  string
		priority int
	}{
		{assetID: "asset-1", priority: 90},
		{assetID: "asset-2", priority: 80},
		{assetID: "asset-1", priority: 70},
	} {
		if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
			ProjectID: "project-claim", AssetID: candidate.assetID,
			Dimension: "测试方向", Technique: "技术-" + string(rune('A'+index)),
			Status: "untested", Priority: candidate.priority, CreatedAt: now,
		}); err != nil {
			t.Fatalf("创建假设失败: %v", err)
		}
	}
	first, err := db.ClaimNextProjectHypothesis(ctx, "project-claim")
	if err != nil || first == nil || first.Status != "running" || first.Attempts != 1 {
		t.Fatalf("首次领取失败: item=%+v err=%v", first, err)
	}
	second, err := db.ClaimNextProjectHypothesis(ctx, "project-claim")
	if err != nil || second == nil || second.ID == first.ID || second.Status != "running" {
		t.Fatalf("第二次应领取不同假设: first=%+v second=%+v err=%v", first, second, err)
	}
	third, err := db.ClaimNextProjectHypothesis(ctx, "project-claim")
	if err != nil || third == nil || third.ID == first.ID || third.ID == second.ID {
		t.Fatalf("同一资产下的独立假设应允许并发领取: item=%+v err=%v", third, err)
	}
	fourth, err := db.ClaimNextProjectHypothesis(ctx, "project-claim")
	if err != nil || fourth != nil {
		t.Fatalf("全部假设领取后不应返回任务: item=%+v err=%v", fourth, err)
	}
}

func TestClaimNextProjectHypothesisSkipsMissingAuditDependency(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "claim-audit-dependency.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-claim-audit-dependency", OwnerUserID: "user-1",
		Name: "依赖领取", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-claim-audit-dependency", AssetID: "asset-claim-audit",
		Dimension: "等待 Inventory", Technique: "mapping", Status: "untested",
		ExecutionState: ProjectExecutionOpen,
		Requires:       []string{"infra/artifact/inventory"}, CreatedAt: now,
	}); err != nil {
		t.Fatalf("创建依赖任务失败: %v", err)
	}
	claimed, err := db.ClaimNextProjectHypothesis(ctx, "project-claim-audit-dependency")
	if err != nil || claimed != nil {
		t.Fatalf("缺少依赖 Fact 时不应领取任务: %+v err=%v", claimed, err)
	}
	if _, err := db.UpsertProjectFact(ctx, ProjectFact{
		ID: "fact-claim-audit-tool", ProjectID: "project-claim-audit-dependency",
		AssetID: "asset-claim-audit", FactType: "general",
		Key: "infra/artifact/inventory", Summary: "工具产出 Inventory",
		Body: "工具执行结果", Evidence: "tool:exec-claim-audit",
		Relation: "tool:exec-claim-audit", Confidence: 90,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建 tool 来源 Fact 失败: %v", err)
	}
	claimed, err = db.ClaimNextProjectHypothesis(ctx, "project-claim-audit-dependency")
	if err != nil || claimed == nil || claimed.Dimension != "等待 Inventory" {
		t.Fatalf("合格 tool 来源 Fact 应允许领取: %+v err=%v", claimed, err)
	}
}

func TestClaimNextProjectHypothesisPreservesRetryReason(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "claim-retry-reason.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-claim-retry", OwnerUserID: "user-1", Name: "恢复重试",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	reason := ProjectHypothesisServiceRestartPrefix + ": 服务重启导致 Worker 中断"
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID:      "project-claim-retry",
		Dimension:      "恢复执行",
		Technique:      "restart",
		Status:         "untested",
		ExecutionState: ProjectExecutionOpen,
		StateReason:    reason,
		Priority:       90,
	}); err != nil {
		t.Fatalf("创建恢复假设失败: %v", err)
	}
	claimed, err := db.ClaimNextProjectHypothesis(ctx, "project-claim-retry")
	if err != nil || claimed == nil {
		t.Fatalf("领取恢复假设失败: %+v err=%v", claimed, err)
	}
	if claimed.StateReason != reason {
		t.Fatalf("领取后丢失重试原因: got=%q want=%q", claimed.StateReason, reason)
	}
	if claimed.Attempts != 1 {
		t.Fatalf("恢复执行次数错误: %d", claimed.Attempts)
	}
}

func TestProjectIntentPauseResumeAndStopStates(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "project-intent-states.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-intent-states", OwnerUserID: "user-1", Name: "States",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	item, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-intent-states",
		Dimension: "文件上传",
		Technique: "upload",
		Status:    "untested",
	})
	if err != nil {
		t.Fatalf("写入 Intent 失败: %v", err)
	}
	claimed, err := db.ClaimNextProjectHypothesis(ctx, "project-intent-states")
	if err != nil || claimed == nil ||
		claimed.ExecutionState != ProjectExecutionRunning {
		t.Fatalf("领取 Intent 状态错误: %+v err=%v", claimed, err)
	}
	if affected, err := db.PauseRunningProjectHypotheses(
		ctx,
		"project-intent-states",
		"pause",
	); err != nil || affected != 1 {
		t.Fatalf("暂停 Intent 失败: affected=%d err=%v", affected, err)
	}
	paused, err := db.GetProjectTestResultByID(ctx, "project-intent-states", item.ID)
	if err != nil || paused.ExecutionState != ProjectExecutionPaused ||
		paused.Status != "paused" || !paused.LastFinishedAt.IsZero() {
		t.Fatalf("暂停状态错误: %+v err=%v", paused, err)
	}
	if affected, err := db.ResumePausedProjectHypotheses(ctx, "project-intent-states"); err != nil || affected != 1 {
		t.Fatalf("恢复 Intent 失败: affected=%d err=%v", affected, err)
	}
	resumed, err := db.GetProjectTestResultByID(ctx, "project-intent-states", item.ID)
	if err != nil || resumed.ExecutionState != ProjectExecutionOpen ||
		resumed.Status != "untested" {
		t.Fatalf("恢复状态错误: %+v err=%v", resumed, err)
	}
	if _, err := db.ClaimNextProjectHypothesis(ctx, "project-intent-states"); err != nil {
		t.Fatalf("重新领取 Intent 失败: %v", err)
	}
	if affected, err := db.StopRunningProjectHypotheses(
		ctx,
		"project-intent-states",
		"stop",
	); err != nil || affected != 1 {
		t.Fatalf("停止 Intent 失败: affected=%d err=%v", affected, err)
	}
	stopped, err := db.GetProjectTestResultByID(ctx, "project-intent-states", item.ID)
	if err != nil || stopped.ExecutionState != ProjectExecutionStopped ||
		stopped.Status != "stopped" || stopped.LastFinishedAt.IsZero() {
		t.Fatalf("停止状态错误: %+v err=%v", stopped, err)
	}
}

func TestResumePausedProjectHypothesesFiltersByReason(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "project-intent-reason.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-intent-reason", OwnerUserID: "user-1", Name: "Reason",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, item := range []ProjectTestResult{
		{
			ProjectID: "project-intent-reason", Dimension: "项目暂停", Technique: "project",
			Status: "paused", StateReason: "[project_pause] 项目已暂停",
		},
		{
			ProjectID: "project-intent-reason", Dimension: "用户暂停", Technique: "manual",
			Status: "paused", StateReason: "用户暂停",
		},
	} {
		if _, err := db.UpsertProjectTestResult(ctx, item); err != nil {
			t.Fatalf("创建暂停假设失败: %v", err)
		}
	}
	affected, err := db.ResumePausedProjectHypotheses(
		ctx,
		"project-intent-reason",
		"[project_pause]",
	)
	if err != nil || affected != 1 {
		t.Fatalf("应只恢复项目暂停假设: affected=%d err=%v", affected, err)
	}
	restored, err := db.ListProjectHypotheses(ctx, "project-intent-reason", "untested", 10)
	if err != nil || len(restored) != 1 || restored[0].Dimension != "项目暂停" {
		t.Fatalf("项目暂停假设未恢复: %+v err=%v", restored, err)
	}
	manual, err := db.ListProjectHypotheses(ctx, "project-intent-reason", "paused", 10)
	if err != nil || len(manual) != 1 || manual[0].Dimension != "用户暂停" {
		t.Fatalf("用户暂停假设不应恢复: %+v err=%v", manual, err)
	}
}

func TestDeleteProjectCleansTestResults(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "test-results-delete.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-delete-tests", OwnerUserID: "user-1", Name: "删除测试",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-delete-tests", AssetID: "asset-1",
		Dimension: "SQL注入", Status: "tested_clean",
		Result: "无差异", Evidence: "响应一致", CreatedAt: now,
	}); err != nil {
		t.Fatalf("创建测试结果失败: %v", err)
	}
	if err := db.DeleteProject(ctx, "project-delete-tests", "user-1"); err != nil {
		t.Fatalf("删除项目失败: %v", err)
	}
	var count int
	if err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM project_test_results WHERE project_id = ?`,
		"project-delete-tests",
	).Scan(&count); err != nil {
		t.Fatalf("查询测试结果失败: %v", err)
	}
	if count != 0 {
		t.Fatalf("删除项目后测试结果未清理: %d", count)
	}
}

func TestVulnerabilityFingerprintStableAcrossTitles(t *testing.T) {
	base := Vulnerability{
		ProjectID:         "project-1",
		AssetID:           "asset-1",
		Target:            "https://EXAMPLE.com/login?id=1&user=admin#fragment",
		VulnerabilityType: "SQL Injection",
	}
	first := VulnerabilityFingerprint(base)
	base.Title = "另一个标题"
	base.Target = "https://example.com/login?user=admin&id=1"
	second := VulnerabilityFingerprint(base)
	if first == "" || first != second {
		t.Fatalf("相同目标和漏洞类型应生成稳定指纹: %s != %s", first, second)
	}
	base.VulnerabilityType = "XSS"
	if VulnerabilityFingerprint(base) == first {
		t.Fatalf("不同漏洞类型不应生成相同指纹")
	}
}

func TestVulnerabilityEvidenceValidation(t *testing.T) {
	item := Vulnerability{
		Target:            "https://a.com/x?id=1",
		Severity:          "high",
		ReproductionSteps: "```http\nGET /x?id=1%20AND%201=1 HTTP/1.1\nHost: a.com\n```\n\n```python\nimport requests\nprint(requests.get('https://a.com/x?id=1', timeout=10).status_code)\n```",
		Evidence:          "脚本返回数据库报错：syntax error near 1=1",
		EvidenceRefs:      []string{"tool:sqlmap-1"},
		VerificationState: "verified",
	}
	if err := ValidateVulnerabilityEvidence(item); err != nil {
		t.Fatalf("完整证据应通过校验: %v", err)
	}
	item.EvidenceRefs = nil
	item.Evidence = ""
	if err := ValidateVulnerabilityEvidence(item); err == nil {
		t.Fatalf("无证据应校验失败")
	}
	item.Evidence = "HTTP 差异"
	item.ReproductionSteps = ""
	if err := ValidateVulnerabilityEvidence(item); err == nil {
		t.Fatalf("高危漏洞缺少 POC 应校验失败")
	}
}

func TestVulnerabilityEvidenceValidationLeavesContentSemanticsToReviewer(t *testing.T) {
	item := Vulnerability{
		Target:            "https://a.com/x?id=1",
		Severity:          "high",
		ReproductionSteps: "```http\nGET /x?id=1 HTTP/1.1\nHost: a.com\n```\n\n```python\nimport requests\nprint(requests.get('https://a.com/x?id=1', timeout=10).status_code)\n```",
		Evidence:          "1) GET https://a.com/x?id=1 -> 200\n2) POST https://a.com/x?id=1 -> 200\nHost: a.com\nCookie: session=test\nUser-Agent: checker",
		VerificationState: "verified",
	}
	if err := ValidateVulnerabilityEvidence(item); err != nil {
		t.Fatalf("证据内容语义应由漏洞审核 Agent 判断，结构校验不应拒绝: %v", err)
	}
}

func TestProjectHypothesesClaimAndResumeAreConversationScoped(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "conversation-scoped-hypotheses.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-scoped-claim", OwnerUserID: "user-1", Name: "会话任务隔离",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, item := range []ProjectTestResult{
		{
			ProjectID: "project-scoped-claim", AssetID: "asset-a",
			Dimension: "会话 A 任务", Technique: "a", Status: "untested",
			Priority: 90, OriginConversationID: "conv-a", CreatedAt: now,
		},
		{
			ProjectID: "project-scoped-claim", AssetID: "asset-b",
			Dimension: "会话 B 任务", Technique: "b", Status: "untested",
			Priority: 80, OriginConversationID: "conv-b", CreatedAt: now,
		},
		{
			ProjectID: "project-scoped-claim", AssetID: "asset-legacy",
			Dimension: "历史遗留任务", Technique: "legacy", Status: "untested",
			Priority: 70, CreatedAt: now,
		},
	} {
		if _, err := db.UpsertProjectTestResult(ctx, item); err != nil {
			t.Fatalf("创建会话任务失败: %v", err)
		}
	}
	first, err := db.ClaimNextProjectHypothesisForConversation(
		ctx,
		"project-scoped-claim",
		"conv-a",
	)
	if err != nil || first == nil || first.OriginConversationID != "conv-a" {
		t.Fatalf("应只领取当前会话任务: item=%+v err=%v", first, err)
	}
	second, err := db.ClaimNextProjectHypothesisForConversation(
		ctx,
		"project-scoped-claim",
		"conv-b",
	)
	if err != nil || second == nil || second.OriginConversationID != "conv-b" {
		t.Fatalf("其他会话应领取自己的任务: item=%+v err=%v", second, err)
	}
	if legacy, err := db.ClaimNextProjectHypothesisForConversation(
		ctx,
		"project-scoped-claim",
		"conv-new",
	); err != nil || legacy != nil {
		t.Fatalf("新会话不应自动领取历史任务: item=%+v err=%v", legacy, err)
	}
	reassigned, err := db.ReassignActiveProjectHypothesesToConversation(
		ctx,
		"project-scoped-claim",
		"conv-new",
		"run-new",
	)
	if err != nil || reassigned != 1 {
		t.Fatalf("显式恢复应接管历史未完成任务: count=%d err=%v", reassigned, err)
	}
	legacy, err := db.ClaimNextProjectHypothesisForConversation(
		ctx,
		"project-scoped-claim",
		"conv-new",
	)
	if err != nil || legacy == nil ||
		legacy.OriginConversationID != "conv-new" ||
		legacy.OriginRunID != "run-new" {
		t.Fatalf("恢复后的历史任务归属错误: item=%+v err=%v", legacy, err)
	}
}

func TestDeletedConversationWorkCanBeReassignedWithoutStealingLiveWork(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "orphan-hypothesis-handoff.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-orphan-handoff", OwnerUserID: "user-1", Name: "会话接管",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateProject(ctx, Project{
		ID: "project-orphan-other", OwnerUserID: "user-2", Name: "其他项目",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建其他项目失败: %v", err)
	}
	if err := db.CreateConversation(ctx, Conversation{
		ID: "conv-orphan-other", OwnerUserID: "user-2", ProjectID: "project-orphan-other",
		Title: "其他会话", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建其他会话失败: %v", err)
	}
	for _, conversationID := range []string{
		"conv-deleted-source",
		"conv-live-source",
		"conv-orphan-target",
	} {
		if err := db.CreateConversation(ctx, Conversation{
			ID: conversationID, OwnerUserID: "user-1", ProjectID: "project-orphan-handoff",
			Title: conversationID, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("创建会话 %s 失败: %v", conversationID, err)
		}
	}
	orphaned, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-orphan-handoff", Dimension: "已删除会话任务", Technique: "orphan",
		Status: "running", ExecutionState: ProjectExecutionRunning,
		OriginConversationID: "conv-deleted-source", CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建孤儿任务失败: %v", err)
	}
	live, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-orphan-handoff", Dimension: "正常会话任务", Technique: "live",
		Status: "running", ExecutionState: ProjectExecutionRunning,
		OriginConversationID: "conv-live-source", CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建正常会话任务失败: %v", err)
	}
	legacyPaused, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-orphan-handoff", Dimension: "人工暂停历史任务", Technique: "legacy-paused",
		Status: "paused", ExecutionState: ProjectExecutionPaused,
		StateReason: "人工暂停", CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建历史暂停任务失败: %v", err)
	}
	if _, err := db.DeleteConversations(ctx, []string{"conv-deleted-source"}, "user-1"); err != nil {
		t.Fatalf("删除来源会话失败: %v", err)
	}
	if _, err := db.ReassignOrphanedProjectHypothesesToConversation(
		ctx,
		"project-orphan-handoff",
		"conv-orphan-other",
		"user-1",
		"run-invalid",
	); err == nil {
		t.Fatal("跨项目和用户的会话不应接管项目任务")
	}
	handoff, err := db.ReassignOrphanedProjectHypothesesToConversation(
		ctx,
		"project-orphan-handoff",
		"conv-orphan-target",
		"user-1",
		"run-orphan-target",
	)
	if err != nil || handoff.Count != 1 ||
		len(handoff.SourceConversationIDs) != 1 ||
		handoff.SourceConversationIDs[0] != "conv-deleted-source" {
		t.Fatalf("孤儿任务接管结果错误: %+v err=%v", handoff, err)
	}
	current, err := db.GetProjectTestResultByID(ctx, "project-orphan-handoff", orphaned.ID)
	if err != nil || current == nil ||
		current.OriginConversationID != "conv-orphan-target" ||
		current.OriginRunID != "run-orphan-target" ||
		current.Status != "untested" ||
		current.ExecutionState != ProjectExecutionOpen {
		t.Fatalf("孤儿任务未恢复并可接管: %+v err=%v", current, err)
	}
	liveCurrent, err := db.GetProjectTestResultByID(ctx, "project-orphan-handoff", live.ID)
	if err != nil || liveCurrent == nil ||
		liveCurrent.OriginConversationID != "conv-live-source" ||
		liveCurrent.Status != "running" {
		t.Fatalf("正常会话任务不应被抢占: %+v err=%v", liveCurrent, err)
	}
	legacyCurrent, err := db.GetProjectTestResultByID(
		ctx,
		"project-orphan-handoff",
		legacyPaused.ID,
	)
	if err != nil || legacyCurrent == nil ||
		legacyCurrent.OriginConversationID != "" ||
		legacyCurrent.Status != "paused" {
		t.Fatalf("空归属历史暂停任务不应被新会话自动恢复: %+v err=%v", legacyCurrent, err)
	}
}

func TestSwitchProjectAssetFocusAndResumePriorityPausedHypothesis(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "switch-asset-focus.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-priority-switch", OwnerUserID: "user-1", Name: "优先切换",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateConversation(ctx, Conversation{
		ID: "conv-priority-switch", OwnerUserID: "user-1", ProjectID: "project-priority-switch",
		Title: "优先切换", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	for _, item := range []Asset{
		{
			ID: "asset-current", ProjectID: "project-priority-switch", OwnerUserID: "user-1",
			Name: "当前资产", Kind: "domain", Value: "current.example.com", Status: "active",
			Source: AssetSourceManual, Criticality: "high", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-target", ProjectID: "project-priority-switch", OwnerUserID: "user-1",
			Name: "目标资产", Kind: "domain", Value: "target.example.com", Status: "active",
			Source: AssetSourceManual, Criticality: "low", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, item); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	if err := db.SyncProjectAssetWork(ctx, "project-priority-switch", "user-1"); err != nil {
		t.Fatalf("同步资产队列失败: %v", err)
	}
	currentWork, err := db.ClaimNextProjectAssetWork(
		ctx,
		"project-priority-switch",
		"user-1",
		"conv-priority-switch",
		"run-priority-switch",
		time.Minute,
	)
	if err != nil || currentWork == nil || currentWork.AssetID != "asset-current" {
		t.Fatalf("领取当前资产失败: work=%+v err=%v", currentWork, err)
	}
	create := func(assetID, dimension, status, execution string) *ProjectTestResult {
		item, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
			ProjectID: "project-priority-switch", AssetID: assetID,
			Dimension: dimension, Technique: "test", Status: status,
			ExecutionState: execution, OriginConversationID: "conv-priority-switch",
			CreatedAt: now, UpdatedAt: now,
		})
		if err != nil {
			t.Fatalf("创建测试意图 %s 失败: %v", dimension, err)
		}
		return item
	}
	targetOpen := create("asset-target", "目标资产待办", "untested", ProjectExecutionOpen)
	currentOpen := create("asset-current", "当前资产待办", "untested", ProjectExecutionOpen)
	currentRunning := create("asset-current", "当前资产运行中", "running", ProjectExecutionRunning)
	currentManualPaused := create("asset-current", "当前资产手工暂停", "paused", ProjectExecutionPaused)
	currentManualPaused.StateReason = "用户手工暂停"
	if _, err := db.UpsertProjectTestResult(ctx, *currentManualPaused); err != nil {
		t.Fatalf("设置手工暂停任务失败: %v", err)
	}
	claimed, paused, err := db.SwitchProjectAssetFocus(
		ctx,
		"project-priority-switch",
		"user-1",
		"conv-priority-switch",
		"run-priority-switch",
		"asset-current",
		"asset-target",
		"用户切换优先资产",
		time.Minute,
	)
	if err != nil || claimed == nil || claimed.AssetID != "asset-target" || paused != 1 {
		t.Fatalf("资产焦点切换失败: claimed=%+v paused=%d err=%v", claimed, paused, err)
	}
	for _, item := range []struct {
		id       string
		expected string
	}{
		{targetOpen.ID, ProjectExecutionOpen},
		{currentOpen.ID, ProjectExecutionOpen},
		{currentRunning.ID, ProjectExecutionPaused},
	} {
		current, err := db.GetProjectTestResultByID(ctx, "project-priority-switch", item.id)
		if err != nil || current == nil || current.ExecutionState != item.expected {
			t.Fatalf("意图状态错误: %+v err=%v", current, err)
		}
	}
	resumed, err := db.ResumePriorityPausedProjectHypothesesForAsset(
		ctx,
		"project-priority-switch",
		"conv-priority-switch",
		"asset-current",
	)
	if err != nil || resumed != 1 {
		t.Fatalf("恢复优先暂停意图失败: resumed=%d err=%v", resumed, err)
	}
	current, err := db.GetProjectTestResultByID(ctx, "project-priority-switch", currentRunning.ID)
	if err != nil || current == nil || current.ExecutionState != ProjectExecutionOpen {
		t.Fatalf("当前资产暂停意图未恢复: %+v err=%v", current, err)
	}
	manual, err := db.GetProjectTestResultByID(
		ctx,
		"project-priority-switch",
		currentManualPaused.ID,
	)
	if err != nil || manual == nil || manual.ExecutionState != ProjectExecutionPaused ||
		manual.StateReason != "用户手工暂停" {
		t.Fatalf("用户手工暂停任务不应被恢复: %+v err=%v", manual, err)
	}
}

func TestBackfillLegacyAuditDependenciesOnlyBlocksSourceAnalysis(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "audit-dag-backfill.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-audit-backfill", OwnerUserID: "user-1", Name: "审计迁移",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, asset := range []Asset{
		{
			ID: "asset-source-backfill", ProjectID: "project-audit-backfill",
			OwnerUserID: "user-1", Name: "源码", Kind: "source",
			Value: "/workspace/source", Status: "active", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-web-backfill", ProjectID: "project-audit-backfill",
			OwnerUserID: "user-1", Name: "Web", Kind: "url",
			Value: "https://example.test", Status: "active", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, asset); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	sourceResult, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-audit-backfill", AssetID: "asset-source-backfill",
		Dimension: "旧源码任务", Technique: "legacy", Status: "untested",
		ExecutionState: ProjectExecutionOpen, CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建旧源码任务失败: %v", err)
	}
	webResult, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-audit-backfill", AssetID: "asset-web-backfill",
		Dimension: "Web 任务", Technique: "http", Status: "untested",
		ExecutionState: ProjectExecutionOpen, CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建 Web 任务失败: %v", err)
	}
	assetlessResult, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-audit-backfill", AssetID: "",
		Dimension: "项目级源码任务", Technique: "source-review", Status: "untested",
		ExecutionState: ProjectExecutionOpen, WorkProfile: "source_audit",
		CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建项目级源码任务失败: %v", err)
	}
	assetlessOther, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-audit-backfill", AssetID: "",
		Dimension: "项目级关联分析", Technique: "correlation", Status: "untested",
		ExecutionState: ProjectExecutionOpen, CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建项目级关联任务失败: %v", err)
	}
	if err := db.CreateProject(ctx, Project{
		ID: "project-audit-backfill-other", OwnerUserID: "user-1", Name: "无关项目",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建无关项目失败: %v", err)
	}
	otherAssetless, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-audit-backfill-other", AssetID: "",
		Dimension: "其他项目任务", Technique: "legacy", Status: "untested",
		ExecutionState: ProjectExecutionOpen, CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建其他项目任务失败: %v", err)
	}
	if _, err := db.backfillLegacyAuditDependencies(ctx); err != nil {
		t.Fatalf("迁移旧审计任务失败: %v", err)
	}
	sourceResult, err = db.GetProjectTestResultByID(ctx, "project-audit-backfill", sourceResult.ID)
	if err != nil || sourceResult.Status != "blocked" ||
		sourceResult.ExecutionState != ProjectExecutionBlocked ||
		sourceResult.AnalysisPhase != "legacy_analysis" ||
		len(sourceResult.Requires) != 1 ||
		sourceResult.Requires[0] != "infra/artifact/inventory" ||
		sourceResult.StateReason != "dependency_wait:infra/artifact/inventory" {
		t.Fatalf("旧源码任务迁移错误: %+v err=%v", sourceResult, err)
	}
	webResult, err = db.GetProjectTestResultByID(ctx, "project-audit-backfill", webResult.ID)
	if err != nil || webResult.Status != "untested" ||
		webResult.ExecutionState != ProjectExecutionOpen ||
		webResult.AnalysisPhase != "" {
		t.Fatalf("Web 任务不应被源码审计迁移影响: %+v err=%v", webResult, err)
	}
	assetlessResult, err = db.GetProjectTestResultByID(
		ctx,
		"project-audit-backfill",
		assetlessResult.ID,
	)
	if err != nil || assetlessResult.Status != "blocked" ||
		assetlessResult.ExecutionState != ProjectExecutionBlocked {
		t.Fatalf("项目级源码任务应进入依赖等待: %+v err=%v", assetlessResult, err)
	}
	assetlessOther, err = db.GetProjectTestResultByID(
		ctx,
		"project-audit-backfill",
		assetlessOther.ID,
	)
	if err != nil || assetlessOther.Status != "untested" ||
		assetlessOther.ExecutionState != ProjectExecutionOpen {
		t.Fatalf("同项目资产为空的非源码任务不应被误伤: %+v err=%v", assetlessOther, err)
	}
	otherAssetless, err = db.GetProjectTestResultByID(
		ctx,
		"project-audit-backfill-other",
		otherAssetless.ID,
	)
	if err != nil || otherAssetless.Status != "untested" ||
		otherAssetless.ExecutionState != ProjectExecutionOpen {
		t.Fatalf("无关项目任务不应被资产为空条件误伤: %+v err=%v", otherAssetless, err)
	}
}

func TestBackfillLegacyAuditDependenciesKeepsTaskWithQualifiedInventory(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "audit-dag-existing-inventory.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-audit-existing-inventory", OwnerUserID: "user-1", Name: "已有 Inventory",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-audit-existing-inventory", ProjectID: "project-audit-existing-inventory",
		OwnerUserID: "user-1", Name: "源码", Kind: "source",
		Value: "/workspace/source", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	for _, node := range []GraphNode{
		{
			ID: "intent-existing-inventory", ProjectID: "project-audit-existing-inventory",
			Kind: "intent", Title: "Inventory", Status: "open",
			AssetID: "asset-audit-existing-inventory", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "intent-legacy-after-inventory", ProjectID: "project-audit-existing-inventory",
			Kind: "intent", Title: "旧任务", Status: "open",
			AssetID: "asset-audit-existing-inventory", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateProjectGraphNode(ctx, node); err != nil {
			t.Fatalf("创建 intent 失败: %v", err)
		}
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-audit-existing-inventory",
		AssetID:   "asset-audit-existing-inventory",
		Dimension: "Inventory", Technique: "inventory",
		IntentID: "intent-existing-inventory", Status: "untested",
		ExecutionState: ProjectExecutionOpen, AnalysisPhase: "inventory",
		Produces: []string{"infra/artifact/inventory"}, CreatedAt: now,
	}); err != nil {
		t.Fatalf("创建 Inventory 假设失败: %v", err)
	}
	legacy, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-audit-existing-inventory",
		AssetID:   "asset-audit-existing-inventory",
		Dimension: "旧审计任务", Technique: "legacy",
		IntentID: "intent-legacy-after-inventory", Status: "untested",
		ExecutionState: ProjectExecutionOpen, CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建旧任务失败: %v", err)
	}
	if _, err := db.UpsertProjectFact(ctx, ProjectFact{
		ID: "fact-existing-inventory", ProjectID: "project-audit-existing-inventory",
		AssetID: "asset-audit-existing-inventory", FactType: "general",
		Key: "infra/artifact/inventory", Summary: "Inventory 已完成",
		Body: "包结构与依赖清单", Evidence: "解包产物",
		Relation: "intent:intent-existing-inventory", Confidence: 90,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("写入 Inventory Fact 失败: %v", err)
	}
	affected, err := db.backfillLegacyAuditDependencies(ctx)
	if err != nil {
		t.Fatalf("执行回填失败: %v", err)
	}
	if affected != 0 {
		t.Fatalf("已有合格 Inventory 时不应阻断任务，affected=%d", affected)
	}
	legacy, err = db.GetProjectTestResultByID(
		ctx,
		"project-audit-existing-inventory",
		legacy.ID,
	)
	if err != nil || legacy.Status != "untested" ||
		legacy.ExecutionState != ProjectExecutionOpen ||
		legacy.AnalysisPhase != "" {
		t.Fatalf("已有 Inventory 的旧任务不应被阻断: %+v err=%v", legacy, err)
	}
	node, err := db.GetProjectGraphNode(ctx, "intent-legacy-after-inventory", "project-audit-existing-inventory")
	if err != nil || node == nil || node.Status != "open" {
		t.Fatalf("已有 Inventory 时 Graph 应保持 open: %+v err=%v", node, err)
	}
}

func TestDeduplicateActiveAuditInventoriesKeepsHighestPriority(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "audit-inventory-dedupe.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-audit-inventory-dedupe", OwnerUserID: "user-1", Name: "Inventory 去重",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if _, err := db.ExecContext(
		ctx,
		`DROP INDEX IF EXISTS idx_project_test_results_audit_inventory_unique`,
	); err != nil {
		t.Fatalf("移除测试唯一索引失败: %v", err)
	}
	var ids []string
	for index, priority := range []int{90, 80} {
		item, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
			ProjectID: "project-audit-inventory-dedupe",
			AssetID:   "asset-audit-inventory-dedupe",
			Dimension: "Inventory " + string(rune('A'+index)), Technique: "inventory-" + string(rune('a'+index)),
			IntentID: "intent-inventory-dedupe-" + string(rune('a'+index)),
			Status:   "untested", ExecutionState: ProjectExecutionOpen,
			AnalysisPhase: "inventory", Produces: []string{"infra/artifact/inventory"},
			Priority: priority, CreatedAt: now.Add(time.Duration(index) * time.Second),
		})
		if err != nil {
			t.Fatalf("创建 Inventory 失败: %v", err)
		}
		ids = append(ids, item.ID)
	}
	affected, err := db.deduplicateActiveAuditInventories(ctx)
	if err != nil || affected != 1 {
		t.Fatalf("Inventory 去重失败: affected=%d err=%v", affected, err)
	}
	kept, err := db.GetProjectTestResultByID(ctx, "project-audit-inventory-dedupe", ids[0])
	if err != nil || kept.Status != "untested" || kept.ExecutionState != ProjectExecutionOpen {
		t.Fatalf("高优先级 Inventory 应保留: %+v err=%v", kept, err)
	}
	blocked, err := db.GetProjectTestResultByID(ctx, "project-audit-inventory-dedupe", ids[1])
	if err != nil || blocked.Status != "blocked" ||
		blocked.ExecutionState != ProjectExecutionBlocked ||
		blocked.StateReason != "duplicate_active_inventory" {
		t.Fatalf("重复 Inventory 应转 blocked: %+v err=%v", blocked, err)
	}
}

func TestReconcileAuditFactProducerDeclarationsUnlocksExistingFact(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "audit-producer-reconcile.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-audit-producer-reconcile", OwnerUserID: "user-1", Name: "生产者声明修复",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	producer, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-audit-producer-reconcile", AssetID: "",
		Dimension: "现有 Inventory", Technique: "inventory",
		IntentID: "intent-audit-producer-reconcile", Status: "tested_clean",
		ExecutionState: ProjectExecutionDone, AnalysisPhase: "inventory",
		Produces: []string{"target/source-routes"}, CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建生产者失败: %v", err)
	}
	fact, err := db.UpsertProjectFact(ctx, ProjectFact{
		ID: "fact-audit-producer-reconcile", ProjectID: "project-audit-producer-reconcile",
		AssetID: "", FactType: "general", Key: "infra/route/inventory",
		Summary: "路由清单", Body: "Controller 路由与鉴权映射",
		Evidence: "javap 与源码映射", Relation: "intent:" + producer.IntentID,
		Confidence: 95, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建 Fact 失败: %v", err)
	}
	dependent, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-audit-producer-reconcile", AssetID: "",
		Dimension: "依赖路由清单", Technique: "auth-audit", Status: "untested",
		ExecutionState: ProjectExecutionOpen,
		Requires:       []string{fact.Key}, CreatedAt: now.Add(time.Second),
	})
	if err != nil {
		t.Fatalf("创建下游任务失败: %v", err)
	}
	if err := db.setAppMetadata(
		ctx,
		"audit_fact_producer_declarations_reconciled_v2",
		"0",
	); err != nil {
		t.Fatalf("重置迁移标记失败: %v", err)
	}
	updated, err := db.ReconcileAuditFactProducerDeclarations(ctx)
	if err != nil || updated != 1 {
		t.Fatalf("生产者声明修复失败: updated=%d err=%v", updated, err)
	}
	producer, err = db.GetProjectTestResultByID(
		ctx,
		"project-audit-producer-reconcile",
		producer.ID,
	)
	produced := false
	if producer != nil {
		for _, key := range producer.Produces {
			if key == fact.Key {
				produced = true
				break
			}
		}
	}
	if err != nil || !produced {
		t.Fatalf("生产者声明未回填: %+v err=%v", producer, err)
	}
	claimed, err := db.ClaimNextProjectHypothesis(ctx, "project-audit-producer-reconcile")
	if err != nil || claimed == nil || claimed.ID != dependent.ID {
		t.Fatalf("修复后下游任务应可领取: %+v err=%v", claimed, err)
	}
}

func TestReleaseProjectHypothesisDependenciesRollsBackWhenGraphIntentMissing(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "audit-release-atomic.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-audit-release", OwnerUserID: "user-1", Name: "依赖解锁",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-audit-release", ProjectID: "project-audit-release",
		OwnerUserID: "user-1", Name: "源码", Kind: "source",
		Value: "/workspace/source", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	item, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-audit-release", AssetID: "asset-audit-release",
		Dimension: "等待依赖", Technique: "mapping", IntentID: "missing-graph-intent",
		Status: "blocked", ExecutionState: ProjectExecutionBlocked,
		StateReason: "dependency_wait:infra/artifact/inventory",
		Requires:    []string{"infra/artifact/inventory"}, CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建依赖任务失败: %v", err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-audit-release", AssetID: "asset-audit-release",
		Dimension: "Inventory", Technique: "inventory", IntentID: "provider-intent",
		Status: "untested", ExecutionState: ProjectExecutionOpen,
		AnalysisPhase: "inventory", Produces: []string{"infra/artifact/inventory"},
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("创建生产任务失败: %v", err)
	}
	if _, err := db.UpsertProjectFact(ctx, ProjectFact{
		ID: "fact-audit-release", ProjectID: "project-audit-release",
		AssetID: "asset-audit-release", FactType: "general",
		Key: "infra/artifact/inventory", Summary: "Inventory",
		Body: "包结构与依赖", Evidence: "解包产物",
		Relation: "intent:provider-intent", Confidence: 90,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建依赖 Fact 失败: %v", err)
	}
	if _, err := db.ReleaseProjectHypothesisDependencies(
		ctx,
		"project-audit-release",
		item.ID,
		item.IntentID,
	); err == nil {
		t.Fatal("Graph intent 缺失时应拒绝解锁")
	}
	current, err := db.GetProjectTestResultByID(ctx, "project-audit-release", item.ID)
	if err != nil || current == nil ||
		current.Status != "blocked" ||
		current.ExecutionState != ProjectExecutionBlocked {
		t.Fatalf("Graph 更新失败应回滚 Hypothesis 状态: %+v err=%v", current, err)
	}
}

func TestReleaseProjectHypothesisDependenciesRechecksFactInTransaction(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "audit-release-stale-fact.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-audit-stale-fact", OwnerUserID: "user-1", Name: "失效依赖",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	item, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-audit-stale-fact", AssetID: "asset-audit-stale-fact",
		Dimension: "等待依赖", Technique: "mapping", IntentID: "intent-audit-stale-fact",
		Status: "blocked", ExecutionState: ProjectExecutionBlocked,
		StateReason: "dependency_wait:infra/artifact/inventory",
		Requires:    []string{"infra/artifact/inventory"}, CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建依赖任务失败: %v", err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-audit-stale-fact", AssetID: "asset-audit-stale-fact",
		Dimension: "Inventory", Technique: "inventory", IntentID: "intent-provider-stale-fact",
		Status: "untested", ExecutionState: ProjectExecutionOpen,
		AnalysisPhase: "inventory", Produces: []string{"infra/artifact/inventory"},
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("创建生产任务失败: %v", err)
	}
	if _, err := db.UpsertProjectFact(ctx, ProjectFact{
		ID: "fact-audit-stale", ProjectID: "project-audit-stale-fact",
		AssetID: "asset-audit-stale-fact", FactType: "general",
		Key: "infra/artifact/inventory", Summary: "Inventory",
		Body: "包结构与依赖", Evidence: "解包产物",
		Relation: "intent:intent-provider-stale-fact", Confidence: 90,
		Tainted: false, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建依赖 Fact 失败: %v", err)
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE project_facts SET tainted = 1 WHERE id = ?`,
		"fact-audit-stale",
	); err != nil {
		t.Fatalf("污染依赖 Fact 失败: %v", err)
	}
	changed, err := db.ReleaseProjectHypothesisDependencies(
		ctx,
		"project-audit-stale-fact",
		item.ID,
		item.IntentID,
	)
	if err != nil || changed {
		t.Fatalf("失效 Fact 不应在事务内解锁任务: changed=%v err=%v", changed, err)
	}
	current, err := db.GetProjectTestResultByID(ctx, "project-audit-stale-fact", item.ID)
	if err != nil || current == nil ||
		current.Status != "blocked" ||
		current.ExecutionState != ProjectExecutionBlocked {
		t.Fatalf("失效 Fact 后任务应保持 blocked: %+v err=%v", current, err)
	}
}
