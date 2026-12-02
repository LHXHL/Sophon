package database

import (
	"context"
	"testing"
	"time"
)

func TestListProjectIntentsPageFiltersAndExpiresDerived(t *testing.T) {
	db := openGraphSyncTestDB(t)
	ctx := context.Background()
	now := time.Now().UTC()
	project := Project{
		ID: "project-intents-page", OwnerUserID: "user-1", Name: "intents",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateProject(ctx, project); err != nil {
		t.Fatal(err)
	}
	for _, node := range []GraphNode{
		{ID: "intent-open", ProjectID: project.ID, Kind: "intent", Title: "验证 SQL 注入", Status: "open", Confidence: 80, CreatedAt: now, UpdatedAt: now},
		{ID: "intent-blocked", ProjectID: project.ID, Kind: "intent", Title: "验证文件上传", Status: "blocked", Confidence: 60, CreatedAt: now, UpdatedAt: now},
		{ID: "intent-old", ProjectID: project.ID, Kind: "intent", Title: "旧派生路径", Status: "open", Source: "blocked-follow-up", CreatedAt: now.Add(-8 * 24 * time.Hour), UpdatedAt: now},
	} {
		if err := db.CreateProjectGraphNode(ctx, node); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID:      project.ID,
		Dimension:      "验证文件上传",
		Technique:      "upload",
		Status:         "blocked",
		StateReason:    "目标返回 403，需要授权会话",
		Result:         "无法继续未授权上传验证",
		Evidence:       "HTTP 403 + 响应正文",
		EvidenceRefs:   []string{"tool:upload-probe"},
		FindingID:      "finding-upload",
		IntentID:       "intent-blocked",
		Attempts:       2,
		LastFinishedAt: now,
		CreatedAt:      now,
	}); err != nil {
		t.Fatal(err)
	}
	items, total, err := db.ListProjectIntentsPage(ctx, ProjectIntentFilter{
		ProjectID: project.ID,
		Status:    "open",
		Query:     "sql",
		Limit:     20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(items) != 1 || items[0].ID != "intent-open" {
		t.Fatalf("意图分页过滤错误: total=%d items=%+v", total, items)
	}
	blockedItems, blockedTotal, err := db.ListProjectIntentsPage(ctx, ProjectIntentFilter{
		ProjectID: project.ID,
		Status:    "blocked",
		Limit:     20,
	})
	if err != nil || blockedTotal != 1 || len(blockedItems) != 1 {
		t.Fatalf("已完成意图查询失败: total=%d items=%+v err=%v", blockedTotal, blockedItems, err)
	}
	blocked := blockedItems[0]
	if blocked.Result != "无法继续未授权上传验证" ||
		blocked.StateReason != "目标返回 403，需要授权会话" ||
		blocked.Evidence != "HTTP 403 + 响应正文" ||
		len(blocked.EvidenceRefs) != 1 ||
		blocked.FindingID != "finding-upload" ||
		blocked.Attempts != 2 ||
		!blocked.LastFinishedAt.Equal(now.Truncate(time.Second)) {
		t.Fatalf("意图完成结论未正确返回: %+v", blocked)
	}
	expired, err := db.expireDerivedProjectIntents(ctx, project.ID, now)
	if err != nil || expired != 1 {
		t.Fatalf("派生意图应过期: expired=%d err=%v", expired, err)
	}
	old, err := db.GetProjectGraphNode(ctx, "intent-old", project.ID)
	if err != nil || old.Status != "stopped" {
		t.Fatalf("旧派生意图状态错误: %+v err=%v", old, err)
	}
}

func TestReconcileProjectIntentStatusFromTests(t *testing.T) {
	db := openGraphSyncTestDB(t)
	ctx := context.Background()
	now := time.Now().UTC()
	project := Project{
		ID: "project-intent-reconcile", OwnerUserID: "user-1", Name: "reconcile",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateProject(ctx, project); err != nil {
		t.Fatal(err)
	}
	for _, node := range []GraphNode{
		{ID: "intent-done-reconcile", ProjectID: project.ID, Kind: "intent", Title: "已完成", Status: "open", CreatedAt: now, UpdatedAt: now},
		{ID: "intent-mixed-reconcile", ProjectID: project.ID, Kind: "intent", Title: "混合", Status: "done", CreatedAt: now, UpdatedAt: now},
		{ID: "intent-blocked-reconcile", ProjectID: project.ID, Kind: "intent", Title: "完成但有阻断", Status: "done", CreatedAt: now, UpdatedAt: now},
		{ID: "intent-exhausted-reconcile", ProjectID: project.ID, Kind: "intent", Title: "完成但有耗尽", Status: "done", CreatedAt: now, UpdatedAt: now},
		{ID: "intent-stopped-reconcile", ProjectID: project.ID, Kind: "intent", Title: "用户停止", Status: "stopped", CreatedAt: now, UpdatedAt: now},
	} {
		if err := db.CreateProjectGraphNode(ctx, node); err != nil {
			t.Fatal(err)
		}
	}
	for _, item := range []ProjectTestResult{
		{ProjectID: project.ID, Dimension: "完成测试", Technique: "http", Status: "confirmed", ExecutionState: ProjectExecutionDone, OutcomeState: ProjectOutcomeConfirmed, IntentID: "intent-done-reconcile", CreatedAt: now, UpdatedAt: now},
		{ProjectID: project.ID, Dimension: "混合测试-完成", Technique: "http", Status: "tested_clean", ExecutionState: ProjectExecutionDone, OutcomeState: ProjectOutcomeClean, IntentID: "intent-mixed-reconcile", CreatedAt: now, UpdatedAt: now},
		{ProjectID: project.ID, Dimension: "混合测试-待办", Technique: "http", Status: "untested", ExecutionState: ProjectExecutionOpen, OutcomeState: ProjectOutcomeUnknown, IntentID: "intent-mixed-reconcile", CreatedAt: now, UpdatedAt: now},
		{ProjectID: project.ID, Dimension: "完成但有阻断-完成", Technique: "http", Status: "tested_clean", ExecutionState: ProjectExecutionDone, OutcomeState: ProjectOutcomeClean, IntentID: "intent-blocked-reconcile", CreatedAt: now, UpdatedAt: now},
		{ProjectID: project.ID, Dimension: "完成但有阻断-阻塞", Technique: "http", Status: "blocked", ExecutionState: ProjectExecutionBlocked, OutcomeState: ProjectOutcomeUnknown, IntentID: "intent-blocked-reconcile", CreatedAt: now, UpdatedAt: now},
		{ProjectID: project.ID, Dimension: "完成但有耗尽-完成", Technique: "http", Status: "tested_clean", ExecutionState: ProjectExecutionDone, OutcomeState: ProjectOutcomeClean, IntentID: "intent-exhausted-reconcile", CreatedAt: now, UpdatedAt: now},
		{ProjectID: project.ID, Dimension: "完成但有耗尽-耗尽", Technique: "http", Status: "exhausted", ExecutionState: ProjectExecutionExhausted, OutcomeState: ProjectOutcomeUnknown, IntentID: "intent-exhausted-reconcile", CreatedAt: now, UpdatedAt: now},
		{ProjectID: project.ID, Dimension: "停止测试", Technique: "http", Status: "confirmed", ExecutionState: ProjectExecutionDone, OutcomeState: ProjectOutcomeConfirmed, IntentID: "intent-stopped-reconcile", CreatedAt: now, UpdatedAt: now},
	} {
		if _, err := db.UpsertProjectTestResult(ctx, item); err != nil {
			t.Fatal(err)
		}
	}
	changed, err := db.ReconcileProjectIntentStatuses(ctx, project.ID)
	if err != nil || changed != 4 {
		t.Fatalf("意图一致性修复失败: changed=%d err=%v", changed, err)
	}
	for intentID, want := range map[string]string{
		"intent-done-reconcile":      "done",
		"intent-mixed-reconcile":     "open",
		"intent-blocked-reconcile":   "blocked",
		"intent-exhausted-reconcile": "exhausted",
		"intent-stopped-reconcile":   "stopped",
	} {
		node, err := db.GetProjectGraphNode(ctx, intentID, project.ID)
		if err != nil || node == nil || node.Status != want {
			t.Fatalf("意图 %s 状态错误: %+v err=%v", intentID, node, err)
		}
	}
}
