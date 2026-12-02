package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
)

func TestAssetFocusBudgetBlocksByElapsedTime(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-focus-time", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "时间预算资产", Kind: "url", Value: "https://budget-time.example.com",
		Status: "active", Source: database.AssetSourceManual, Criticality: "high",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	if _, err := service.db.ClaimNextProjectAssetWork(
		ctx, "project-tools", "user-1", "conv-tools", "run-budget-time", time.Minute,
	); err != nil {
		t.Fatalf("领取资产失败: %v", err)
	}
	if _, err := service.db.ExecContext(
		ctx,
		`UPDATE project_asset_work SET focus_started_at = ?
		 WHERE project_id = ? AND asset_id = ?`,
		now.Add(-assetFocusBudget-time.Minute).Unix(),
		"project-tools",
		"asset-focus-time",
	); err != nil {
		t.Fatalf("设置焦点时间失败: %v", err)
	}
	slots, limitMessage, err := service.activeGraphNodeCapacity(
		ctx, "project-tools", "intent", "asset-focus-time",
	)
	if err != nil {
		t.Fatalf("检查预算失败: %v", err)
	}
	if slots != 0 || !strings.Contains(limitMessage, "时间预算") {
		t.Fatalf("时间预算耗尽后应拒绝新增意图: slots=%d message=%s", slots, limitMessage)
	}
}

func TestAssetFocusBudgetBlocksAtThirtyHypotheses(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-focus-count", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "假设预算资产", Kind: "url", Value: "https://budget-count.example.com",
		Status: "active", Source: database.AssetSourceManual, Criticality: "high",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	if _, err := service.db.ClaimNextProjectAssetWork(
		ctx, "project-tools", "user-1", "conv-tools", "run-budget-count", time.Minute,
	); err != nil {
		t.Fatalf("领取资产失败: %v", err)
	}
	for index := 0; index < maxAssetHypothesesPerFocus; index++ {
		if _, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
			ProjectID: "project-tools",
			AssetID:   "asset-focus-count",
			Dimension: fmt.Sprintf("预算假设 %02d", index),
			Technique: "http",
			Status:    "untested",
			CreatedAt: now.Add(time.Duration(index) * time.Second),
			UpdatedAt: now.Add(time.Duration(index) * time.Second),
		}); err != nil {
			t.Fatalf("创建预算假设失败: %v", err)
		}
	}
	slots, limitMessage, err := service.activeGraphNodeCapacity(
		ctx, "project-tools", "intent", "asset-focus-count",
	)
	if err != nil {
		t.Fatalf("检查预算失败: %v", err)
	}
	if slots != 0 || !strings.Contains(limitMessage, "假设预算") {
		t.Fatalf("假设预算耗尽后应拒绝新增意图: slots=%d message=%s", slots, limitMessage)
	}
}

func TestSourceAuditHasNoTotalTimeOrHypothesisBudget(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-source-unbounded", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "源码预算资产", Kind: "source", Value: "/workspace/source",
		Status: "active", Source: database.AssetSourceManual, Criticality: "high",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建源码资产失败: %v", err)
	}
	if _, err := service.db.ClaimNextProjectAssetWork(
		ctx, "project-tools", "user-1", "conv-tools", "run-source-unbounded", time.Minute,
	); err != nil {
		t.Fatalf("领取源码资产失败: %v", err)
	}
	if _, err := service.db.ExecContext(
		ctx,
		`UPDATE project_asset_work SET focus_started_at = ?
		 WHERE project_id = ? AND asset_id = ?`,
		now.Add(-24*time.Hour).Unix(),
		"project-tools",
		"asset-source-unbounded",
	); err != nil {
		t.Fatalf("设置源码焦点时间失败: %v", err)
	}
	for index := 0; index < maxAssetHypothesesPerFocus+5; index++ {
		if _, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
			ProjectID: "project-tools",
			AssetID:   "asset-source-unbounded",
			Dimension: fmt.Sprintf("源码审计假设 %02d", index),
			Technique: "dataflow",
			Status:    "untested",
			CreatedAt: now.Add(time.Duration(index) * time.Second),
			UpdatedAt: now.Add(time.Duration(index) * time.Second),
		}); err != nil {
			t.Fatalf("创建源码假设失败: %v", err)
		}
	}
	exhausted, reason, err := service.assetFocusBudgetStatus(
		ctx,
		"project-tools",
		"asset-source-unbounded",
	)
	if err != nil {
		t.Fatalf("检查源码预算失败: %v", err)
	}
	if exhausted {
		t.Fatalf("源码审计不应受总时间或总假设限制: %s", reason)
	}
}

func TestExplorationChainPersistsExplicitRelations(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID:          "asset-chain",
		ProjectID:   "project-tools",
		OwnerUserID: "user-1",
		Name:        "链路测试资产",
		Kind:        "url",
		Value:       "https://chain.example.com",
		Status:      "active",
		Criticality: "medium",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	goal, err := service.db.UpsertProjectGraphNode(ctx, database.GraphNode{
		ID:         "goal-chain",
		ProjectID:  "project-tools",
		Kind:       "goal",
		Title:      "验证链路目标",
		Status:     "open",
		Confidence: 90,
		CreatedAt:  now,
		UpdatedAt:  now,
	})
	if err != nil {
		t.Fatalf("创建目标失败: %v", err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_record_fact", map[string]interface{}{
		"asset_id": "asset-chain",
		"key":      "endpoint",
		"summary":  "发现可测试接口",
	}); err != nil {
		t.Fatalf("记录来源事实失败: %v", err)
	}
	facts, err := service.db.ListProjectFacts(ctx, "project-tools")
	if err != nil || len(facts) != 1 {
		t.Fatalf("读取来源事实失败: %+v, err=%v", facts, err)
	}
	sourceFactID := facts[0].ID

	if _, err := invokeProjectTool(t, service, ctx, "project_add_intent", map[string]interface{}{
		"asset_id":         "asset-chain",
		"title":            "验证 SQL 注入",
		"goal_id":          goal.ID,
		"source_fact_id":   sourceFactID,
		"success_criteria": "获得可复现的注入证据",
	}); err != nil {
		t.Fatalf("写入意图失败: %v", err)
	}
	nodes, err := service.db.ListProjectGraphNodes(ctx, "project-tools")
	if err != nil {
		t.Fatalf("读取攻击路径失败: %v", err)
	}
	intentID := ""
	sourceFactNodeID := ""
	for _, node := range nodes {
		if node.Kind == "intent" && node.Title == "验证 SQL 注入" {
			intentID = node.ID
		}
		if node.Kind == "fact" && node.SourceRefID == sourceFactID {
			sourceFactNodeID = node.ID
		}
	}
	if intentID == "" {
		t.Fatalf("未找到意图节点: %+v", nodes)
	}
	if sourceFactNodeID == "" {
		t.Fatalf("未找到来源事实节点: %+v", nodes)
	}

	if _, err := invokeProjectTool(t, service, ctx, "project_record_fact", map[string]interface{}{
		"asset_id":  "asset-chain",
		"intent_id": intentID,
		"key":       "chain/sql-result",
		"summary":   "SQL 注入验证成功",
	}); err != nil {
		t.Fatalf("记录结果事实失败: %v", err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_sync_graph", map[string]interface{}{}); err != nil {
		t.Fatalf("同步攻击路径失败: %v", err)
	}
	nodes, err = service.db.ListProjectGraphNodes(ctx, "project-tools")
	if err != nil {
		t.Fatalf("重新读取攻击路径失败: %v", err)
	}
	factNodeID := ""
	for _, node := range nodes {
		if node.Kind == "fact" && node.Title == "chain/sql-result" {
			factNodeID = node.ID
			break
		}
	}
	if factNodeID == "" {
		t.Fatalf("未找到结果事实节点: %+v", nodes)
	}

	edges, err := service.db.ListProjectGraphEdges(ctx, "project-tools")
	if err != nil {
		t.Fatalf("读取攻击路径连线失败: %v", err)
	}
	for _, want := range []database.GraphEdge{
		{SrcID: goal.ID, DstID: intentID, Rel: "spawns"},
		{SrcID: sourceFactNodeID, DstID: intentID, Rel: "derived_from"},
		{SrcID: intentID, DstID: factNodeID, Rel: "yields"},
	} {
		if !hasGraphEdge(edges, want) {
			t.Fatalf("缺少显式链路 %s --%s--> %s: %+v", want.SrcID, want.Rel, want.DstID, edges)
		}
		if !hasGraphNode(nodes, want.SrcID) || !hasGraphNode(nodes, want.DstID) {
			t.Fatalf("链路存在悬空节点 %s --%s--> %s: %+v", want.SrcID, want.Rel, want.DstID, edges)
		}
	}
}

func TestBlockedIntentSpawnsAlternative(t *testing.T) {
	enableAutomaticBlockedAlternativesForTest(t)
	service, ctx := openProjectToolService(t, true)
	if _, err := invokeProjectTool(t, service, ctx, "project_add_intent", map[string]interface{}{
		"title": "验证受保护接口",
	}); err != nil {
		t.Fatalf("写入意图失败: %v", err)
	}
	nodes, err := service.db.ListProjectGraphNodes(ctx, "project-tools")
	if err != nil {
		t.Fatalf("读取攻击路径失败: %v", err)
	}
	intentID := ""
	for _, node := range nodes {
		if node.Kind == "intent" {
			intentID = node.ID
			break
		}
	}
	if intentID == "" {
		t.Fatalf("未找到意图节点: %+v", nodes)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_update_intent", map[string]interface{}{
		"intent_id": intentID,
		"status":    "blocked",
		"detail":    "WAF 持续拦截",
	}); err != nil {
		t.Fatalf("更新 blocked 意图失败: %v", err)
	}
	intent, err := service.db.GetProjectGraphNode(ctx, intentID, "project-tools")
	if err != nil || intent.Status != "blocked" {
		t.Fatalf("blocked 意图状态异常: %+v, err=%v", intent, err)
	}
	nodes, err = service.db.ListProjectGraphNodes(ctx, "project-tools")
	if err != nil {
		t.Fatalf("重新读取攻击路径失败: %v", err)
	}
	alternativeID := ""
	for _, node := range nodes {
		if node.Kind == "intent" && node.Source == "blocked-follow-up" {
			alternativeID = node.ID
			break
		}
	}
	if alternativeID == "" {
		t.Fatalf("blocked 意图未派生替代路径: %+v", nodes)
	}
	edges, err := service.db.ListProjectGraphEdgesFromNode(ctx, "project-tools", intentID)
	if err != nil {
		t.Fatalf("读取派生边失败: %v", err)
	}
	if !hasGraphEdge(edges, database.GraphEdge{
		SrcID: intentID,
		DstID: alternativeID,
		Rel:   "derived_from",
	}) {
		t.Fatalf("缺少 blocked->alternative 派生边: %+v", edges)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_update_intent", map[string]interface{}{
		"intent_id": intentID,
		"status":    "blocked",
	}); err != nil {
		t.Fatalf("重复更新 blocked 意图失败: %v", err)
	}
	nodes, err = service.db.ListProjectGraphNodes(ctx, "project-tools")
	if err != nil {
		t.Fatalf("重复更新后读取攻击路径失败: %v", err)
	}
	alternatives := 0
	for _, node := range nodes {
		if node.Kind == "intent" && node.Source == "blocked-follow-up" {
			alternatives++
		}
	}
	if alternatives != 1 {
		t.Fatalf("blocked 替代派生应保持幂等，实际 %d", alternatives)
	}
}

func TestRecoverBlockedIntentAlternatives(t *testing.T) {
	enableAutomaticBlockedAlternativesForTest(t)
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateProjectGraphNode(ctx, database.GraphNode{
		ID:         "blocked-recovery",
		ProjectID:  "project-tools",
		Kind:       "intent",
		Title:      "历史 blocked 意图",
		Status:     "blocked",
		Confidence: 70,
		CreatedAt:  now,
		UpdatedAt:  now,
	}); err != nil {
		t.Fatalf("创建历史 blocked 意图失败: %v", err)
	}
	created, err := service.RecoverBlockedIntentAlternatives(ctx)
	if err != nil {
		t.Fatalf("恢复 blocked 意图失败: %v", err)
	}
	if created != 1 {
		t.Fatalf("历史 blocked 意图应派生 1 条替代路径，实际 %d", created)
	}
	nodes, err := service.db.ListProjectGraphNodes(ctx, "project-tools")
	if err != nil {
		t.Fatalf("读取攻击路径失败: %v", err)
	}
	found := false
	for _, node := range nodes {
		if node.Source == "blocked-follow-up" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("启动恢复未创建替代意图: %+v", nodes)
	}
}

func TestIntentSourceRejectsCrossAssetFact(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	for _, asset := range []database.Asset{
		{
			ID: "asset-source-a", ProjectID: "project-tools", OwnerUserID: "user-1",
			Name: "来源 A", Kind: "url", Value: "https://a.example.com",
			Status: "active", Criticality: "medium", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-source-b", ProjectID: "project-tools", OwnerUserID: "user-1",
			Name: "来源 B", Kind: "url", Value: "https://b.example.com",
			Status: "active", Criticality: "medium", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := service.db.CreateAsset(ctx, asset); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	fact, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: "fact-cross-asset", ProjectID: "project-tools", AssetID: "asset-source-b",
		FactType: "general", Key: "target/cross", Value: "B 资产事实", Summary: "B 资产事实",
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建事实失败: %v", err)
	}
	_, err = invokeProjectTool(t, service, ctx, "project_add_intent", map[string]interface{}{
		"title": "跨资产意图", "asset_id": "asset-source-a", "source_fact_id": fact.ID,
	})
	if err == nil || !strings.Contains(err.Error(), "不属于同一资产") {
		t.Fatalf("跨资产来源事实应被拒绝: %v", err)
	}
}

func TestIntentSourceRejectsArchivedFact(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	fact, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: "fact-archived", ProjectID: "project-tools", FactType: "general",
		Key: "target/archived", Value: "已归档", Summary: "已归档",
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建事实失败: %v", err)
	}
	if _, err := service.db.ExecContext(
		ctx,
		`UPDATE project_facts SET valid_to = ?, superseded_by = ? WHERE id = ?`,
		now.Unix(),
		"newer-fact",
		fact.ID,
	); err != nil {
		t.Fatalf("归档事实失败: %v", err)
	}
	_, err = invokeProjectTool(t, service, ctx, "project_add_intent", map[string]interface{}{
		"title": "归档事实意图", "source_fact_id": fact.ID,
	})
	if err == nil || !strings.Contains(err.Error(), "已失效") {
		t.Fatalf("归档事实不应作为活跃来源: %v", err)
	}
}

func TestBlockedIntentWithTerminalChildStillSpawnsAlternative(t *testing.T) {
	enableAutomaticBlockedAlternativesForTest(t)
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	blocked := database.GraphNode{
		ID: "blocked-parent", ProjectID: "project-tools", Kind: "intent",
		Title: "阻塞父意图", Status: "blocked", CreatedAt: now, UpdatedAt: now,
	}
	doneChild := database.GraphNode{
		ID: "done-child", ProjectID: "project-tools", Kind: "intent",
		Title: "已结束子意图", Status: "done", CreatedAt: now, UpdatedAt: now,
	}
	if _, err := service.db.UpsertProjectGraphNode(ctx, blocked); err != nil {
		t.Fatalf("创建阻塞意图失败: %v", err)
	}
	if _, err := service.db.UpsertProjectGraphNode(ctx, doneChild); err != nil {
		t.Fatalf("创建子意图失败: %v", err)
	}
	if err := service.db.CreateProjectGraphEdge(ctx, database.GraphEdge{
		ID: "blocked-to-done", ProjectID: "project-tools",
		SrcID: blocked.ID, DstID: doneChild.ID, Rel: "derived_from", CreatedAt: now,
	}); err != nil {
		t.Fatalf("创建派生边失败: %v", err)
	}
	created, err := service.spawnBlockedIntentAlternatives(ctx, "project-tools", &blocked)
	if err != nil {
		t.Fatalf("派生替代路径失败: %v", err)
	}
	if created != 1 {
		t.Fatalf("终态子节点不能算有效替代，应新建 1 条，实际 %d", created)
	}
}

func TestBlockedIntentMarksCapacityBlockedWhenQuotaFull(t *testing.T) {
	enableAutomaticBlockedAlternativesForTest(t)
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-capacity-blocked", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "容量测试", Kind: "url", Value: "https://capacity.example.com",
		Status: "active", Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	for index := 0; index < maxActiveIntentsPerAsset; index++ {
		if _, err := service.db.UpsertProjectGraphNode(ctx, database.GraphNode{
			ID:        fmt.Sprintf("open-capacity-%02d", index),
			ProjectID: "project-tools",
			Kind:      "intent",
			Title:     fmt.Sprintf("占用额度 %02d", index),
			Status:    "open",
			AssetID:   "asset-capacity-blocked",
			CreatedAt: now,
			UpdatedAt: now,
		}); err != nil {
			t.Fatalf("创建活跃意图失败: %v", err)
		}
	}
	blocked := database.GraphNode{
		ID: "blocked-capacity", ProjectID: "project-tools", Kind: "intent",
		Title: "容量阻塞意图", Status: "blocked", AssetID: "asset-capacity-blocked",
		CreatedAt: now, UpdatedAt: now,
	}
	if _, err := service.db.UpsertProjectGraphNode(ctx, blocked); err != nil {
		t.Fatalf("创建阻塞意图失败: %v", err)
	}
	if _, err := service.spawnBlockedIntentAlternatives(ctx, "project-tools", &blocked); err != nil {
		t.Fatalf("容量满时派生不应报错: %v", err)
	}
	stored, err := service.db.GetProjectGraphNode(ctx, blocked.ID, "project-tools")
	if err != nil {
		t.Fatalf("读取阻塞意图失败: %v", err)
	}
	if stored.Status != "capacity_blocked" {
		t.Fatalf("容量满时应标记 capacity_blocked: %+v", stored)
	}
}

func enableAutomaticBlockedAlternativesForTest(t *testing.T) {
	t.Helper()
	previous := automaticBlockedAlternativesEnabled
	automaticBlockedAlternativesEnabled = true
	t.Cleanup(func() {
		automaticBlockedAlternativesEnabled = previous
	})
}

func hasGraphEdge(edges []database.GraphEdge, want database.GraphEdge) bool {
	for _, edge := range edges {
		if edge.SrcID == want.SrcID && edge.DstID == want.DstID && edge.Rel == want.Rel {
			return true
		}
	}
	return false
}

func hasGraphNode(nodes []database.GraphNode, id string) bool {
	for _, node := range nodes {
		if node.ID == id {
			return true
		}
	}
	return false
}
