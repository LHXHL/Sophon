package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
)

func TestProjectHypothesisPlannerWorkerFlow(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-hypothesis", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "假设目标", Kind: "url", Value: "https://hypothesis.example/item?id=1",
		Status: "active", Criticality: "high", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	out, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[
			{"asset_id":"asset-hypothesis","dimension":"SQL注入","technique":"time-based","rationale":"参数疑似拼接 SQL","expected_evidence":"稳定延时差异","priority":90},
			{"asset_id":"asset-hypothesis","dimension":"权限上下文","technique":"auth-context","rationale":"接口可能缺少鉴权","expected_evidence":"匿名访问敏感数据","priority":80}
		]`,
	})
	if err != nil || !strings.Contains(out, "写入 2 个") {
		t.Fatalf("规划假设失败: %q err=%v", out, err)
	}
	items, err := service.db.ListProjectHypotheses(ctx, "project-tools", "untested", 10)
	if err != nil || len(items) != 2 || items[0].Priority != 90 {
		t.Fatalf("假设队列错误: %+v err=%v", items, err)
	}
	for _, item := range items {
		if item.IntentID == "" {
			t.Fatalf("Hypothesis 未关联 Graph Intent: %+v", item)
		}
		if item.OriginConversationID != "conv-tools" {
			t.Fatalf("Hypothesis 未记录来源会话: %+v", item)
		}
		node, err := service.db.GetProjectGraphNode(ctx, item.IntentID, "project-tools")
		if err != nil || node == nil || node.Kind != "intent" {
			t.Fatalf("Graph Intent 不存在: intent=%s node=%+v err=%v", item.IntentID, node, err)
		}
	}
	started, err := invokeProjectTool(t, service, ctx, "project_start_hypothesis", map[string]interface{}{
		"hypothesis_id": items[0].ID,
	})
	if err != nil || !strings.Contains(started, "attempts=1") {
		t.Fatalf("领取假设失败: %q err=%v", started, err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_complete_hypothesis", map[string]interface{}{
		"hypothesis_id": items[0].ID,
		"status":        "tested_clean",
		"result":        "多次延时测试稳定一致",
		"evidence":      "time-based 对照响应无差异",
		"confidence":    90,
	}); err != nil {
		t.Fatalf("完成假设失败: %v", err)
	}
	coverage, err := service.db.ProjectCoverage(ctx, "project-tools", "user-1")
	if err != nil || coverage.TestsTotal != 2 || coverage.TestsCovered != 1 {
		t.Fatalf("假设完成后的覆盖率错误: %+v err=%v", coverage, err)
	}
	intentNode, err := service.db.GetProjectGraphNode(ctx, items[0].IntentID, "project-tools")
	if err != nil || intentNode == nil || intentNode.Status != "done" {
		t.Fatalf("完成 Hypothesis 后 Graph Intent 应同步 done: %+v err=%v", intentNode, err)
	}
}

func TestPlanHypothesesReturnsPerInputBatchResults(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-batch-result", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "batch", Kind: "url", Value: "https://batch.example/",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	out, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[
			{"asset_id":"asset-batch-result","dimension":"重复方向","technique":"one","rationale":"first","expected_evidence":"e1","priority":80},
			{"asset_id":"asset-batch-result","dimension":"重复方向","technique":"two","rationale":"second","expected_evidence":"e2","priority":70}
		]`,
	})
	if err != nil {
		t.Fatal(err)
	}
	var result hypothesisBatchResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("批量结果不是 JSON: %q err=%v", out, err)
	}
	if len(result.Results) != 2 ||
		result.Results[0].Status != "committed" ||
		result.Results[0].HypothesisID == "" ||
		result.Results[1].Status != "not_attempted" ||
		result.Results[1].Reason == "" {
		t.Fatalf("逐项批量结果错误: %+v", result)
	}
	if result.Committed != 1 || result.NotAttempted != 1 || result.Uncertain != 0 {
		t.Fatalf("批量计数错误: %+v", result)
	}
}

func TestAuditHypothesisDAGStartsWithInventoryAndUnlocksByFacts(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-audit-dag", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "源码", Kind: "source", Value: "/workspace/source",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建源码资产失败: %v", err)
	}
	if err := service.db.CreateProjectGraphNode(ctx, database.GraphNode{
		ID: "intent-route-producer", ProjectID: "project-tools", Kind: "intent",
		Title: "路由映射", Status: "open", AssetID: "asset-audit-producer",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建映射 intent 失败: %v", err)
	}
	out, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[
			{"asset_id":"asset-audit-dag","dimension":"源码包结构与依赖信息收集","technique":"inventory","analysis_phase":"inventory","produces":["infra/artifact/inventory"],"rationale":"先建立程序模型","expected_evidence":"依赖和配置清单","priority":95},
			{"asset_id":"asset-audit-dag","dimension":"Controller 路由与鉴权映射","technique":"mapping","analysis_phase":"mapping","requires":["infra/artifact/inventory"],"produces":["business/route/inventory"],"rationale":"基于信息收集规划","expected_evidence":"路由和鉴权规则","priority":90},
			{"asset_id":"asset-audit-dag","dimension":"SQL Sink 审计","technique":"sink","analysis_phase":"analysis","requires":["business/route/inventory"],"rationale":"基于入口和 Sink 审计","expected_evidence":"Source 到 Sink 路径","priority":85}
		]`,
	})
	if err != nil || !strings.Contains(out, "写入 1 个") {
		t.Fatalf("首批审计只能写入 Inventory: %q err=%v", out, err)
	}
	inventory, err := service.db.GetProjectTestResult(
		ctx,
		"project-tools",
		"asset-audit-dag",
		"源码包结构与依赖信息收集",
		"inventory",
	)
	if err != nil || inventory == nil ||
		inventory.AnalysisPhase != "inventory" ||
		inventory.ExecutionState != database.ProjectExecutionOpen ||
		inventory.ExecutionScope != database.ProjectExecutionScopeArtifact ||
		inventory.ScopeKey != "asset:asset-audit-dag" {
		t.Fatalf("Inventory 假设错误: %+v err=%v", inventory, err)
	}
	inventoryIntent, err := service.db.GetProjectGraphNode(ctx, inventory.IntentID, "project-tools")
	if err != nil || inventoryIntent == nil || inventoryIntent.Status != "open" {
		t.Fatalf("Inventory intent 状态应为 open: %+v err=%v", inventoryIntent, err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_record_fact", map[string]interface{}{
		"asset_id":  "asset-audit-dag",
		"intent_id": inventory.IntentID,
		"key":       auditFactArtifactInventory,
		"summary":   "已生成源码包结构",
		"body":      "依赖和配置清单已落库",
	}); err == nil || !strings.Contains(err.Error(), "必须提供 evidence") {
		t.Fatalf("审计依赖 Fact 缺少证据时应拒绝: %v", err)
	}
	if _, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: "fact-similar-inventory", ProjectID: "project-tools", AssetID: "asset-audit-dag",
		FactType: "general", Key: "infra/artifact/old-inventory",
		Value: "已解包", Summary: "已生成源码包结构", Body: "旧包结构清单",
		Evidence: "旧解包结果", Confidence: 90, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建相似 Fact 失败: %v", err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_record_fact", map[string]interface{}{
		"asset_id":   "asset-audit-dag",
		"intent_id":  inventory.IntentID,
		"key":        auditFactArtifactInventory,
		"summary":    "已生成源码包结构",
		"body":       "依赖和配置清单已落库",
		"evidence":   "解包结果与依赖清单",
		"confidence": 90,
	}); err != nil {
		t.Fatalf("写入 Inventory Fact 失败: %v", err)
	}
	exactInventoryFact, err := service.db.GetProjectFactByKey(
		ctx,
		"project-tools",
		"asset-audit-dag",
		auditFactArtifactInventory,
	)
	if err != nil || exactInventoryFact == nil {
		t.Fatalf("审计依赖 Fact 必须保留精确 key: %+v err=%v", exactInventoryFact, err)
	}
	out, err = invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[
			{"asset_id":"asset-audit-dag","dimension":"Controller 映射第二轮","technique":"mapping2","analysis_phase":"mapping","requires":["infra/artifact/inventory"],"produces":["business/route/inventory"],"rationale":"已具备包结构","expected_evidence":"路由清单","priority":90},
			{"asset_id":"asset-audit-dag","dimension":"SQL Sink 第二轮","technique":"sink2","analysis_phase":"analysis","requires":["business/route/inventory"],"rationale":"等待路由清单","expected_evidence":"注入路径","priority":85}
		]`,
	})
	if err != nil || !strings.Contains(out, "写入 2 个") {
		t.Fatalf("第二轮审计假设写入失败: %q err=%v", out, err)
	}
	sink, err := service.db.GetProjectTestResult(
		ctx,
		"project-tools",
		"asset-audit-dag",
		"SQL Sink 第二轮",
		"sink2",
	)
	if err != nil || sink == nil ||
		sink.Status != "blocked" ||
		sink.ExecutionState != database.ProjectExecutionBlocked {
		t.Fatalf("缺少依赖的 Sink 假设应 blocked: %+v err=%v", sink, err)
	}
	mapping, err := service.db.GetProjectTestResult(
		ctx,
		"project-tools",
		"asset-audit-dag",
		"Controller 映射第二轮",
		"mapping2",
	)
	if err != nil || mapping == nil {
		t.Fatalf("读取映射假设失败: %+v err=%v", mapping, err)
	}
	factOut, err := invokeProjectTool(t, service, ctx, "project_record_fact", map[string]interface{}{
		"asset_id":   "asset-audit-dag",
		"intent_id":  mapping.IntentID,
		"key":        "business/route/inventory",
		"summary":    "路由与鉴权清单已落库",
		"body":       "Controller 和匿名入口清单",
		"evidence":   "Controller 注解与匿名访问矩阵",
		"confidence": 90,
	})
	if err != nil || !strings.Contains(factOut, "已解锁 1 个") {
		t.Fatalf("写入路由 Fact 应自动解锁 Sink 假设: %q err=%v", factOut, err)
	}
	sink, err = service.db.GetProjectTestResult(
		ctx,
		"project-tools",
		"asset-audit-dag",
		"SQL Sink 第二轮",
		"sink2",
	)
	if err != nil || sink == nil ||
		sink.Status != "untested" ||
		sink.ExecutionState != database.ProjectExecutionOpen {
		t.Fatalf("依赖满足后 Sink 假设应 open: %+v err=%v", sink, err)
	}
}

func TestPlannerHypothesisWriteRejectsChangedSnapshot(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-planning-conflict"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "target", Kind: "url", Value: "https://target.example",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	lease, err := service.db.AcquirePlanningLease(
		ctx,
		"project-tools",
		database.PlanningAssetScope(assetID),
		"planner-conflict-test",
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}
	planningState := execctx.NewPlanningState(lease.ScopeKey, lease.Owner, lease.Version)
	planningCtx := execctx.WithPlanningState(ctx, planningState)
	if _, err := invokeProjectTool(t, service, planningCtx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": fmt.Sprintf(`[{
			"asset_id":%q,
			"dimension":"SQL 注入",
			"technique":"time-based",
			"rationale":"参数进入 SQL",
			"expected_evidence":"稳定延时差异",
			"priority":90
		}]`, assetID),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.db.UpsertProjectFact(planningCtx, database.ProjectFact{
		ID: "fact-planning-conflict", ProjectID: "project-tools", AssetID: assetID,
		FactType: "general", Key: "state/changed", Value: "changed",
		Summary: "规划期间出现新事实", Confidence: 90,
		CreatedAt: now.Add(time.Second), UpdatedAt: now.Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	output, err := invokeProjectTool(t, service, planningCtx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": fmt.Sprintf(`[{
			"asset_id":%q,
			"dimension":"响应头绕过",
			"technique":"header",
			"rationale":"基于新状态继续规划",
			"expected_evidence":"绕过结果",
			"priority":88
		}]`, assetID),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, "planning_state_changed") {
		t.Fatalf("快照变化后应返回规划冲突: %s", output)
	}
}

func TestAuditFactReleaseDoesNotReopenAccessBlockedHypothesis(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-audit-access-block", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "源码", Kind: "source", Value: "/workspace/source",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建源码资产失败: %v", err)
	}
	saved, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID:      "project-tools",
		AssetID:        "asset-audit-access-block",
		Dimension:      "依赖待处理",
		Technique:      "mapping",
		Status:         "blocked",
		ExecutionState: database.ProjectExecutionBlocked,
		StateReason:    database.AssetAccessBlockedReasonPrefix + ": waf",
		Requires:       []string{auditFactArtifactInventory},
		CreatedAt:      now,
	})
	if err != nil {
		t.Fatalf("创建访问阻断假设失败: %v", err)
	}
	if _, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: "fact-artifact-inventory-access-block", ProjectID: "project-tools",
		AssetID: "asset-audit-access-block", FactType: "general",
		Key: auditFactArtifactInventory, Value: "已解包",
		Summary: "已生成源码包结构", Body: "依赖和配置清单已落库",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("写入 Inventory Fact 失败: %v", err)
	}
	released, err := service.releaseDependentAuditHypotheses(
		ctx,
		"project-tools",
		database.ProjectFact{
			AssetID: "asset-audit-access-block",
			Key:     auditFactArtifactInventory,
		},
	)
	if err != nil || len(released) != 0 {
		t.Fatalf("资产访问阻断任务不应被事实解锁: released=%d err=%v", len(released), err)
	}
	current, err := service.db.GetProjectTestResultByID(ctx, "project-tools", saved.ID)
	if err != nil || current == nil ||
		current.Status != "blocked" ||
		current.ExecutionState != database.ProjectExecutionBlocked ||
		!database.IsAssetAccessBlockedReason(current.StateReason) {
		t.Fatalf("访问阻断状态被错误覆盖: %+v err=%v", current, err)
	}
}

func TestAuditHypothesisRejectsInvalidDependencyKey(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-audit-invalid-key", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "源码", Kind: "source", Value: "/workspace/source",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建源码资产失败: %v", err)
	}
	out, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[{
			"asset_id":"asset-audit-invalid-key",
			"dimension":"路由映射",
			"technique":"mapping",
			"analysis_phase":"mapping",
			"requires":["unknown/category"],
			"rationale":"验证依赖 key 校验",
			"expected_evidence":"路由清单"
		}]`,
	})
	if err != nil {
		t.Fatalf("批量工具应返回逐项结果而不是整体错误: %v", err)
	}
	var result hypothesisBatchResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("批量结果不是 JSON: %q err=%v", out, err)
	}
	if len(result.Results) != 1 ||
		result.Results[0].Status != "not_attempted" ||
		!strings.Contains(result.Results[0].Reason, "requires 无效") {
		t.Fatalf("非法依赖 key 应逐项拒绝: %+v", result)
	}
}

func TestAuditDependencyFactRequiresDeclaredProducerAndExactAsset(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	var err error
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-audit-producer", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "源码", Kind: "source", Value: "/workspace/source",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建源码资产失败: %v", err)
	}
	if err := service.db.CreateProjectGraphNode(ctx, database.GraphNode{
		ID: "intent-route-producer", ProjectID: "project-tools", Kind: "intent",
		Title: "路由映射", Status: "open", AssetID: "asset-audit-producer",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建映射 intent 失败: %v", err)
	}
	_, err = service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID: "project-tools", AssetID: "asset-audit-producer",
		Dimension: "路由映射", Technique: "mapping", IntentID: "intent-route-producer",
		Status: "untested", ExecutionState: database.ProjectExecutionOpen,
		Produces: []string{"business/route/inventory"}, CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建映射假设失败: %v", err)
	}
	if _, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID: "project-tools", AssetID: "asset-audit-producer",
		Dimension: "等待 Inventory", Technique: "wait-inventory", IntentID: "intent-wait-inventory",
		Status: "blocked", ExecutionState: database.ProjectExecutionBlocked,
		StateReason: "dependency_wait:" + auditFactArtifactInventory,
		Requires:    []string{auditFactArtifactInventory}, CreatedAt: now,
	}); err != nil {
		t.Fatalf("创建依赖假设失败: %v", err)
	}
	_, err = invokeProjectTool(t, service, ctx, "project_record_fact", map[string]interface{}{
		"asset_id":   "asset-audit-producer",
		"intent_id":  "intent-route-producer",
		"key":        auditFactArtifactInventory,
		"summary":    "伪造 Inventory",
		"body":       "未由 Inventory 任务产出",
		"evidence":   "不属于当前 intent",
		"confidence": 90,
	})
	if err == nil || !strings.Contains(err.Error(), "未声明产出") {
		t.Fatalf("非声明产出的依赖 Fact 应被拒绝: %v", err)
	}

	if err := service.db.CreateProjectGraphNode(ctx, database.GraphNode{
		ID: "intent-project-inventory", ProjectID: "project-tools", Kind: "intent",
		Title: "项目级 Inventory", Status: "open", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目级 intent 失败: %v", err)
	}
	_, err = service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID: "project-tools", AssetID: "",
		Dimension: "项目级 Inventory", Technique: "project-inventory",
		IntentID: "intent-project-inventory", Status: "untested",
		ExecutionState: database.ProjectExecutionOpen,
		Produces:       []string{auditFactArtifactInventory}, CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建项目级 Inventory 假设失败: %v", err)
	}
	projectFact, err := service.consolidateFactExactKey(ctx, "project-tools", database.ProjectFact{
		ID: "fact-project-inventory", ProjectID: "project-tools", AssetID: "",
		FactType: "general", Key: auditFactArtifactInventory,
		Summary: "项目级 Inventory", Body: "项目公共清单", Evidence: "项目级证据",
		Relation: "intent:intent-project-inventory", Confidence: 90,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil || projectFact.Fact == nil {
		t.Fatalf("写入项目级 Inventory Fact 失败: %v", err)
	}
	released, err := service.releaseDependentAuditHypotheses(
		ctx,
		"project-tools",
		*projectFact.Fact,
	)
	if err != nil || len(released) != 0 {
		t.Fatalf("项目级 Fact 不应解锁资产级依赖: released=%d err=%v", len(released), err)
	}
}

func TestAuditDependencyReleaseReturnsOriginConversation(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-audit-release-conversation", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "源码", Kind: "source", Value: "/workspace/source",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建源码资产失败: %v", err)
	}
	for _, node := range []database.GraphNode{
		{
			ID: "intent-route-release-source", ProjectID: "project-tools", Kind: "intent",
			Title: "路由清单", Status: "open", AssetID: "asset-audit-release-conversation",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "intent-route-release-dependent", ProjectID: "project-tools", Kind: "intent",
			Title: "SQL Sink", Status: "blocked", AssetID: "asset-audit-release-conversation",
			CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := service.db.CreateProjectGraphNode(ctx, node); err != nil {
			t.Fatalf("创建 intent 失败: %v", err)
		}
	}
	if _, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID: "project-tools", AssetID: "asset-audit-release-conversation",
		Dimension: "路由清单", Technique: "mapping", IntentID: "intent-route-release-source",
		Status: "untested", ExecutionState: database.ProjectExecutionOpen,
		Produces: []string{"business/route/inventory"}, CreatedAt: now,
	}); err != nil {
		t.Fatalf("创建生产假设失败: %v", err)
	}
	if _, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID: "project-tools", AssetID: "asset-audit-release-conversation",
		Dimension: "SQL Sink", Technique: "sink", IntentID: "intent-route-release-dependent",
		Status: "blocked", ExecutionState: database.ProjectExecutionBlocked,
		StateReason:          "dependency_wait:business/route/inventory",
		Requires:             []string{"business/route/inventory"},
		OriginConversationID: "conv-audit-other", CreatedAt: now,
	}); err != nil {
		t.Fatalf("创建依赖假设失败: %v", err)
	}
	decision, err := service.consolidateFactExactKey(ctx, "project-tools", database.ProjectFact{
		ID: "fact-route-release", ProjectID: "project-tools",
		AssetID: "asset-audit-release-conversation", FactType: "general",
		Key: "business/route/inventory", Summary: "路由清单",
		Body: "Controller 与鉴权清单", Evidence: "源码映射结果",
		Relation: "intent:intent-route-release-source", Confidence: 90,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil || decision.Fact == nil {
		t.Fatalf("写入路由 Fact 失败: %v", err)
	}
	released, err := service.releaseDependentAuditHypotheses(ctx, "project-tools", *decision.Fact)
	if err != nil || len(released) != 1 ||
		released[0].OriginConversationID != "conv-audit-other" {
		t.Fatalf("依赖释放应返回原会话: %+v err=%v", released, err)
	}
}

func TestAuditInventoryPlanningIsPerAsset(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	for _, asset := range []database.Asset{
		{
			ID: "asset-audit-inventory-a", ProjectID: "project-tools", OwnerUserID: "user-1",
			Name: "源码 A", Kind: "source", Value: "/workspace/source-a",
			Status: "active", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-audit-inventory-b", ProjectID: "project-tools", OwnerUserID: "user-1",
			Name: "源码 B", Kind: "source", Value: "/workspace/source-b",
			Status: "active", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := service.db.CreateAsset(ctx, asset); err != nil {
			t.Fatalf("创建源码资产失败: %v", err)
		}
	}
	out, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[
			{"asset_id":"asset-audit-inventory-a","dimension":"源码 A Inventory","technique":"inventory","analysis_phase":"inventory","produces":["infra/artifact/inventory"],"rationale":"建立 A 的程序模型","expected_evidence":"A 清单","priority":95},
			{"asset_id":"asset-audit-inventory-b","dimension":"源码 B Inventory","technique":"inventory","analysis_phase":"inventory","produces":["infra/artifact/inventory"],"rationale":"建立 B 的程序模型","expected_evidence":"B 清单","priority":95}
		]`,
	})
	if err != nil || !strings.Contains(out, "写入 2 个") {
		t.Fatalf("不同源码资产应各自拥有 Inventory: %q err=%v", out, err)
	}
}

func TestAuditInventoryFactRequiresDeclaredProducerKey(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateProjectGraphNode(ctx, database.GraphNode{
		ID: "intent-auto-produces", ProjectID: "project-tools", Kind: "intent",
		Title: "源码 Inventory", Status: "open", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建 inventory intent 失败: %v", err)
	}
	hypothesis, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID: "project-tools", AssetID: "",
		Dimension: "源码 Inventory", Technique: "inventory",
		IntentID: "intent-auto-produces", Status: "untested",
		ExecutionState: database.ProjectExecutionOpen,
		AnalysisPhase:  "inventory", CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建 inventory hypothesis 失败: %v", err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_record_fact", map[string]interface{}{
		"intent_id":  hypothesis.IntentID,
		"key":        "infra/route/inventory",
		"summary":    "路由清单",
		"body":       "Controller 路由与鉴权映射",
		"evidence":   "javap 与源码映射",
		"confidence": 95,
	}); err == nil || !strings.Contains(err.Error(), "未声明产出") {
		t.Fatalf("未声明 produces 的 Inventory Fact 必须被拒绝: %v", err)
	}
	hypothesis, err = service.db.GetProjectTestResultByID(ctx, "project-tools", hypothesis.ID)
	if err != nil || hypothesis == nil {
		t.Fatalf("读取 inventory hypothesis 失败: %+v err=%v", hypothesis, err)
	}
	if len(hypothesis.Produces) != 0 {
		t.Fatalf("实际写入不能反向篡改 produces 声明: %+v", hypothesis.Produces)
	}
}

func TestProjectPlanHypothesesLinksParentIDs(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-parent-hypothesis", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "父节点目标", Kind: "url", Value: "https://parent.example/upload",
		Status: "active", Criticality: "high", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	if err := service.db.CreateProjectGraphNode(ctx, database.GraphNode{
		ID: "fact-parent-hypothesis", ProjectID: "project-tools",
		Kind: "fact", Title: "上传入口事实", Status: "confirmed",
		AssetID: "asset-parent-hypothesis", Confidence: 95,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建父事实失败: %v", err)
	}
	out, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[{
			"asset_id":"asset-parent-hypothesis",
			"parent_ids":["fact-parent-hypothesis"],
			"dimension":"上传入口路径穿越复核",
			"technique":"path-traversal",
			"rationale":"父事实确认入口可达",
			"expected_evidence":"目录外文件可读取",
			"priority":90
		}]`,
	})
	if err != nil || !strings.Contains(out, "写入 1 个") {
		t.Fatalf("规划带父节点的假设失败: %q err=%v", out, err)
	}
	items, err := service.db.ListProjectHypotheses(ctx, "project-tools", "untested", 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("读取假设失败: %+v err=%v", items, err)
	}
	edges, err := service.db.ListProjectGraphEdges(ctx, "project-tools")
	if err != nil {
		t.Fatalf("读取血缘边失败: %v", err)
	}
	found := false
	for _, edge := range edges {
		if edge.SrcID == "fact-parent-hypothesis" &&
			edge.DstID == items[0].IntentID &&
			edge.Rel == "derived_from" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("缺少父事实到假设的 derived_from 边: %+v", edges)
	}
}

func TestProjectPlanHypothesesRejectsMoreThanFour(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	_, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[
			{"dimension":"方向1"},
			{"dimension":"方向2"},
			{"dimension":"方向3"},
			{"dimension":"方向4"},
			{"dimension":"方向5"}
		]`,
	})
	if err == nil || !strings.Contains(err.Error(), "1-4") {
		t.Fatalf("超过 4 个假设应被拒绝: %v", err)
	}
}

func TestProjectPlanHypothesesSkipsNormalizedDuplicateDimensions(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-plan-dedupe", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "去重目标", Kind: "url", Value: "https://dedupe.example/upload",
		Status: "active", Criticality: "high", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	out, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[
			{"asset_id":"asset-plan-dedupe","dimension":"文件上传","technique":"upload-handler","priority":90},
			{"asset_id":"asset-plan-dedupe","dimension":" 文件-上传 ","technique":"upload-extension","priority":80}
		]`,
	})
	if err != nil || !strings.Contains(out, "写入 1 个") || !strings.Contains(out, "跳过 1 个") {
		t.Fatalf("规范化重复假设应被跳过: %q err=%v", out, err)
	}
	out, err = invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[
			{"asset_id":"asset-plan-dedupe","dimension":"文件 / 上传","technique":"another-upload-check","priority":95}
		]`,
	})
	if err != nil || !strings.Contains(out, "写入 0 个") || !strings.Contains(out, "跳过 1 个") {
		t.Fatalf("已有活跃假设应阻止再次规划: %q err=%v", out, err)
	}
	items, err := service.db.ListProjectHypotheses(ctx, "project-tools", "untested", 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("重复假设数量错误: %+v err=%v", items, err)
	}
}

func TestPendingVulnerabilityDraftCanBeFindingReference(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-draft-ref", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "草稿引用", Kind: "url", Value: "https://draft.example/",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	finding := database.Vulnerability{
		ID: "draft-pending-finding", ProjectID: "project-tools",
		AssetID: "asset-draft-ref", OwnerUserID: "user-1",
		Title: "待编写漏洞", Severity: "high", Target: "https://draft.example/",
		VulnerabilityType: "信息泄露",
	}
	payload, err := json.Marshal(finding)
	if err != nil {
		t.Fatalf("编码草稿失败: %v", err)
	}
	draft, err := service.db.CreateOrGetVulnerabilityReportDraft(
		ctx,
		database.VulnerabilityReportDraft{
			ID: "draft-pending-finding", ProjectID: "project-tools",
			OwnerUserID: "user-1", Fingerprint: "draft-reference-fingerprint",
			ConversationID: "conv-tools", HypothesisID: "hypothesis-draft-ref",
			Payload: string(payload), Status: database.VulnerabilityDraftStatusPending,
			CreatedAt: now,
		},
	)
	if err != nil {
		t.Fatalf("创建草稿失败: %v", err)
	}
	resolved, pending, err := service.validateProjectFindingOrDraftReference(
		ctx,
		"project-tools",
		"user-1",
		draft.ID,
		"asset-draft-ref",
		"hypothesis-draft-ref",
	)
	if err != nil || !pending || resolved != draft.ID {
		t.Fatalf("pending draft 应可作为临时 finding 引用: resolved=%q pending=%t err=%v", resolved, pending, err)
	}
	if _, _, err := service.validateProjectFindingOrDraftReference(
		ctx,
		"project-tools",
		"user-1",
		draft.ID,
		"other-asset",
		"hypothesis-draft-ref",
	); err == nil {
		t.Fatal("跨资产草稿引用应被拒绝")
	}
}

func TestConvergencePlanningUsesOriginalHypothesisRecheck(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-recheck-tool", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "复核资产", Kind: "url", Value: "https://recheck.example/",
		Status: "active", Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	if err := service.db.CreateProjectGraphNode(ctx, database.GraphNode{
		ID: "intent-recheck-tool", ProjectID: "project-tools", Kind: "intent",
		Title: "遗留 suspicious", Status: "done", AssetID: "asset-recheck-tool",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建意图失败: %v", err)
	}
	item, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID: "project-tools", AssetID: "asset-recheck-tool",
		Dimension: "遗留 suspicious 测试", Technique: "http",
		Status: "suspicious", ExecutionState: database.ProjectExecutionDone,
		OutcomeState: database.ProjectOutcomeSuspicious, IntentID: "intent-recheck-tool",
		Evidence: "原证据", OriginConversationID: "conv-tools", CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建遗留测试失败: %v", err)
	}
	out, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": fmt.Sprintf(
			`[{"asset_id":"asset-recheck-tool","dimension":"收敛写回：关闭遗留 suspicious（%s）","technique":"重复复核","rationale":"关闭资产","expected_evidence":"重复结果","priority":80}]`,
			item.ID,
		),
	})
	if err != nil || !strings.Contains(out, "已拦截") ||
		!strings.Contains(out, "project_recheck_hypothesis") {
		t.Fatalf("收敛写回型重复意图应被拦截: out=%q err=%v", out, err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_recheck_hypothesis", map[string]interface{}{
		"hypothesis_id": item.ID,
		"reason":        "仅在原单元上做一次最小复核",
	}); err != nil {
		t.Fatalf("复用原 hypothesis 复核失败: %v", err)
	}
	reopened, err := service.db.GetProjectTestResultByID(ctx, "project-tools", item.ID)
	if err != nil || reopened == nil || reopened.ExecutionState != database.ProjectExecutionOpen ||
		reopened.StateReason != "仅在原单元上做一次最小复核" {
		t.Fatalf("原 hypothesis 未复用重开: %+v err=%v", reopened, err)
	}
	workerCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "worker-recheck", Kind: "worker", HypothesisID: item.ID,
	})
	if _, err := invokeProjectTool(t, service, workerCtx, "project_recheck_hypothesis", map[string]interface{}{
		"hypothesis_id": item.ID,
		"reason":        "Worker 尝试重开",
	}); err == nil {
		t.Fatal("Worker 不应有权重开 hypothesis")
	}
}

func TestWorkerCannotCompleteAnotherHypothesis(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-worker-scope", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "Worker 边界目标", Kind: "url", Value: "https://worker-scope.example/item",
		Status: "active", Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	current, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID: "project-tools", AssetID: "asset-worker-scope",
		Dimension: "当前 Worker 假设", Technique: "current",
		Status: "running", IntentID: "intent-current",
		OriginConversationID: "conv-tools", CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建当前假设失败: %v", err)
	}
	other, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID: "project-tools", AssetID: "asset-worker-scope",
		Dimension: "其他 Worker 假设", Technique: "other",
		Status: "running", IntentID: "intent-other",
		OriginConversationID: "conv-tools", CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建其他假设失败: %v", err)
	}
	workerCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "worker-scope", Kind: "worker",
		HypothesisID: current.ID, IntentID: current.IntentID,
	})
	if _, err := invokeProjectTool(t, service, workerCtx, "project_complete_hypothesis", map[string]interface{}{
		"hypothesis_id": other.ID,
		"status":        "blocked",
		"result":        "不应允许写回其他假设",
	}); err == nil || !strings.Contains(err.Error(), "当前 Worker") {
		t.Fatalf("Worker 操作其他假设应被拒绝，实际: %v", err)
	}
	if _, err := invokeProjectTool(t, service, workerCtx, "project_complete_hypothesis", map[string]interface{}{
		"hypothesis_id": current.ID,
		"status":        "blocked",
		"result":        "当前假设已阻断",
	}); err != nil {
		t.Fatalf("Worker 操作当前假设应允许: %v", err)
	}
}

func TestProjectRecordTestReusesCurrentWorkerHypothesis(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-record-current", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "上传目标", Kind: "url", Value: "https://record.example/upload",
		Status: "active", Criticality: "high", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	original, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID: "project-tools", AssetID: "asset-record-current",
		Dimension: "文件上传-ScpSupRegHandler 上传/写盘面单独闭环（事实清单漏项）",
		Technique: "static-dataflow", Status: "untested", Priority: 90,
	})
	if err != nil {
		t.Fatalf("创建原始假设失败: %v", err)
	}
	claimed, err := service.db.ClaimNextProjectHypothesis(ctx, "project-tools")
	if err != nil || claimed == nil {
		t.Fatalf("领取原始假设失败: %+v err=%v", claimed, err)
	}
	workerCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "sub-record-current", Kind: "worker", HypothesisID: claimed.ID,
	})
	out, err := invokeProjectTool(t, service, workerCtx, "project_record_test", map[string]interface{}{
		"asset_id":   "asset-record-current",
		"dimension":  "文件上传-ScpSupRegHandler 上传/写盘面单独闭环",
		"technique":  "shortened-copy",
		"status":     "suspicious",
		"result":     "需要继续确认落点",
		"confidence": 70,
	})
	if err != nil || !strings.Contains(out, claimed.ID) {
		t.Fatalf("当前 Worker 写回应复用原假设: %q err=%v", out, err)
	}
	items, err := service.db.ListProjectTestResults(ctx, "project-tools", 20)
	if err != nil || len(items) != 1 {
		t.Fatalf("当前 Worker 不应创建重复假设: %+v err=%v", items, err)
	}
	saved, err := service.db.GetProjectTestResultByID(ctx, "project-tools", original.ID)
	if err != nil || saved == nil || saved.Status != "suspicious" ||
		saved.Dimension != original.Dimension {
		t.Fatalf("原假设写回错误: %+v err=%v", saved, err)
	}
}

func TestProjectRecordTestRejectsOverlappingActiveHypothesis(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-record-overlap", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "上传目标", Kind: "url", Value: "https://record-overlap.example/upload",
		Status: "active", Criticality: "high", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	active, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID: "project-tools", AssetID: "asset-record-overlap",
		Dimension: "文件上传-ScpSupRegHandler 上传/写盘面单独闭环（事实清单漏项）",
		Technique: "static-dataflow", Status: "untested", Priority: 90,
	})
	if err != nil {
		t.Fatalf("创建活跃假设失败: %v", err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_record_test", map[string]interface{}{
		"asset_id":  "asset-record-overlap",
		"dimension": "文件上传-ScpSupRegHandler 上传/写盘面单独闭环",
		"technique": "shortened-copy",
		"status":    "suspicious",
		"result":    "重复测试",
	}); err == nil || !strings.Contains(err.Error(), active.ID) {
		t.Fatalf("重叠活跃假设应阻止新建测试结果: %v", err)
	}
	items, err := service.db.ListProjectTestResults(ctx, "project-tools", 20)
	if err != nil || len(items) != 1 {
		t.Fatalf("拒绝重复后假设数量错误: %+v err=%v", items, err)
	}
}

func TestProjectPlanHypothesesAllowsSourceAuditWithoutAsset(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	if err := service.db.AddAttachment(ctx, database.Attachment{
		ID:             "source-audit-attachment",
		ConversationID: "conv-tools",
		FileName:       "WebSite.zip",
		StoragePath:    "conv-tools/source-audit-attachment_WebSite.zip",
		CreatedAt:      time.Now().UTC(),
	}); err != nil {
		t.Fatalf("创建源码附件失败: %v", err)
	}
	out, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[
			{"dimension":"源码命令执行审计","technique":"source-review","rationale":"已上传源码但项目没有网络资产","expected_evidence":"入口到命令执行 Sink 的代码链","priority":90}
		]`,
	})
	if err != nil {
		t.Fatalf("源码审计不应因缺少网络资产而失败: %v", err)
	}
	if !strings.Contains(out, "写入 1 个") {
		t.Fatalf("源码假设未写入: %q", out)
	}
	items, err := service.db.ListProjectHypotheses(ctx, "project-tools", "untested", 10)
	if err != nil || len(items) != 1 || items[0].AssetID != "" {
		t.Fatalf("源码假设资产范围错误: %+v err=%v", items, err)
	}
}

func TestProjectPlanHypothesesAllowsAssetlessAuditInMixedProject(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-plan-existing", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "已有目标", Kind: "url", Value: "https://planned.example",
		Status: "active", Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建已有资产失败: %v", err)
	}
	if err := service.db.AddAttachment(ctx, database.Attachment{
		ID:             "mixed-source-audit",
		ConversationID: "conv-tools",
		FileName:       "mixed-source.zip",
		StoragePath:    "conv-tools/mixed-source.zip",
		CreatedAt:      now,
	}); err != nil {
		t.Fatalf("创建源码附件失败: %v", err)
	}
	out, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[{"dimension":"混合项目源码审计","technique":"source-review","rationale":"项目有 Web 资产和源码附件","expected_evidence":"源码到 Sink 的证据链"}]`,
	})
	if err != nil || !strings.Contains(out, "写入 1 个") {
		t.Fatalf("混合项目应允许附件级源码审计: out=%q err=%v", out, err)
	}
	items, err := service.db.ListProjectHypotheses(ctx, "project-tools", "untested", 10)
	if err != nil || len(items) != 1 || items[0].AssetID != "" {
		t.Fatalf("混合项目源码审计意图错误: %+v err=%v", items, err)
	}
}

func TestProjectPlanHypothesesRejectsUnscopedAuditWithoutSourceInput(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-plan-existing", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "已有目标", Kind: "url", Value: "https://planned.example",
		Status: "active", Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建已有资产失败: %v", err)
	}
	out, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[{"dimension":"无归属审计","technique":"source-review"}]`,
	})
	if err != nil {
		t.Fatal(err)
	}
	var result hypothesisBatchResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Results) != 1 ||
		result.Results[0].Status != "not_attempted" ||
		!strings.Contains(result.Results[0].Reason, "asset_id 不能为空") {
		t.Fatalf("没有源码输入时不应接受无归属假设: %+v", result)
	}
}

func TestProjectPlanHypothesesAllowsExplicitSourceAndAppPaths(t *testing.T) {
	cases := []struct {
		name      string
		execution missionExecution
	}{
		{
			name: "source",
			execution: missionExecution{
				Plan: missionPlan{
					Mode:        missionModeCodeAudit,
					SourceRoots: []string{"/tmp/project-source"},
				},
				Phase: missionPhaseSourceAudit,
			},
		},
		{
			name: "app",
			execution: missionExecution{
				Plan: missionPlan{
					Mode:         missionModeAppValidation,
					AppArtifacts: []string{"/tmp/app.apk"},
				},
				Phase: missionPhaseAppStatic,
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			service, ctx := openProjectToolService(t, true)
			ctx = execctx.WithProjectID(ctx, "project-tools")
			ctx = withMissionExecution(ctx, testCase.execution)
			out, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
				"hypotheses_json": fmt.Sprintf(
					`[{"dimension":"%s 显式路径审计","technique":"static","rationale":"Mission Plan 已提供显式路径","expected_evidence":"静态证据链"}]`,
					testCase.name,
				),
			})
			if err != nil || !strings.Contains(out, "写入 1 个") {
				t.Fatalf("显式制品路径应允许无资产 Intent: out=%q err=%v", out, err)
			}
		})
	}
}

func TestProjectFindingDoesNotSeedTemplateFollowUps(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	if _, err := invokeProjectTool(t, service, ctx, "project_report_finding", standardFindingArgs(map[string]interface{}{
		"title":              "SQL 注入",
		"severity":           "high",
		"target":             "https://followup.example/item?id=1",
		"vulnerability_type": "SQL Injection",
		"poc":                "id=1 AND SLEEP(3)",
		"evidence":           "SQL 注入响应证据",
		"evidence_refs":      []string{completedToolRef(t, service, ctx, "sqlmap")},
		"test_technique":     "boolean",
	})); err != nil {
		t.Fatalf("上报漏洞失败: %v", err)
	}
	items, err := service.db.ListProjectHypotheses(ctx, "project-tools", "untested", 20)
	if err != nil {
		t.Fatalf("读取测试意图失败: %v", err)
	}
	for _, item := range items {
		switch item.Dimension {
		case "参数变体", "权限上下文", "编码绕过", "链式利用":
			t.Fatalf("Finding 不应自动生成模板后续: %+v", item)
		}
	}
	nodes, err := service.db.ListProjectGraphNodes(ctx, "project-tools")
	if err != nil {
		t.Fatalf("读取攻击路径失败: %v", err)
	}
	for _, node := range nodes {
		if node.Source == "finding-follow-up" {
			t.Fatalf("Finding 不应自动生成图谱后续意图: %+v", node)
		}
	}
}

func TestMainAddGoalAndIntentCreateWorkerQueueEntries(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	if _, err := invokeProjectTool(t, service, ctx, "project_add_goal", map[string]interface{}{
		"title":  "获取服务器权限",
		"detail": "取得可复现的命令执行证据",
	}); err != nil {
		t.Fatalf("新增 Goal 失败: %v", err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_add_intent", map[string]interface{}{
		"title":    "验证上传链",
		"detail":   "检查上传入口与落盘路径",
		"priority": 90,
	}); err != nil {
		t.Fatalf("新增 Intent 失败: %v", err)
	}
	items, err := service.db.ListProjectHypotheses(ctx, "project-tools", "untested", 20)
	if err != nil {
		t.Fatalf("读取 Worker 队列失败: %v", err)
	}
	found := false
	for _, item := range items {
		if item.Dimension == "验证上传链" && item.IntentID != "" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("Main 新增 Intent 未进入 Worker 队列: %+v", items)
	}
}

func TestUploadHypothesisRejectsBundledHandlers(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-upload-split", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "上传目标", Kind: "url", Value: "https://upload.example",
		Status: "active", Criticality: "high", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	out, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[{
			"asset_id":"asset-upload-split",
			"dimension":"文件上传/覆盖写",
			"technique":"ScpSupRegHandler + FileUpload.ashx + MOBFileUpload 组合审计",
			"rationale":"多个上传入口需要一起审计",
			"expected_evidence":"所有入口 clean",
			"priority":90
		}]`,
	})
	if err != nil {
		t.Fatal(err)
	}
	var result hypothesisBatchResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Results) != 1 ||
		result.Results[0].Status != "not_attempted" ||
		!strings.Contains(result.Results[0].Reason, "单独建立假设") {
		t.Fatalf("多个高风险上传入口应被拒绝合并: %+v", result)
	}
}

func TestUploadCleanEvidenceGate(t *testing.T) {
	superficial := "ScpSupRegHandler.SaveAttach 固定扩展名白名单（无 aspx/config）"
	if err := validateUploadCleanEvidence(superficial, superficial, []string{"fact:upload-matrix"}); err == nil ||
		!strings.Contains(err.Error(), "证据不足") {
		t.Fatalf("缺少方法级证据的上传 clean 必须被拒绝: %v", err)
	}
	vulnerable := "ScpSupRegHandler.ProcessRequest 未发现 Token/Session 鉴权；SaveAttach IL_02A0 使用 Request.Files.FileName，IL_02BC 调用 SaveAs；Path.Combine 后无 GetFullPath 根目录约束；扩展名白名单不含 aspx"
	vulnerableEvidence := "handler IL_0000 至 IL_02BC，入口文件 Common.config:350；目录参数 dbId_v/FID 需继续验证路径穿越"
	if err := validateUploadCleanEvidence(vulnerable, vulnerableEvidence, []string{"artifact:out/scpsupreg.ann.il"}); err == nil ||
		!strings.Contains(err.Error(), "不能 tested_clean") {
		t.Fatalf("证据已显示未授权写入时不能标记 clean: %v", err)
	}
	safeResult := "FileUpload.ProcessRequest IL_0100 先校验 Token/Session；IL_0200 使用 Request.Files.FileName 后通过 GUID 随机改名；SaveAs 前执行 GetFullPath 并校验固定根目录；扩展名白名单仅允许 jpg/png"
	safeEvidence := "鉴权、文件名、路径、扩展名与 SaveAs Sink 已逐项闭合，入口 FileUpload.ashx:42"
	if err := validateUploadCleanEvidence(safeResult, safeEvidence, []string{"artifact:out/fileupload.ann.il"}); err != nil {
		t.Fatalf("具备完整负向证据的上传 clean 应通过: %v", err)
	}
}

func TestCompleteHypothesisRejectsScpSupSuperficialClean(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-scpsup-clean", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "SRM 上传", Kind: "url", Value: "https://scpsup.example",
		Status: "active", Criticality: "high", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[{
			"asset_id":"asset-scpsup-clean",
			"dimension":"文件上传/ScpSupRegHandler",
			"technique":"未授权上传与路径审计",
			"rationale":"Common.config 暴露 SRM/ScpSupRegHandler",
			"expected_evidence":"ProcessRequest 鉴权、SaveAttach IL 和落盘路径",
			"priority":95
		}]`,
	}); err != nil {
		t.Fatalf("创建上传假设失败: %v", err)
	}
	items, err := service.db.ListProjectHypotheses(ctx, "project-tools", "untested", 10)
	if err != nil || len(items) == 0 {
		t.Fatalf("读取上传假设失败: %+v err=%v", items, err)
	}
	hypothesisID := items[0].ID
	if _, err := invokeProjectTool(t, service, ctx, "project_start_hypothesis", map[string]interface{}{
		"hypothesis_id": hypothesisID,
	}); err != nil {
		t.Fatalf("领取上传假设失败: %v", err)
	}
	_, err = invokeProjectTool(t, service, ctx, "project_complete_hypothesis", map[string]interface{}{
		"hypothesis_id": hypothesisID,
		"status":        "tested_clean",
		"result":        "ScpSupRegHandler 扩展名白名单没有 aspx，因此安全",
		"evidence":      "仅检查扩展名白名单",
		"evidence_refs": []string{"fact:upload-matrix"},
		"confidence":    82,
	})
	if err == nil || !strings.Contains(err.Error(), "证据不足") {
		t.Fatalf("浅层上传结论必须被拒绝: %v", err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_complete_hypothesis", map[string]interface{}{
		"hypothesis_id": hypothesisID,
		"status":        "suspicious",
		"result":        "未授权上传和路径控制仍需方法级补证",
		"evidence":      "已发现 SaveAttach 使用原始文件名，尚未闭合完整调用链",
		"confidence":    80,
	}); err != nil {
		t.Fatalf("证据不足时应允许标记 suspicious: %v", err)
	}
}

func TestRequalifyLegacyUploadCleanHypotheses(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-upload-requalify", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "上传历史复核", Kind: "url", Value: "https://upload-requalify.example",
		Status: "active", Criticality: "high", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	superficial, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID:    "project-tools",
		AssetID:      "asset-upload-requalify",
		Dimension:    "文件上传/ScpSupRegHandler",
		Technique:    "历史 clean",
		Status:       "tested_clean",
		Result:       "扩展名白名单没有 aspx，因此安全",
		Evidence:     "仅检查白名单",
		EvidenceRefs: []string{"fact:upload-matrix"},
		Confidence:   82,
		CreatedAt:    now,
	})
	if err != nil {
		t.Fatalf("创建历史 clean 失败: %v", err)
	}
	safe, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID: "project-tools",
		AssetID:   "asset-upload-requalify",
		Dimension: "文件上传/FileUpload.ashx",
		Technique: "完整负向证据",
		Status:    "tested_clean",
		Result:    "FileUpload.ProcessRequest IL_0100 校验 Token；IL_0200 使用 Request.Files.FileName 后随机改名；SaveAs 前 GetFullPath 校验根目录；扩展名白名单",
		Evidence:  "鉴权、文件名、路径、扩展名和 Sink 已闭合，FileUpload.ashx:42",
		EvidenceRefs: []string{
			"artifact:out/fileupload.ann.il",
		},
		Confidence: 88,
		CreatedAt:  now.Add(time.Millisecond),
	})
	if err != nil {
		t.Fatalf("创建完整 clean 失败: %v", err)
	}
	nonUpload, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID:    "project-tools",
		AssetID:      "asset-upload-requalify",
		Dimension:    "反序列化",
		Technique:    "Web.config handler 面盘点，包含 UploadFiles 字样",
		Status:       "tested_clean",
		Result:       "反序列化面已闭合",
		Evidence:     "仅说明配置面，与该规则无关",
		EvidenceRefs: []string{"fact:deserialization-matrix"},
		Confidence:   88,
		CreatedAt:    now.Add(2 * time.Millisecond),
	})
	if err != nil {
		t.Fatalf("创建非上传 clean 失败: %v", err)
	}
	requalified, err := service.RequalifyLegacyUploadCleanHypotheses(ctx)
	if err != nil || requalified != 1 {
		t.Fatalf("历史上传 clean 复核失败: count=%d err=%v", requalified, err)
	}
	superficialAfter, err := service.db.GetProjectTestResultByID(ctx, "project-tools", superficial.ID)
	if err != nil || superficialAfter.Status != "suspicious" {
		t.Fatalf("浅层 clean 应降级为 suspicious: %+v err=%v", superficialAfter, err)
	}
	safeAfter, err := service.db.GetProjectTestResultByID(ctx, "project-tools", safe.ID)
	if err != nil || safeAfter.Status != "tested_clean" {
		t.Fatalf("完整 clean 不应被降级: %+v err=%v", safeAfter, err)
	}
	nonUploadAfter, err := service.db.GetProjectTestResultByID(ctx, "project-tools", nonUpload.ID)
	if err != nil || nonUploadAfter.Status != "tested_clean" {
		t.Fatalf("非上传假设不应被历史门禁降级: %+v err=%v", nonUploadAfter, err)
	}
}

func TestRepeatedAssetAccessFailuresBlockAllAssetIntents(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-access-block", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "WAF 目标", Kind: "url", Value: "https://waf.example/",
		Status: "active", Criticality: "high", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	out, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[
			{"asset_id":"asset-access-block","dimension":"入口 A","technique":"http","rationale":"验证入口 A","expected_evidence":"请求结果","priority":90},
			{"asset_id":"asset-access-block","dimension":"入口 B","technique":"http","rationale":"验证入口 B","expected_evidence":"请求结果","priority":80},
			{"asset_id":"asset-access-block","dimension":"入口 C","technique":"http","rationale":"验证入口 C","expected_evidence":"请求结果","priority":70}
		]`,
	})
	if err != nil || !strings.Contains(out, "写入 3 个") {
		t.Fatalf("规划假设失败: %q err=%v", out, err)
	}
	items, err := service.db.ListProjectHypotheses(ctx, "project-tools", "untested", 10)
	if err != nil || len(items) != 3 {
		t.Fatalf("读取假设失败: %+v err=%v", items, err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_complete_hypothesis", map[string]interface{}{
		"hypothesis_id": items[0].ID,
		"status":        "blocked",
		"block_kind":    "waf",
		"state_reason":  "请求被 WAF Challenge 拦截",
		"result":        "入口 A 返回 WAF Challenge",
	}); err != nil {
		t.Fatalf("第一次阻断写回失败: %v", err)
	}
	work, err := service.db.GetProjectAssetWork(ctx, "project-tools", "user-1", "asset-access-block")
	if err != nil {
		t.Fatalf("读取资产工作项失败: %v", err)
	}
	if work != nil && work.WorkState == database.AssetWorkBlocked {
		t.Fatalf("单次阻断不应直接阻断资产: %+v", work)
	}
	var runningWorkerCancelled bool
	runningWorker := service.registerWorkerControl("conv-tools", items[2].ID, func() {
		runningWorkerCancelled = true
	})
	runningWorker.bindAsset("project-tools", "asset-access-block")
	out, err = invokeProjectTool(t, service, ctx, "project_complete_hypothesis", map[string]interface{}{
		"hypothesis_id": items[1].ID,
		"status":        "blocked",
		"block_kind":    "target_unreachable",
		"state_reason":  "连接目标持续超时",
		"result":        "入口 B 连续连接超时",
	})
	if err != nil ||
		!strings.Contains(out, "已阻断该资产") ||
		!strings.Contains(out, "已停止该资产全部待办意图") {
		t.Fatalf("第二次阻断未触发资产熔断: %q err=%v", out, err)
	}
	if !runningWorkerCancelled {
		t.Fatal("资产级阻断后应取消同资产运行中的 Worker")
	}
	work, err = service.db.GetProjectAssetWork(ctx, "project-tools", "user-1", "asset-access-block")
	if err != nil || work == nil || work.WorkState != database.AssetWorkBlocked {
		t.Fatalf("资产工作项应被阻断: %+v err=%v", work, err)
	}
	if !strings.Contains(work.StateReason, "连续 2 次访问受阻") {
		t.Fatalf("资产阻断原因不完整: %q", work.StateReason)
	}
	nodes, err := service.db.ListProjectGraphNodesByAsset(ctx, "project-tools", "asset-access-block")
	if err != nil {
		t.Fatalf("读取攻击路径失败: %v", err)
	}
	intentCount := 0
	for _, node := range nodes {
		if node.Kind != "intent" {
			continue
		}
		intentCount++
		if node.Status != "blocked" || !strings.Contains(node.Detail, "资产连续 2 次访问受阻") {
			t.Fatalf("资产内意图应全部阻断并注明原因: %+v", node)
		}
	}
	if intentCount != 3 {
		t.Fatalf("意图数量异常: %d", intentCount)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_complete_hypothesis", map[string]interface{}{
		"hypothesis_id": items[2].ID,
		"status":        "tested_clean",
		"result":        "运行中的 Worker 完成了当前请求",
		"evidence":      "HTTP 200",
	}); err != nil {
		t.Fatalf("运行中假设完成失败: %v", err)
	}
	inFlightIntent, err := service.db.GetProjectGraphNode(ctx, items[2].IntentID, "project-tools")
	if err != nil || inFlightIntent == nil || inFlightIntent.Status != "blocked" {
		t.Fatalf("资产阻断后运行中的 Worker 不应重新打开意图: %+v err=%v", inFlightIntent, err)
	}
	out, err = invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[{"asset_id":"asset-access-block","dimension":"入口 D","technique":"http","rationale":"不应继续规划","expected_evidence":"请求结果"}]`,
	})
	if err != nil || !strings.Contains(out, "跳过 1 个") {
		t.Fatalf("已阻断资产不应继续规划: %q err=%v", out, err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_add_intent", map[string]interface{}{
		"title":    "不应新增的意图",
		"asset_id": "asset-access-block",
	}); err == nil || !strings.Contains(err.Error(), "资产级访问阻断") {
		t.Fatalf("已阻断资产不应允许新增意图: %v", err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_sync_graph", map[string]interface{}{}); err != nil {
		t.Fatalf("同步攻击路径失败: %v", err)
	}
	nodes, err = service.db.ListProjectGraphNodesByAsset(ctx, "project-tools", "asset-access-block")
	if err != nil {
		t.Fatalf("重新读取攻击路径失败: %v", err)
	}
	for _, node := range nodes {
		if node.Source == "blocked-follow-up" {
			t.Fatalf("资产级阻断后不应派生普通替代意图: %+v", node)
		}
	}
}

func TestStaleAccessFailuresDoNotBlockAsset(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-stale-access", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "陈旧阻断目标", Kind: "url", Value: "https://stale.example/",
		Status: "active", Criticality: "high", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	for index, item := range []struct {
		id        string
		intentID  string
		dimension string
	}{
		{id: "stale-test-a", intentID: "stale-intent-a", dimension: "陈旧入口 A"},
		{id: "stale-test-b", intentID: "stale-intent-b", dimension: "陈旧入口 B"},
	} {
		if _, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
			ID:          item.id,
			ProjectID:   "project-tools",
			AssetID:     "asset-stale-access",
			Dimension:   item.dimension,
			Technique:   "http",
			Status:      "blocked",
			StateReason: formatAccessBlockStateReason("waf", "历史 WAF 拦截", ""),
			Result:      "历史 WAF 拦截",
			IntentID:    item.intentID,
			CreatedAt:   now.Add(-time.Duration(index+1) * time.Hour),
			UpdatedAt:   now.Add(-time.Duration(index+1) * time.Hour),
		}); err != nil {
			t.Fatalf("创建陈旧测试结果失败: %v", err)
		}
		staleAt := now.Add(-11 * time.Minute).Unix()
		if _, err := service.db.ExecContext(
			ctx,
			`UPDATE project_test_results SET last_finished_at = ?, updated_at = ? WHERE id = ?`,
			staleAt,
			staleAt,
			item.id,
		); err != nil {
			t.Fatalf("更新陈旧时间失败: %v", err)
		}
	}
	blocked, _, err := service.blockAssetAfterRepeatedAccessFailure(
		ctx,
		"project-tools",
		"user-1",
		"asset-stale-access",
	)
	if err != nil {
		t.Fatalf("检查陈旧资产阻断失败: %v", err)
	}
	if blocked {
		t.Fatal("超过时间窗口的历史失败不应触发资产阻断")
	}
}

func TestUserStoppedAssetCannotOverwriteStoppedHypothesis(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-user-stopped-writeback", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "用户停止写回", Kind: "url", Value: "https://user-stop.example/",
		Status: "active", Criticality: "high", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	item, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID:   "project-tools",
		AssetID:     "asset-user-stopped-writeback",
		Dimension:   "已停止测试",
		Technique:   "http",
		Status:      "stopped",
		StateReason: database.AssetUserStopReason,
		IntentID:    "intent-user-stopped-writeback",
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	if err != nil {
		t.Fatalf("创建已停止测试失败: %v", err)
	}
	if _, err := invokeProjectTool(t, service, ctx, "project_complete_hypothesis", map[string]interface{}{
		"hypothesis_id": item.ID,
		"status":        "tested_clean",
		"result":        "不应覆盖停止状态",
		"evidence":      "HTTP 200",
	}); err == nil || !strings.Contains(err.Error(), "用户停止探测") {
		t.Fatalf("用户停止资产后不应允许覆盖测试状态: %v", err)
	}
}
