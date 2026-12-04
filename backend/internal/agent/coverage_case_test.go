package agent

import (
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
)

func TestPlanHypothesesCreatesDistinctParameterCoverageCases(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-coverage", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "参数覆盖资产", Kind: "url", Value: "https://coverage.example/",
		Status: "active", Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	out, err := invokeProjectTool(t, service, ctx, "project_plan_hypotheses", map[string]interface{}{
		"hypotheses_json": `[
			{"asset_id":"asset-coverage","dimension":"getkeys 参数读取","technique":"keys","coverage_spec":{"kind":"http","method":"GET","endpoint":"https://coverage.example/api/getkeys","authContext":"anonymous","parameter":"keys","caseKind":"empty"},"rationale":"验证空 keys","expected_evidence":"空数据","priority":80},
			{"asset_id":"asset-coverage","dimension":"getkeys 参数读取","technique":"keys","coverage_spec":{"kind":"http","method":"GET","endpoint":"https://coverage.example/api/getkeys","authContext":"anonymous","parameter":"keys","caseKind":"batch"},"rationale":"验证批量 keys","expected_evidence":"非空配置","priority":90}
		]`,
	})
	if err != nil || !strings.Contains(out, "写入 2 个") {
		t.Fatalf("参数 coverage case 规划失败: out=%s err=%v", out, err)
	}
	items, err := service.db.ListProjectTestResultsByAsset(ctx, "project-tools", "asset-coverage", 20)
	if err != nil || len(items) != 2 {
		t.Fatalf("参数 case 数量错误: %+v err=%v", items, err)
	}
	keys := map[string]bool{}
	for _, item := range items {
		if item.CoverageKey == "" || item.CoverageSpec == "" {
			t.Fatalf("coverage case 缺少结构化字段: %+v", item)
		}
		if item.CoverageCaseID == "" {
			t.Fatalf("coverage case 缺少稳定 case_id: %+v", item)
		}
		keys[item.CoverageKey] = true
	}
	if len(keys) != 2 {
		t.Fatalf("empty 和 batch 应该是不同 coverage key: %+v", items)
	}
}

func TestStructuredHTTPHypothesisRequiresToolEvidence(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-evidence", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "证据资产", Kind: "url", Value: "https://evidence.example/",
		Status: "active", Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	spec := `{"kind":"http","method":"GET","endpoint":"https://evidence.example/api/getkeys","authContext":"anonymous","parameter":"keys","caseKind":"batch"}`
	item, err := service.db.UpsertProjectTestResult(ctx, database.ProjectTestResult{
		ProjectID: "project-tools", AssetID: "asset-evidence",
		Dimension: "getkeys 批量", Technique: "keys-batch",
		CoverageSpec: spec, Status: "running", IntentID: "intent-evidence",
		OriginConversationID: "conv-tools", CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("创建测试假设失败: %v", err)
	}
	workerCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "worker-evidence", Kind: "worker",
		HypothesisID: item.ID, IntentID: item.IntentID,
	})
	if _, err := invokeProjectTool(t, service, workerCtx, "project_complete_hypothesis", map[string]interface{}{
		"hypothesis_id": item.ID,
		"status":        "tested_clean",
		"result":        "空数据",
		"evidence":      "仅文本结论",
	}); err == nil || !strings.Contains(err.Error(), "真实执行证据") {
		t.Fatalf("结构化 HTTP case 无工具证据应失败: %v", err)
	}
	executionID := service.db.StartToolExecution(
		workerCtx,
		"conv-tools",
		"user-1",
		"http-probe",
		map[string]interface{}{
			"target":    "https://evidence.example/api/getkeys",
			"parameter": "keys",
		},
	)
	service.db.FinishToolExecution(workerCtx, executionID, "批量 keys 请求完成", nil)
	toolRef := "tool:" + executionID
	if _, err := invokeProjectTool(t, service, workerCtx, "project_complete_hypothesis", map[string]interface{}{
		"hypothesis_id": item.ID,
		"status":        "tested_clean",
		"result":        "批量 keys 返回空数据",
		"evidence":      "已完成批量请求",
		"evidence_refs": []string{toolRef},
	}); err != nil {
		t.Fatalf("结构化 HTTP case 有工具证据应允许: %v", err)
	}
}

func TestExecutableHintCreatesCoverageCase(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: "asset-hint", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "提示资产", Kind: "url", Value: "https://hint.example/",
		Status: "active", Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	out, err := invokeProjectTool(t, service, ctx, "project_add_hint", map[string]interface{}{
		"title":              "验证 getkeys 批量读取",
		"detail":             "使用已知 keys 验证配置读取",
		"asset_id":           "asset-hint",
		"requires_execution": true,
		"coverage_spec":      `{"kind":"http","method":"GET","endpoint":"https://hint.example/api/getkeys","authContext":"anonymous","parameter":"keys","caseKind":"batch"}`,
	})
	if err != nil || !strings.Contains(out, "coverage case") {
		t.Fatalf("可执行 hint 未创建 case: out=%s err=%v", out, err)
	}
	items, err := service.db.ListProjectHypotheses(ctx, "project-tools", "untested", 20)
	if err != nil || len(items) != 1 || items[0].CoverageKey == "" {
		t.Fatalf("可执行 hint case 未入库: %+v err=%v", items, err)
	}
}
