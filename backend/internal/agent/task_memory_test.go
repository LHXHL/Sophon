package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"sophon/internal/database"
	"sophon/internal/execctx"

	"github.com/cloudwego/eino/components/tool"
)

func TestTaskMemoryToolsPersistScopeAndRedact(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	ctx = withTaskMemoryIteration(ctx)
	updateTaskMemoryIteration(ctx, 12)
	tools := newTaskMemoryTools(service)
	planTool := findSubAgentTool(t, tools, taskPlanUpdateToolName)
	output, err := planTool.InvokableRun(ctx, `{
		"summary":"阶段计划 token=super-secret",
		"payload":{
			"objective":"完成测试",
			"currentFocus":"验证入口",
			"completed":["完成侦察"],
			"evidence":["fact:f-1"],
			"decisions":["只读验证"],
			"blockers":[],
			"nextSteps":["验证参数"]
		}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "super-secret") {
		t.Fatalf("任务记忆工具输出泄露敏感值: %s", output)
	}
	item, err := service.db.GetLatestAgentTaskMemory(
		ctx,
		"user-1",
		"project-tools",
		"main:conv-tools",
		database.AgentTaskRecordPlan,
	)
	if err != nil {
		t.Fatal(err)
	}
	if item == nil || strings.Contains(item.Summary, "super-secret") ||
		item.TaskType != database.AgentTaskTypeMain ||
		item.AgentRole != "mainagent" ||
		item.Iteration != 12 {
		t.Fatalf("任务计划写入错误: %+v", item)
	}
	brief := service.taskMemoryBriefing(ctx, "conv-tools", "user-1")
	if !strings.Contains(brief, "任务工作记忆") ||
		!strings.Contains(brief, "完成测试") ||
		strings.Contains(brief, "super-secret") {
		t.Fatalf("任务记忆上下文错误: %s", brief)
	}
	if err := service.ensureTaskFinalMemory(
		ctx,
		database.AgentTaskStatusCompleted,
		"任务最终完成",
	); err != nil {
		t.Fatal(err)
	}
	final, err := service.db.GetLatestAgentTaskMemory(
		ctx,
		"user-1",
		"project-tools",
		"main:conv-tools",
		database.AgentTaskRecordFinal,
	)
	if err != nil {
		t.Fatal(err)
	}
	if final == nil || final.Status != database.AgentTaskStatusCompleted {
		t.Fatalf("自动最终总结未写入: %+v", final)
	}
}

func TestWorkerTaskMemoryRequiresHypothesis(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	workerCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "worker-1", Kind: "worker", Depth: 1,
	})
	planTool := findSubAgentTool(t, []tool.BaseTool{service.taskMemoryWriteTool(
		taskPlanUpdateToolName,
		"计划",
		database.AgentTaskRecordPlan,
	)}, taskPlanUpdateToolName)
	_, err := planTool.InvokableRun(workerCtx, `{
		"summary":"计划",
		"payload":{"objective":"任务","currentFocus":"入口","completed":[],"evidence":[],"decisions":[],"blockers":[],"nextSteps":[]}
	}`)
	if err == nil || !strings.Contains(err.Error(), "hypothesis") {
		t.Fatalf("缺少 hypothesis 的 Worker 应拒绝写入，实际: %v", err)
	}
}

func TestTaskMemoryGetReturnsLatestRecords(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	planTool := findSubAgentTool(t, newTaskMemoryTools(service), taskPlanUpdateToolName)
	if _, err := planTool.InvokableRun(ctx, `{
		"summary":"计划",
		"payload":{"objective":"任务","currentFocus":"入口","completed":[],"evidence":[],"decisions":[],"blockers":[],"nextSteps":["下一步"]}
	}`); err != nil {
		t.Fatal(err)
	}
	getTool := findSubAgentTool(t, newTaskMemoryTools(service), taskMemoryGetToolName)
	output, err := getTool.InvokableRun(ctx, `{"record_type":"all"}`)
	if err != nil {
		t.Fatal(err)
	}
	var response map[string]interface{}
	if err := json.Unmarshal([]byte(output), &response); err != nil {
		t.Fatal(err)
	}
	if response[database.AgentTaskRecordPlan] == nil {
		t.Fatalf("task_memory_get 未返回计划: %s", output)
	}
}

func TestSanitizeTaskMemoryTextRedactsCommonSecrets(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		secret string
	}{
		{"json token", `{"token":"secret-token"}`, "secret-token"},
		{"json password", `{"password":"secret-password"}`, "secret-password"},
		{"authorization json", `{"Authorization":"Bearer secret-auth"}`, "secret-auth"},
		{"url query", `https://example.test/callback?token=secret-query&ok=1`, "secret-query"},
		{"authorization header", "Authorization: Bearer secret-header", "secret-header"},
		{"private key", "-----BEGIN PRIVATE KEY-----\nsecret-key\n-----END PRIVATE KEY-----", "secret-key"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			output := sanitizeTaskMemoryText(test.input)
			if strings.Contains(output, test.secret) {
				t.Fatalf("敏感值未脱敏: %s", output)
			}
			if !strings.Contains(output, "***") && !strings.Contains(output, "REDACTED") {
				t.Fatalf("输出缺少脱敏标记: %s", output)
			}
		})
	}
}

func TestPlannerTaskMemoryRequiresStableRunIdentity(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	missingCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
		Kind: "planner", Depth: 1,
	})
	if _, err := service.currentTaskMemoryIdentity(missingCtx); err == nil {
		t.Fatal("Planner 缺少运行实例标识时应拒绝任务记忆")
	}
	firstCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "planner-1", Kind: "planner", Depth: 1,
	})
	firstCtx = execctx.WithRunID(firstCtx, "run-main")
	secondCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
		ID: "planner-2", Kind: "planner", Depth: 1,
	})
	secondCtx = execctx.WithRunID(secondCtx, "run-main")
	first, err := service.currentTaskMemoryIdentity(firstCtx)
	if err != nil {
		t.Fatal(err)
	}
	second, err := service.currentTaskMemoryIdentity(secondCtx)
	if err != nil {
		t.Fatal(err)
	}
	if first.TaskKey == second.TaskKey ||
		!strings.Contains(first.TaskKey, "planner-1") ||
		!strings.Contains(second.TaskKey, "planner-2") {
		t.Fatalf("Planner 任务键未按运行标识隔离: %q %q", first.TaskKey, second.TaskKey)
	}
}

func TestTaskMemoryGuardCheckpointIsAutomaticAndDeduplicated(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	ctx = execctx.WithRunID(ctx, "run-guard")
	if err := service.writeTaskMemoryGuardCheckpoint(ctx, "模型迭代达到 32 轮", 32); err != nil {
		t.Fatal(err)
	}
	if err := service.writeTaskMemoryGuardCheckpoint(ctx, "模型迭代达到 32 轮", 32); err != nil {
		t.Fatal(err)
	}
	plan, err := service.db.GetLatestAgentTaskMemory(
		ctx, "user-1", "project-tools", "main:conv-tools", database.AgentTaskRecordPlan,
	)
	if err != nil || plan == nil {
		t.Fatalf("自动计划未写入: item=%+v err=%v", plan, err)
	}
	checkpoint, err := service.db.GetLatestAgentTaskMemory(
		ctx, "user-1", "project-tools", "main:conv-tools", database.AgentTaskRecordCheckpoint,
	)
	if err != nil || checkpoint == nil {
		t.Fatalf("自动检查点未写入: item=%+v err=%v", checkpoint, err)
	}
	if checkpoint.Iteration != 32 || checkpoint.SourceRef != "run-guard" || checkpoint.Version != 1 {
		t.Fatalf("自动检查点字段错误: %+v", checkpoint)
	}
	if err := service.ensureTaskFinalMemory(
		ctx, database.AgentTaskStatusCompleted, "任务完成",
	); err != nil {
		t.Fatal(err)
	}
	if err := service.writeTaskMemoryGuardCheckpoint(ctx, "任务结束后触发", 40); err != nil {
		t.Fatal(err)
	}
	_, total, err := service.db.ListAgentTaskMemoryHistory(ctx, database.AgentTaskMemoryFilter{
		OwnerUserID: "user-1", ProjectID: "project-tools",
		TaskKey: "main:conv-tools", RecordType: database.AgentTaskRecordCheckpoint,
		Limit: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 {
		t.Fatalf("同一运行同一轮检查点不应重复，且终态后不应追加，实际 %d", total)
	}
}

func TestTaskMemoryFinalWritesAfterContextCancellation(t *testing.T) {
	tests := []struct {
		name   string
		status string
	}{
		{"failed", database.AgentTaskStatusFailed},
		{"blocked", database.AgentTaskStatusBlocked},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service, ctx := openProjectToolService(t, true)
			workerCtx := execctx.WithSubagent(ctx, execctx.SubagentInfo{
				ID: "worker-" + test.name, Kind: "worker", Depth: 1,
				HypothesisID: "hypothesis-" + test.name,
			})
			canceledCtx, cancel := context.WithCancel(workerCtx)
			cancel()
			if err := service.ensureTaskFinalMemory(
				canceledCtx, test.status, "运行异常，已保留当前进度",
			); err != nil {
				t.Fatal(err)
			}
			item, err := service.db.GetLatestAgentTaskMemory(
				ctx,
				"user-1",
				"project-tools",
				"worker:hypothesis-"+test.name,
				database.AgentTaskRecordFinal,
			)
			if err != nil || item == nil || item.Status != test.status {
				t.Fatalf("取消上下文下的终态未写入: item=%+v err=%v", item, err)
			}
		})
	}
}
