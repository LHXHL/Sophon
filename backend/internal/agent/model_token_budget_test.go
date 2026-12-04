package agent

import (
	"context"
	"errors"
	"testing"

	"github.com/cloudwego/eino/schema"
)

func TestModelTokenBudgetWarnsOnceAtTwoPercentRemaining(t *testing.T) {
	base := &recordingModel{}
	wrapped := wrapModelTokenBudget(base)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	budget := &runTokenBudget{limit: 1000, cancel: cancel}
	ctx = context.WithValue(ctx, runTokenBudgetKey{}, budget)

	_, _ = wrapped.Generate(ctx, []*schema.Message{schema.UserMessage("prepare")})
	budget.add(979)
	if _, err := wrapped.Generate(ctx, []*schema.Message{schema.UserMessage("continue")}); err != nil {
		t.Fatalf("预警前调用不应失败: %v", err)
	}
	if inputContains(base.inputs[len(base.inputs)-1], "系统 Token 预算提醒") {
		t.Fatal("预算剩余超过 2% 时不应提醒")
	}

	budget.add(1)
	if _, err := wrapped.Generate(ctx, []*schema.Message{schema.UserMessage("continue")}); err != nil {
		t.Fatalf("预警调用不应失败: %v", err)
	}
	if !inputContains(base.inputs[len(base.inputs)-1], "系统 Token 预算提醒") ||
		!inputContains(base.inputs[len(base.inputs)-1], "禁止调用新工具") {
		t.Fatal("预算剩余 2% 时应要求停止扩展并总结")
	}

	if _, err := wrapped.Generate(ctx, []*schema.Message{schema.UserMessage("continue")}); err != nil {
		t.Fatalf("重复调用不应失败: %v", err)
	}
	if inputContains(base.inputs[len(base.inputs)-1], "系统 Token 预算提醒") {
		t.Fatal("Token 预算提醒只应注入一次")
	}
}

func TestTokenBudgetSummaryContextIgnoresExhaustedCancellation(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	budget := &runTokenBudget{limit: 10, cancel: cancel}
	parent = context.WithValue(parent, runTokenBudgetKey{}, budget)
	budget.add(10)
	if !errors.Is(parent.Err(), context.Canceled) {
		t.Fatal("测试前置条件错误：原上下文应已被 Token 预算取消")
	}

	summaryCtx, summaryCancel := tokenBudgetSummaryContext(parent)
	defer summaryCancel()
	if summaryCtx.Err() != nil {
		t.Fatalf("总结上下文不应继承预算取消: %v", summaryCtx.Err())
	}
	if limit := runTokenBudgetFromContext(summaryCtx).limit; limit != 0 {
		t.Fatalf("总结上下文应使用独立预算，实际 limit=%d", limit)
	}
}

func TestTokenBudgetStopsStartingAnotherSegmentAtNinetyEightPercent(t *testing.T) {
	budget := &runTokenBudget{limit: 1000}
	budget.add(979)
	if budget.shouldSynthesize() {
		t.Fatal("98% 之前不应进入收尾")
	}
	budget.add(1)
	if !budget.shouldSynthesize() {
		t.Fatal("达到 98% 后应进入收尾")
	}
}

func TestTokenBudgetInjectsTaskMemoryCheckpointAtSixtyPercent(t *testing.T) {
	base := &recordingModel{}
	wrapped := wrapModelTokenBudget(base)
	ctx := context.WithValue(context.Background(), runTokenBudgetKey{}, &runTokenBudget{limit: 1000})
	budget := runTokenBudgetFromContext(ctx)
	budget.add(600)
	if _, err := wrapped.Generate(ctx, []*schema.Message{schema.UserMessage("continue")}); err != nil {
		t.Fatal(err)
	}
	if !inputContains(base.inputs[len(base.inputs)-1], "任务工作记忆守卫") ||
		!inputContains(base.inputs[len(base.inputs)-1], "task_plan_update") {
		t.Fatal("Token 达到 60% 时应注入任务记忆检查点守卫")
	}
	if _, err := wrapped.Generate(ctx, []*schema.Message{schema.UserMessage("continue")}); err != nil {
		t.Fatal(err)
	}
	if inputContains(base.inputs[len(base.inputs)-1], "任务工作记忆守卫") {
		t.Fatal("Token 检查点守卫只应注入一次")
	}
}

func TestTokenBudgetFinalWarningSavesCheckpointWithoutToolDemand(t *testing.T) {
	base := &recordingModel{}
	wrapped := wrapModelTokenBudget(base)
	budget := &runTokenBudget{limit: 1000}
	hookCalls := 0
	budget.SetCheckpointHook(func(context.Context) error {
		hookCalls++
		return nil
	})
	ctx := context.WithValue(context.Background(), runTokenBudgetKey{}, budget)
	budget.add(980)
	if _, err := wrapped.Generate(ctx, []*schema.Message{schema.UserMessage("continue")}); err != nil {
		t.Fatal(err)
	}
	input := base.inputs[len(base.inputs)-1]
	if hookCalls != 1 {
		t.Fatalf("达到收尾阈值时应保存一次自动检查点，实际 %d", hookCalls)
	}
	if !inputContains(input, "系统 Token 预算提醒") ||
		!inputContains(input, "禁止调用新工具") {
		t.Fatal("达到 98% 时应要求停止扩展并总结")
	}
	if inputContains(input, "task_checkpoint_write") {
		t.Fatal("收尾提醒不能同时要求调用任务记忆工具")
	}
}

func TestWrapModelTokenBudgetWithToolsSharesContextBudget(t *testing.T) {
	base := &recordingModel{}
	first := wrapModelTokenBudget(base)
	second, err := first.WithTools([]*schema.ToolInfo{})
	if err != nil {
		t.Fatalf("绑定工具失败: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	budget := &runTokenBudget{limit: 100, cancel: cancel}
	ctx = context.WithValue(ctx, runTokenBudgetKey{}, budget)
	budget.add(98)

	if _, err := second.Generate(ctx, []*schema.Message{schema.UserMessage("summarize")}); err != nil {
		t.Fatalf("Generate 调用失败: %v", err)
	}
	if !inputContains(base.inputs[len(base.inputs)-1], "系统 Token 预算提醒") {
		t.Fatal("WithTools 后仍应共享 Token 预算提醒")
	}
}

func TestModelTokenBudgetRepairsMalformedToolCallArguments(t *testing.T) {
	base := &recordingModel{}
	wrapped := wrapModelTokenBudget(base)
	original := []*schema.Message{
		schema.AssistantMessage("", []schema.ToolCall{
			{
				ID:   "valid",
				Type: "function",
				Function: schema.FunctionCall{
					Name:      "valid_tool",
					Arguments: `{"value":1}`,
				},
			},
			{
				ID:   "truncated",
				Type: "function",
				Function: schema.FunctionCall{
					Name:      "truncated_tool",
					Arguments: `{"value":`,
				},
			},
			{
				ID:   "empty",
				Type: "function",
				Function: schema.FunctionCall{
					Name:      "empty_tool",
					Arguments: "",
				},
			},
			{
				ID:   "array",
				Type: "function",
				Function: schema.FunctionCall{
					Name:      "array_tool",
					Arguments: `["not","an","object"]`,
				},
			},
		}),
	}
	if _, err := wrapped.Generate(context.Background(), original); err != nil {
		t.Fatalf("Generate 调用失败: %v", err)
	}
	if len(base.inputs) != 1 || len(base.inputs[0]) != 1 {
		t.Fatalf("模型输入记录异常: %+v", base.inputs)
	}
	calls := base.inputs[0][0].ToolCalls
	if len(calls) != 4 ||
		calls[0].Function.Arguments != `{"value":1}` ||
		calls[1].Function.Arguments != "{}" ||
		calls[2].Function.Arguments != "{}" ||
		calls[3].Function.Arguments != "{}" {
		t.Fatalf("损坏的工具参数未修复: %+v", calls)
	}
	if original[0].ToolCalls[1].Function.Arguments != `{"value":` {
		t.Fatalf("不应修改 ADK 原始消息: %+v", original[0].ToolCalls)
	}
}
