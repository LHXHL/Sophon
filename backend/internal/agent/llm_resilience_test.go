package agent

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"sophon/internal/database"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

func TestGlobalLLMErrorIncludesGateway5xx(t *testing.T) {
	for _, message := range []string{
		"[NodeRunError] status code: 503",
		"ChatModel status code: 502",
		"模型网关 status code: 504",
		"LLM status code: 429",
		"model overloaded by provider",
	} {
		if !isGlobalLLMError(errors.New(message)) {
			t.Fatalf("%q 应识别为模型全局不可用", message)
		}
	}
}

func TestBareHTTP500IsNotTreatedAsGlobalModelFailure(t *testing.T) {
	if isGlobalLLMError(errors.New("target returned status code: 500")) {
		t.Fatal("普通目标 HTTP 500 不应触发全局模型熔断")
	}
}

func TestGlobalLLMErrorTripsCircuitAndDisablesRetry(t *testing.T) {
	service := newSubAgentTestService(t)
	service.resetLLMCircuit()
	err := errors.New("status code: 503: 没有可用的 LLM API Key")
	if !isGlobalLLMError(err) {
		t.Fatal("缺失 Key 应识别为全局错误")
	}
	if service.streamErrorRetryable(err) {
		t.Fatal("全局错误不应继续重试")
	}
	if err := service.checkLLMCircuit(); !isGlobalLLMError(err) {
		t.Fatalf("全局错误应打开熔断，实际 %v", err)
	}
	if !shouldRequeueWorkerFailure(database.ProjectTestResult{Attempts: 1}, err) {
		t.Fatal("全局模型错误应在执行上限内重新入队 Worker")
	}
	service.markLLMHealthy()
	if err := service.checkLLMCircuit(); err != nil {
		t.Fatalf("恢复后熔断应关闭: %v", err)
	}
}

type streamFallbackTestModel struct {
	streamCalls   atomic.Int64
	generateCalls atomic.Int64
}

func (m *streamFallbackTestModel) WithTools(_ []*schema.ToolInfo) (model.ToolCallingChatModel, error) {
	return m, nil
}

func (m *streamFallbackTestModel) Generate(
	_ context.Context,
	_ []*schema.Message,
	_ ...model.Option,
) (*schema.Message, error) {
	m.generateCalls.Add(1)
	return schema.AssistantMessage("非流式重试成功", nil), nil
}

func (m *streamFallbackTestModel) Stream(
	_ context.Context,
	_ []*schema.Message,
	_ ...model.Option,
) (*schema.StreamReader[*schema.Message], error) {
	m.streamCalls.Add(1)
	return nil, errors.New("failed to receive stream chunk: unexpected end of JSON input")
}

func TestStreamInterruptionFallsBackToNonStreamingOnce(t *testing.T) {
	service, usage, ctx := newConsumeTestEnv(t)
	testModel := &streamFallbackTestModel{}
	chatAgent, err := adk.NewChatModelAgent(ctx, &adk.ChatModelAgentConfig{
		Name:          "stream-fallback-test",
		Model:         testModel,
		MaxIterations: 1,
	})
	if err != nil {
		t.Fatalf("创建测试 Agent 失败: %v", err)
	}
	capture, err := service.runAgentWithStreamFallback(
		ctx,
		chatAgent,
		[]*schema.Message{schema.UserMessage("ping")},
		usage,
		nil,
	)
	if err != nil {
		t.Fatalf("非流式兜底应成功: %v", err)
	}
	if testModel.streamCalls.Load() != 1 || testModel.generateCalls.Load() != 1 {
		t.Fatalf(
			"兜底调用次数错误: stream=%d generate=%d",
			testModel.streamCalls.Load(),
			testModel.generateCalls.Load(),
		)
	}
	if capture == nil || capture.finalText() != "非流式重试成功" {
		t.Fatalf("兜底结果错误: %+v", capture)
	}
}

func TestStreamFallbackDoesNotReplayCompletedTools(t *testing.T) {
	capture := &runCapture{
		toolCalls:            map[string]bool{"call-1": true},
		toolCallCount:        1,
		completedToolResults: 1,
	}
	if canFallbackFromStreaming(
		capture,
		errors.New("failed to receive stream chunk: unexpected EOF"),
	) {
		t.Fatal("已经产生工具结果的流式失败不得自动重跑")
	}
}

func TestConfirmLLMKeyHealthyClearsCircuitAndKeyCooldown(t *testing.T) {
	service := &Service{}
	pool := newLLMKeyPool([]string{"key-a"}, "openai_compatible")
	pool.now = func() time.Time { return time.Unix(100, 0) }
	pool.markFailure(0, llmKeyFailureTransient, 0)
	service.llmKeys = pool
	service.llmCircuitUntil = time.Now().Add(time.Minute)
	service.llmCircuitReason = "模型网关 unavailable"

	service.ConfirmLLMKeyHealthy("key-a")

	if err := service.checkLLMCircuit(); err != nil {
		t.Fatalf("设置页探活成功后应关闭全局熔断: %v", err)
	}
	if snapshot := pool.snapshot(); snapshot.Cooling != 0 {
		t.Fatalf("已确认健康的 Key 不应继续冷却: %+v", snapshot)
	}
}
