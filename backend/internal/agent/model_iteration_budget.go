package agent

import (
	"context"
	"fmt"
	"math"
	"sync"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

type modelIterationBudgetState struct {
	mu                    sync.Mutex
	limit                 int
	warnAt                int
	checkpointAt          int
	checkpointCalls       int
	lastCheckpointWarning int
	checkpointHook        func(context.Context, int) error
	calls                 int
	warned                bool
	exhausted             bool
}

type modelIterationBudget struct {
	inner model.ToolCallingChatModel
	state *modelIterationBudgetState
}

func newModelIterationBudget(limit int) *modelIterationBudgetState {
	warnAt := 0
	if limit > 0 {
		reserve := max(1, int(math.Ceil(float64(limit)*0.02)))
		warnAt = limit - reserve
		if warnAt < 1 {
			warnAt = 1
		}
	}
	checkpointAt := 0
	if limit > 0 {
		checkpointAt = max(1, int(math.Ceil(float64(limit)*0.8)))
	}
	return &modelIterationBudgetState{
		limit:           limit,
		warnAt:          warnAt,
		checkpointAt:    checkpointAt,
		checkpointCalls: 100,
	}
}

func (s *modelIterationBudgetState) IsExhausted() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exhausted
}

func (s *modelIterationBudgetState) SetCheckpointHook(
	hook func(context.Context, int) error,
) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.checkpointHook = hook
	s.mu.Unlock()
}

func wrapModelIterationBudget(
	inner model.ToolCallingChatModel,
	state *modelIterationBudgetState,
) model.ToolCallingChatModel {
	if inner == nil || state == nil || state.limit <= 0 {
		return inner
	}
	return &modelIterationBudget{inner: inner, state: state}
}

func (m *modelIterationBudget) WithTools(
	tools []*schema.ToolInfo,
) (model.ToolCallingChatModel, error) {
	inner, err := m.inner.WithTools(tools)
	if err != nil {
		return nil, err
	}
	return &modelIterationBudget{inner: inner, state: m.state}, nil
}

func (m *modelIterationBudget) Generate(
	ctx context.Context,
	input []*schema.Message,
	opts ...model.Option,
) (*schema.Message, error) {
	messages, err := m.prepare(ctx, input)
	if err != nil {
		return nil, err
	}
	return m.inner.Generate(ctx, messages, opts...)
}

func (m *modelIterationBudget) Stream(
	ctx context.Context,
	input []*schema.Message,
	opts ...model.Option,
) (*schema.StreamReader[*schema.Message], error) {
	messages, err := m.prepare(ctx, input)
	if err != nil {
		return nil, err
	}
	return m.inner.Stream(ctx, messages, opts...)
}

func (m *modelIterationBudget) prepare(
	ctx context.Context,
	input []*schema.Message,
) ([]*schema.Message, error) {
	m.state.mu.Lock()
	if m.state.calls >= m.state.limit {
		m.state.exhausted = true
		m.state.mu.Unlock()
		return nil, fmt.Errorf("%w: Agent iteration budget exhausted", adk.ErrExceedMaxIterations)
	}
	m.state.calls++
	call := m.state.calls
	checkpointDue := m.checkpointDueLocked(call)
	finalWarningDue := !m.state.warned &&
		m.state.warnAt > 0 &&
		call >= m.state.warnAt
	if finalWarningDue {
		m.state.warned = true
	}
	hook := m.state.checkpointHook
	m.state.mu.Unlock()

	updateTaskMemoryIteration(ctx, call)
	hookErr := error(nil)
	if checkpointDue && hook != nil {
		hookErr = hook(ctx, call)
	}
	if finalWarningDue {
		warning := fmt.Sprintf(
			"【系统预算提醒】本次 Agent 迭代预算仅剩 %d 轮（已使用 %d/%d）。立即停止扩展和低价值尝试，开始统计当前已完成工作、已验证结论、关键证据、未完成项和阻塞原因；在不调用新工具的前提下尽快给出可交付总结并结束任务。",
			m.state.limit-call,
			call,
			m.state.limit,
		)
		if checkpointDue && hookErr != nil {
			warning += "\n服务端自动阶段检查点保存失败，平台将在任务结束时写入终态摘要。"
		}
		return append(input, schema.UserMessage(warning)), nil
	}
	if !checkpointDue {
		return input, nil
	}
	if hookErr == nil && hook != nil {
		return append(input, schema.UserMessage(fmt.Sprintf(
			"【任务工作记忆守卫】第 %d 轮自动阶段检查点已由服务端保存。请调用 task_plan_update 更新当前计划；如需补充成果，调用 task_checkpoint_write。完成后继续执行，不要回读全部历史。",
			call,
		))), nil
	}
	return append(input, schema.UserMessage(fmt.Sprintf(
		"【任务工作记忆守卫】当前已执行 %d 轮，自动检查点未成功保存。立即调用 task_checkpoint_write 总结已完成事项、关键证据、阻塞、决策和下一步，并调用 task_plan_update 更新计划；完成后继续执行。",
		call,
	))), nil
}

func (m *modelIterationBudget) checkpointDueLocked(call int) bool {
	if m == nil || m.state == nil || call <= 0 {
		return false
	}
	periodic := m.state.checkpointCalls > 0 &&
		call%m.state.checkpointCalls == 0
	atBudgetThreshold := m.state.checkpointAt > 0 &&
		call == m.state.checkpointAt
	if (!periodic && !atBudgetThreshold) ||
		m.state.lastCheckpointWarning == call {
		return false
	}
	m.state.lastCheckpointWarning = call
	return true
}
