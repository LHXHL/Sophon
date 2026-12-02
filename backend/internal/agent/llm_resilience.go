package agent

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"sophon/internal/redact"
)

const llmCircuitCooldown = 2 * time.Minute

var errLLMGloballyUnavailable = errors.New("LLM 全局不可用")

type llmGloballyUnavailableError struct {
	Reason string
}

func (e *llmGloballyUnavailableError) Error() string {
	reason := "模型服务全局不可用"
	if e != nil && strings.TrimSpace(e.Reason) != "" {
		reason = strings.TrimSpace(e.Reason)
	}
	return reason
}

func (e *llmGloballyUnavailableError) Unwrap() error {
	return errLLMGloballyUnavailable
}

func isGlobalLLMError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errLLMGloballyUnavailable) {
		return true
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{
		"没有可用的 llm api key",
		"no available llm api key",
		"missing llm api key",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	if !hasLLMModelContext(message) {
		return false
	}
	for _, marker := range []string{
		"status code: 401",
		"status code: 402",
		"status code: 403",
		"status code: 429",
		"status code: 500",
		"status code: 502",
		"status code: 503",
		"status code: 504",
		"gateway timeout",
		"service unavailable",
		"temporarily unavailable",
		"model overloaded",
		"overloaded",
		"payment required",
		"not_enough_balance",
		"insufficient_quota",
		"invalid api key",
		"authentication failed",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func hasLLMModelContext(message string) bool {
	for _, marker := range []string{
		"llm",
		"chatmodel",
		"noderunerror",
		"model gateway",
		"model overloaded",
		"模型网关",
		"模型服务",
		"planner 第",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func (s *Service) checkLLMCircuit() error {
	if s == nil {
		return nil
	}
	s.llmCircuitMu.Lock()
	defer s.llmCircuitMu.Unlock()
	if s.llmCircuitUntil.IsZero() || time.Now().After(s.llmCircuitUntil) {
		s.llmCircuitUntil = time.Time{}
		s.llmCircuitReason = ""
		return nil
	}
	return &llmGloballyUnavailableError{Reason: s.llmCircuitReason}
}

func (s *Service) observeLLMError(err error) error {
	if err == nil || s == nil || !isGlobalLLMError(err) {
		return err
	}
	reason := redactLLMErrorReason(err)
	var existing *llmGloballyUnavailableError
	if errors.As(err, &existing) {
		reason = strings.TrimSpace(existing.Error())
	}
	s.llmCircuitMu.Lock()
	s.llmCircuitUntil = time.Now().Add(llmCircuitCooldown)
	s.llmCircuitReason = reason
	s.llmCircuitMu.Unlock()
	if existing != nil {
		return err
	}
	return &llmGloballyUnavailableError{Reason: reason}
}

func (s *Service) markLLMHealthy() {
	if s == nil {
		return
	}
	s.llmCircuitMu.Lock()
	s.llmCircuitUntil = time.Time{}
	s.llmCircuitReason = ""
	s.llmCircuitMu.Unlock()
}

func (s *Service) resetLLMCircuit() {
	s.markLLMHealthy()
}

// ConfirmLLMKeyHealthy 将设置页已实测成功的 Key 同步给 Agent 运行态，
// 同时关闭因上一轮上游故障打开的全局熔断。
func (s *Service) ConfirmLLMKeyHealthy(key string) {
	if s == nil {
		return
	}
	s.markLLMHealthy()
	s.mu.RLock()
	pool := s.llmKeys
	s.mu.RUnlock()
	if pool != nil {
		pool.confirmHealthy(key)
	}
}

func (s *Service) streamErrorRetryable(err error) bool {
	if isGlobalLLMError(err) {
		_ = s.observeLLMError(err)
		return false
	}
	return streamErrorRetryable(err)
}

// IsLLMStreamError 判断错误是否来自流式响应传输中断。
func IsLLMStreamError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{
		"failed to receive stream chunk",
		"failed to stream tool call",
		"unexpected end of json input",
		"unexpected eof",
		"while reading body",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func isRecoverableOrchestrationModelError(err error) bool {
	if err == nil {
		return false
	}
	if isGlobalLLMError(err) {
		return true
	}
	if !streamErrorRetryable(err) {
		return false
	}
	return IsLLMStreamError(err) ||
		hasLLMModelContext(strings.ToLower(err.Error()))
}

func redactLLMErrorReason(err error) string {
	if err == nil {
		return ""
	}
	message := strings.TrimSpace(err.Error())
	for _, suffix := range []string{
		"，已重试 0 次",
		"，已尝试 0 次",
	} {
		message = strings.ReplaceAll(message, suffix, "")
	}
	message = redact.Text(message)
	return fmt.Sprintf("模型服务不可用，已暂停编排：%s", truncateProjectText(message, 800))
}
