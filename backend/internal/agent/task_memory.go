package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

const (
	taskMemoryGetToolName         = "task_memory_get"
	taskPlanUpdateToolName        = "task_plan_update"
	taskCheckpointWriteToolName   = "task_checkpoint_write"
	taskFinalWriteToolName        = "task_final_write"
	taskMemoryBriefMaxRunes       = 6000
	taskMemoryPayloadMaxBytes     = 16 << 10
	taskMemorySummaryMaxRunes     = 4000
	taskMemoryPayloadArrayMax     = 20
	taskMemoryPayloadFieldMax     = 1000
	taskMemoryToolHistoryPageSize = 20
)

const taskMemoryGuidance = `

任务工作记忆纪律：
- 多步骤任务开始前使用 task_plan_update 写计划，简单任务允许只有 1-3 步。
- 阶段完成、关键结论变化、出现真实阻塞或下一步明显变化时，使用 task_checkpoint_write。
- 任务完成、失败或阻塞后使用 task_final_write。
- 不要重复写入内容相同的计划或阶段成果。
- 用户要求总结当前工作时，先调用 task_memory_get；只有任务记忆缺少必要证据时，才读取原始记录。
- 任务记忆只保存结构化摘要和证据引用，不复制完整工具输出、源码或敏感凭据。`

type taskMemoryIdentity struct {
	ProjectID      string
	UserID         string
	ConversationID string
	TaskType       string
	AgentRole      string
	TaskKey        string
}

type taskMemoryIterationKey struct{}

type taskMemoryIterationState struct {
	value atomic.Int64
}

type taskMemoryPayload struct {
	Objective    string   `json:"objective"`
	CurrentFocus string   `json:"currentFocus"`
	Completed    []string `json:"completed"`
	Evidence     []string `json:"evidence"`
	Decisions    []string `json:"decisions"`
	Blockers     []string `json:"blockers"`
	NextSteps    []string `json:"nextSteps"`
}

var (
	taskMemoryQuotedSecretPattern = regexp.MustCompile(
		`(?i)("?(?:authorization|proxy-authorization|cookie|set-cookie|token|access_token|refresh_token|api[_-]?key|password|passwd|secret)"?\s*[:=]\s*)(")((?:\\.|[^"\\])*)(")`,
	)
	taskMemorySecretPattern = regexp.MustCompile(
		`(?i)("?(?:authorization|proxy-authorization|cookie|set-cookie|token|access_token|refresh_token|api[_-]?key|password|passwd|secret)"?\s*[:=]\s*)("?)([^",}\s;]+)`,
	)
	taskMemoryBearerPattern       = regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._~+/=-]+`)
	taskMemoryBasicPattern        = regexp.MustCompile(`(?i)\bbasic\s+[a-z0-9+/=]+`)
	taskMemoryURLSecretPattern    = regexp.MustCompile(`(?i)([?&](?:token|access_token|refresh_token|api[_-]?key|password|secret)=)[^&\s]+`)
	taskMemoryHeaderSecretPattern = regexp.MustCompile(`(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token):\s*.*$`)
	taskMemoryPrivateKeyPattern   = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
)

func newTaskMemoryTools(service *Service) []tool.BaseTool {
	return []tool.BaseTool{
		&jsonTool{
			name: taskMemoryGetToolName,
			desc: "读取当前任务的工作记忆：最新计划、阶段成果、最终总结或历史版本。",
			params: map[string]*schema.ParameterInfo{
				"record_type": stringEnumParam(
					"记录类型",
					[]string{"all", database.AgentTaskRecordPlan, database.AgentTaskRecordCheckpoint, database.AgentTaskRecordFinal},
					false,
				),
				"history": booleanParam("是否读取历史版本"),
				"limit":   integerParam("历史分页数量，最大 50"),
				"offset":  integerParam("历史分页偏移"),
			},
			run: func(ctx context.Context, raw string) (string, error) {
				var request struct {
					RecordType string `json:"record_type"`
					History    bool   `json:"history"`
					Limit      int    `json:"limit"`
					Offset     int    `json:"offset"`
				}
				if err := decodeToolArgs(raw, &request); err != nil {
					return "", err
				}
				identity, err := service.currentTaskMemoryIdentity(ctx)
				if err != nil {
					return "", err
				}
				recordType := strings.ToLower(strings.TrimSpace(request.RecordType))
				if recordType == "" {
					recordType = "all"
				}
				if request.History {
					if recordType == "all" {
						return "", fmt.Errorf("读取历史版本时必须指定 record_type")
					}
					limit := request.Limit
					if limit <= 0 || limit > 50 {
						limit = taskMemoryToolHistoryPageSize
					}
					items, total, err := service.db.ListAgentTaskMemoryHistory(ctx, database.AgentTaskMemoryFilter{
						OwnerUserID: identity.UserID,
						ProjectID:   identity.ProjectID,
						TaskKey:     identity.TaskKey,
						RecordType:  recordType,
						Limit:       limit,
						Offset:      max(0, request.Offset),
					})
					if err != nil {
						return "", err
					}
					historyItems := make([]map[string]interface{}, 0, len(items))
					for _, item := range items {
						historyItems = append(historyItems, map[string]interface{}{
							"id":         item.ID,
							"taskKey":    item.TaskKey,
							"recordType": item.RecordType,
							"version":    item.Version,
							"status":     item.Status,
							"summary":    item.Summary,
							"iteration":  item.Iteration,
							"createdAt":  item.CreatedAt,
						})
					}
					encoded, _ := json.Marshal(map[string]interface{}{
						"task_key": identity.TaskKey,
						"items":    historyItems,
						"total":    total,
					})
					return string(encoded), nil
				}
				result := map[string]interface{}{"task_key": identity.TaskKey}
				for _, kind := range []string{
					database.AgentTaskRecordPlan,
					database.AgentTaskRecordCheckpoint,
					database.AgentTaskRecordFinal,
				} {
					if recordType != "all" && recordType != kind {
						continue
					}
					item, err := service.db.GetLatestAgentTaskMemory(
						ctx,
						identity.UserID,
						identity.ProjectID,
						identity.TaskKey,
						kind,
					)
					if err != nil {
						return "", err
					}
					if item != nil {
						result[kind] = item
					}
				}
				encoded, _ := json.Marshal(result)
				return string(encoded), nil
			},
		},
		service.taskMemoryWriteTool(
			taskPlanUpdateToolName,
			"创建或更新当前任务计划，服务端自动生成版本。",
			database.AgentTaskRecordPlan,
		),
		service.taskMemoryWriteTool(
			taskCheckpointWriteToolName,
			"追加当前任务的阶段成果、关键判断、阻塞和下一步。",
			database.AgentTaskRecordCheckpoint,
		),
		service.taskMemoryWriteTool(
			taskFinalWriteToolName,
			"写入当前任务的最终总结；任务完成、失败或阻塞后必须调用。",
			database.AgentTaskRecordFinal,
		),
	}
}

func (s *Service) taskMemoryWriteTool(
	name string,
	description string,
	recordType string,
) tool.BaseTool {
	return &jsonTool{
		name: name,
		desc: description,
		params: map[string]*schema.ParameterInfo{
			"summary": stringParam("一句话任务摘要", true),
			"payload": {
				Type:     schema.Object,
				Desc:     "结构化任务状态：objective/currentFocus/completed/evidence/decisions/blockers/nextSteps",
				Required: true,
			},
			"status": stringEnumParam(
				"任务状态",
				[]string{
					database.AgentTaskStatusActive,
					database.AgentTaskStatusCompleted,
					database.AgentTaskStatusFailed,
					database.AgentTaskStatusBlocked,
				},
				false,
			),
		},
		run: func(ctx context.Context, raw string) (string, error) {
			var request struct {
				Summary string          `json:"summary"`
				Payload json.RawMessage `json:"payload"`
				Status  string          `json:"status"`
			}
			if err := decodeToolArgs(raw, &request); err != nil {
				return "", err
			}
			identity, err := s.currentTaskMemoryIdentity(ctx)
			if err != nil {
				return "", err
			}
			if recordType != database.AgentTaskRecordFinal {
				existingFinal, finalErr := s.db.GetLatestAgentTaskMemory(
					ctx,
					identity.UserID,
					identity.ProjectID,
					identity.TaskKey,
					database.AgentTaskRecordFinal,
				)
				if finalErr != nil {
					return "", finalErr
				}
				if existingFinal != nil &&
					(existingFinal.Status == database.AgentTaskStatusCompleted ||
						existingFinal.Status == database.AgentTaskStatusFailed ||
						existingFinal.Status == database.AgentTaskStatusBlocked) {
					return "", fmt.Errorf("任务已有最终总结，不能在原任务上继续写计划或阶段成果")
				}
			}
			payload, normalizedPayload, err := normalizeTaskMemoryPayload(request.Payload)
			if err != nil {
				return "", err
			}
			summary := sanitizeTaskMemoryText(request.Summary)
			if summary == "" {
				return "", fmt.Errorf("summary 不能为空")
			}
			if len([]rune(summary)) > taskMemorySummaryMaxRunes {
				return "", fmt.Errorf("summary 不能超过 %d 字符", taskMemorySummaryMaxRunes)
			}
			status := strings.ToLower(strings.TrimSpace(request.Status))
			if status == "" {
				status = database.AgentTaskStatusActive
			}
			if recordType == database.AgentTaskRecordFinal {
				switch status {
				case database.AgentTaskStatusCompleted,
					database.AgentTaskStatusFailed,
					database.AgentTaskStatusBlocked:
				default:
					return "", fmt.Errorf("final 状态必须是 completed、failed 或 blocked")
				}
			} else if status == database.AgentTaskStatusCompleted ||
				status == database.AgentTaskStatusFailed ||
				status == database.AgentTaskStatusBlocked {
				return "", fmt.Errorf("完成、失败或阻塞状态只能写入 task_final_write")
			}
			saved, err := s.db.AppendAgentTaskMemory(ctx, database.AgentTaskMemory{
				ProjectID:      identity.ProjectID,
				OwnerUserID:    identity.UserID,
				ConversationID: identity.ConversationID,
				TaskType:       identity.TaskType,
				AgentRole:      identity.AgentRole,
				TaskKey:        identity.TaskKey,
				RecordType:     recordType,
				Status:         status,
				Summary:        summary,
				PayloadJSON:    payload,
				Iteration:      currentTaskMemoryIteration(ctx),
				SourceRef:      strings.TrimSpace(execctx.RunID(ctx)),
			})
			if err != nil {
				return "", err
			}
			s.auditTaskMemory(ctx, identity, recordType, saved.Version, status, nil)
			encoded, _ := json.Marshal(map[string]interface{}{
				"item":    saved,
				"payload": normalizedPayload,
			})
			return string(encoded), nil
		},
	}
}

func (s *Service) currentTaskMemoryIdentity(ctx context.Context) (*taskMemoryIdentity, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("任务记忆服务不可用")
	}
	userID := strings.TrimSpace(execctx.UserID(ctx))
	conversationID := strings.TrimSpace(execctx.ConversationID(ctx))
	projectID := strings.TrimSpace(execctx.ProjectID(ctx))
	if userID == "" || conversationID == "" {
		return nil, fmt.Errorf("当前执行上下文缺少用户或会话")
	}
	if projectID == "" {
		conversation, err := s.db.GetConversation(ctx, conversationID, userID)
		if err != nil {
			return nil, err
		}
		projectID = strings.TrimSpace(conversation.ProjectID)
	}
	if projectID == "" {
		return nil, fmt.Errorf("当前会话未绑定项目")
	}
	info, _ := execctx.Subagent(ctx)
	switch strings.ToLower(strings.TrimSpace(info.Kind)) {
	case "planner":
		identityToken := strings.TrimSpace(info.ID)
		if identityToken == "" {
			identityToken = strings.TrimSpace(execctx.RunID(ctx))
		}
		if identityToken == "" {
			identityToken = strings.TrimSpace(execctx.MessageID(ctx))
		}
		if identityToken == "" {
			return nil, fmt.Errorf("Planner 任务记忆缺少运行标识")
		}
		return &taskMemoryIdentity{
			ProjectID: projectID, UserID: userID, ConversationID: conversationID,
			TaskType: database.AgentTaskTypePlanner, AgentRole: "planner",
			TaskKey: "planner:" + conversationID + ":" + identityToken,
		}, nil
	case "worker":
		hypothesisID := strings.TrimSpace(info.HypothesisID)
		if hypothesisID == "" {
			return nil, fmt.Errorf("Worker 任务记忆缺少当前 hypothesis")
		}
		return &taskMemoryIdentity{
			ProjectID: projectID, UserID: userID, ConversationID: conversationID,
			TaskType: database.AgentTaskTypeWorker, AgentRole: "worker",
			TaskKey: "worker:" + hypothesisID,
		}, nil
	default:
		return &taskMemoryIdentity{
			ProjectID: projectID, UserID: userID, ConversationID: conversationID,
			TaskType: database.AgentTaskTypeMain, AgentRole: "mainagent",
			TaskKey: "main:" + conversationID,
		}, nil
	}
}

func normalizeTaskMemoryPayload(raw json.RawMessage) (string, taskMemoryPayload, error) {
	var payload taskMemoryPayload
	if len(raw) == 0 || string(raw) == "null" {
		return "", payload, fmt.Errorf("payload 不能为空")
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil || object == nil {
		return "", payload, fmt.Errorf("payload 必须是 JSON 对象")
	}
	allowed := map[string]bool{
		"objective": true, "currentFocus": true, "completed": true, "evidence": true,
		"decisions": true, "blockers": true, "nextSteps": true,
	}
	for key := range object {
		if !allowed[key] {
			return "", payload, fmt.Errorf("payload 包含未知字段 %s", key)
		}
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", payload, fmt.Errorf("payload 格式不正确: %w", err)
	}
	payload.Objective = sanitizeTaskMemoryText(payload.Objective)
	payload.CurrentFocus = sanitizeTaskMemoryText(payload.CurrentFocus)
	payload.Completed = normalizeTaskMemoryList(payload.Completed)
	payload.Evidence = normalizeTaskMemoryList(payload.Evidence)
	payload.Decisions = normalizeTaskMemoryList(payload.Decisions)
	payload.Blockers = normalizeTaskMemoryList(payload.Blockers)
	payload.NextSteps = normalizeTaskMemoryList(payload.NextSteps)
	for name, value := range map[string]string{
		"objective":    payload.Objective,
		"currentFocus": payload.CurrentFocus,
	} {
		if len([]rune(value)) > taskMemoryPayloadFieldMax {
			return "", payload, fmt.Errorf("%s 不能超过 %d 字符", name, taskMemoryPayloadFieldMax)
		}
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", payload, err
	}
	if len(encoded) > taskMemoryPayloadMaxBytes {
		return "", payload, fmt.Errorf("payload 不能超过 16 KiB")
	}
	return string(encoded), payload, nil
}

func normalizeTaskMemoryList(values []string) []string {
	result := make([]string, 0, min(len(values), taskMemoryPayloadArrayMax))
	seen := map[string]bool{}
	for _, value := range values {
		value = sanitizeTaskMemoryText(value)
		if value == "" || seen[value] {
			continue
		}
		if len([]rune(value)) > taskMemoryPayloadFieldMax {
			value = string([]rune(value)[:taskMemoryPayloadFieldMax])
		}
		seen[value] = true
		result = append(result, value)
		if len(result) >= taskMemoryPayloadArrayMax {
			break
		}
	}
	return result
}

func sanitizeTaskMemoryText(value string) string {
	value = strings.TrimSpace(value)
	value = taskMemoryPrivateKeyPattern.ReplaceAllString(value, "[REDACTED PRIVATE KEY]")
	value = taskMemoryHeaderSecretPattern.ReplaceAllString(value, "$1: ***")
	value = taskMemoryURLSecretPattern.ReplaceAllString(value, "$1***")
	value = taskMemoryQuotedSecretPattern.ReplaceAllString(value, "$1$2***$4")
	value = taskMemorySecretPattern.ReplaceAllString(value, "$1$2***")
	value = taskMemoryBearerPattern.ReplaceAllString(value, "Bearer ***")
	return taskMemoryBasicPattern.ReplaceAllString(value, "Basic ***")
}

func withTaskMemoryIteration(ctx context.Context) context.Context {
	return context.WithValue(ctx, taskMemoryIterationKey{}, &taskMemoryIterationState{})
}

func updateTaskMemoryIteration(ctx context.Context, iteration int) {
	if state, ok := ctx.Value(taskMemoryIterationKey{}).(*taskMemoryIterationState); ok && iteration > 0 {
		for {
			current := state.value.Load()
			if int64(iteration) <= current || state.value.CompareAndSwap(current, int64(iteration)) {
				return
			}
		}
	}
}

func currentTaskMemoryIteration(ctx context.Context) int {
	state, _ := ctx.Value(taskMemoryIterationKey{}).(*taskMemoryIterationState)
	if state == nil {
		return 0
	}
	return int(state.value.Load())
}

func (s *Service) taskMemoryBriefing(
	ctx context.Context,
	conversationID string,
	userID string,
) string {
	identity, err := s.currentTaskMemoryIdentity(ctx)
	if err != nil ||
		identity.ConversationID != strings.TrimSpace(conversationID) ||
		identity.UserID != strings.TrimSpace(userID) {
		return ""
	}
	latest := map[string]*database.AgentTaskMemory{}
	for _, recordType := range []string{
		database.AgentTaskRecordPlan,
		database.AgentTaskRecordCheckpoint,
		database.AgentTaskRecordFinal,
	} {
		item, loadErr := s.db.GetLatestAgentTaskMemory(
			ctx,
			identity.UserID,
			identity.ProjectID,
			identity.TaskKey,
			recordType,
		)
		if loadErr != nil {
			log.Printf("agent task memory load failed task=%s type=%s: %v", identity.TaskKey, recordType, loadErr)
			return ""
		}
		latest[recordType] = item
	}
	if latest[database.AgentTaskRecordPlan] == nil &&
		latest[database.AgentTaskRecordCheckpoint] == nil &&
		latest[database.AgentTaskRecordFinal] == nil {
		return ""
	}
	var builder strings.Builder
	builder.WriteString("\n\n【任务工作记忆】\n")
	builder.WriteString("- 任务键：")
	builder.WriteString(identity.TaskKey)
	builder.WriteString("\n")
	if plan := latest[database.AgentTaskRecordPlan]; plan != nil {
		builder.WriteString(renderTaskMemoryRecord("当前计划", plan))
	}
	if checkpoint := latest[database.AgentTaskRecordCheckpoint]; checkpoint != nil {
		builder.WriteString(renderTaskMemoryRecord("最新阶段成果", checkpoint))
	}
	if final := latest[database.AgentTaskRecordFinal]; final != nil {
		builder.WriteString(renderTaskMemoryRecord("最终总结", final))
	}
	return truncateRunes(builder.String(), taskMemoryBriefMaxRunes)
}

func renderTaskMemoryRecord(label string, item *database.AgentTaskMemory) string {
	if item == nil {
		return ""
	}
	var payload taskMemoryPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
		return fmt.Sprintf("- %s：%s\n", label, item.Summary)
	}
	var builder strings.Builder
	builder.WriteString("- ")
	builder.WriteString(label)
	builder.WriteString("（v")
	builder.WriteString(fmt.Sprintf("%d", item.Version))
	builder.WriteString("，")
	builder.WriteString(item.Status)
	builder.WriteString("）：")
	builder.WriteString(item.Summary)
	builder.WriteString("\n")
	appendLine := func(name string, value string) {
		value = strings.TrimSpace(value)
		if value != "" {
			builder.WriteString("  ")
			builder.WriteString(name)
			builder.WriteString("：")
			builder.WriteString(value)
			builder.WriteString("\n")
		}
	}
	appendList := func(name string, values []string, limit int) {
		if len(values) == 0 {
			return
		}
		if len(values) > limit {
			values = values[:limit]
		}
		builder.WriteString("  ")
		builder.WriteString(name)
		builder.WriteString("：")
		builder.WriteString(strings.Join(values, "；"))
		builder.WriteString("\n")
	}
	appendLine("目标", payload.Objective)
	appendLine("当前重点", payload.CurrentFocus)
	appendList("已完成", payload.Completed, 6)
	appendList("关键证据", payload.Evidence, 6)
	appendList("关键决策", payload.Decisions, 4)
	appendList("阻塞", payload.Blockers, 4)
	appendList("下一步", payload.NextSteps, 6)
	return builder.String()
}

func (s *Service) auditTaskMemory(
	ctx context.Context,
	identity *taskMemoryIdentity,
	recordType string,
	version int,
	status string,
	writeErr error,
) {
	if s == nil || s.db == nil || identity == nil {
		return
	}
	result := "success"
	detail := fmt.Sprintf(
		"task=%s type=%s role=%s version=%d status=%s",
		identity.TaskKey,
		recordType,
		identity.AgentRole,
		version,
		status,
	)
	if writeErr != nil {
		result = "failed"
		detail += " error=" + truncateProjectText(writeErr.Error(), 300)
	}
	username := identity.UserID
	if user, err := s.db.GetUserByID(ctx, identity.UserID); err == nil && user != nil {
		username = user.Username
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := s.db.AddAuditLog(writeCtx, database.AuditLog{
		UserID: identity.UserID, Username: username,
		Action:       "agent.task_memory." + recordType,
		ResourceType: "project", ResourceID: identity.ProjectID,
		Result: result, Detail: detail,
	}); err != nil {
		log.Printf("agent task memory audit failed task=%s type=%s: %v", identity.TaskKey, recordType, err)
	}
}

func (s *Service) ensureTaskFinalMemory(
	ctx context.Context,
	status string,
	summary string,
) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	identity, err := s.currentTaskMemoryIdentity(ctx)
	if err != nil {
		return nil
	}
	existing, err := s.db.GetLatestAgentTaskMemory(
		ctx,
		identity.UserID,
		identity.ProjectID,
		identity.TaskKey,
		database.AgentTaskRecordFinal,
	)
	if err != nil || existing != nil {
		return err
	}
	plan, err := s.db.GetLatestAgentTaskMemory(
		ctx,
		identity.UserID,
		identity.ProjectID,
		identity.TaskKey,
		database.AgentTaskRecordPlan,
	)
	if err != nil {
		return err
	}
	checkpoint, err := s.db.GetLatestAgentTaskMemory(
		ctx,
		identity.UserID,
		identity.ProjectID,
		identity.TaskKey,
		database.AgentTaskRecordCheckpoint,
	)
	if err != nil {
		return err
	}
	payload := taskMemoryPayload{}
	if checkpoint != nil {
		_ = json.Unmarshal([]byte(checkpoint.PayloadJSON), &payload)
	} else if plan != nil {
		_ = json.Unmarshal([]byte(plan.PayloadJSON), &payload)
	}
	if strings.TrimSpace(payload.Objective) == "" && plan != nil {
		payload.Objective = plan.Summary
	}
	status = normalizeTaskFinalStatus(status)
	summary = sanitizeTaskMemoryText(summary)
	if summary == "" {
		summary = "任务已结束"
	}
	if strings.TrimSpace(payload.Objective) == "" {
		payload.Objective = summary
	}
	summary = truncateRunes(summary, taskMemorySummaryMaxRunes)
	payloadJSON, _, err := normalizeTaskMemoryPayload(mustJSONRaw(payload))
	if err != nil {
		return err
	}
	saved, err := s.db.AppendAgentTaskMemory(ctx, database.AgentTaskMemory{
		ProjectID:      identity.ProjectID,
		OwnerUserID:    identity.UserID,
		ConversationID: identity.ConversationID,
		TaskType:       identity.TaskType,
		AgentRole:      identity.AgentRole,
		TaskKey:        identity.TaskKey,
		RecordType:     database.AgentTaskRecordFinal,
		Status:         status,
		Summary:        summary,
		PayloadJSON:    payloadJSON,
		Iteration:      currentTaskMemoryIteration(ctx),
		SourceRef:      strings.TrimSpace(execctx.RunID(ctx)),
	})
	if err != nil {
		return err
	}
	s.auditTaskMemory(ctx, identity, database.AgentTaskRecordFinal, saved.Version, status, nil)
	return nil
}

func (s *Service) writeTaskMemoryGuardCheckpoint(
	ctx context.Context,
	reason string,
	iteration int,
) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	identity, err := s.currentTaskMemoryIdentity(ctx)
	if err != nil {
		return err
	}
	final, err := s.db.GetLatestAgentTaskMemory(
		ctx,
		identity.UserID,
		identity.ProjectID,
		identity.TaskKey,
		database.AgentTaskRecordFinal,
	)
	if err != nil || final != nil {
		return err
	}
	plan, err := s.db.GetLatestAgentTaskMemory(
		ctx,
		identity.UserID,
		identity.ProjectID,
		identity.TaskKey,
		database.AgentTaskRecordPlan,
	)
	if err != nil {
		return err
	}
	checkpoint, err := s.db.GetLatestAgentTaskMemory(
		ctx,
		identity.UserID,
		identity.ProjectID,
		identity.TaskKey,
		database.AgentTaskRecordCheckpoint,
	)
	if err != nil {
		return err
	}
	runID := strings.TrimSpace(execctx.RunID(ctx))
	if checkpoint != nil && runID != "" &&
		checkpoint.SourceRef == runID && checkpoint.Iteration == iteration {
		return nil
	}
	if plan == nil {
		objective := "当前任务"
		if messages, loadErr := s.db.GetContextMessages(ctx, identity.ConversationID, 20); loadErr == nil {
			if message, ok := latestUserMessageRecord(messages); ok {
				objective = truncateProjectText(message.Content, taskMemoryPayloadFieldMax)
			}
		}
		payloadJSON, _, normalizeErr := normalizeTaskMemoryPayload(mustJSONRaw(taskMemoryPayload{
			Objective:    objective,
			CurrentFocus: "自动建立任务计划",
			NextSteps:    []string{"继续完成当前任务并补充人工计划"},
		}))
		if normalizeErr != nil {
			return normalizeErr
		}
		createdPlan, createErr := s.db.AppendAgentTaskMemory(ctx, database.AgentTaskMemory{
			ProjectID: identity.ProjectID, OwnerUserID: identity.UserID,
			ConversationID: identity.ConversationID, TaskType: identity.TaskType,
			AgentRole: identity.AgentRole, TaskKey: identity.TaskKey,
			RecordType: database.AgentTaskRecordPlan, Status: database.AgentTaskStatusActive,
			Summary:     "自动任务计划：" + truncateProjectText(objective, 500),
			PayloadJSON: payloadJSON, Iteration: iteration, SourceRef: runID,
		})
		if createErr != nil {
			return createErr
		}
		s.auditTaskMemory(ctx, identity, database.AgentTaskRecordPlan, createdPlan.Version, database.AgentTaskStatusActive, nil)
		plan = createdPlan
	}
	payload := taskMemoryPayload{}
	if checkpoint != nil {
		_ = json.Unmarshal([]byte(checkpoint.PayloadJSON), &payload)
	} else if plan != nil {
		_ = json.Unmarshal([]byte(plan.PayloadJSON), &payload)
	}
	if strings.TrimSpace(payload.Objective) == "" && plan != nil {
		payload.Objective = plan.Summary
	}
	payload.CurrentFocus = "自动阶段检查点"
	if strings.TrimSpace(reason) != "" {
		payload.Blockers = normalizeTaskMemoryList(append(payload.Blockers, "触发原因："+reason))
	}
	payloadJSON, _, err := normalizeTaskMemoryPayload(mustJSONRaw(payload))
	if err != nil {
		return err
	}
	saved, err := s.db.AppendAgentTaskMemory(ctx, database.AgentTaskMemory{
		ProjectID: identity.ProjectID, OwnerUserID: identity.UserID,
		ConversationID: identity.ConversationID, TaskType: identity.TaskType,
		AgentRole: identity.AgentRole, TaskKey: identity.TaskKey,
		RecordType: database.AgentTaskRecordCheckpoint, Status: database.AgentTaskStatusActive,
		Summary:     "自动阶段检查点：" + truncateProjectText(reason, 500),
		PayloadJSON: payloadJSON, Iteration: iteration, SourceRef: runID,
	})
	if err != nil {
		return err
	}
	s.auditTaskMemory(ctx, identity, database.AgentTaskRecordCheckpoint, saved.Version, database.AgentTaskStatusActive, nil)
	return nil
}

func normalizeTaskFinalStatus(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case database.AgentTaskStatusCompleted:
		return database.AgentTaskStatusCompleted
	case database.AgentTaskStatusBlocked:
		return database.AgentTaskStatusBlocked
	default:
		return database.AgentTaskStatusFailed
	}
}

func mustJSONRaw(value interface{}) json.RawMessage {
	encoded, _ := json.Marshal(value)
	return encoded
}
