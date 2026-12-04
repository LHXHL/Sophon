package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"sophon/internal/database"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

const projectMissionControlToolName = "project_mission_control"

func (s *Service) missionControlTool() tool.BaseTool {
	return &jsonTool{
		name: projectMissionControlToolName,
		desc: "查看或更新当前 Mission。仅主 Agent 可调用；Planner、Worker 和子 Agent 不可修改 Mission 生命周期。complete 仍必须通过确定性完成评估，不能由模型强制完成。",
		params: map[string]*schema.ParameterInfo{
			"action": stringEnumParam(
				"操作",
				[]string{
					"status",
					"update_objective",
					"activate",
					"pause",
					"resume",
					"begin_completion",
					"complete",
					"fail",
					"cancel",
				},
				true,
			),
			"objective": stringParam("更新后的 Mission 目标，仅 update_objective 使用"),
			"reason":    stringParam("暂停、失败或取消原因"),
		},
		run: func(ctx context.Context, raw string) (string, error) {
			var request struct {
				Action    string `json:"action"`
				Objective string `json:"objective"`
				Reason    string `json:"reason"`
			}
			if err := decodeToolArgs(raw, &request); err != nil {
				return "", err
			}
			conversation, userID, projectID, err := s.currentProject(ctx)
			if err != nil {
				return "", err
			}
			mission, err := s.db.GetMissionForProject(ctx, projectID, userID)
			if err != nil {
				return "", err
			}
			if mission == nil {
				mission, err = s.db.EnsureMissionForProject(ctx, projectID, userID)
				if err != nil {
					return "", err
				}
			}
			action := strings.ToLower(strings.TrimSpace(request.Action))
			if action == "status" {
				state, err := s.buildMissionStateWithCompletion(
					ctx,
					projectID,
					userID,
					s.orchestrationFor(conversation.ID),
				)
				if err != nil {
					return "", err
				}
				return encodeMissionToolResult(state)
			}
			if action == "complete" {
				decision, err := s.TryCompleteMission(ctx, projectID, userID)
				if err != nil {
					return "", err
				}
				if decision.Ready && mission.Status != database.MissionStatusCompleted {
					if auditErr := s.auditMissionControl(ctx, userID, decision.MissionID, action, map[string]interface{}{
						"outcome": decision.Outcome,
					}); auditErr != nil {
						return "", fmt.Errorf("Mission 已完成，但审计写入失败: %w", auditErr)
					}
				}
				return encodeMissionToolResult(decision)
			}

			before := mission.Version
			switch action {
			case "update_objective":
				if strings.TrimSpace(request.Objective) == "" {
					return "", fmt.Errorf("objective 不能为空")
				}
				mission, err = s.db.UpdateMissionObjective(
					ctx,
					mission.ID,
					userID,
					request.Objective,
					mission.Version,
				)
			case "activate", "resume":
				if mission.Status == database.MissionStatusActive {
					break
				}
				if mission.Status == database.MissionStatusWaitingUser ||
					mission.Status == database.MissionStatusWaitingResource ||
					mission.Status == database.MissionStatusPaused ||
					mission.Status == database.MissionStatusDraft ||
					mission.Status == database.MissionStatusCompleted {
					mission, err = s.db.TransitionMissionStatus(
						ctx,
						mission.ID,
						userID,
						database.MissionStatusActive,
						"",
						mission.Version,
					)
				} else {
					err = fmt.Errorf("Mission 当前状态不允许激活: %s", mission.Status)
				}
			case "pause":
				if mission.Status == database.MissionStatusPaused {
					break
				}
				mission, err = s.db.TransitionMissionStatus(
					ctx,
					mission.ID,
					userID,
					database.MissionStatusPaused,
					missionControlReason(request.Reason),
					mission.Version,
				)
			case "begin_completion":
				if mission.Status != database.MissionStatusCompleting {
					if mission.Status == database.MissionStatusDraft ||
						mission.Status == database.MissionStatusPaused ||
						mission.Status == database.MissionStatusWaitingUser ||
						mission.Status == database.MissionStatusWaitingResource {
						mission, err = s.db.TransitionMissionStatus(
							ctx,
							mission.ID,
							userID,
							database.MissionStatusActive,
							"",
							mission.Version,
						)
						if err != nil {
							break
						}
					}
					mission, err = s.db.TransitionMissionStatus(
						ctx,
						mission.ID,
						userID,
						database.MissionStatusCompleting,
						"",
						mission.Version,
					)
				}
			case "fail":
				mission, err = s.db.TransitionMissionStatus(
					ctx,
					mission.ID,
					userID,
					database.MissionStatusFailed,
					request.Reason,
					mission.Version,
				)
			case "cancel":
				mission, err = s.db.TransitionMissionStatus(
					ctx,
					mission.ID,
					userID,
					database.MissionStatusCancelled,
					request.Reason,
					mission.Version,
				)
			default:
				return "", fmt.Errorf("不支持的 Mission 操作: %s", action)
			}
			if err != nil {
				return "", err
			}
			var executionErr error
			resumedWork := 0
			switch action {
			case "activate", "resume":
				resumed, resumeErr := s.ResumeProject(ctx, projectID, userID)
				resumedWork = resumed
				if resumeErr != nil {
					executionErr = fmt.Errorf("恢复 Mission 执行失败: %w", resumeErr)
				}
			case "pause", "fail", "cancel":
				executionErr = s.haltMissionProjectWork(
					ctx,
					projectID,
					userID,
					missionControlReason(request.Reason),
				)
			}
			if mission.Version > before {
				processedAt := time.Time{}
				switch action {
				case "pause", "fail", "cancel":
					processedAt = time.Now().UTC()
				case "activate", "resume":
					if resumedWork == 0 && s.orchestrationFor(conversation.ID) == nil {
						processedAt = time.Now().UTC()
					}
				case "update_objective", "begin_completion":
					handle := s.orchestrationFor(conversation.ID)
					if handle == nil {
						processedAt = time.Now().UTC()
					} else {
						status, _ := handle.snapshot()["status"].(string)
						if status != database.AgentOrchestrationRunning &&
							status != database.AgentOrchestrationWaitingModel {
							processedAt = time.Now().UTC()
						}
					}
				}
				if _, eventErr := s.db.AppendMissionEvent(ctx, database.MissionEvent{
					MissionID:     mission.ID,
					Kind:          "mission." + action,
					AggregateType: "mission",
					AggregateID:   mission.ID,
					Payload: map[string]interface{}{
						"status": mission.Status,
						"reason": strings.TrimSpace(request.Reason),
					},
					DedupeKey: fmt.Sprintf(
						"mission.%s:%s:%d",
						action,
						mission.ID,
						mission.Version,
					),
					ProcessedAt: processedAt,
				}); eventErr != nil {
					log.Printf("mission control event write failed mission=%s action=%s: %v", mission.ID, action, eventErr)
					executionErr = errors.Join(
						executionErr,
						fmt.Errorf("写 Mission 事件: %w", eventErr),
					)
				}
				if auditErr := s.auditMissionControl(ctx, userID, mission.ID, action, map[string]interface{}{
					"status":    mission.Status,
					"objective": strings.TrimSpace(request.Objective),
					"reason":    strings.TrimSpace(request.Reason),
				}); auditErr != nil {
					executionErr = errors.Join(executionErr, fmt.Errorf("写 Mission 审计: %w", auditErr))
				}
				switch action {
				case "update_objective", "begin_completion", "activate", "resume":
					if handle := s.orchestrationFor(conversation.ID); handle != nil {
						handle.signalPlanner()
					}
				}
			}
			if executionErr != nil {
				return "", fmt.Errorf(
					"Mission 状态已变更为 %s，但执行控制未完全成功: %w",
					mission.Status,
					executionErr,
				)
			}
			state, err := s.buildMissionStateWithCompletion(
				ctx,
				projectID,
				userID,
				s.orchestrationFor(conversation.ID),
			)
			if err != nil {
				return "", err
			}
			return encodeMissionToolResult(state)
		},
	}
}

func missionControlReason(reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "用户控制 Mission 生命周期"
	}
	if strings.HasPrefix(reason, database.MissionControlReasonPrefix) {
		return reason
	}
	return database.MissionControlReasonPrefix + reason
}

func (s *Service) haltMissionProjectWork(
	ctx context.Context,
	projectID string,
	userID string,
	reason string,
) error {
	if s == nil || s.db == nil {
		return nil
	}
	projectID = strings.TrimSpace(projectID)
	userID = strings.TrimSpace(userID)
	if projectID == "" || userID == "" {
		return fmt.Errorf("停止 Mission 执行缺少项目或用户")
	}
	conversations, err := s.db.ListProjectConversations(ctx, projectID, userID)
	if err != nil {
		return fmt.Errorf("读取项目会话失败: %w", err)
	}
	var controlErrors []error
	s.CancelAssetHTTPTriage(projectID)
	for _, conversation := range conversations {
		if cancelled := s.CancelConversationJobs(conversation.ID, userID); cancelled > 0 {
			log.Printf(
				"mission control cancelled jobs project=%s conversation=%s count=%d",
				projectID,
				conversation.ID,
				cancelled,
			)
		}
	}
	if _, err := s.PauseProject(ctx, projectID, userID, reason); err != nil {
		controlErrors = append(controlErrors, fmt.Errorf("暂停项目编排: %w", err))
	}
	return errors.Join(controlErrors...)
}

func (s *Service) enforceMissionExecutionState(
	ctx context.Context,
	projectID string,
	userID string,
	handle *backgroundOrchestration,
) (bool, error) {
	if s == nil || s.db == nil {
		return true, nil
	}
	mission, err := s.db.GetMissionForProject(ctx, projectID, userID)
	if err != nil {
		return false, fmt.Errorf("读取 Mission 执行状态失败: %w", err)
	}
	if mission == nil {
		return true, nil
	}
	reason := strings.TrimSpace(mission.WaitingReason)
	switch mission.Status {
	case database.MissionStatusActive, database.MissionStatusCompleting:
		return true, nil
	case database.MissionStatusPaused,
		database.MissionStatusWaitingUser,
		database.MissionStatusWaitingResource,
		database.MissionStatusDraft:
		if handle != nil {
			handle.setStatus(database.AgentOrchestrationPaused, errors.New(orDefaultProjectToolValue(reason, "Mission 已暂停")))
		}
		return false, nil
	case database.MissionStatusCompleted:
		if handle != nil {
			handle.setStatus(database.AgentOrchestrationCompleted, nil)
		}
		return false, nil
	default:
		if handle != nil {
			handle.setStatus(database.AgentOrchestrationStopped, errors.New(orDefaultProjectToolValue(reason, "Mission 已终止")))
		}
		return false, nil
	}
}

func (s *Service) auditMissionControl(
	ctx context.Context,
	userID string,
	missionID string,
	action string,
	detail map[string]interface{},
) error {
	if s == nil || s.db == nil {
		return nil
	}
	encoded, err := json.Marshal(detail)
	if err != nil {
		return fmt.Errorf("编码 Mission 审计详情失败: %w", err)
	}
	if err := s.db.AddAuditLog(ctx, database.AuditLog{
		UserID:       strings.TrimSpace(userID),
		Action:       "mission." + strings.TrimSpace(action),
		ResourceType: "mission",
		ResourceID:   strings.TrimSpace(missionID),
		Result:       "success",
		Detail:       truncateProjectText(string(encoded), 2000),
	}); err != nil {
		return fmt.Errorf("写入 Mission 审计日志失败: %w", err)
	}
	return nil
}

func encodeMissionToolResult(value interface{}) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("编码 Mission 结果失败: %w", err)
	}
	return string(encoded), nil
}

func (s *Service) markMissionWaitingResource(
	ctx context.Context,
	projectID string,
	userID string,
	reason error,
) {
	if s == nil || s.db == nil {
		return
	}
	mission, err := s.db.GetMissionForProject(ctx, projectID, userID)
	if err != nil || mission == nil {
		return
	}
	if mission.Status == database.MissionStatusWaitingResource {
		return
	}
	message := "等待资源恢复"
	if reason != nil {
		message = truncateProjectText(reason.Error(), 1000)
	}
	updated, err := s.db.TransitionMissionStatus(
		ctx,
		mission.ID,
		userID,
		database.MissionStatusWaitingResource,
		message,
		mission.Version,
	)
	if err != nil {
		log.Printf("mark mission waiting_resource failed mission=%s: %v", mission.ID, err)
		return
	}
	if _, eventErr := s.db.AppendMissionEvent(ctx, database.MissionEvent{
		MissionID:     updated.ID,
		Kind:          "mission.waiting_resource",
		AggregateType: "mission",
		AggregateID:   updated.ID,
		Payload: map[string]interface{}{
			"reason": message,
		},
		DedupeKey: fmt.Sprintf("mission.waiting_resource:%s:%d", updated.ID, updated.Version),
	}); eventErr != nil {
		log.Printf("mark mission waiting_resource event failed mission=%s: %v", updated.ID, eventErr)
	}
}
