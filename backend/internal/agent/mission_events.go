package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
)

const missionEventPromptLimit = 50

func (s *Service) recordMissionEvent(
	ctx context.Context,
	kind string,
	aggregateType string,
	aggregateID string,
	payload map[string]interface{},
	dedupeKey string,
) (*database.MissionEvent, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("MissionEvent 服务不可用")
	}
	projectID := strings.TrimSpace(execctx.ProjectID(ctx))
	userID := strings.TrimSpace(execctx.UserID(ctx))
	if projectID == "" || userID == "" {
		return nil, fmt.Errorf("MissionEvent 缺少项目或用户上下文")
	}
	mission, err := s.db.GetMissionForProject(ctx, projectID, userID)
	if err != nil {
		return nil, err
	}
	if mission == nil {
		mission, err = s.db.EnsureMissionForProject(ctx, projectID, userID)
		if err != nil {
			return nil, err
		}
	}
	event, err := s.db.AppendMissionEvent(ctx, database.MissionEvent{
		MissionID:     mission.ID,
		Kind:          strings.TrimSpace(kind),
		AggregateType: strings.TrimSpace(aggregateType),
		AggregateID:   strings.TrimSpace(aggregateID),
		Payload:       payload,
		DedupeKey:     strings.TrimSpace(dedupeKey),
	})
	if err != nil {
		return nil, err
	}
	conversationID := strings.TrimSpace(execctx.ConversationID(ctx))
	queueForPlanner := false
	if execution, ok := missionExecutionFromContext(ctx); ok && execution.Plan.Coordinated {
		queueForPlanner = true
	}
	if conversationID != "" {
		if handle := s.orchestrationFor(conversationID); handle != nil {
			status, _ := handle.snapshot()["status"].(string)
			if status == database.AgentOrchestrationRunning ||
				status == database.AgentOrchestrationWaitingModel {
				queueForPlanner = true
			}
			if queueForPlanner && event != nil {
				handle.signalPlanner()
			}
		}
	}
	if !queueForPlanner && event != nil {
		if err := s.db.MarkMissionEventProcessed(ctx, event.ID); err != nil {
			return nil, fmt.Errorf("标记非 Planner MissionEvent 已处理失败: %w", err)
		}
		event.ProcessedAt = time.Now().UTC()
	}
	return event, nil
}

func (s *Service) pendingPlannerMissionEvents(
	ctx context.Context,
	projectID string,
	userID string,
) ([]database.MissionEvent, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	mission, err := s.db.GetMissionForProject(ctx, projectID, userID)
	if err != nil || mission == nil {
		return nil, err
	}
	return s.db.ListPendingMissionEvents(ctx, mission.ID, missionEventPromptLimit)
}

func renderMissionEvents(items []database.MissionEvent) string {
	if len(items) == 0 {
		return ""
	}
	var builder strings.Builder
	builder.WriteString("\n\n【Mission Events】\n")
	for _, item := range items {
		builder.WriteString(fmt.Sprintf(
			"- #%d %s aggregate=%s/%s",
			item.Sequence,
			item.Kind,
			orDefaultProjectToolValue(item.AggregateType, "-"),
			orDefaultProjectToolValue(item.AggregateID, "-"),
		))
		if len(item.Payload) > 0 {
			raw, err := json.Marshal(item.Payload)
			if err == nil {
				builder.WriteString(" ")
				builder.WriteString(truncateProjectText(string(raw), 300))
			}
		}
		builder.WriteString("\n")
	}
	return builder.String()
}

func (s *Service) acknowledgeMissionEvents(
	ctx context.Context,
	missionID string,
	throughSequence int64,
) error {
	if s == nil || s.db == nil || throughSequence <= 0 {
		return nil
	}
	return s.db.MarkMissionEventsProcessed(ctx, missionID, throughSequence)
}
