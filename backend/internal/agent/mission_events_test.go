package agent

import (
	"context"
	"testing"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
)

func TestFastModeMissionEventIsImmediatelyProcessed(t *testing.T) {
	service := newSubAgentTestService(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := service.db.CreateProject(ctx, database.Project{
		ID:          "project-fast-event",
		OwnerUserID: "user-1",
		Name:        "Fast Event",
		Status:      "active",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if _, err := service.db.EnsureMissionForProject(ctx, "project-fast-event", "user-1"); err != nil {
		t.Fatalf("创建 Mission 失败: %v", err)
	}
	ctx = execctx.WithProjectID(ctx, "project-fast-event")
	ctx = execctx.WithUserID(ctx, "user-1")
	ctx = execctx.WithConversationID(ctx, "conversation-fast-event")
	ctx = withMissionExecution(ctx, missionExecution{
		Plan: missionPlan{
			Mode:        missionModeAgent,
			Coordinated: false,
		},
	})
	event, err := service.recordMissionEvent(
		ctx,
		"fact.recorded",
		"fact",
		"fact-1",
		map[string]interface{}{"key": "fast/mode"},
		"fact:fast",
	)
	if err != nil {
		t.Fatalf("写入 Fast 模式事件失败: %v", err)
	}
	if event == nil || event.ProcessedAt.IsZero() {
		t.Fatalf("Fast 模式事件应立即标记已处理: %+v", event)
	}
	mission, err := service.db.GetMissionForProject(ctx, "project-fast-event", "user-1")
	if err != nil {
		t.Fatalf("读取 Mission 失败: %v", err)
	}
	pending, err := service.db.ListPendingMissionEvents(ctx, mission.ID, 10)
	if err != nil || len(pending) != 0 {
		t.Fatalf("Fast 模式不应积压待消费事件: pending=%+v err=%v", pending, err)
	}
}
