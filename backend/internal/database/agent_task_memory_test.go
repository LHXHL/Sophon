package database

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestAgentTaskMemoryVersionsFiltersAndCascade(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "agent-task-memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	now := time.Now().UTC()
	project := Project{
		ID: "project-task-memory", OwnerUserID: "user-1", Name: "任务记忆",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateProject(ctx, project); err != nil {
		t.Fatal(err)
	}
	conversation := Conversation{
		ID: "conv-task-memory", OwnerUserID: project.OwnerUserID, ProjectID: project.ID,
		Title: "任务记忆", CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateConversation(ctx, conversation); err != nil {
		t.Fatal(err)
	}
	base := AgentTaskMemory{
		ProjectID: project.ID, OwnerUserID: project.OwnerUserID,
		ConversationID: conversation.ID, TaskType: AgentTaskTypeMain,
		AgentRole: "mainagent", TaskKey: "main:" + conversation.ID,
		Status: AgentTaskStatusActive,
		PayloadJSON: `{"objective":"完成任务","currentFocus":"验证",` +
			`"completed":[],"evidence":[],"decisions":[],"blockers":[],"nextSteps":["下一步"]}`,
	}
	planV1 := base
	planV1.RecordType = AgentTaskRecordPlan
	planV1.Summary = "初始计划"
	if _, err := db.AppendAgentTaskMemory(ctx, planV1); err != nil {
		t.Fatal(err)
	}
	planV2 := base
	planV2.RecordType = AgentTaskRecordPlan
	planV2.Summary = "更新计划"
	if _, err := db.AppendAgentTaskMemory(ctx, planV2); err != nil {
		t.Fatal(err)
	}
	checkpoint := base
	checkpoint.RecordType = AgentTaskRecordCheckpoint
	checkpoint.Summary = "阶段完成"
	if _, err := db.AppendAgentTaskMemory(ctx, checkpoint); err != nil {
		t.Fatal(err)
	}
	final := base
	final.RecordType = AgentTaskRecordFinal
	final.Status = AgentTaskStatusCompleted
	final.Summary = "任务完成"
	if _, err := db.AppendAgentTaskMemory(ctx, final); err != nil {
		t.Fatal(err)
	}

	latestPlan, err := db.GetLatestAgentTaskMemory(
		ctx,
		project.OwnerUserID,
		project.ID,
		base.TaskKey,
		AgentTaskRecordPlan,
	)
	if err != nil {
		t.Fatal(err)
	}
	if latestPlan == nil || latestPlan.Version != 2 || latestPlan.Summary != "更新计划" {
		t.Fatalf("最新计划错误: %+v", latestPlan)
	}
	items, total, err := db.ListLatestAgentTaskMemory(ctx, AgentTaskMemoryFilter{
		OwnerUserID: project.OwnerUserID,
		ProjectID:   project.ID,
		TaskType:    AgentTaskTypeMain,
		Status:      AgentTaskStatusCompleted,
		Limit:       20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(items) != 1 || items[0].RecordType != AgentTaskRecordFinal {
		t.Fatalf("任务记忆列表筛选错误: total=%d items=%+v", total, items)
	}
	history, historyTotal, err := db.ListAgentTaskMemoryHistory(ctx, AgentTaskMemoryFilter{
		OwnerUserID: project.OwnerUserID,
		ProjectID:   project.ID,
		TaskKey:     base.TaskKey,
		RecordType:  AgentTaskRecordPlan,
		Limit:       20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if historyTotal != 2 || len(history) != 2 || history[0].Version != 2 {
		t.Fatalf("任务记忆历史错误: total=%d items=%+v", historyTotal, history)
	}
	if _, err := db.DeleteConversations(ctx, []string{conversation.ID}, project.OwnerUserID); err != nil {
		t.Fatal(err)
	}
	latestPlan, err = db.GetLatestAgentTaskMemory(
		ctx,
		project.OwnerUserID,
		project.ID,
		base.TaskKey,
		AgentTaskRecordPlan,
	)
	if err != nil {
		t.Fatal(err)
	}
	if latestPlan != nil {
		t.Fatalf("删除主会话后任务记忆仍存在: %+v", latestPlan)
	}
	workerItem := base
	workerItem.ConversationID = ""
	workerItem.TaskType = AgentTaskTypeWorker
	workerItem.AgentRole = "worker"
	workerItem.TaskKey = "worker:hypothesis-1"
	workerItem.RecordType = AgentTaskRecordCheckpoint
	workerItem.Summary = "Worker 阶段成果"
	if _, err := db.AppendAgentTaskMemory(ctx, workerItem); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteProject(ctx, project.ID, project.OwnerUserID); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM agent_task_memory WHERE project_id = ?`,
		project.ID,
	).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("删除项目后任务记忆仍有 %d 条", remaining)
	}
}
