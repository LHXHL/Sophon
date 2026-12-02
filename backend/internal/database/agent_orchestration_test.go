package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestAgentOrchestrationSchemaMigrationAddsSupervisionColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-orchestration-migration.db")
	raw, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatalf("打开旧数据库失败: %v", err)
	}
	_, err = raw.ExecContext(context.Background(), `CREATE TABLE agent_orchestrations (
		conversation_id TEXT PRIMARY KEY,
		project_id TEXT NOT NULL,
		owner_user_id TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'running',
		plan_json TEXT NOT NULL DEFAULT '{}',
		phase TEXT NOT NULL DEFAULT '',
		agent_mode TEXT NOT NULL DEFAULT 'deep',
		campaign_id TEXT NOT NULL DEFAULT '',
		campaign_task_id TEXT NOT NULL DEFAULT '',
		feedback_json TEXT NOT NULL DEFAULT '[]',
		last_error TEXT NOT NULL DEFAULT '',
		started_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	)`)
	if err != nil {
		_ = raw.Close()
		t.Fatalf("创建旧编排表失败: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("关闭旧数据库失败: %v", err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatalf("执行数据库迁移失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rows, err := db.QueryContext(context.Background(), `PRAGMA table_info(agent_orchestrations)`)
	if err != nil {
		t.Fatalf("读取迁移后表结构失败: %v", err)
	}
	defer rows.Close()
	columns := map[string]bool{}
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue interface{}
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatalf("扫描迁移后表结构失败: %v", err)
		}
		columns[name] = true
	}
	for _, name := range []string{
		"error_kind",
		"control_version",
		"lease_owner",
		"lease_until",
		"retry_count",
		"next_retry_at",
	} {
		if !columns[name] {
			t.Fatalf("迁移后缺少字段 %s: %+v", name, columns)
		}
	}
}

func TestAgentOrchestrationPersistenceAndRecoveryQuery(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "agent-orchestration.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-orchestration", OwnerUserID: "user-1", Name: "编排",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateConversation(ctx, Conversation{
		ID: "conv-orchestration", OwnerUserID: "user-1",
		ProjectID: "project-orchestration", Title: "编排恢复",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	if err := db.UpsertAgentOrchestration(ctx, AgentOrchestration{
		ConversationID: "conv-orchestration",
		ProjectID:      "project-orchestration",
		OwnerUserID:    "user-1",
		Status:         AgentOrchestrationRunning,
		PlanJSON:       `{"mode":"agent","coordinated":true}`,
		Phase:          "general",
		AgentMode:      "deep",
		RunID:          "run-1",
		MessageID:      "message-1",
		CampaignID:     "campaign-1",
		CampaignTaskID: "task-1",
		Feedback:       []string{"优先检查上传入口"},
		StartedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("写入编排失败: %v", err)
	}
	items, err := db.ListRecoverableAgentOrchestrations(ctx)
	if err != nil {
		t.Fatalf("查询恢复编排失败: %v", err)
	}
	if len(items) != 1 || items[0].ConversationID != "conv-orchestration" ||
		items[0].CampaignTaskID != "task-1" || items[0].RunID != "run-1" ||
		items[0].MessageID != "message-1" ||
		len(items[0].Feedback) != 1 {
		t.Fatalf("恢复数据错误: %+v", items)
	}
	if err := db.UpdateAgentOrchestrationState(
		ctx,
		"conv-orchestration",
		AgentOrchestrationPaused,
		"用户暂停",
		nil,
	); err != nil {
		t.Fatalf("更新编排状态失败: %v", err)
	}
	items, err = db.ListRecoverableAgentOrchestrations(ctx)
	if err != nil {
		t.Fatalf("再次查询恢复编排失败: %v", err)
	}
	if len(items) != 1 || items[0].Status != AgentOrchestrationPaused ||
		items[0].LastError != "用户暂停" || len(items[0].Feedback) != 0 {
		t.Fatalf("暂停状态错误: %+v", items)
	}
}

func TestAgentOrchestrationControlVersionPreventsStaleWrites(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "agent-orchestration-version.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-version", OwnerUserID: "user-1", Name: "版本控制",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateConversation(ctx, Conversation{
		ID: "conv-version", OwnerUserID: "user-1",
		ProjectID: "project-version", Title: "版本控制",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	if err := db.UpsertAgentOrchestration(ctx, AgentOrchestration{
		ConversationID: "conv-version",
		ProjectID:      "project-version",
		OwnerUserID:    "user-1",
		Status:         AgentOrchestrationRunning,
		PlanJSON:       `{"mode":"agent","coordinated":true}`,
		Phase:          "general",
		AgentMode:      "deep",
		StartedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("写入编排失败: %v", err)
	}
	record, err := db.GetAgentOrchestration(ctx, "conv-version")
	if err != nil {
		t.Fatalf("读取编排失败: %v", err)
	}
	acquired, err := db.AcquireAgentOrchestrationLease(
		ctx,
		"conv-version",
		"owner-1",
		record.ControlVersion,
		now,
		now.Add(time.Minute),
	)
	if err != nil || !acquired {
		t.Fatalf("获取租约失败: acquired=%v err=%v", acquired, err)
	}
	paused, err := db.PauseRunningAgentOrchestration(ctx, "conv-version", "用户暂停")
	if err != nil || !paused {
		t.Fatalf("暂停编排失败: paused=%v err=%v", paused, err)
	}
	changed, err := db.WaitAgentOrchestrationForModel(
		ctx,
		"conv-version",
		record.ControlVersion,
		"stale 503",
		nil,
	)
	if err != nil {
		t.Fatalf("写入过期等待状态失败: %v", err)
	}
	if changed {
		t.Fatal("旧控制版本不应覆盖用户暂停")
	}
	acquired, err = db.AcquireAgentOrchestrationLease(
		ctx,
		"conv-version",
		"owner-2",
		record.ControlVersion,
		now,
		now.Add(time.Minute),
	)
	if err != nil {
		t.Fatalf("旧版本获取租约失败: %v", err)
	}
	if acquired {
		t.Fatal("旧控制版本不应获得编排租约")
	}
	current, err := db.GetAgentOrchestration(ctx, "conv-version")
	if err != nil {
		t.Fatalf("读取最终编排失败: %v", err)
	}
	if current.Status != AgentOrchestrationPaused ||
		current.ControlVersion != record.ControlVersion+1 ||
		current.LeaseOwner != "" {
		t.Fatalf("暂停后的控制状态错误: %+v", current)
	}
}

func TestWaitAgentOrchestrationForModelAppliesBackoff(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "agent-orchestration-backoff.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-backoff", OwnerUserID: "user-1", Name: "退避",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateConversation(ctx, Conversation{
		ID: "conv-backoff", OwnerUserID: "user-1",
		ProjectID: "project-backoff", Title: "退避",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	if err := db.UpsertAgentOrchestration(ctx, AgentOrchestration{
		ConversationID: "conv-backoff",
		ProjectID:      "project-backoff",
		OwnerUserID:    "user-1",
		Status:         AgentOrchestrationRunning,
		PlanJSON:       `{"mode":"agent","coordinated":true}`,
		StartedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("写入编排失败: %v", err)
	}
	record, err := db.GetAgentOrchestration(ctx, "conv-backoff")
	if err != nil {
		t.Fatalf("读取编排失败: %v", err)
	}
	changed, err := db.WaitAgentOrchestrationForModel(
		ctx,
		"conv-backoff",
		record.ControlVersion,
		"模型网关 503",
		nil,
	)
	if err != nil || !changed {
		t.Fatalf("写入模型等待状态失败: changed=%v err=%v", changed, err)
	}
	current, err := db.GetAgentOrchestration(ctx, "conv-backoff")
	if err != nil {
		t.Fatalf("读取模型等待状态失败: %v", err)
	}
	if current.Status != AgentOrchestrationWaitingModel ||
		current.ErrorKind != AgentOrchestrationErrorModelTransient ||
		current.RetryCount != 1 ||
		!current.NextRetryAt.After(now.Add(25*time.Second)) {
		t.Fatalf("模型等待退避状态错误: %+v", current)
	}
	recoverAt := current.NextRetryAt.Add(time.Second)
	if acquired, err := db.AcquireAgentOrchestrationLease(
		ctx,
		"conv-backoff",
		"owner-backoff",
		current.ControlVersion,
		recoverAt,
		recoverAt.Add(time.Minute),
	); err != nil || !acquired {
		t.Fatalf("恢复退避编排失败: acquired=%v err=%v", acquired, err)
	}
	current.LeaseOwner = "owner-backoff"
	current.LeaseUntil = recoverAt.Add(time.Minute)
	if changed, err := db.StartRecoveredAgentOrchestration(
		ctx,
		*current,
		current.ControlVersion,
		"owner-backoff",
		recoverAt,
	); err != nil || !changed {
		t.Fatalf("启动退避恢复失败: changed=%v err=%v", changed, err)
	}
	recovered, err := db.GetAgentOrchestration(ctx, "conv-backoff")
	if err != nil {
		t.Fatalf("读取恢复编排失败: %v", err)
	}
	if recovered.RetryCount != 1 {
		t.Fatalf("恢复启动不应清空退避计数: %+v", recovered)
	}
	if changed, err := db.WaitAgentOrchestrationForModel(
		ctx,
		"conv-backoff",
		recovered.ControlVersion,
		"模型网关再次 503",
		nil,
	); err != nil || !changed {
		t.Fatalf("第二次模型等待失败: changed=%v err=%v", changed, err)
	}
	secondWait, err := db.GetAgentOrchestration(ctx, "conv-backoff")
	if err != nil {
		t.Fatalf("读取第二次退避失败: %v", err)
	}
	if secondWait.RetryCount != 2 ||
		!secondWait.NextRetryAt.After(time.Now().Add(55*time.Second)) {
		t.Fatalf("第二次退避应延长到至少 60 秒: %+v", secondWait)
	}
}

func TestAutomaticStateCannotOverwriteStoppedOrchestration(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "agent-orchestration-stop.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-stop", OwnerUserID: "user-1", Name: "停止保护",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateConversation(ctx, Conversation{
		ID: "conv-stop", OwnerUserID: "user-1",
		ProjectID: "project-stop", Title: "停止保护",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	if err := db.UpsertAgentOrchestration(ctx, AgentOrchestration{
		ConversationID: "conv-stop",
		ProjectID:      "project-stop",
		OwnerUserID:    "user-1",
		Status:         AgentOrchestrationRunning,
		PlanJSON:       `{"mode":"agent","coordinated":true}`,
		StartedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("写入编排失败: %v", err)
	}
	record, err := db.GetAgentOrchestration(ctx, "conv-stop")
	if err != nil {
		t.Fatalf("读取编排失败: %v", err)
	}
	if err := db.UpdateAgentOrchestrationState(
		ctx,
		"conv-stop",
		AgentOrchestrationStopped,
		"用户停止",
		nil,
	); err != nil {
		t.Fatalf("停止编排失败: %v", err)
	}
	changed, err := db.WaitAgentOrchestrationForModel(
		ctx,
		"conv-stop",
		record.ControlVersion,
		"迟到的模型 503",
		nil,
	)
	if err != nil {
		t.Fatalf("写入迟到等待状态失败: %v", err)
	}
	if changed {
		t.Fatal("迟到的自动状态不应覆盖用户停止")
	}
	current, err := db.GetAgentOrchestration(ctx, "conv-stop")
	if err != nil {
		t.Fatalf("读取最终编排失败: %v", err)
	}
	if current.Status != AgentOrchestrationStopped {
		t.Fatalf("停止状态被覆盖: %+v", current)
	}
}
