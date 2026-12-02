package agent

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"sophon/internal/config"
	"sophon/internal/database"
)

func TestRecoverBackgroundOrchestrationsKeepsPausedState(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "orchestration-recovery.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	service, err := NewService(db, config.Config{AgentMock: true}, nil, nil)
	if err != nil {
		t.Fatalf("创建 Agent 服务失败: %v", err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, database.Project{
		ID: "project-recovery", OwnerUserID: "user-1", Name: "恢复",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateConversation(ctx, database.Conversation{
		ID: "conv-recovery", OwnerUserID: "user-1", ProjectID: "project-recovery",
		Title: "恢复", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	if err := db.UpsertAgentOrchestration(ctx, database.AgentOrchestration{
		ConversationID: "conv-recovery",
		ProjectID:      "project-recovery",
		OwnerUserID:    "user-1",
		Status:         database.AgentOrchestrationPaused,
		PlanJSON:       `{"mode":"agent","coordinated":true}`,
		Phase:          missionPhaseGeneral,
		AgentMode:      agentModeDeep,
		Feedback:       []string{"恢复后先确认上传点"},
		LastError:      "用户暂停",
		StartedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("写入暂停编排失败: %v", err)
	}
	recovered, err := service.RecoverBackgroundOrchestrations(ctx)
	if err != nil || recovered != 1 {
		t.Fatalf("恢复后台编排失败: recovered=%d err=%v", recovered, err)
	}
	handle := service.orchestrationFor("conv-recovery")
	if handle == nil || handle.snapshot()["status"] != database.AgentOrchestrationPaused {
		t.Fatalf("暂停编排未保持暂停: %+v", handle)
	}
	feedback := handle.takeFeedback()
	if len(feedback) != 1 || feedback[0] != "恢复后先确认上传点" {
		t.Fatalf("恢复后丢失 Planner 纠偏: %+v", feedback)
	}
}

func TestOrchestrationSupervisorConvertsTransientFailureToWaitingModel(t *testing.T) {
	service := newSubAgentTestService(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := service.db.CreateProject(ctx, database.Project{
		ID: "project-supervisor", OwnerUserID: "user-1", Name: "监督器",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := service.db.CreateConversation(ctx, database.Conversation{
		ID: "conv-supervisor", OwnerUserID: "user-1", ProjectID: "project-supervisor",
		Title: "监督器", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	if err := service.db.CreateConversation(ctx, database.Conversation{
		ID: "conv-supervisor-stream", OwnerUserID: "user-1", ProjectID: "project-supervisor",
		Title: "监督器流中断", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建流中断会话失败: %v", err)
	}
	if err := service.db.UpsertAgentOrchestration(ctx, database.AgentOrchestration{
		ConversationID: "conv-supervisor",
		ProjectID:      "project-supervisor",
		OwnerUserID:    "user-1",
		Status:         database.AgentOrchestrationFailed,
		PlanJSON:       `{"mode":"agent","coordinated":true}`,
		Phase:          missionPhaseGeneral,
		AgentMode:      agentModeDeep,
		LastError:      "Planner 第 24 轮规划失败: status code: 503",
		StartedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("创建失败编排失败: %v", err)
	}
	if err := service.db.UpsertAgentOrchestration(ctx, database.AgentOrchestration{
		ConversationID: "conv-supervisor-stream",
		ProjectID:      "project-supervisor",
		OwnerUserID:    "user-1",
		Status:         database.AgentOrchestrationFailed,
		PlanJSON:       `{"mode":"agent","coordinated":true}`,
		Phase:          missionPhaseGeneral,
		AgentMode:      agentModeDeep,
		LastError:      "Planner 第 1 轮规划失败: failed to receive stream chunk: unexpected end of JSON input",
		StartedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("创建流中断失败编排失败: %v", err)
	}
	service.superviseOrchestrations(ctx)
	records, err := service.db.ListRecoverableAgentOrchestrations(ctx)
	if err != nil || len(records) != 2 {
		t.Fatalf("读取监督后的编排失败: records=%+v err=%v", records, err)
	}
	statuses := map[string]string{}
	for _, record := range records {
		statuses[record.ConversationID] = record.Status
	}
	for _, conversationID := range []string{"conv-supervisor", "conv-supervisor-stream"} {
		if statuses[conversationID] != database.AgentOrchestrationWaitingModel {
			t.Fatalf("临时模型失败编排应转为 waiting_model: %+v", records)
		}
	}
	var auditCount int
	if err := service.db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM audit_logs
		 WHERE action = 'agent.orchestration.supervisor_wait'
		   AND resource_id = ?`,
		"project-supervisor",
	).Scan(&auditCount); err != nil {
		t.Fatalf("查询监督器审计失败: %v", err)
	}
	if auditCount != 2 {
		t.Fatalf("监督器状态转换未写入审计: %d", auditCount)
	}
}

func TestTransientOrchestrationRecoveryErrorClassification(t *testing.T) {
	for _, err := range []error{
		context.DeadlineExceeded,
		errors.New("database is locked"),
		errors.New("dial tcp: i/o timeout"),
	} {
		if !isTransientOrchestrationRecoveryError(err) {
			t.Fatalf("%v 应识别为临时恢复错误", err)
		}
	}
	if isTransientOrchestrationRecoveryError(errors.New("编排项目与会话项目不一致")) {
		t.Fatal("数据不一致不应被识别为临时错误")
	}
}

func TestOrchestrationSupervisorHonorsActiveLeaseConcurrencyLimit(t *testing.T) {
	service := newSubAgentTestService(t)
	service.cfg.AgentMaxConcurrentSessions = 1
	ctx := context.Background()
	now := time.Now().UTC()
	for _, id := range []string{"busy", "waiting"} {
		projectID := "project-" + id
		conversationID := "conv-" + id
		if err := service.db.CreateProject(ctx, database.Project{
			ID: projectID, OwnerUserID: "user-1", Name: id,
			Status: "active", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("创建项目 %s 失败: %v", id, err)
		}
		if err := service.db.CreateConversation(ctx, database.Conversation{
			ID: conversationID, OwnerUserID: "user-1", ProjectID: projectID,
			Title: id, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("创建会话 %s 失败: %v", id, err)
		}
	}
	if err := service.db.UpsertAgentOrchestration(ctx, database.AgentOrchestration{
		ConversationID: "conv-busy",
		ProjectID:      "project-busy",
		OwnerUserID:    "user-1",
		Status:         database.AgentOrchestrationRunning,
		PlanJSON:       `{"mode":"agent","coordinated":true}`,
		LeaseOwner:     "other-instance",
		LeaseUntil:     now.Add(time.Minute),
		StartedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("创建占用编排失败: %v", err)
	}
	if err := service.db.UpsertAgentOrchestration(ctx, database.AgentOrchestration{
		ConversationID: "conv-waiting",
		ProjectID:      "project-waiting",
		OwnerUserID:    "user-1",
		Status:         database.AgentOrchestrationWaitingModel,
		PlanJSON:       `{"mode":"agent","coordinated":true}`,
		StartedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("创建等待编排失败: %v", err)
	}
	service.superviseOrchestrations(ctx)
	if handle := service.orchestrationFor("conv-waiting"); handle != nil {
		t.Fatalf("并发槽位已满时不应启动等待编排: %+v", handle.snapshot())
	}
}

func TestBackgroundOrchestrationAcquiresAndReleasesZhiziLease(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	node, err := service.db.CreateZhiziNode(ctx, database.ZhiziNode{
		CreatedByUserID:    "user-1",
		Name:               "background-lease",
		Host:               "127.0.0.1",
		Port:               22,
		Username:           "root",
		AuthType:           "key",
		HostKeyFingerprint: "SHA256:n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg",
		WorkRoot:           "/tmp/sophon",
		MaxSlots:           1,
		Enabled:            true,
	}, database.ZhiziNodeSecret{PrivateKey: "unused"})
	if err != nil {
		t.Fatalf("创建智子节点失败: %v", err)
	}
	if err := service.db.RecordZhiziNodeTest(ctx, node.ID, nil); err != nil {
		t.Fatalf("标记智子节点可用失败: %v", err)
	}
	if err := service.db.SetZhiziConversationEnabled(ctx, "conv-tools", "user-1", true); err != nil {
		t.Fatalf("启用会话智子失败: %v", err)
	}
	release, err := service.acquireBackgroundZhiziLease(ctx, "conv-tools", "user-1")
	if err != nil {
		t.Fatalf("后台编排获取智子租约失败: %v", err)
	}
	lease, err := service.db.GetActiveZhiziLease(ctx, "conv-tools", "user-1")
	if err != nil || lease == nil {
		t.Fatalf("后台编排期间租约不存在: lease=%+v err=%v", lease, err)
	}
	release()
	lease, err = service.db.GetActiveZhiziLease(ctx, "conv-tools", "user-1")
	if err != nil || lease != nil {
		t.Fatalf("后台编排结束后租约未释放: lease=%+v err=%v", lease, err)
	}
}
