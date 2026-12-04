package database

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestMissionLifecycleAndCompletionEventAreAtomic(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "missions.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID:          "project-mission",
		OwnerUserID: "user-1",
		Name:        "Mission",
		Goals:       "完成风险评估",
		Status:      "active",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	mission, err := db.EnsureMissionForProject(ctx, "project-mission", "user-1")
	if err != nil {
		t.Fatalf("创建 Mission 失败: %v", err)
	}
	if mission.Status != MissionStatusActive || mission.ID != MissionIDForProject("project-mission") {
		t.Fatalf("Mission 初始状态错误: %+v", mission)
	}
	again, err := db.EnsureMissionForProject(ctx, "project-mission", "user-1")
	if err != nil || again.ID != mission.ID {
		t.Fatalf("Mission 必须按项目幂等: mission=%+v err=%v", again, err)
	}
	mission, err = db.TransitionMissionStatus(
		ctx,
		mission.ID,
		"user-1",
		MissionStatusCompleting,
		"",
		mission.Version,
	)
	if err != nil {
		t.Fatalf("进入完成校验失败: %v", err)
	}
	event := MissionEvent{
		MissionID:     mission.ID,
		Kind:          "mission.completed",
		AggregateType: "mission",
		AggregateID:   mission.ID,
		Payload:       map[string]interface{}{"outcome": "clean"},
		DedupeKey:     "mission.completed:" + mission.ID,
	}
	sourceVersion, err := db.MissionCompletionSourceVersion(ctx, "project-mission", "")
	if err != nil {
		t.Fatalf("读取 Mission 完成来源版本失败: %v", err)
	}
	completed, saved, err := db.CompleteMissionWithEvent(
		ctx,
		mission.ID,
		"user-1",
		mission.Version,
		sourceVersion,
		"",
		event,
	)
	if err != nil {
		t.Fatalf("原子完成 Mission 失败: %v", err)
	}
	if completed.Status != MissionStatusCompleted || completed.CompletedAt.IsZero() {
		t.Fatalf("Mission 未完成: %+v", completed)
	}
	if saved == nil || saved.Sequence <= 0 || saved.Kind != event.Kind {
		t.Fatalf("完成事件未落库: %+v", saved)
	}
	events, err := db.ListMissionEventsAfter(ctx, mission.ID, 0, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("完成事件数量错误: events=%+v err=%v", events, err)
	}
	duplicateMission, duplicateEvent, err := db.CompleteMissionWithEvent(
		ctx,
		mission.ID,
		"user-1",
		0,
		"",
		"",
		event,
	)
	if err != nil {
		t.Fatalf("重复完成应幂等: %v", err)
	}
	if duplicateMission.Version != completed.Version ||
		duplicateMission.LastEventSequence != completed.LastEventSequence ||
		duplicateEvent.ID != saved.ID {
		t.Fatalf("重复完成改变了 Mission 或事件: mission=%+v event=%+v", duplicateMission, duplicateEvent)
	}
	events, err = db.ListMissionEventsAfter(ctx, mission.ID, 0, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("重复完成产生了重复事件: events=%+v err=%v", events, err)
	}
}

func TestProjectDoneMapsToPausedMission(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "missions-done.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	now := time.Now().UTC()
	if err := db.CreateProject(context.Background(), Project{
		ID:          "project-done",
		OwnerUserID: "user-1",
		Name:        "Done",
		Status:      "done",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	mission, err := db.EnsureMissionForProject(context.Background(), "project-done", "user-1")
	if err != nil {
		t.Fatalf("创建 Mission 失败: %v", err)
	}
	if mission.Status != MissionStatusPaused {
		t.Fatalf("项目完成不应直接完成 Mission: %+v", mission)
	}
}

func TestProjectPlanningReturnsActiveMissionToPaused(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "missions-planning.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID:          "project-planning",
		OwnerUserID: "user-1",
		Name:        "Planning",
		Status:      "active",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if _, err := db.EnsureMissionForProject(ctx, "project-planning", "user-1"); err != nil {
		t.Fatalf("创建 Mission 失败: %v", err)
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE projects SET status = 'planning' WHERE id = ?`,
		"project-planning",
	); err != nil {
		t.Fatalf("切换项目状态失败: %v", err)
	}
	mission, err := db.SyncMissionForProjectStatus(ctx, "project-planning", "user-1")
	if err != nil {
		t.Fatalf("同步 Mission 状态失败: %v", err)
	}
	if mission.Status != MissionStatusPaused {
		t.Fatalf("活动 Mission 回到规划态时应暂停: %+v", mission)
	}
}

func TestMissionManualPauseAndCompletedReopen(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "missions-reopen.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID:          "project-reopen",
		OwnerUserID: "user-1",
		Name:        "Reopen",
		Status:      "active",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	mission, err := db.EnsureMissionForProject(ctx, "project-reopen", "user-1")
	if err != nil {
		t.Fatalf("创建 Mission 失败: %v", err)
	}
	mission, err = db.TransitionMissionStatus(
		ctx,
		mission.ID,
		"user-1",
		MissionStatusPaused,
		MissionControlReasonPrefix+"人工暂停",
		mission.Version,
	)
	if err != nil {
		t.Fatalf("人工暂停 Mission 失败: %v", err)
	}
	synced, err := db.SyncMissionForProjectStatus(ctx, "project-reopen", "user-1")
	if err != nil {
		t.Fatalf("同步项目状态失败: %v", err)
	}
	if synced.Status != MissionStatusPaused {
		t.Fatalf("项目同步不应撤销人工 Mission 暂停: %+v", synced)
	}
	mission, err = db.TransitionMissionStatus(
		ctx,
		mission.ID,
		"user-1",
		MissionStatusActive,
		"",
		mission.Version,
	)
	if err != nil {
		t.Fatalf("恢复 Mission 失败: %v", err)
	}
	mission, err = db.TransitionMissionStatus(
		ctx,
		mission.ID,
		"user-1",
		MissionStatusCompleting,
		"",
		mission.Version,
	)
	if err != nil {
		t.Fatalf("进入完成校验失败: %v", err)
	}
	mission, err = db.TransitionMissionStatus(
		ctx,
		mission.ID,
		"user-1",
		MissionStatusCompleted,
		"",
		mission.Version,
	)
	if err != nil {
		t.Fatalf("完成 Mission 失败: %v", err)
	}
	reopened, err := db.SyncMissionForProjectStatus(ctx, "project-reopen", "user-1")
	if err != nil {
		t.Fatalf("项目重新激活失败: %v", err)
	}
	if reopened.Status != MissionStatusActive || !reopened.CompletedAt.IsZero() {
		t.Fatalf("已完成 Mission 应在项目重新激活后开启新周期: %+v", reopened)
	}
}

func TestCompleteMissionRejectsStaleSourceVersion(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "missions-source-version.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID:          "project-source-version",
		OwnerUserID: "user-1",
		Name:        "Source Version",
		Status:      "active",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	mission, err := db.EnsureMissionForProject(ctx, "project-source-version", "user-1")
	if err != nil {
		t.Fatalf("创建 Mission 失败: %v", err)
	}
	sourceVersion, err := db.MissionCompletionSourceVersion(ctx, "project-source-version", "")
	if err != nil {
		t.Fatalf("读取来源版本失败: %v", err)
	}
	if _, err := db.UpsertProjectFact(ctx, ProjectFact{
		ID:         "fact-source-version",
		ProjectID:  "project-source-version",
		FactType:   "general",
		Key:        "source/changed",
		Value:      "changed",
		Summary:    "新增事实",
		Confidence: 90,
		CreatedAt:  now.Add(time.Second),
		UpdatedAt:  now.Add(time.Second),
	}); err != nil {
		t.Fatalf("更新项目状态失败: %v", err)
	}
	_, _, err = db.CompleteMissionWithEvent(
		ctx,
		mission.ID,
		"user-1",
		mission.Version,
		sourceVersion,
		"",
		MissionEvent{
			MissionID:     mission.ID,
			Kind:          "mission.completed",
			AggregateType: "mission",
			AggregateID:   mission.ID,
			DedupeKey:     "mission.completed:stale",
		},
	)
	if !errors.Is(err, ErrMissionCompletionSourceChanged) {
		t.Fatalf("过期来源版本应被拒绝: %v", err)
	}
	current, err := db.GetMission(ctx, mission.ID, "user-1")
	if err != nil || current.Status != MissionStatusActive {
		t.Fatalf("拒绝完成不应改变 Mission: mission=%+v err=%v", current, err)
	}
}

func TestProcessedMissionEventIsNotPending(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "missions-event-processed.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID:          "project-event-processed",
		OwnerUserID: "user-1",
		Name:        "Event Processed",
		Status:      "active",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	mission, err := db.EnsureMissionForProject(ctx, "project-event-processed", "user-1")
	if err != nil {
		t.Fatalf("创建 Mission 失败: %v", err)
	}
	event, err := db.AppendMissionEvent(ctx, MissionEvent{
		MissionID:   mission.ID,
		Kind:        "mission.audit_only",
		DedupeKey:   "mission.audit_only",
		ProcessedAt: now,
	})
	if err != nil {
		t.Fatalf("写入已处理事件失败: %v", err)
	}
	pending, err := db.ListPendingMissionEvents(ctx, mission.ID, 10)
	if err != nil || len(pending) != 0 {
		t.Fatalf("已处理事件不应进入待消费队列: pending=%+v err=%v", pending, err)
	}
	events, err := db.ListMissionEventsAfter(ctx, mission.ID, 0, 10)
	if err != nil || len(events) != 1 || events[0].ID != event.ID {
		t.Fatalf("已处理事件应保留历史: events=%+v err=%v", events, err)
	}
}
