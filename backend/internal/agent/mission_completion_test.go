package agent

import (
	"context"
	"testing"
	"time"

	"sophon/internal/database"
)

func TestMissionCompletionRequiresMetGoalsAndPersistsEvent(t *testing.T) {
	service := newSubAgentTestService(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := service.db.CreateProject(ctx, database.Project{
		ID:          "project-mission-completion",
		OwnerUserID: "user-1",
		Name:        "Mission Completion",
		Goals:       "完成风险评估",
		Status:      "active",
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if _, err := service.db.EnsureMissionForProject(
		ctx,
		"project-mission-completion",
		"user-1",
	); err != nil {
		t.Fatalf("创建 Mission 失败: %v", err)
	}
	goal := database.GraphNode{
		ID:         "goal-mission-completion",
		ProjectID:  "project-mission-completion",
		Kind:       "goal",
		Title:      "完成风险评估",
		Status:     "open",
		Confidence: 100,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if err := service.db.CreateProjectGraphNode(ctx, goal); err != nil {
		t.Fatalf("创建 Goal 失败: %v", err)
	}
	decision, err := service.TryCompleteMission(
		ctx,
		"project-mission-completion",
		"user-1",
	)
	if err != nil {
		t.Fatalf("评估未完成 Goal 失败: %v", err)
	}
	if decision.Ready {
		t.Fatalf("未完成 Goal 不应允许 Mission 完成: %+v", decision)
	}

	goal.Status = "met"
	goal.UpdatedAt = now.Add(time.Second)
	if err := service.db.UpdateProjectGraphNode(ctx, goal); err != nil {
		t.Fatalf("更新 Goal 失败: %v", err)
	}
	decision, err = service.TryCompleteMission(
		ctx,
		"project-mission-completion",
		"user-1",
	)
	if err != nil {
		t.Fatalf("完成 Mission 失败: %v", err)
	}
	if !decision.Ready {
		t.Fatalf("Goal 已满足但 Mission 未完成: %+v", decision)
	}
	mission, err := service.db.GetMissionForProject(
		ctx,
		"project-mission-completion",
		"user-1",
	)
	if err != nil || mission == nil || mission.Status != database.MissionStatusCompleted {
		t.Fatalf("Mission 未持久化为 completed: mission=%+v err=%v", mission, err)
	}
	events, err := service.db.ListMissionEventsAfter(ctx, mission.ID, 0, 10)
	if err != nil {
		t.Fatalf("读取 Mission 事件失败: %v", err)
	}
	if len(events) != 1 || events[0].Kind != "mission.completed" {
		t.Fatalf("Mission 完成事件错误: %+v", events)
	}
}

func TestMissionCompletionBlockerKeyIgnoresMissionVersion(t *testing.T) {
	first := &missionCompletionDecision{
		Outcome:        missionOutcomeBlocked,
		MissingChecks:  []string{"Goal 未完成", "证据缺口 2 超过上限 0"},
		MissionVersion: 10,
	}
	second := &missionCompletionDecision{
		Outcome:        missionOutcomeBlocked,
		MissingChecks:  []string{"Goal 未完成", "证据缺口 2 超过上限 0"},
		MissionVersion: 11,
	}
	if missionCompletionBlockerKey(first) != missionCompletionBlockerKey(second) {
		t.Fatal("相同完成阻塞不应因 Mission 版本变化产生新事件键")
	}
	second.MissingChecks = append(second.MissingChecks, "仍有运行中 Worker")
	if missionCompletionBlockerKey(first) == missionCompletionBlockerKey(second) {
		t.Fatal("完成阻塞变化后应生成新事件键")
	}
}
