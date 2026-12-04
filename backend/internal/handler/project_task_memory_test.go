package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"sophon/internal/database"

	"github.com/gin-gonic/gin"
)

func TestProjectTaskMemoryAPIs(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.Open(filepath.Join(t.TempDir(), "project-task-memory-handler.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	now := time.Now().UTC()
	project := database.Project{
		ID: "project-task-memory-api", OwnerUserID: "user-1", Name: "任务记忆",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateProject(ctx, project); err != nil {
		t.Fatal(err)
	}
	conversation := database.Conversation{
		ID: "conv-task-memory-api", ProjectID: project.ID, OwnerUserID: project.OwnerUserID,
		Title: "task", CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateConversation(ctx, conversation); err != nil {
		t.Fatal(err)
	}
	item := database.AgentTaskMemory{
		ProjectID: project.ID, OwnerUserID: project.OwnerUserID,
		ConversationID: conversation.ID, TaskType: database.AgentTaskTypeMain,
		AgentRole: "mainagent", TaskKey: "main:" + conversation.ID,
		RecordType: database.AgentTaskRecordPlan, Status: database.AgentTaskStatusActive,
		Summary: "计划", PayloadJSON: `{"objective":"目标","currentFocus":"入口",` +
			`"completed":[],"evidence":[],"decisions":[],"blockers":[],"nextSteps":["下一步"]}`,
	}
	if _, err := db.AppendAgentTaskMemory(ctx, item); err != nil {
		t.Fatal(err)
	}
	handler := &ProjectHandler{db: db}

	listCtx, list := projectTaskMemoryContext(http.MethodGet, "/api/projects/"+project.ID+"/task-memory?limit=10", project.ID, "", "user-1")
	handler.ListTaskMemory(listCtx)
	if list.Code != http.StatusOK {
		t.Fatalf("列表失败: %d %s", list.Code, list.Body.String())
	}
	var listed struct {
		Items []database.AgentTaskMemory `json:"items"`
		Total int                        `json:"total"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if listed.Total != 1 || len(listed.Items) != 1 {
		t.Fatalf("任务记忆列表错误: %+v", listed)
	}

	detailCtx, detail := projectTaskMemoryContext(
		http.MethodGet,
		"/api/projects/"+project.ID+"/task-memory/"+item.TaskKey,
		project.ID,
		item.TaskKey,
		"user-1",
	)
	handler.GetTaskMemory(detailCtx)
	if detail.Code != http.StatusOK {
		t.Fatalf("详情失败: %d %s", detail.Code, detail.Body.String())
	}
	var detailBody map[string]json.RawMessage
	if err := json.Unmarshal(detail.Body.Bytes(), &detailBody); err != nil {
		t.Fatal(err)
	}
	if detailBody[database.AgentTaskRecordPlan] == nil {
		t.Fatalf("详情缺少计划: %s", detail.Body.String())
	}

	historyCtx, history := projectTaskMemoryContext(
		http.MethodGet,
		"/api/projects/"+project.ID+"/task-memory/"+item.TaskKey+"/history?limit=10",
		project.ID,
		item.TaskKey,
		"user-1",
	)
	handler.ListTaskMemoryHistory(historyCtx)
	if history.Code != http.StatusOK {
		t.Fatalf("历史失败: %d %s", history.Code, history.Body.String())
	}
}

func projectTaskMemoryContext(
	method string,
	path string,
	projectID string,
	taskKey string,
	userID string,
) (*gin.Context, *httptest.ResponseRecorder) {
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(method, path, nil)
	ctx.Set("sophon.user", &database.User{ID: userID, Username: userID})
	ctx.Params = gin.Params{{Key: "id", Value: projectID}}
	if taskKey != "" {
		ctx.Params = append(ctx.Params, gin.Param{Key: "taskKey", Value: taskKey})
	}
	return ctx, recorder
}
