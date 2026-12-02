package handler

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sophon/internal/artifacts"
	"sophon/internal/database"

	"github.com/gin-gonic/gin"
)

func TestArtifactHandlerRegistersPath(t *testing.T) {
	root := t.TempDir()
	db, err := database.Open(filepath.Join(root, "artifact-handler.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, database.Project{
		ID: "project-artifact-handler", OwnerUserID: "user-1", Name: "Artifact",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	sourcePath := filepath.Join(root, "tmp", "workspace", "main.go")
	if err := os.MkdirAll(filepath.Dir(sourcePath), 0o700); err != nil {
		t.Fatalf("创建工作区失败: %v", err)
	}
	if err := writeTestFile(sourcePath, "package main\n"); err != nil {
		t.Fatalf("写入源码失败: %v", err)
	}
	manager := artifacts.NewManager(db, artifacts.Options{Root: root})
	handler := NewArtifactHandler(db, manager, root)
	gin.SetMode(gin.TestMode)
	ginCtx, recorder := vulnerabilityTestContext(
		http.MethodPost,
		"/api/projects/project-artifact-handler/artifacts/from-path",
		`{"locator":"`+sourcePath+`","originalName":"main.go"}`,
	)
	ginCtx.Params = gin.Params{{Key: "id", Value: "project-artifact-handler"}}
	handler.FromPath(ginCtx)
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("制品登记失败: %d %s", recorder.Code, recorder.Body.String())
	}
	items, total, err := db.ListProjectArtifacts(ctx, "project-artifact-handler", "user-1", 10, 0)
	if err != nil || total != 1 || len(items) != 1 {
		t.Fatalf("制品未写入数据库: total=%d items=%+v err=%v", total, items, err)
	}
	if items[0].InspectState != database.ArtifactInspectPending {
		t.Fatalf("新制品应进入 pending: %+v", items[0])
	}
}

func writeTestFile(path string, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}
