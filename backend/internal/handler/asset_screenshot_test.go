package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sophon/internal/config"
	"sophon/internal/database"
	"sophon/internal/storage"

	"github.com/gin-gonic/gin"
)

func TestAssetScreenshotRequiresAssetOwnership(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "asset-screenshot-handler.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, database.Project{
		ID: "project-shot", OwnerUserID: "user-1", Name: "截图测试",
		Scope: "shot.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, database.Asset{
		ID: "asset-shot", ProjectID: "project-shot", OwnerUserID: "user-1",
		Name: "截图资产", Kind: "url", Value: "https://shot.example.com/",
		Status: "active", Source: database.AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, database.AssetHTTPProfile{
		ProjectID: "project-shot", AssetID: "asset-shot", OwnerUserID: "user-1",
		InputURL: "https://shot.example.com/", FinalURL: "https://shot.example.com/",
		StatusCode: 200, Title: "Shot", BodyLength: 100, ContentType: "text/html",
		ProbeState: database.AssetHTTPProbeReady, ProbedAt: now,
	}); err != nil {
		t.Fatalf("创建 HTTP 画像失败: %v", err)
	}
	root := t.TempDir()
	storageService := storage.NewService(db, config.StorageConfig{
		ArtifactRoot: root,
		Categories: map[string]config.StorageCategoryConfig{
			storage.AssetScreenshotCategory: {
				Enabled: true,
				Path:    "data/asset_screenshots",
			},
		},
	}, filepath.Join(root, "data"))
	relative, err := storageService.AssetScreenshotRelativePath("user-1", "asset-shot")
	if err != nil {
		t.Fatalf("生成截图路径失败: %v", err)
	}
	absolute, err := storageService.ResolveAssetScreenshot(relative)
	if err != nil {
		t.Fatalf("解析截图路径失败: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(absolute), 0o700); err != nil {
		t.Fatalf("创建截图目录失败: %v", err)
	}
	if err := os.WriteFile(absolute, []byte("png"), 0o600); err != nil {
		t.Fatalf("写入截图文件失败: %v", err)
	}
	if err := db.CompleteAssetScreenshot(ctx, "project-shot", "asset-shot", relative, 3); err != nil {
		t.Fatalf("写入截图状态失败: %v", err)
	}
	handler := &BusinessHandler{db: db, storage: storageService}
	gin.SetMode(gin.TestMode)
	for _, test := range []struct {
		name       string
		userID     string
		wantStatus int
	}{
		{name: "owner", userID: "user-1", wantStatus: http.StatusOK},
		{name: "other user", userID: "user-2", wantStatus: http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			ginCtx, _ := gin.CreateTestContext(recorder)
			ginCtx.Request = httptest.NewRequest(http.MethodGet, "/api/assets/asset-shot/screenshot", nil)
			ginCtx.Params = gin.Params{{Key: "id", Value: "asset-shot"}}
			ginCtx.Set("sophon.user", &database.User{ID: test.userID, Username: test.userID})
			handler.AssetScreenshot(ginCtx)
			if recorder.Code != test.wantStatus {
				t.Fatalf("截图访问状态错误: got=%d want=%d body=%s", recorder.Code, test.wantStatus, recorder.Body.String())
			}
			if test.wantStatus == http.StatusOK &&
				recorder.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("截图响应缺少安全头: %v", recorder.Header())
			}
		})
	}
}

func TestDeleteAssetRemovesScreenshotFile(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "asset-screenshot-delete.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, database.Project{
		ID: "project-delete-shot", OwnerUserID: "user-1", Name: "截图删除",
		Scope: "delete-shot.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, database.Asset{
		ID: "asset-delete-shot", ProjectID: "project-delete-shot", OwnerUserID: "user-1",
		Name: "截图删除资产", Kind: "url", Value: "https://delete-shot.example.com/",
		Status: "active", Source: database.AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, database.AssetHTTPProfile{
		ProjectID: "project-delete-shot", AssetID: "asset-delete-shot", OwnerUserID: "user-1",
		InputURL: "https://delete-shot.example.com/", FinalURL: "https://delete-shot.example.com/",
		StatusCode: 200, Title: "Shot", BodyLength: 100, ContentType: "text/html",
		ProbeState: database.AssetHTTPProbeReady, ProbedAt: now,
	}); err != nil {
		t.Fatalf("创建 HTTP 画像失败: %v", err)
	}
	root := t.TempDir()
	storageService := storage.NewService(db, config.StorageConfig{
		ArtifactRoot: root,
		Categories: map[string]config.StorageCategoryConfig{
			storage.AssetScreenshotCategory: {Enabled: true, Path: "data/asset_screenshots"},
		},
	}, filepath.Join(root, "data"))
	relative, err := storageService.AssetScreenshotRelativePath("user-1", "asset-delete-shot")
	if err != nil {
		t.Fatalf("生成截图路径失败: %v", err)
	}
	absolute, err := storageService.ResolveAssetScreenshot(relative)
	if err != nil {
		t.Fatalf("解析截图路径失败: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(absolute), 0o700); err != nil {
		t.Fatalf("创建截图目录失败: %v", err)
	}
	if err := os.WriteFile(absolute, []byte("png"), 0o600); err != nil {
		t.Fatalf("写入截图失败: %v", err)
	}
	if err := db.CompleteAssetScreenshot(ctx, "project-delete-shot", "asset-delete-shot", relative, 3); err != nil {
		t.Fatalf("写入截图状态失败: %v", err)
	}
	handler := &BusinessHandler{db: db, storage: storageService}
	recorder := httptest.NewRecorder()
	ginCtx, _ := gin.CreateTestContext(recorder)
	ginCtx.Request = httptest.NewRequest(http.MethodDelete, "/api/assets/asset-delete-shot", nil)
	ginCtx.Params = gin.Params{{Key: "id", Value: "asset-delete-shot"}}
	ginCtx.Set("sophon.user", &database.User{ID: "user-1", Username: "user-1"})
	handler.DeleteAsset(ginCtx)
	if recorder.Code != http.StatusOK {
		t.Fatalf("删除资产失败: %d %s", recorder.Code, recorder.Body.String())
	}
	if _, err := os.Stat(absolute); !os.IsNotExist(err) {
		t.Fatalf("资产截图未删除: %v", err)
	}
	if _, err := db.GetAsset(ctx, "asset-delete-shot", "user-1"); err == nil {
		t.Fatal("资产未删除")
	}
}
