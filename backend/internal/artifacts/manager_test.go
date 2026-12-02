package artifacts

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sophon/internal/database"
)

func testArtifactManager(t *testing.T) (*Manager, *database.DB, string) {
	t.Helper()
	root := t.TempDir()
	db, err := database.Open(filepath.Join(root, "artifact.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now().UTC()
	if err := db.CreateProject(context.Background(), database.Project{
		ID: "project-artifact", OwnerUserID: "user-1", Name: "Artifact",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	manager := NewManager(db, Options{Root: root})
	return manager, db, root
}

func TestRegisterPathCreatesSourceAssetAndDeduplicates(t *testing.T) {
	manager, db, root := testArtifactManager(t)
	ctx := context.Background()
	sourceDir := filepath.Join(root, "tmp", "workspace", "src")
	if err := os.MkdirAll(sourceDir, 0o700); err != nil {
		t.Fatalf("创建源码目录失败: %v", err)
	}
	filePath := filepath.Join(sourceDir, "main.go")
	content := []byte("package main\nfunc main(){}\n")
	if err := os.WriteFile(filePath, content, 0o600); err != nil {
		t.Fatalf("写入源码失败: %v", err)
	}
	first, err := manager.RegisterPath(ctx, RegisterRequest{
		ProjectID: "project-artifact", OwnerUserID: "user-1",
		OriginKind: database.ArtifactOriginProjectUpload,
		Locator:    filePath, OriginalName: "main.go",
	})
	if err != nil {
		t.Fatalf("登记制品失败: %v", err)
	}
	manager.processPending(ctx)
	firstReady, err := db.GetArtifact(ctx, first.ID)
	if err != nil {
		t.Fatalf("读取制品失败: %v", err)
	}
	if firstReady.InspectState != database.ArtifactInspectReady ||
		firstReady.ArtifactGroup != "source" ||
		firstReady.AssetID == "" ||
		firstReady.SHA256 == "" {
		t.Fatalf("源码制品未正确接入: %+v", firstReady)
	}
	asset, err := db.GetAsset(ctx, firstReady.AssetID, "user-1")
	if err != nil || asset.Kind != "source" {
		t.Fatalf("制品资产未创建: %+v err=%v", asset, err)
	}
	secondPath := filepath.Join(sourceDir, "copy.go")
	if err := os.WriteFile(secondPath, content, 0o600); err != nil {
		t.Fatalf("写入重复源码失败: %v", err)
	}
	second, err := manager.RegisterPath(ctx, RegisterRequest{
		ProjectID: "project-artifact", OwnerUserID: "user-1",
		OriginKind: database.ArtifactOriginAgentDiscovered,
		Locator:    secondPath, OriginalName: "copy.go",
	})
	if err != nil {
		t.Fatalf("登记重复制品失败: %v", err)
	}
	manager.processPending(ctx)
	secondReady, err := db.GetArtifact(ctx, second.ID)
	if err != nil {
		t.Fatalf("读取重复制品失败: %v", err)
	}
	if secondReady.DuplicateOf != first.ID || secondReady.AssetID != firstReady.AssetID {
		t.Fatalf("相同内容未去重: first=%+v second=%+v", firstReady, secondReady)
	}
}

func TestDownloadURLRejectsPrivateTargets(t *testing.T) {
	for _, target := range []string{
		"http://127.0.0.1/file",
		"http://169.254.169.254/latest/meta-data",
		"http://10.0.0.1/file",
		"file:///etc/passwd",
	} {
		if _, err := validateDownloadURL(target); err == nil {
			t.Fatalf("非公网下载目标应被拒绝: %s", target)
		}
	}
}

func TestRegisterPathRejectsSensitiveApplicationFiles(t *testing.T) {
	manager, _, root := testArtifactManager(t)
	path := filepath.Join(root, "config.yml")
	if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatalf("写入敏感文件失败: %v", err)
	}
	if _, err := manager.RegisterPath(context.Background(), RegisterRequest{
		ProjectID: "project-artifact", OwnerUserID: "user-1",
		OriginKind: database.ArtifactOriginLocalPath,
		Locator:    path, OriginalName: "config.yml",
	}); err == nil {
		t.Fatal("应用根目录文件不应进入制品接入")
	}
}

func TestInspectZipRejectsPathTraversal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unsafe.zip")
	file, err := os.Create(path)
	if err != nil {
		t.Fatalf("创建 ZIP 失败: %v", err)
	}
	writer := zip.NewWriter(file)
	entry, err := writer.Create("../escape.txt")
	if err != nil {
		t.Fatalf("创建 ZIP 条目失败: %v", err)
	}
	if _, err := entry.Write([]byte("escape")); err != nil {
		t.Fatalf("写入 ZIP 条目失败: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("关闭 ZIP writer 失败: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("关闭 ZIP 文件失败: %v", err)
	}
	if _, _, err := inspectZip(path); err == nil {
		t.Fatal("ZIP 路径穿越必须被拒绝")
	}
}
