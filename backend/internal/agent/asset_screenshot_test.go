package agent

import (
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sophon/internal/config"
	"sophon/internal/database"
	storagepkg "sophon/internal/storage"
)

func TestValidateAssetScreenshotTarget(t *testing.T) {
	asset := database.Asset{
		ID:          "asset-shot",
		ProjectID:   "project-shot",
		OwnerUserID: "user-1",
		Kind:        "url",
		Value:       "https://in-scope.example.com/",
		Status:      "active",
	}
	valid := database.AssetScreenshotTarget{
		ProjectID:    "project-shot",
		ProjectScope: "in-scope.example.com",
		Asset:        asset,
		URL:          "https://in-scope.example.com/",
		StatusCode:   200,
		ContentType:  "text/html; charset=utf-8",
	}
	if err := validateAssetScreenshotTarget(valid); err != nil {
		t.Fatalf("有效截图目标被拒绝: %v", err)
	}
	notFound := valid
	notFound.StatusCode = 404
	if err := validateAssetScreenshotTarget(notFound); err == nil {
		t.Fatal("404 页面不应进入截图队列")
	}
	outOfScope := valid
	outOfScope.ProjectScope = "other.example.com"
	if err := validateAssetScreenshotTarget(outOfScope); err == nil {
		t.Fatal("范围外资产不应进入截图队列")
	}
}

func TestScreenshotEnvironmentDoesNotInheritSecrets(t *testing.T) {
	t.Setenv("SOPHON_LLM_API_KEY", "secret-value")
	t.Setenv("SOPHON_ADMIN_PASSWORD", "admin-secret")
	service := &Service{cfg: config.Config{}}
	joined := strings.Join(service.screenshotEnvironment("/tmp/sophon-shot"), "\n")
	if strings.Contains(joined, "secret-value") || strings.Contains(joined, "admin-secret") {
		t.Fatalf("截图进程不应继承平台密钥: %s", joined)
	}
	if !strings.Contains(joined, "HOME=/tmp/sophon-shot") {
		t.Fatalf("截图进程缺少隔离 HOME: %s", joined)
	}
}

func TestCaptureAssetScreenshotStoresValidatedPNG(t *testing.T) {
	root := t.TempDir()
	storage := storagepkg.NewService(nil, config.StorageConfig{
		ArtifactRoot: root,
		Categories: map[string]config.StorageCategoryConfig{
			storagepkg.AssetScreenshotCategory: {
				Enabled: true,
				Path:    "data/asset_screenshots",
			},
		},
	}, filepath.Join(root, "data"))
	templatePath := filepath.Join(root, "template.png")
	template, err := os.Create(templatePath)
	if err != nil {
		t.Fatalf("创建测试图片失败: %v", err)
	}
	if err := png.Encode(template, image.NewPaletted(
		image.Rect(0, 0, 2, 2),
		color.Palette{color.Black, color.White},
	)); err != nil {
		_ = template.Close()
		t.Fatalf("编码测试图片失败: %v", err)
	}
	if err := template.Close(); err != nil {
		t.Fatalf("关闭测试图片失败: %v", err)
	}
	scriptPath := filepath.Join(root, "fake-httpx")
	script := fmt.Sprintf(
		"#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then echo 'projectdiscovery.io'; exit 0; fi\ncp '%s' screenshot.png\nprintf '{\"screenshot_path\":\"%%s\"}\\n' \"$PWD/screenshot.png\"\n",
		strings.ReplaceAll(templatePath, "'", "'\\''"),
	)
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatalf("写入 fake httpx 失败: %v", err)
	}
	t.Setenv("SOPHON_HTTPX_PATH", scriptPath)
	service := &Service{cfg: config.Config{}}
	service.SetAssetScreenshotStorage(storage)
	relative, size, err := service.captureAssetScreenshot(context.Background(), database.AssetScreenshotTarget{
		ProjectID: "project-1",
		Asset: database.Asset{
			ID:          "asset-1",
			OwnerUserID: "user-1",
		},
		URL:         "https://example.com/",
		StatusCode:  200,
		ContentType: "text/html",
	})
	if err != nil {
		t.Fatalf("截图采集失败: %v", err)
	}
	if relative != filepath.Join("user-1", "asset-1.png") || size <= 0 {
		t.Fatalf("截图结果错误: path=%s size=%d", relative, size)
	}
	absolute, err := storage.ResolveAssetScreenshot(relative)
	if err != nil {
		t.Fatalf("解析截图路径失败: %v", err)
	}
	if info, err := os.Stat(absolute); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("截图文件未保存: info=%v err=%v", info, err)
	}
}

func TestCaptureAssetScreenshotTreatsEmptyFileAsPermanentSkip(t *testing.T) {
	root := t.TempDir()
	storage := storagepkg.NewService(nil, config.StorageConfig{
		ArtifactRoot: root,
		Categories: map[string]config.StorageCategoryConfig{
			storagepkg.AssetScreenshotCategory: {
				Enabled: true,
				Path:    "data/asset_screenshots",
			},
		},
	}, filepath.Join(root, "data"))
	scriptPath := filepath.Join(root, "fake-empty-httpx")
	script := "#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then echo 'projectdiscovery.io'; exit 0; fi\n: > screenshot.png\nprintf '{\"screenshot_path\":\"%s\"}\\n' \"$PWD/screenshot.png\"\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatalf("写入 fake httpx 失败: %v", err)
	}
	t.Setenv("SOPHON_HTTPX_PATH", scriptPath)
	service := &Service{cfg: config.Config{}}
	service.SetAssetScreenshotStorage(storage)
	_, _, err := service.captureAssetScreenshot(context.Background(), database.AssetScreenshotTarget{
		ProjectID: "project-1",
		Asset: database.Asset{
			ID:          "asset-empty",
			OwnerUserID: "user-1",
		},
		URL:         "https://example.com/",
		StatusCode:  200,
		ContentType: "text/html",
	})
	var skip *assetScreenshotSkipError
	if !errors.As(err, &skip) || skip.reason != "empty_screenshot" {
		t.Fatalf("空截图应永久跳过: %v", err)
	}
}
