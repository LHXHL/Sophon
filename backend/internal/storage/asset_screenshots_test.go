package storage

import (
	"os"
	"path/filepath"
	"testing"

	"sophon/internal/config"
)

func TestAssetScreenshotPathsAndRemoval(t *testing.T) {
	root := t.TempDir()
	service := NewService(nil, config.StorageConfig{
		ArtifactRoot: root,
		Categories: map[string]config.StorageCategoryConfig{
			AssetScreenshotCategory: {
				Enabled:       true,
				RetentionDays: 30,
				Path:          "data/asset_screenshots",
			},
		},
	}, root)
	relative, err := service.AssetScreenshotRelativePath("user-1", "asset-1")
	if err != nil {
		t.Fatalf("生成截图路径失败: %v", err)
	}
	absolute, err := service.ResolveAssetScreenshot(relative)
	if err != nil {
		t.Fatalf("解析截图路径失败: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(absolute), 0o700); err != nil {
		t.Fatalf("创建截图目录失败: %v", err)
	}
	if err := os.WriteFile(absolute, []byte("png"), 0o600); err != nil {
		t.Fatalf("写入截图失败: %v", err)
	}
	result := service.RemoveAssetScreenshots([]string{relative})
	if len(result.Errors) != 0 || result.Files != 1 || result.Bytes != 3 {
		t.Fatalf("删除截图结果错误: %+v", result)
	}
	if _, err := os.Stat(absolute); !os.IsNotExist(err) {
		t.Fatalf("截图文件未删除: %v", err)
	}
}

func TestAssetScreenshotPathRejectsTraversalAndSymlink(t *testing.T) {
	root := t.TempDir()
	service := NewService(nil, config.StorageConfig{
		ArtifactRoot: root,
		Categories: map[string]config.StorageCategoryConfig{
			AssetScreenshotCategory: {
				Enabled: true,
				Path:    "data/asset_screenshots",
			},
		},
	}, root)
	for _, value := range []string{"../outside.png", "/tmp/outside.png", "user/../../outside.png"} {
		if _, err := service.ResolveAssetScreenshot(value); err == nil {
			t.Fatalf("越界路径应被拒绝: %s", value)
		}
	}
	categoryDir, err := service.AssetScreenshotDir()
	if err != nil {
		t.Fatalf("读取截图目录失败: %v", err)
	}
	if err := os.MkdirAll(categoryDir, 0o700); err != nil {
		t.Fatalf("创建截图目录失败: %v", err)
	}
	outside := filepath.Join(root, "outside.png")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatalf("创建外部文件失败: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(categoryDir, "escape.png")); err != nil {
		t.Fatalf("创建符号链接失败: %v", err)
	}
	if _, err := service.ResolveAssetScreenshot("escape.png"); err == nil {
		t.Fatal("符号链接截图路径应被拒绝")
	}
}
