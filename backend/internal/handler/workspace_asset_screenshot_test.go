package handler

import (
	"path/filepath"
	"testing"

	"sophon/internal/config"
	storagepkg "sophon/internal/storage"
)

func TestWorkspaceCannotReadAssetScreenshots(t *testing.T) {
	root := t.TempDir()
	service := storagepkg.NewService(nil, config.StorageConfig{
		ArtifactRoot: root,
		Categories: map[string]config.StorageCategoryConfig{
			storagepkg.AssetScreenshotCategory: {
				Enabled: true,
				Path:    "data/asset_screenshots",
			},
		},
	}, filepath.Join(root, "data"))
	handler := NewWorkspaceHandler(service)
	if _, _, _, err := handler.resolve(storagepkg.AssetScreenshotCategory, ""); err == nil {
		t.Fatal("Workspace 不应允许绕过资产权限读取截图")
	}
}
