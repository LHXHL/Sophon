package storage

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const AssetScreenshotCategory = "asset_screenshots"

type AssetScreenshotRemoval struct {
	Files  int
	Bytes  int64
	Errors []error
}

func (s *Service) AssetScreenshotDir() (string, error) {
	if s == nil {
		return "", fmt.Errorf("存储服务不可用")
	}
	return s.CategoryDir(AssetScreenshotCategory)
}

func (s *Service) AssetScreenshotRelativePath(ownerUserID, assetID string) (string, error) {
	ownerUserID = strings.TrimSpace(ownerUserID)
	assetID = strings.TrimSpace(assetID)
	if !safeScreenshotPathPart(ownerUserID) || !safeScreenshotPathPart(assetID) {
		return "", fmt.Errorf("截图路径标识不合法")
	}
	return filepath.Join(ownerUserID, assetID+".png"), nil
}

func (s *Service) ResolveAssetScreenshot(relativePath string) (string, error) {
	root, err := s.AssetScreenshotDir()
	if err != nil {
		return "", err
	}
	relativePath = filepath.Clean(strings.TrimSpace(relativePath))
	if relativePath == "." || filepath.IsAbs(relativePath) ||
		relativePath == ".." || strings.HasPrefix(relativePath, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("截图路径不合法")
	}
	if err := checkNoSymlink(root, relativePath); err != nil {
		return "", err
	}
	absolute := filepath.Join(root, relativePath)
	if !withinRoot(root, absolute) {
		return "", fmt.Errorf("截图路径越界")
	}
	return absolute, nil
}

func (s *Service) RemoveAssetScreenshots(relativePaths []string) AssetScreenshotRemoval {
	result := AssetScreenshotRemoval{}
	for _, relativePath := range relativePaths {
		absolute, err := s.ResolveAssetScreenshot(relativePath)
		if err != nil {
			result.Errors = append(result.Errors, err)
			continue
		}
		info, err := os.Lstat(absolute)
		if err != nil {
			if !os.IsNotExist(err) {
				result.Errors = append(result.Errors, err)
			}
			continue
		}
		if !info.Mode().IsRegular() {
			result.Errors = append(result.Errors, fmt.Errorf("截图不是普通文件: %s", relativePath))
			continue
		}
		if err := os.Remove(absolute); err != nil {
			result.Errors = append(result.Errors, err)
			continue
		}
		result.Files++
		result.Bytes += info.Size()
	}
	return result
}

func safeScreenshotPathPart(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, char := range value {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= 'A' && char <= 'Z':
		case char >= '0' && char <= '9':
		case char == '-', char == '_':
		default:
			return false
		}
	}
	return true
}
