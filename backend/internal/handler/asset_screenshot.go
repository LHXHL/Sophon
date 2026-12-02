package handler

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"sophon/internal/database"
	"sophon/internal/middleware"
	storagepkg "sophon/internal/storage"

	"github.com/gin-gonic/gin"
)

func (h *BusinessHandler) AssetScreenshot(c *gin.Context) {
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	if h.storage == nil {
		internalError(c, "asset_screenshot_unavailable", "资产截图存储不可用")
		return
	}
	record, err := h.db.GetAssetScreenshotRecord(c.Request.Context(), c.Param("id"), user.ID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"code": "asset_screenshot_not_found", "message": "资产截图不存在"})
		return
	}
	absolutePath, err := h.storage.ResolveAssetScreenshot(record.File)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"code": "asset_screenshot_not_found", "message": "资产截图不存在"})
		return
	}
	info, err := os.Stat(absolutePath)
	if err != nil || !info.Mode().IsRegular() {
		_ = h.db.MarkAssetScreenshotStale(
			c.Request.Context(),
			record.ProjectID,
			record.AssetID,
			"截图文件不存在，等待重新采集",
		)
		c.JSON(http.StatusNotFound, gin.H{"code": "asset_screenshot_not_found", "message": "资产截图不存在"})
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.Header("Pragma", "no-cache")
	c.Header("Content-Security-Policy", "sandbox")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Content-Type", "image/png")
	c.File(absolutePath)
}

func listProjectScreenshotPaths(
	ctx context.Context,
	db *database.DB,
	projectID string,
	ownerUserID string,
) ([]string, error) {
	refs, err := db.ListProjectScreenshotFileRefs(ctx, projectID, ownerUserID)
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(refs))
	for _, ref := range refs {
		if value := strings.TrimSpace(ref.RelativePath); value != "" {
			paths = append(paths, value)
		}
	}
	return paths, nil
}

func listAssetScreenshotPaths(
	ctx context.Context,
	db *database.DB,
	assetID string,
	ownerUserID string,
) ([]string, error) {
	refs, err := db.ListAssetScreenshotFileRefs(ctx, assetID, ownerUserID)
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(refs))
	for _, ref := range refs {
		if value := strings.TrimSpace(ref.RelativePath); value != "" {
			paths = append(paths, value)
		}
	}
	return paths, nil
}

func removeAssetScreenshotPaths(
	storageService *storagepkg.Service,
	paths []string,
	resource string,
) storagepkg.AssetScreenshotRemoval {
	if len(paths) == 0 {
		return storagepkg.AssetScreenshotRemoval{}
	}
	if storageService == nil {
		log.Printf("asset screenshot cleanup unavailable: resource=%s files=%d", resource, len(paths))
		return storagepkg.AssetScreenshotRemoval{
			Errors: []error{fmt.Errorf("截图存储不可用")},
		}
	}
	result := storageService.RemoveAssetScreenshots(paths)
	for _, err := range result.Errors {
		log.Printf("asset screenshot cleanup failed: resource=%s err=%v", resource, err)
	}
	if result.Files > 0 {
		log.Printf(
			"asset screenshot cleanup: resource=%s files=%d bytes=%d",
			resource,
			result.Files,
			result.Bytes,
		)
	}
	return result
}

func auditProjectScreenshotCleanup(
	ctx context.Context,
	db *database.DB,
	user *database.User,
	projectID string,
	result storagepkg.AssetScreenshotRemoval,
) {
	if db == nil || user == nil || (result.Files == 0 && len(result.Errors) == 0) {
		return
	}
	status := "success"
	if len(result.Errors) > 0 {
		status = "partial"
	}
	_ = db.AddAuditLog(ctx, database.AuditLog{
		UserID:       user.ID,
		Username:     user.Username,
		Action:       "project.screenshot_cleanup",
		ResourceType: "project",
		ResourceID:   projectID,
		Result:       status,
		Detail: fmt.Sprintf(
			"files=%d; bytes=%d; errors=%d",
			result.Files,
			result.Bytes,
			len(result.Errors),
		),
	})
}
