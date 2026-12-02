package handler

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"sophon/internal/artifacts"
	"sophon/internal/database"
	"sophon/internal/middleware"

	"github.com/gin-gonic/gin"
)

type ArtifactHandler struct {
	db      *database.DB
	manager *artifacts.Manager
	root    string
}

func NewArtifactHandler(
	db *database.DB,
	manager *artifacts.Manager,
	root string,
) *ArtifactHandler {
	return &ArtifactHandler{
		db:      db,
		manager: manager,
		root:    filepath.Clean(strings.TrimSpace(root)),
	}
}

func (h *ArtifactHandler) List(c *gin.Context) {
	project, ok := h.projectForRequest(c)
	if !ok {
		return
	}
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	limit := clampQueryInt(c.Query("limit"), 50, 1, 200)
	offset := clampQueryInt(c.Query("offset"), 0, 0, 1000000)
	items, total, err := h.db.ListProjectArtifacts(c.Request.Context(), project.ID, user.ID, limit, offset)
	if err != nil {
		internalError(c, "list_artifacts_failed", "读取制品失败")
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": total})
}

func (h *ArtifactHandler) Get(c *gin.Context) {
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	item, err := h.db.GetArtifact(c.Request.Context(), c.Param("id"))
	if err != nil || item.OwnerUserID != user.ID {
		c.JSON(http.StatusNotFound, gin.H{"code": "artifact_not_found", "message": "制品不存在"})
		return
	}
	c.JSON(http.StatusOK, item)
}

func (h *ArtifactHandler) Upload(c *gin.Context) {
	if h.manager == nil {
		artifactIngestUnavailable(c)
		return
	}
	project, ok := h.projectForRequest(c)
	if !ok {
		return
	}
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAttachmentBytes+maxAttachmentMultipartOverhead)
	reader, err := c.Request.MultipartReader()
	if err != nil {
		badRequest(c, "invalid_artifact", "请求格式错误")
		return
	}
	for {
		part, nextErr := reader.NextPart()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			badRequest(c, "invalid_artifact", "读取制品失败")
			return
		}
		if part.FormName() != "file" || part.FileName() == "" {
			_ = part.Close()
			continue
		}
		name := safeAttachmentName(part.FileName())
		dir := filepath.Join(h.root, "data", "artifacts", "uploads", safeName(project.ID))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			_ = part.Close()
			internalError(c, "create_artifact_dir_failed", "创建制品目录失败")
			return
		}
		uploaded, writeErr := writeAttachmentPart(part, dir, maxAttachmentBytes)
		_ = part.Close()
		if writeErr != nil {
			if errors.Is(writeErr, errAttachmentTooLarge) {
				attachmentTooLarge(c)
				return
			}
			badRequest(c, "invalid_artifact", "保存制品失败")
			return
		}
		finalPath := filepath.Join(dir, randomID()+"_"+name)
		if err := os.Rename(uploaded.tempPath, finalPath); err != nil {
			_ = os.Remove(uploaded.tempPath)
			internalError(c, "save_artifact_failed", "保存制品失败")
			return
		}
		item, registerErr := h.manager.RegisterPath(c.Request.Context(), artifacts.RegisterRequest{
			ProjectID:      project.ID,
			OwnerUserID:    user.ID,
			ConversationID: strings.TrimSpace(c.Query("conversationId")),
			OriginKind:     database.ArtifactOriginProjectUpload,
			OriginRef:      "artifact-upload",
			Locator:        finalPath,
			OriginalName:   name,
		})
		if registerErr != nil {
			_ = os.Remove(finalPath)
			internalError(c, "register_artifact_failed", "登记制品失败")
			return
		}
		c.JSON(http.StatusAccepted, item)
		return
	}
	badRequest(c, "invalid_artifact", "缺少上传文件")
}

func (h *ArtifactHandler) FromURL(c *gin.Context) {
	h.registerLocator(c, true, database.ArtifactOriginURLDownload)
}

func (h *ArtifactHandler) FromPath(c *gin.Context) {
	h.registerLocator(c, false, database.ArtifactOriginLocalPath)
}

func (h *ArtifactHandler) RegisterDiscovered(c *gin.Context) {
	h.registerLocator(c, true, database.ArtifactOriginAgentDiscovered)
}

func (h *ArtifactHandler) registerLocator(
	c *gin.Context,
	allowURL bool,
	defaultOrigin string,
) {
	if h.manager == nil {
		artifactIngestUnavailable(c)
		return
	}
	project, ok := h.projectForRequest(c)
	if !ok {
		return
	}
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	var request struct {
		Locator        string `json:"locator"`
		OriginalName   string `json:"originalName"`
		OriginRef      string `json:"originRef"`
		ConversationID string `json:"conversationId"`
	}
	if err := c.ShouldBindJSON(&request); err != nil || strings.TrimSpace(request.Locator) == "" {
		badRequest(c, "invalid_artifact", "制品路径或链接不能为空")
		return
	}
	register := artifacts.RegisterRequest{
		ProjectID:      project.ID,
		OwnerUserID:    user.ID,
		ConversationID: strings.TrimSpace(request.ConversationID),
		OriginKind:     defaultOrigin,
		OriginRef:      strings.TrimSpace(request.OriginRef),
		Locator:        strings.TrimSpace(request.Locator),
		OriginalName:   strings.TrimSpace(request.OriginalName),
	}
	var item *database.Artifact
	var err error
	if allowURL && (strings.HasPrefix(register.Locator, "http://") ||
		strings.HasPrefix(register.Locator, "https://")) {
		item, err = h.manager.RegisterURL(c.Request.Context(), register)
	} else {
		item, err = h.manager.RegisterPath(c.Request.Context(), register)
	}
	if err != nil {
		badRequest(c, "register_artifact_failed", err.Error())
		return
	}
	c.JSON(http.StatusAccepted, item)
}

func (h *ArtifactHandler) Retry(c *gin.Context) {
	if h.manager == nil {
		artifactIngestUnavailable(c)
		return
	}
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	item, err := h.manager.Retry(c.Request.Context(), c.Param("id"), user.ID)
	if err != nil {
		internalError(c, "retry_artifact_failed", "重试制品接入失败")
		return
	}
	c.JSON(http.StatusAccepted, item)
}

func (h *ArtifactHandler) Delete(c *gin.Context) {
	if h.manager == nil {
		artifactIngestUnavailable(c)
		return
	}
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	deleted, err := h.manager.Delete(c.Request.Context(), c.Param("id"), user.ID)
	if err != nil {
		internalError(c, "delete_artifact_failed", "删除制品失败")
		return
	}
	if !deleted {
		c.JSON(http.StatusNotFound, gin.H{"code": "artifact_not_found", "message": "制品不存在"})
		return
	}
	c.Status(http.StatusNoContent)
}

func artifactIngestUnavailable(c *gin.Context) {
	c.JSON(http.StatusServiceUnavailable, gin.H{
		"code":    "artifact_ingest_disabled",
		"message": "制品接入功能未启用",
	})
}

func (h *ArtifactHandler) projectForRequest(c *gin.Context) (*database.Project, bool) {
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return nil, false
	}
	project, err := h.db.GetActiveProject(c.Request.Context(), c.Param("id"), user.ID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"code": "project_not_found", "message": "项目不存在"})
		return nil, false
	}
	return project, true
}

func safeName(value string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == '/' || r == '\\' {
			return -1
		}
		return r
	}, strings.TrimSpace(value))
}
