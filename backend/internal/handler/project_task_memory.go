package handler

import (
	"net/http"
	"strings"

	"sophon/internal/database"

	"github.com/gin-gonic/gin"
)

func (h *ProjectHandler) ListTaskMemory(c *gin.Context) {
	project, ok := h.projectForRequest(c)
	if !ok {
		return
	}
	limit := clampQueryInt(c.Query("limit"), 20, 1, 100)
	offset := clampQueryInt(c.Query("offset"), 0, 0, 1000000)
	items, total, err := h.db.ListLatestAgentTaskMemory(
		c.Request.Context(),
		database.AgentTaskMemoryFilter{
			OwnerUserID: project.OwnerUserID,
			ProjectID:   project.ID,
			TaskType:    strings.TrimSpace(c.Query("taskType")),
			AgentRole:   strings.TrimSpace(c.Query("agentRole")),
			Status:      strings.TrimSpace(c.Query("status")),
			Query:       strings.TrimSpace(c.Query("query")),
			Limit:       limit,
			Offset:      offset,
		},
	)
	if err != nil {
		internalError(c, "list_task_memory_failed", "读取任务记忆失败")
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"items":      items,
		"total":      total,
		"hasMore":    offset+len(items) < total,
		"nextOffset": offset + len(items),
	})
}

func (h *ProjectHandler) GetTaskMemory(c *gin.Context) {
	project, ok := h.projectForRequest(c)
	if !ok {
		return
	}
	taskKey := strings.TrimSpace(c.Param("taskKey"))
	if taskKey == "" {
		badRequest(c, "invalid_task_key", "任务键不能为空")
		return
	}
	result := gin.H{"taskKey": taskKey}
	for _, recordType := range []string{
		database.AgentTaskRecordPlan,
		database.AgentTaskRecordCheckpoint,
		database.AgentTaskRecordFinal,
	} {
		item, err := h.db.GetLatestAgentTaskMemory(
			c.Request.Context(),
			project.OwnerUserID,
			project.ID,
			taskKey,
			recordType,
		)
		if err != nil {
			internalError(c, "get_task_memory_failed", "读取任务记忆失败")
			return
		}
		if item != nil {
			result[recordType] = item
		}
	}
	c.JSON(http.StatusOK, result)
}

func (h *ProjectHandler) ListTaskMemoryHistory(c *gin.Context) {
	project, ok := h.projectForRequest(c)
	if !ok {
		return
	}
	taskKey := strings.TrimSpace(c.Param("taskKey"))
	if taskKey == "" {
		badRequest(c, "invalid_task_key", "任务键不能为空")
		return
	}
	limit := clampQueryInt(c.Query("limit"), 20, 1, 100)
	offset := clampQueryInt(c.Query("offset"), 0, 0, 1000000)
	items, total, err := h.db.ListAgentTaskMemoryHistory(
		c.Request.Context(),
		database.AgentTaskMemoryFilter{
			OwnerUserID: project.OwnerUserID,
			ProjectID:   project.ID,
			TaskKey:     taskKey,
			RecordType:  strings.TrimSpace(c.Query("recordType")),
			Limit:       limit,
			Offset:      offset,
		},
	)
	if err != nil {
		internalError(c, "list_task_memory_history_failed", "读取任务记忆历史失败")
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"items":      items,
		"total":      total,
		"hasMore":    offset+len(items) < total,
		"nextOffset": offset + len(items),
	})
}
