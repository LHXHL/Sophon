package handler

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

func (h *ProjectHandler) GetMission(c *gin.Context) {
	project, ok := h.projectForRequest(c)
	if !ok {
		return
	}
	mission, err := h.db.GetMissionForProject(
		c.Request.Context(),
		project.ID,
		project.OwnerUserID,
	)
	if err != nil {
		internalError(c, "get_project_mission_failed", "读取项目 Mission 失败")
		return
	}
	if mission == nil {
		c.JSON(http.StatusNotFound, gin.H{
			"code":    "mission_not_initialized",
			"message": "项目 Mission 尚未初始化",
		})
		return
	}
	if h.missionState != nil {
		state, stateErr := h.missionState.ProjectMissionState(
			c.Request.Context(),
			project.ID,
			project.OwnerUserID,
		)
		if stateErr != nil {
			internalError(c, "get_project_mission_state_failed", "读取项目 MissionState 失败")
			return
		}
		c.JSON(http.StatusOK, state)
		return
	}
	c.JSON(http.StatusOK, mission)
}

func (h *ProjectHandler) ListMissionEvents(c *gin.Context) {
	project, ok := h.projectForRequest(c)
	if !ok {
		return
	}
	mission, err := h.db.GetMissionForProject(
		c.Request.Context(),
		project.ID,
		project.OwnerUserID,
	)
	if err != nil {
		internalError(c, "get_project_mission_failed", "读取项目 Mission 失败")
		return
	}
	if mission == nil {
		c.JSON(http.StatusNotFound, gin.H{
			"code":    "mission_not_initialized",
			"message": "项目 Mission 尚未初始化",
		})
		return
	}
	after := int64(0)
	if raw := strings.TrimSpace(c.Query("after")); raw != "" {
		parsed, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || parsed < 0 {
			badRequest(c, "invalid_mission_event_cursor", "Mission 事件游标不合法")
			return
		}
		after = parsed
	}
	limit := clampQueryInt(c.Query("limit"), 100, 1, 500)
	items, err := h.db.ListMissionEventsAfter(
		c.Request.Context(),
		mission.ID,
		after,
		limit,
	)
	if err != nil {
		internalError(c, "list_project_mission_events_failed", "读取项目 Mission 事件失败")
		return
	}
	nextAfter := after
	if len(items) > 0 {
		nextAfter = items[len(items)-1].Sequence
	}
	c.JSON(http.StatusOK, gin.H{
		"missionId": mission.ID,
		"items":     items,
		"nextAfter": nextAfter,
		"hasMore":   len(items) == limit,
	})
}
