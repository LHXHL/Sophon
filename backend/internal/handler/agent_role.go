package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	agentpkg "sophon/internal/agent"
	agentrolepkg "sophon/internal/agentrole"
	"sophon/internal/database"
	"sophon/internal/middleware"
	"sophon/internal/skillname"

	"github.com/gin-gonic/gin"
)

type AgentRoleHandler struct {
	db        *database.DB
	skillsDir string
	registry  *agentrolepkg.Registry
}

type agentRoleListItem struct {
	database.AgentRole
	Internal  bool   `json:"internal"`
	System    bool   `json:"system"`
	Kind      string `json:"kind"`
	Mandatory bool   `json:"mandatory"`
	Editable  bool   `json:"editable"`
}

const (
	maxRolePromptRunes = 32 * 1024
	maxRoleSkills      = 50
)

func NewAgentRoleHandler(db *database.DB, skillsDir string) *AgentRoleHandler {
	return &AgentRoleHandler{db: db, skillsDir: strings.TrimSpace(skillsDir)}
}

func (h *AgentRoleHandler) SetAgentRoleRegistry(registry *agentrolepkg.Registry) {
	if h == nil {
		return
	}
	h.registry = registry
}

type agentRoleRequest struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Prompt      string   `json:"prompt"`
	Icon        string   `json:"icon"`
	DefaultMode *string  `json:"defaultMode"`
	Skills      []string `json:"skills"`
	Enabled     *bool    `json:"enabled"`
}

func (h *AgentRoleHandler) List(c *gin.Context) {
	onlyEnabled := strings.EqualFold(strings.TrimSpace(c.Query("enabled")), "true")
	includeInternal := strings.EqualFold(strings.TrimSpace(c.Query("includeInternal")), "true")
	var roles []database.AgentRole
	var err error
	if h.registry != nil {
		roles, err = h.registry.List(c.Request.Context(), onlyEnabled)
	} else {
		roles, err = h.db.ListAgentRoles(c.Request.Context(), onlyEnabled)
	}
	if err != nil {
		internalError(c, "list_agent_roles_failed", "读取角色失败")
		return
	}
	systemItems := make([]agentRoleListItem, 0, 2)
	items := make([]agentRoleListItem, 0, len(roles))
	for _, role := range roles {
		_, isSystemDefinition := agentpkg.SystemAgentDefinitionForRole(role)
		isSystem := role.Kind == agentrolepkg.KindSystemAgent || isSystemDefinition
		if isSystem && !includeInternal {
			continue
		}
		kind := role.Kind
		if kind == "" {
			kind = agentrolepkg.KindTaskProfile
		}
		if isSystem {
			kind = agentrolepkg.KindSystemAgent
		}
		mandatory := role.Mandatory
		editable := role.Editable
		if role.Kind == agentrolepkg.KindSystemAgent {
			// YAML 中的系统 Agent 元数据是运行时来源。
		} else if !isSystemDefinition && role.Kind == "" {
			mandatory = false
			editable = true
		} else if isSystemDefinition {
			mandatory = !agentpkg.SystemAgentDisableableForRole(role)
			editable = agentpkg.SystemAgentEditableForRole(role)
		}
		item := agentRoleListItem{
			AgentRole: role,
			Internal:  isSystem,
			System:    isSystem,
			Kind:      kind,
			Mandatory: mandatory,
			Editable:  editable,
		}
		if isSystem {
			systemItems = append(systemItems, item)
		} else {
			items = append(items, item)
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": append(systemItems, items...)})
}

func (h *AgentRoleHandler) Create(c *gin.Context) {
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	var request agentRoleRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		badRequest(c, "invalid_agent_role", "角色请求格式错误")
		return
	}
	name := truncateRunes(request.Name, 60)
	if strings.TrimSpace(name) == "" {
		badRequest(c, "invalid_agent_role", "角色名称不能为空")
		return
	}
	if strings.TrimSpace(request.Prompt) == "" {
		badRequest(c, "invalid_agent_role", "任务模板方法提示不能为空")
		return
	}
	defaultMode := "auto"
	if len([]rune(request.Prompt)) > maxRolePromptRunes {
		badRequest(c, "invalid_agent_role", "任务模板方法提示不能超过 32768 个字符")
		return
	}
	skills, err := h.normalizeSkillNames(request.Skills)
	if err != nil {
		badRequest(c, "invalid_agent_role", err.Error())
		return
	}
	if h.registry != nil {
		if existing, lookupErr := h.registry.GetByName(c.Request.Context(), name); lookupErr == nil &&
			existing != nil {
			badRequest(c, "agent_role_exists", "角色名称已存在")
			return
		} else if lookupErr != nil && !database.NoRows(lookupErr) {
			internalError(c, "create_agent_role_failed", "读取角色失败")
			return
		}
		role := database.AgentRole{
			Name:        name,
			Description: truncateRunes(request.Description, 200),
			Prompt:      strings.TrimSpace(request.Prompt),
			Icon:        truncateRunes(request.Icon, 8),
			DefaultMode: defaultMode,
			Skills:      skills,
			Kind:        agentrolepkg.KindTaskProfile,
			Enabled:     request.Enabled == nil || *request.Enabled,
			Editable:    true,
			Disableable: true,
		}
		created, createErr := h.registry.Create(c.Request.Context(), role)
		if createErr != nil {
			badRequest(c, "create_agent_role_failed", createErr.Error())
			return
		}
		if cacheErr := h.db.UpsertAgentRole(c.Request.Context(), *created); cacheErr != nil {
			log.Printf("agent role cache create failed role=%s: %v", created.ID, cacheErr)
		}
		h.auditRoleChange(c, user.ID, user.Username, "agent_role.create", *created, nil)
		c.JSON(http.StatusCreated, created)
		return
	}
	if existing, err := h.db.GetAgentRoleByName(c.Request.Context(), name); err == nil {
		if !existing.Deleted {
			badRequest(c, "agent_role_exists", "角色名称已存在")
			return
		}
		now := time.Now().UTC()
		restored := database.AgentRole{
			ID:          existing.ID,
			Name:        name,
			Description: truncateRunes(request.Description, 200),
			Prompt:      strings.TrimSpace(request.Prompt),
			Icon:        truncateRunes(request.Icon, 8),
			DefaultMode: defaultMode,
			Skills:      skills,
			Builtin:     existing.Builtin,
			Enabled:     request.Enabled == nil || *request.Enabled,
			CreatedAt:   existing.CreatedAt,
			UpdatedAt:   now,
		}
		if strings.TrimSpace(restored.Prompt) == "" {
			badRequest(c, "invalid_agent_role", "任务模板方法提示不能为空")
			return
		}
		if err := h.db.RestoreAgentRole(c.Request.Context(), restored); err != nil {
			internalError(c, "create_agent_role_failed", "创建角色失败")
			return
		}
		restored.Deleted = false
		c.JSON(http.StatusCreated, restored)
		return
	}
	now := time.Now().UTC()
	role := database.AgentRole{
		ID:          randomID(),
		Name:        name,
		Description: truncateRunes(request.Description, 200),
		Prompt:      strings.TrimSpace(request.Prompt),
		Icon:        truncateRunes(request.Icon, 8),
		DefaultMode: defaultMode,
		Skills:      skills,
		Builtin:     false,
		Enabled:     request.Enabled == nil || *request.Enabled,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := h.db.CreateAgentRole(c.Request.Context(), role); err != nil {
		internalError(c, "create_agent_role_failed", "创建角色失败")
		return
	}
	c.JSON(http.StatusCreated, role)
}

func (h *AgentRoleHandler) Update(c *gin.Context) {
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	var role *database.AgentRole
	var err error
	if h.registry != nil {
		role, err = h.registry.Get(c.Request.Context(), c.Param("id"))
	} else {
		role, err = h.db.GetAgentRole(c.Request.Context(), c.Param("id"))
	}
	if err != nil {
		respondMutationError(c, err, "agent_role_not_found", "角色不存在", "update_agent_role_failed", "更新角色失败")
		return
	}
	if role.Kind == agentrolepkg.KindSystemAgent {
		if !role.Editable {
			badRequest(c, "system_agent_read_only", "系统 Agent 只能查看，不能编辑")
			return
		}
	} else if _, isSystem := agentpkg.SystemAgentDefinitionForRole(*role); isSystem &&
		!agentpkg.SystemAgentEditableForRole(*role) {
		badRequest(c, "system_agent_read_only", "系统 Agent 只能查看，不能编辑")
		return
	}
	var request agentRoleRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		badRequest(c, "invalid_agent_role", "角色请求格式错误")
		return
	}
	if name := truncateRunes(request.Name, 60); strings.TrimSpace(name) != "" && name != role.Name {
		if role.Builtin {
			badRequest(c, "invalid_agent_role", "内置角色名称不能修改")
			return
		}
		if existing, err := h.db.GetAgentRoleByName(c.Request.Context(), name); err == nil && existing.ID != role.ID {
			badRequest(c, "agent_role_exists", "角色名称已存在")
			return
		}
		role.Name = name
	}
	if strings.TrimSpace(request.Prompt) != "" {
		if len([]rune(request.Prompt)) > maxRolePromptRunes {
			badRequest(c, "invalid_agent_role", "任务模板方法提示不能超过 32768 个字符")
			return
		}
		role.Prompt = strings.TrimSpace(request.Prompt)
	}
	skills, err := h.normalizeSkillNames(request.Skills)
	if err != nil {
		badRequest(c, "invalid_agent_role", err.Error())
		return
	}
	role.Description = truncateRunes(request.Description, 200)
	role.Icon = truncateRunes(request.Icon, 8)
	role.Skills = skills
	if request.Enabled != nil {
		_, isSystemDefinition := agentpkg.SystemAgentDefinitionForRole(*role)
		if role.Kind != agentrolepkg.KindSystemAgent &&
			(!isSystemDefinition || agentpkg.SystemAgentDisableableForRole(*role)) {
			role.Enabled = *request.Enabled
		} else if role.Kind == agentrolepkg.KindSystemAgent && role.Disableable {
			role.Enabled = *request.Enabled
		}
	}
	role.UpdatedAt = time.Now().UTC()
	if h.registry != nil {
		if err := h.registry.Update(c.Request.Context(), *role); err != nil {
			badRequest(c, "update_agent_role_failed", err.Error())
			return
		}
		if cacheErr := h.db.UpsertAgentRole(c.Request.Context(), *role); cacheErr != nil {
			log.Printf("agent role cache update failed role=%s: %v", role.ID, cacheErr)
		}
		h.auditRoleChange(c, user.ID, user.Username, "agent_role.update", *role, nil)
		c.Status(http.StatusNoContent)
		return
	}
	if err := h.db.UpdateAgentRole(c.Request.Context(), *role); err != nil {
		respondMutationError(c, err, "agent_role_not_found", "角色不存在", "update_agent_role_failed", "更新角色失败")
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *AgentRoleHandler) Delete(c *gin.Context) {
	user := middleware.UserFromContext(c)
	if user == nil {
		unauthorized(c)
		return
	}
	var role *database.AgentRole
	var err error
	if h.registry != nil {
		role, err = h.registry.Get(c.Request.Context(), c.Param("id"))
	} else {
		role, err = h.db.GetAgentRole(c.Request.Context(), c.Param("id"))
	}
	if err != nil {
		respondMutationError(c, err, "agent_role_not_found", "角色不存在", "delete_agent_role_failed", "删除角色失败")
		return
	}
	_, isSystemDefinition := agentpkg.SystemAgentDefinitionForRole(*role)
	if role.Kind == agentrolepkg.KindSystemAgent || isSystemDefinition {
		badRequest(c, "invalid_agent_role", "系统 Agent 不允许删除")
		return
	}
	if h.registry != nil {
		if err := h.registry.Disable(c.Request.Context(), role.ID); err != nil {
			badRequest(c, "delete_agent_role_failed", err.Error())
			return
		}
		if cacheErr := h.db.DeleteAgentRole(c.Request.Context(), role.ID); cacheErr != nil {
			log.Printf("agent role cache delete failed role=%s: %v", role.ID, cacheErr)
		}
		h.auditRoleChange(c, user.ID, user.Username, "agent_role.disable", *role, nil)
		c.Status(http.StatusNoContent)
		return
	}
	if err := h.db.DeleteAgentRole(c.Request.Context(), role.ID); err != nil {
		respondMutationError(c, err, "agent_role_not_found", "角色不存在", "delete_agent_role_failed", "删除角色失败")
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *AgentRoleHandler) normalizeSkillNames(values []string) ([]string, error) {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		if !skillname.Valid(value) {
			return nil, fmt.Errorf("技能名称不合法: %s", value)
		}
		if h.skillsDir == "" {
			return nil, fmt.Errorf("未配置技能目录")
		}
		path := filepath.Join(h.skillsDir, value, "SKILL.md")
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			return nil, fmt.Errorf("技能不存在: %s", value)
		}
		seen[value] = true
		result = append(result, value)
		if len(result) > maxRoleSkills {
			return nil, fmt.Errorf("单个任务模板最多推荐 %d 个方法包", maxRoleSkills)
		}
	}
	return result, nil
}

func (h *AgentRoleHandler) auditRoleChange(
	c *gin.Context,
	userID string,
	username string,
	action string,
	role database.AgentRole,
	changeErr error,
) {
	if h == nil || h.db == nil {
		return
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(role.Prompt)))
	result := "success"
	detail := fmt.Sprintf(
		"role=%s kind=%s source=%s prompt_sha256=%s",
		role.ID,
		role.Kind,
		role.SourcePath,
		hex.EncodeToString(sum[:]),
	)
	if changeErr != nil {
		result = "failed"
		detail += " error=" + truncateRunes(changeErr.Error(), 300)
	}
	if err := h.db.AddAuditLog(c.Request.Context(), database.AuditLog{
		UserID: userID, Username: username,
		Action: action, ResourceType: "agent_role", ResourceID: role.ID,
		Result: result, Detail: detail,
	}); err != nil {
		log.Printf("agent role audit failed role=%s action=%s: %v", role.ID, action, err)
	}
}

func normalizeRoleDefaultMode(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "auto":
		return "auto", nil
	case "fast":
		return "fast", nil
	case "deep":
		return "deep", nil
	default:
		return "", fmt.Errorf("默认执行模式必须是 auto、fast 或 deep")
	}
}
