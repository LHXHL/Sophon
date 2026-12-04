package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	agentrolepkg "sophon/internal/agentrole"
	"sophon/internal/database"
)

const (
	SystemMainAgentID   = "system-main-agent"
	SystemMainAgentName = "主 Agent"

	SystemRetestAgentID   = "system-retest-agent"
	SystemRetestAgentName = "漏洞复测"

	SystemVulnerabilityReviewerID   = "system-vulnerability-reviewer"
	SystemVulnerabilityReviewerName = "漏洞审核"

	SystemVulnerabilityWriterID   = "system-vulnerability-writer"
	SystemVulnerabilityWriterName = "漏洞编写"

	SystemMissionPolicyAgentID   = "system-mission-policy"
	SystemMissionPolicyAgentName = "安全策略"

	SystemDeepPathPlannerID   = "system-deep-path-planner"
	SystemDeepPathPlannerName = "Deep Path 计划 Agent"

	SystemDeepPathWorkerID   = "system-deep-path-worker"
	SystemDeepPathWorkerName = "Deep Path 执行 Agent"

	legacyDeepPathSubAgentID = "system-deep-path-subagent"
	legacyReportAgentID      = "system-report-agent"
)

type systemAgentDefinition struct {
	ID          string
	Name        string
	Editable    bool
	Disableable bool
}

func systemAgentDefinitions() []systemAgentDefinition {
	return []systemAgentDefinition{
		{
			ID:   SystemMainAgentID,
			Name: SystemMainAgentName,
		},
		{
			ID:   SystemRetestAgentID,
			Name: SystemRetestAgentName,
		},
		{
			ID:          SystemVulnerabilityReviewerID,
			Name:        SystemVulnerabilityReviewerName,
			Editable:    true,
			Disableable: true,
		},
		{
			ID:       SystemVulnerabilityWriterID,
			Name:     SystemVulnerabilityWriterName,
			Editable: true,
		},
		{
			ID:   SystemMissionPolicyAgentID,
			Name: SystemMissionPolicyAgentName,
		},
		{
			ID:   SystemDeepPathPlannerID,
			Name: SystemDeepPathPlannerName,
		},
		{
			ID:   SystemDeepPathWorkerID,
			Name: SystemDeepPathWorkerName,
		},
	}
}

// EnsureSystemAgentRoles 从 roles/system YAML 补齐数据库兼容缓存。
// Prompt 的唯一来源是 YAML，Go 代码不再保存系统 Agent Prompt 正文。
func EnsureSystemAgentRoles(ctx context.Context, db *database.DB, rolesDir ...string) error {
	if db == nil {
		return fmt.Errorf("数据库不可用")
	}
	root, err := resolveSystemRolesRoot(rolesDir...)
	if err != nil {
		return err
	}
	registry := agentrolepkg.NewRegistry(root, db)
	if err := registry.Initialize(ctx); err != nil {
		return fmt.Errorf("加载系统 Agent YAML 失败: %w", err)
	}
	loaded, err := registry.List(ctx, false)
	if err != nil {
		return err
	}
	systemRoles := make([]database.AgentRole, 0, len(systemAgentDefinitions()))
	loadedIDs := map[string]bool{}
	for _, role := range loaded {
		if role.Kind != agentrolepkg.KindSystemAgent {
			continue
		}
		systemRoles = append(systemRoles, role)
		loadedIDs[role.ID] = true
	}
	for _, definition := range systemAgentDefinitions() {
		if !loadedIDs[definition.ID] {
			return fmt.Errorf("roles/system 缺少系统 Agent YAML: %s", definition.ID)
		}
	}
	now := time.Now().UTC()
	for _, role := range systemRoles {
		if err := resolveSystemAgentNameConflict(ctx, db, role.ID, role.Name); err != nil {
			return err
		}
		existing, err := findSystemAgentRole(ctx, db, role.ID, role.Name)
		if err != nil {
			return err
		}
		role.Builtin = true
		role.UpdatedAt = now
		if existing == nil {
			role.CreatedAt = now
			role.Deleted = false
			if err := db.CreateAgentRole(ctx, role); err != nil {
				return err
			}
			continue
		}
		wasDeleted := existing.Deleted
		role.CreatedAt = existing.CreatedAt
		if wasDeleted {
			if err := db.RestoreAgentRole(ctx, role); err != nil {
				return err
			}
		} else if err := db.UpdateAgentRole(ctx, role); err != nil {
			return err
		}
	}
	for _, legacyID := range []string{legacyDeepPathSubAgentID, legacyReportAgentID} {
		legacy, err := db.GetAgentRoleIncludingDeleted(ctx, legacyID)
		if err == nil && legacy != nil && !legacy.Deleted {
			if err := db.DeleteAgentRole(ctx, legacyID); err != nil {
				return err
			}
			continue
		}
		if err != nil && !database.NoRows(err) {
			return err
		}
	}
	return nil
}

func resolveSystemRolesRoot(values ...string) (string, error) {
	if len(values) > 0 && strings.TrimSpace(values[0]) != "" {
		return filepath.Clean(strings.TrimSpace(values[0])), nil
	}
	current, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		candidate := filepath.Join(current, "roles")
		if info, statErr := os.Stat(filepath.Join(candidate, "system")); statErr == nil && info.IsDir() {
			return candidate, nil
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	return "", fmt.Errorf("未找到 roles/system 目录")
}

func findSystemAgentRole(
	ctx context.Context,
	db *database.DB,
	id string,
	name string,
) (*database.AgentRole, error) {
	role, err := db.GetAgentRoleIncludingDeleted(ctx, id)
	if err == nil {
		return role, nil
	}
	if !database.NoRows(err) {
		return nil, err
	}
	role, err = db.GetAgentRoleByName(ctx, name)
	if err == nil {
		return role, nil
	}
	if !database.NoRows(err) {
		return nil, err
	}
	return nil, nil
}

func resolveSystemAgentNameConflict(
	ctx context.Context,
	db *database.DB,
	id string,
	name string,
) error {
	existing, err := db.GetAgentRoleByName(ctx, name)
	if database.NoRows(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if existing.ID == id {
		return nil
	}
	conflictName := fmt.Sprintf("%s（名称冲突-%s）", name, existing.ID)
	return db.RenameAgentRoleForMigration(ctx, existing.ID, conflictName)
}

func SystemAgentDefinitionForRole(role database.AgentRole) (systemAgentDefinition, bool) {
	for _, definition := range systemAgentDefinitions() {
		if role.ID == definition.ID ||
			(role.Kind == agentrolepkg.KindSystemAgent &&
				strings.EqualFold(strings.TrimSpace(role.Name), definition.Name)) {
			return definition, true
		}
	}
	return systemAgentDefinition{}, false
}

func SystemAgentEditableForRole(role database.AgentRole) bool {
	definition, ok := SystemAgentDefinitionForRole(role)
	return ok && definition.Editable
}

func SystemAgentDisableableForRole(role database.AgentRole) bool {
	definition, ok := SystemAgentDefinitionForRole(role)
	return ok && definition.Disableable
}

func (s *Service) systemAgentPrompt(
	ctx context.Context,
	id string,
	name string,
) string {
	prompt, err := s.resolveSystemAgentPrompt(ctx, id, name)
	if err != nil {
		return systemAgentPromptUnavailable(id)
	}
	return prompt
}

func (s *Service) resolveSystemAgentPrompt(
	ctx context.Context,
	id string,
	name string,
) (string, error) {
	if s == nil {
		return "", fmt.Errorf("系统 Agent Prompt 注册中心不可用")
	}
	registry := s.agentRoleRegistry()
	if registry == nil {
		root, err := resolveSystemRolesRoot(s.configSnapshot().RolesDir)
		if err != nil {
			return "", err
		}
		registry = agentrolepkg.NewRegistry(root, nil)
		if err := registry.Initialize(ctx); err != nil {
			return "", err
		}
	}
	role, err := registry.Get(ctx, id)
	if err != nil {
		role, err = registry.GetByName(ctx, name)
	}
	if err == nil && role != nil {
		if !role.Enabled || strings.TrimSpace(role.Prompt) == "" {
			return "", fmt.Errorf("系统 Agent %s 未启用或 Prompt 为空", id)
		}
		return role.Prompt, nil
	}
	if s.db != nil {
		role, dbErr := s.db.GetAgentRole(ctx, id)
		if dbErr != nil {
			role, dbErr = s.db.GetAgentRoleByName(ctx, name)
		}
		if dbErr != nil {
			return "", dbErr
		}
		if !role.Enabled || strings.TrimSpace(role.Prompt) == "" {
			return "", fmt.Errorf("系统 Agent %s 未启用或 Prompt 为空", id)
		}
		return role.Prompt, nil
	}
	if err != nil {
		return "", err
	}
	return "", fmt.Errorf("系统 Agent %s Prompt 不可用", id)
}

func systemAgentPromptUnavailable(id string) string {
	return "【系统配置错误】缺少系统 Agent Prompt：" + strings.TrimSpace(id) +
		"。请检查 roles/system 配置后重试；本轮禁止执行任何工具。"
}

func (s *Service) systemAgentRuntimePrompt(
	ctx context.Context,
	id string,
	key string,
) (string, error) {
	if s == nil {
		return "", fmt.Errorf("系统 Agent 注册中心不可用")
	}
	registry := s.agentRoleRegistry()
	if registry == nil {
		root, err := resolveSystemRolesRoot(s.configSnapshot().RolesDir)
		if err != nil {
			return "", err
		}
		registry = agentrolepkg.NewRegistry(root, nil)
		if err := registry.Initialize(ctx); err != nil {
			return "", err
		}
	}
	return registry.RuntimePrompt(ctx, id, key)
}
