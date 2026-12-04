package agentrole

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
)

func TestRegistryMigratesDatabaseRolesToYAMLAndUsesYAMLAsSource(t *testing.T) {
	db := openRegistryTestDB(t)
	now := time.Now().UTC()
	for _, role := range []database.AgentRole{
		{
			ID: "system-main-agent", Name: "主 Agent", Description: "系统",
			Prompt: "数据库主 Agent Prompt", Icon: "M", Skills: []string{},
			Builtin: true, Enabled: true, CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "role-custom", Name: "自定义角色", Description: "自定义",
			Prompt: "数据库自定义 Prompt", Skills: []string{},
			Enabled: true, CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAgentRole(t.Context(), role); err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	registry := NewRegistry(root, db)
	if err := registry.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	systemPath := registry.SourcePath("system-main-agent")
	if !strings.Contains(systemPath, filepath.Join(root, "system")) {
		t.Fatalf("系统 Agent 未导出到 system 目录: %s", systemPath)
	}
	customPath := registry.SourcePath("role-custom")
	if !strings.Contains(customPath, filepath.Join(root, "custom")) {
		t.Fatalf("自定义角色未导出到 custom 目录: %s", customPath)
	}
	raw, err := os.ReadFile(customPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := strings.Replace(string(raw), "数据库自定义 Prompt", "YAML 自定义 Prompt", 1)
	if updated == string(raw) {
		t.Fatal("测试 YAML 未包含数据库 Prompt")
	}
	if err := os.WriteFile(customPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := registry.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	role, err := registry.Get(t.Context(), "role-custom")
	if err != nil || role.Prompt != "YAML 自定义 Prompt" {
		t.Fatalf("运行时应读取 YAML 而非数据库: %+v err=%v", role, err)
	}

	restarted := NewRegistry(root, db)
	if err := restarted.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	role, err = restarted.Get(t.Context(), "role-custom")
	if err != nil || role.Prompt != "YAML 自定义 Prompt" {
		t.Fatalf("重启迁移不应覆盖用户 YAML: %+v err=%v", role, err)
	}
}

func TestRegistryCreateUpdateAndDisableWriteYAML(t *testing.T) {
	root := t.TempDir()
	registry := NewRegistry(root, nil)
	if err := registry.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	created, err := registry.Create(t.Context(), database.AgentRole{
		Name: "上传审计", Prompt: "关注上传入口", Kind: KindTaskProfile, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || registry.SourcePath(created.ID) == "" {
		t.Fatalf("创建角色未写入 YAML: %+v", created)
	}
	created.Prompt = "关注上传入口和鉴权"
	if err := registry.Update(t.Context(), *created); err != nil {
		t.Fatal(err)
	}
	updated, err := registry.Get(t.Context(), created.ID)
	if err != nil || updated.Prompt != "关注上传入口和鉴权" {
		t.Fatalf("更新角色未生效: %+v err=%v", updated, err)
	}
	oldPath := registry.SourcePath(created.ID)
	if err := registry.Disable(t.Context(), created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("禁用后活动 YAML 仍存在: %v", err)
	}
	disabled, err := filepath.Glob(filepath.Join(root, "_disabled", "*.yaml"))
	if err != nil || len(disabled) != 1 {
		t.Fatalf("禁用 YAML 未归档: %v %v", disabled, err)
	}
	if _, err := registry.Get(t.Context(), created.ID); err == nil {
		t.Fatal("禁用角色不应继续可解析")
	}
}

func TestRegistryMalformedYAMLFallsBackToDatabase(t *testing.T) {
	db := openRegistryTestDB(t)
	now := time.Now().UTC()
	if err := db.CreateAgentRole(t.Context(), database.AgentRole{
		ID: "role-fallback", Name: "回退角色", Prompt: "数据库回退 Prompt",
		Enabled: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	registry := NewRegistry(root, db)
	if err := registry.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	path := registry.SourcePath("role-fallback")
	if err := os.WriteFile(path, []byte("name: [broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := registry.Reload(t.Context()); err == nil {
		t.Fatal("损坏 YAML 应报告加载错误")
	}
	role, err := registry.Get(t.Context(), "role-fallback")
	if err != nil || role.Prompt != "数据库回退 Prompt" {
		t.Fatalf("损坏 YAML 应回退数据库: %+v err=%v", role, err)
	}
}

func TestRegistryMigratesLegacyTopLevelYAMLWithoutBreakingRoleID(t *testing.T) {
	db := openRegistryTestDB(t)
	now := time.Now().UTC()
	if err := db.CreateAgentRole(t.Context(), database.AgentRole{
		ID: "legacy-profile-id", Name: "渗透测试", Prompt: "数据库中的用户修改",
		Enabled: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	legacyPath := filepath.Join(root, "渗透测试.yaml")
	if err := os.WriteFile(
		legacyPath,
		[]byte("name: 渗透测试\nuser_prompt: 旧 YAML 内容\nenabled: true\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	registry := NewRegistry(root, db)
	if err := registry.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	role, err := registry.Get(t.Context(), "legacy-profile-id")
	if err != nil || role.Prompt != "数据库中的用户修改" || role.SourcePath != legacyPath {
		t.Fatalf("旧顶层 YAML 迁移错误: %+v err=%v", role, err)
	}
	raw, err := os.ReadFile(legacyPath)
	if err != nil || !strings.Contains(string(raw), "id: legacy-profile-id") {
		t.Fatalf("旧 YAML 未写入稳定角色 ID: %s err=%v", raw, err)
	}
}

func TestRegistryRejectsSymlinkRoles(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "custom"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	if err := os.WriteFile(outside, []byte("name: outside\nprompt: outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "custom", "outside.yaml")); err != nil {
		t.Fatal(err)
	}
	registry := NewRegistry(root, nil)
	if err := registry.Initialize(t.Context()); err == nil {
		t.Fatal("符号链接 YAML 应被拒绝")
	}
}

func TestRegistryAllowsEmptyTaskProfileAndPrefersDatabaseRoleOnDuplicateName(t *testing.T) {
	db := openRegistryTestDB(t)
	now := time.Now().UTC()
	if err := db.CreateAgentRole(t.Context(), database.AgentRole{
		ID: "default-profile-id", Name: "默认", Prompt: "",
		Enabled: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "custom"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(root, "默认.yaml"),
		[]byte("name: 默认\nuser_prompt: \"\"\nenabled: true\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(root, "custom", "默认-default-profile-id.yaml"),
		[]byte("id: default-profile-id\nkind: task_profile\nname: 默认\nuser_prompt: \"\"\nenabled: true\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	registry := NewRegistry(root, db)
	if err := registry.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	role, err := registry.Get(t.Context(), "default-profile-id")
	if err != nil || role.Name != "默认" || role.Prompt != "" || role.Skills == nil {
		t.Fatalf("空 Task Profile 或稳定角色 ID 解析失败: %+v err=%v", role, err)
	}
}

func TestRepositorySystemAgentYAMLFilesLoadWithoutDatabase(t *testing.T) {
	root := filepath.Join("..", "..", "..", "roles")
	registry := NewRegistry(root, nil)
	if err := registry.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	expected := map[string]bool{
		"system-main-agent":             false,
		"system-deep-path-planner":      false,
		"system-deep-path-worker":       false,
		"system-retest-agent":           false,
		"system-vulnerability-reviewer": false,
		"system-vulnerability-writer":   false,
		"system-mission-policy":         false,
	}
	roles, err := registry.List(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range roles {
		if _, ok := expected[role.ID]; ok {
			if role.Kind != KindSystemAgent || role.Prompt == "" || role.Skills == nil {
				t.Fatalf("仓库系统 Agent YAML 元数据错误: %+v", role)
			}
			expected[role.ID] = true
		}
	}
	for id, found := range expected {
		if !found {
			t.Fatalf("仓库缺少系统 Agent YAML: %s", id)
		}
	}
}

func openRegistryTestDB(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.Open(filepath.Join(t.TempDir(), "agent-role-registry.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
