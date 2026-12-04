package agent

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
)

func TestSystemAgentRolesSeedCanonicalIdentityAndPrompt(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "system-agents.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	if err := EnsureSystemAgentRoles(ctx, db); err != nil {
		t.Fatalf("初始化系统 Agent 失败: %v", err)
	}
	mainRole, err := db.GetAgentRole(ctx, SystemMainAgentID)
	if err != nil {
		t.Fatalf("读取主 Agent 失败: %v", err)
	}
	if mainRole.Name != SystemMainAgentName || !mainRole.Enabled || !mainRole.Builtin ||
		mainRole.Prompt != mainAgentPrompt || mainRole.Icon != "◈" {
		t.Fatalf("主 Agent 初始状态错误: %+v", mainRole)
	}
	if SystemAgentEditableForRole(*mainRole) || SystemAgentDisableableForRole(*mainRole) {
		t.Fatalf("主 Agent 必须只读且不可停用")
	}
	retestRole, err := db.GetAgentRole(ctx, SystemRetestAgentID)
	if err != nil {
		t.Fatalf("读取漏洞复测 Agent 失败: %v", err)
	}
	if retestRole.Name != SystemRetestAgentName || !retestRole.Enabled || !retestRole.Builtin ||
		retestRole.Prompt != retestAgentPrompt || retestRole.Icon != "🔁" {
		t.Fatalf("漏洞复测 Agent 初始状态错误: %+v", retestRole)
	}
	if SystemAgentEditableForRole(*retestRole) || SystemAgentDisableableForRole(*retestRole) {
		t.Fatalf("漏洞复测 Agent 必须只读且不可停用")
	}
	reviewerRole, err := db.GetAgentRole(ctx, SystemVulnerabilityReviewerID)
	if err != nil {
		t.Fatalf("读取漏洞审核失败: %v", err)
	}
	if reviewerRole.Name != SystemVulnerabilityReviewerName || !reviewerRole.Enabled || !reviewerRole.Builtin ||
		reviewerRole.Prompt != vulnerabilityReviewerPrompt {
		t.Fatalf("漏洞审核初始状态错误: %+v", reviewerRole)
	}
	writerRole, err := db.GetAgentRole(ctx, SystemVulnerabilityWriterID)
	if err != nil {
		t.Fatalf("读取漏洞编写失败: %v", err)
	}
	if writerRole.Name != SystemVulnerabilityWriterName || !writerRole.Enabled || !writerRole.Builtin ||
		writerRole.Prompt != vulnerabilityWriterPrompt ||
		!SystemAgentEditableForRole(*writerRole) ||
		SystemAgentDisableableForRole(*writerRole) {
		t.Fatalf("漏洞编写初始状态错误: %+v", writerRole)
	}
	policyRole, err := db.GetAgentRole(ctx, SystemMissionPolicyAgentID)
	if err != nil {
		t.Fatalf("读取安全审核失败: %v", err)
	}
	if policyRole.Name != SystemMissionPolicyAgentName || !policyRole.Enabled || !policyRole.Builtin ||
		policyRole.Prompt != missionPolicyAgentPrompt {
		t.Fatalf("安全审核初始状态错误: %+v", policyRole)
	}
	for _, expected := range []struct {
		id     string
		name   string
		prompt string
	}{
		{SystemVulnerabilityWriterID, SystemVulnerabilityWriterName, vulnerabilityWriterPrompt},
		{SystemDeepPathPlannerID, SystemDeepPathPlannerName, deepPathPlannerAgentPrompt},
		{SystemDeepPathWorkerID, SystemDeepPathWorkerName, deepPathWorkerAgentPrompt},
	} {
		role, err := db.GetAgentRole(ctx, expected.id)
		if err != nil {
			t.Fatalf("读取 %s 失败: %v", expected.name, err)
		}
		if role.Name != expected.name || !role.Enabled || !role.Builtin || role.Prompt != expected.prompt {
			t.Fatalf("%s 初始状态错误: %+v", expected.name, role)
		}
	}

	service := &Service{db: db}
	for _, expected := range []struct {
		id     string
		name   string
		prompt string
	}{
		{SystemDeepPathPlannerID, SystemDeepPathPlannerName, deepPathPlannerAgentPrompt},
		{SystemDeepPathWorkerID, SystemDeepPathWorkerName, deepPathWorkerAgentPrompt},
	} {
		got := service.systemAgentPrompt(ctx, expected.id, expected.name)
		if got != expected.prompt {
			t.Fatalf("%s 运行时 Prompt 不一致: %q", expected.name, got)
		}
	}
}

func TestSystemAgentDatabaseCacheRefreshesFromYAML(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "editable-reviewer.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	if err := EnsureSystemAgentRoles(ctx, db); err != nil {
		t.Fatalf("初始化系统 Agent 失败: %v", err)
	}
	role, err := db.GetAgentRole(ctx, SystemVulnerabilityReviewerID)
	if err != nil {
		t.Fatalf("读取漏洞审核失败: %v", err)
	}
	role.Description = "用户自定义审核描述"
	role.Prompt = "用户自定义审核规则：仅拒绝 self-XSS"
	role.Icon = "x"
	role.Enabled = false
	role.DefaultMode = "deep"
	if err := db.UpdateAgentRole(ctx, *role); err != nil {
		t.Fatalf("更新漏洞审核角色失败: %v", err)
	}
	if err := EnsureSystemAgentRoles(ctx, db); err != nil {
		t.Fatalf("重复初始化系统 Agent 失败: %v", err)
	}
	stored, err := db.GetAgentRole(ctx, SystemVulnerabilityReviewerID)
	if err != nil {
		t.Fatalf("读取更新后的漏洞审核失败: %v", err)
	}
	if stored.Description == role.Description ||
		stored.Prompt != vulnerabilityReviewerPrompt ||
		stored.Icon == role.Icon ||
		stored.DefaultMode != "auto" ||
		!stored.Enabled ||
		!stored.Builtin {
		t.Fatalf("系统 Agent 数据库缓存未按 YAML 刷新: %+v", stored)
	}
	if !SystemAgentEditableForRole(*stored) {
		t.Fatalf("漏洞审核角色应标记为可编辑")
	}
	if !SystemAgentDisableableForRole(*stored) {
		t.Fatalf("漏洞审核角色应允许停用")
	}
}

func TestVulnerabilityReviewerPromptUpgradesLegacySixCategorySeed(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "vulnerability-reviewer-pagination.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	if err := EnsureSystemAgentRoles(ctx, db); err != nil {
		t.Fatalf("初始化系统 Agent 失败: %v", err)
	}
	role, err := db.GetAgentRole(ctx, SystemVulnerabilityReviewerID)
	if err != nil {
		t.Fatalf("读取漏洞审核 Agent 失败: %v", err)
	}
	legacyPrompt := "你是独立的漏洞审核 Agent。\n审核规则：\n" +
		"2. 只允许拒绝以下六类漏洞：\n" +
		"   - self_xss\n   - cleartext_password\n   - cors_misconfiguration\n" +
		"   - version_fingerprint\n   - internal_topology\n   - nonsensitive_information"
	role.Prompt = legacyPrompt
	if err := db.UpdateAgentRole(ctx, *role); err != nil {
		t.Fatalf("写入旧版审核 Prompt 失败: %v", err)
	}
	if err := EnsureSystemAgentRoles(ctx, db); err != nil {
		t.Fatalf("升级旧版审核 Prompt 失败: %v", err)
	}
	upgraded, err := db.GetAgentRole(ctx, SystemVulnerabilityReviewerID)
	if err != nil {
		t.Fatalf("读取升级后的审核 Agent 失败: %v", err)
	}
	if upgraded.Prompt != vulnerabilityReviewerPrompt ||
		!strings.Contains(upgraded.Prompt, "pagination_limit_bypass") {
		t.Fatalf("旧版审核 Prompt 未升级: %+v", upgraded)
	}
}

func TestSystemAgentDatabasePromptIsReplacedByYAMLSource(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "vulnerability-writer-prompt.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	if err := EnsureSystemAgentRoles(ctx, db); err != nil {
		t.Fatalf("初始化系统 Agent 失败: %v", err)
	}
	role, err := db.GetAgentRole(ctx, SystemVulnerabilityWriterID)
	if err != nil {
		t.Fatalf("读取漏洞编写 Agent 失败: %v", err)
	}
	oldPrompt := strings.Replace(
		vulnerabilityWriterPrompt,
		"只写实际依赖如需要普通账户、管理员权限、目标开启什么配置等",
		"只写实际依赖",
		1,
	)
	role.Prompt = oldPrompt
	if err := db.UpdateAgentRole(ctx, *role); err != nil {
		t.Fatalf("写入旧版 Prompt 失败: %v", err)
	}
	if err := EnsureSystemAgentRoles(ctx, db); err != nil {
		t.Fatalf("升级旧版 Prompt 失败: %v", err)
	}
	upgraded, err := db.GetAgentRole(ctx, SystemVulnerabilityWriterID)
	if err != nil || upgraded.Prompt != vulnerabilityWriterPrompt {
		t.Fatalf("旧版 Prompt 未升级: %+v err=%v", upgraded, err)
	}

	customPrompt := vulnerabilityWriterPrompt + "\n\n数据库临时补充不应生效。"
	upgraded.Prompt = customPrompt
	if err := db.UpdateAgentRole(ctx, *upgraded); err != nil {
		t.Fatalf("写入自定义 Prompt 失败: %v", err)
	}
	if err := EnsureSystemAgentRoles(ctx, db); err != nil {
		t.Fatalf("再次初始化失败: %v", err)
	}
	preserved, err := db.GetAgentRole(ctx, SystemVulnerabilityWriterID)
	if err != nil || preserved.Prompt != vulnerabilityWriterPrompt {
		t.Fatalf("数据库 Prompt 应被 YAML 来源替换: %+v err=%v", preserved, err)
	}
}

func TestLegacyDeepPathSubAgentRoleIsRetired(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "legacy-deep-path-subagent.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateAgentRole(ctx, database.AgentRole{
		ID: legacyDeepPathSubAgentID, Name: "Deep Path 子 Agent",
		Prompt: pentSubAgentPrompt, Builtin: true, Enabled: true,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建旧角色失败: %v", err)
	}
	if err := EnsureSystemAgentRoles(ctx, db); err != nil {
		t.Fatalf("执行系统角色迁移失败: %v", err)
	}
	legacy, err := db.GetAgentRoleIncludingDeleted(ctx, legacyDeepPathSubAgentID)
	if err != nil || legacy == nil || !legacy.Deleted {
		t.Fatalf("旧 Deep Path 子 Agent 应被删除: %+v err=%v", legacy, err)
	}
}

func TestSystemAgentRolesResolveActiveAndDeletedNameConflicts(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "system-agent-conflict.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateAgentRole(ctx, database.AgentRole{
		ID:          "active-custom-vulnerability-review",
		Name:        SystemVulnerabilityReviewerName,
		Description: "有效自定义漏洞审核角色",
		Prompt:      "有效自定义提示词",
		Icon:        "",
		Skills:      []string{},
		Enabled:     true,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建有效名称冲突角色失败: %v", err)
	}
	if err := db.CreateAgentRole(ctx, database.AgentRole{
		ID:          "deleted-custom-policy",
		Name:        SystemMissionPolicyAgentName,
		Description: "历史自定义安全审核角色",
		Prompt:      "历史自定义提示词",
		Icon:        "",
		Skills:      []string{},
		Enabled:     true,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建历史名称冲突角色失败: %v", err)
	}
	if err := db.DeleteAgentRole(ctx, "deleted-custom-policy"); err != nil {
		t.Fatalf("软删除历史名称冲突角色失败: %v", err)
	}
	if err := EnsureSystemAgentRoles(ctx, db); err != nil {
		t.Fatalf("初始化系统 Agent 失败: %v", err)
	}
	reviewer, err := db.GetAgentRole(ctx, SystemVulnerabilityReviewerID)
	if err != nil || reviewer.Name != SystemVulnerabilityReviewerName {
		t.Fatalf("漏洞审核系统 Agent 未使用新名称: %+v err=%v", reviewer, err)
	}
	activeConflict, err := db.GetAgentRole(ctx, "active-custom-vulnerability-review")
	if err != nil || !activeConflict.Enabled ||
		activeConflict.Name != SystemVulnerabilityReviewerName+"（名称冲突-active-custom-vulnerability-review）" {
		t.Fatalf("有效名称冲突角色未安全改名: %+v err=%v", activeConflict, err)
	}
	deletedConflict, err := db.GetAgentRoleByName(
		ctx,
		SystemMissionPolicyAgentName+"（名称冲突-deleted-custom-policy）",
	)
	if err != nil || !deletedConflict.Deleted {
		t.Fatalf("历史名称冲突角色未归档: %+v err=%v", deletedConflict, err)
	}
}

func TestSystemAgentRolesDoNotTreatLegacyNameAsSystem(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "system-agent-legacy-name.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	if err := EnsureSystemAgentRoles(ctx, db); err != nil {
		t.Fatalf("初始化系统 Agent 失败: %v", err)
	}
	now := time.Now().UTC()
	if err := db.CreateAgentRole(ctx, database.AgentRole{
		ID:          "custom-legacy-intent-name",
		Name:        "意图 Agent",
		Description: "普通自定义角色",
		Prompt:      "普通提示词",
		Icon:        "",
		Skills:      []string{},
		Enabled:     true,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建旧名称普通角色失败: %v", err)
	}
	role, err := db.GetAgentRole(ctx, "custom-legacy-intent-name")
	if err != nil {
		t.Fatalf("读取旧名称普通角色失败: %v", err)
	}
	if _, isSystem := SystemAgentDefinitionForRole(*role); isSystem {
		t.Fatalf("旧系统名称不应把普通角色识别为系统 Agent: %+v", role)
	}
}

func TestSystemAgentRolesRestoreDeletedRoleFromYAML(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "system-agent-restore.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateAgentRole(ctx, database.AgentRole{
		ID:          SystemMissionPolicyAgentID,
		Name:        SystemMissionPolicyAgentName,
		Description: "旧描述",
		Prompt:      "被修改的旧 Prompt",
		Icon:        "x",
		Skills:      []string{},
		Builtin:     false,
		Enabled:     false,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建待恢复系统角色失败: %v", err)
	}
	if err := EnsureSystemAgentRoles(ctx, db); err != nil {
		t.Fatalf("修复系统角色失败: %v", err)
	}
	role, err := db.GetAgentRole(ctx, SystemMissionPolicyAgentID)
	if err != nil || !role.Builtin || !role.Enabled ||
		role.Prompt != missionPolicyAgentPrompt ||
		role.Description == "旧描述" ||
		role.Icon == "x" {
		t.Fatalf("系统角色应从 YAML 刷新身份和 Prompt: %+v err=%v", role, err)
	}
	role.Prompt = "再次篡改"
	if err := db.UpdateAgentRole(ctx, *role); err != nil {
		t.Fatalf("修改系统角色 Prompt 失败: %v", err)
	}
	if err := db.DeleteAgentRole(ctx, SystemMissionPolicyAgentID); err != nil {
		t.Fatalf("软删除系统角色失败: %v", err)
	}
	if err := EnsureSystemAgentRoles(ctx, db); err != nil {
		t.Fatalf("恢复系统角色失败: %v", err)
	}
	restored, err := db.GetAgentRole(ctx, SystemMissionPolicyAgentID)
	if err != nil || !restored.Builtin || !restored.Enabled || restored.Prompt != missionPolicyAgentPrompt {
		t.Fatalf("软删除系统角色应按 YAML 恢复: %+v err=%v", restored, err)
	}
}

func TestDeepPathAgentPromptsContainOperationalContracts(t *testing.T) {
	checks := []struct {
		name    string
		prompt  string
		phrases []string
	}{
		{
			name:   "planner",
			prompt: deepPathPlannerAgentPrompt,
			phrases: []string{
				"任务图变化时被频繁唤醒",
				"硬底线",
				"PlanningBrief",
				"project_submit_planning_decision",
				"candidate_directions",
				"asset_id",
				"objective",
				"why_now",
				"expected_evidence",
				"priority",
				"required",
				"auto_followup",
				"analysis_phase",
				"planning_brief_state_version",
				"read_only",
				"能力模式",
				"本轮 planning_task 如下",
			},
		},
		{
			name:   "worker",
			prompt: deepPathWorkerAgentPrompt,
			phrases: []string{
				"唯一职责是完成这一条意图",
				"边发现边写回",
				"project_insert_assets",
				"project_record_fact",
				"project_report_finding",
				"vulnerability_type=\"弱口令\"",
				"project_complete_hypothesis",
				"observed",
				"inferred",
				"状态映射",
				"project_start_hypothesis",
				"tested_clean",
				"suspicious",
				"confirmed",
				"install-python-package",
				"停止与返回",
				"不得通过 shell、Python、MCP、子 Agent 或等价工具绕过",
			},
		},
	}
	for _, check := range checks {
		if len([]rune(check.prompt)) < 800 {
			t.Fatalf("%s Prompt 仍然过短: %d", check.name, len([]rune(check.prompt)))
		}
		for _, phrase := range check.phrases {
			if !strings.Contains(check.prompt, phrase) {
				t.Fatalf("%s Prompt 缺少关键契约 %q", check.name, phrase)
			}
		}
	}
}

func TestMissionPolicyPromptOnlyDescribesEnforcedBoundaries(t *testing.T) {
	if len([]rune(missionPolicyAgentPrompt)) > 1200 {
		t.Fatalf("安全策略 Prompt 仍然过长: %d", len([]rune(missionPolicyAgentPrompt)))
	}
	for _, expected := range []string{
		"当前用户",
		"当前项目授权范围",
		"网络目标",
		"人工审批",
		"敏感凭据",
		"工具被拒绝时应说明具体原因并停止该操作",
		"你不需要额外制定安全流程",
	} {
		if !strings.Contains(missionPolicyAgentPrompt, expected) {
			t.Fatalf("安全策略 Prompt 缺少真实边界 %q", expected)
		}
	}
	for _, forbidden := range []string{
		"strings_out",
		"Planner",
		"Worker",
		"Shell 命令出现语法",
		"完成任务后立即停止",
	} {
		if strings.Contains(missionPolicyAgentPrompt, forbidden) {
			t.Fatalf("安全策略 Prompt 不应包含平台工作流程 %q", forbidden)
		}
	}
}

func TestRetestAgentPromptContainsRequiredOutputContract(t *testing.T) {
	if len([]rune(retestAgentPrompt)) < 2500 {
		t.Fatalf("漏洞复测 Agent Prompt 过短: %d", len([]rune(retestAgentPrompt)))
	}
	for _, phrase := range []string{
		"confirmed",
		"not_reproducible",
		"insufficient_evidence",
		"blocked",
		"project_get(resource=\"finding\")",
		"Python 3",
		"Burp Repeater",
		"敏感值脱敏",
		"不得编造",
		"最终输出格式",
	} {
		if !strings.Contains(retestAgentPrompt, phrase) {
			t.Fatalf("漏洞复测 Agent Prompt 缺少: %s", phrase)
		}
	}
}

func TestPlannerAndWorkerPreferPreloadedContext(t *testing.T) {
	if !strings.Contains(deepPathPlannerAgentPrompt, "PlanningBrief") {
		t.Fatalf("Planner Prompt 未要求优先使用 PlanningBrief")
	}
	if !strings.Contains(deepPathWorkerAgentPrompt, "状态包") {
		t.Fatalf("Worker Prompt 未要求优先使用预加载态势")
	}
	if !strings.Contains(deepPathPlannerAgentPrompt, "按需调用") {
		t.Fatalf("Planner Prompt 未要求按需查询缺失信息")
	}
	if !strings.Contains(deepPathPlannerAgentPrompt, "不重复全量查询") {
		t.Fatalf("Planner Prompt 未限制重复全量查询")
	}
	if strings.Contains(deepPathPlannerAgentPrompt, "validation_steps") {
		t.Fatalf("Planner Prompt 不应引用不存在的 validation_steps 字段")
	}
}

func TestAgentPromptsDoNotContainGlobalDivergenceSections(t *testing.T) {
	for name, prompt := range map[string]string{
		"planner": deepPathPlannerAgentPrompt,
		"worker":  deepPathWorkerAgentPrompt,
	} {
		if strings.Contains(prompt, "扩散与变换思维") {
			t.Fatalf("%s Prompt 不应包含扩散与变换思维", name)
		}
	}
	if !strings.Contains(deepPathPlannerAgentPrompt, "硬底线：") ||
		!strings.Contains(deepPathPlannerAgentPrompt, "由当前任务的运行时预算注入") {
		t.Fatal("Planner 预算限制应位于硬底线")
	}
	if strings.Contains(deepPathPlannerAgentPrompt, "当前资产单轮预算为 120 分钟") {
		t.Fatal("Planner 不应写死 Web 预算")
	}
	for _, phrase := range []string{
		"只执行当前 hypothesis_id 对应的这一条意图",
		"初次受阻不代表已经探透",
		"不自主扩大任务范围",
	} {
		if !strings.Contains(deepPathWorkerAgentPrompt, phrase) {
			t.Fatalf("Worker Prompt 缺少意图边界 %q", phrase)
		}
	}
}

func TestPlannerOwnsFindingFollowUpDecision(t *testing.T) {
	for _, phrase := range []string{
		"收到 Finding Trigger 后",
		"系统不会为你预生成默认后续任务",
		"应停止派生",
		"空值、单值、批量和有限枚举分别计算",
		"预算耗尽时选择 wait 或 stop",
		"PlanningBrief",
		"选择 complete 时",
		"project_submit_planning_decision",
		"不要生成 Hypothesis ID、Fact key、coverage key",
		"priority、required、auto_followup 是不同概念",
		"closed_directions",
		"planning_brief_state_version",
		"wait/stop/complete 不提供 candidate_directions",
	} {
		if !strings.Contains(deepPathPlannerAgentPrompt, phrase) {
			t.Fatalf("Planner Prompt 缺少 Finding 后续判断规则 %q", phrase)
		}
	}
	for _, legacy := range []string{
		"project_plan_hypotheses",
		"requires/produces",
		"planning_state_changed",
		"planning_lease_lost",
	} {
		if strings.Contains(deepPathPlannerAgentPrompt, legacy) {
			t.Fatalf("Planner Prompt 不应继续暴露低层机制 %q", legacy)
		}
	}
}

func TestSystemAgentRolesRetireLegacyReportAgent(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "legacy-report-agent.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now().UTC()
	if err := db.CreateAgentRole(t.Context(), database.AgentRole{
		ID:          legacyReportAgentID,
		Name:        "报告规范",
		Description: "旧版报告规范",
		Prompt:      "旧版报告规范 Prompt",
		Icon:        "📄",
		Builtin:     true,
		Enabled:     true,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("创建旧版报告规范 Agent 失败: %v", err)
	}
	if err := EnsureSystemAgentRoles(t.Context(), db); err != nil {
		t.Fatalf("初始化系统 Agent 失败: %v", err)
	}
	if _, err := db.GetAgentRole(t.Context(), legacyReportAgentID); !database.NoRows(err) {
		t.Fatalf("旧版报告规范应退出系统 Agent 列表: %v", err)
	}
	legacy, err := db.GetAgentRoleIncludingDeleted(t.Context(), legacyReportAgentID)
	if err != nil {
		t.Fatalf("读取旧版报告规范归档记录失败: %v", err)
	}
	if !legacy.Deleted || legacy.Enabled {
		t.Fatalf("旧版报告规范应被软删除并停用: %+v", legacy)
	}
}
