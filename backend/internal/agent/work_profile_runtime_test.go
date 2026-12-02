package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sophon/internal/config"
	"sophon/internal/database"
	"sophon/internal/execctx"
	"sophon/internal/workprofile"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

func TestWorkProfileRuntimeFiltersToolsAndRendersBrief(t *testing.T) {
	registry, err := workprofile.Load(true)
	if err != nil {
		t.Fatalf("加载 Registry 失败: %v", err)
	}
	service := &Service{profiles: registry}
	profile := registry.Resolve("source", "", "")
	ctx := workProfileContext(context.Background(), profile)
	if service.profileAllowsTool(ctx, "server__httpx") {
		t.Fatal("源码 Profile 不应允许 httpx")
	}
	if !service.profileAllowsTool(ctx, "server__exec") {
		t.Fatal("源码 Profile 应允许受控 exec")
	}
	info, ok := execctx.WorkProfile(ctx)
	if !ok || info.ID != workprofile.SourceAudit {
		t.Fatalf("Work Profile Context 错误: %+v ok=%v", info, ok)
	}
	brief := renderExecWorkProfileBrief(info, "worker")
	if !strings.Contains(brief, workprofile.SourceAudit) ||
		!strings.Contains(brief, "source-dataflow-v1") {
		t.Fatalf("Profile Brief 缺失关键信息: %s", brief)
	}
}

func TestWorkProfileRuntimeInfersBinaryArtifactFromSourceAsset(t *testing.T) {
	registry, err := workprofile.Load(true)
	if err != nil {
		t.Fatalf("加载 Registry 失败: %v", err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "samples"), 0o755); err != nil {
		t.Fatalf("创建样本目录失败: %v", err)
	}
	if err := os.WriteFile(
		filepath.Join(root, "samples", "demo.apk"),
		[]byte{'P', 'K', 0x03, 0x04, 0, 0, 0, 0},
		0o600,
	); err != nil {
		t.Fatalf("写入 APK 测试样本失败: %v", err)
	}
	service := &Service{
		profiles: registry,
		cfg: config.Config{
			Storage: config.StorageConfig{ArtifactRoot: root},
		},
	}
	profile := service.resolveWorkProfileForAsset(&database.Asset{
		Kind:  "source",
		Value: "samples/demo.apk",
	})
	if profile.ID != workprofile.BinaryStatic {
		t.Fatalf("APK 制品应映射到 binary_static，实际 %s", profile.ID)
	}
	sourceProfile := service.resolveWorkProfileForAsset(&database.Asset{
		Kind:  "source",
		Value: "src/main/java",
	})
	if sourceProfile.ID != workprofile.SourceAudit {
		t.Fatalf("普通源码应映射到 source_audit，实际 %s", sourceProfile.ID)
	}
}

func TestWorkProfileResolverKeepsLegacyWhenDisabled(t *testing.T) {
	registry, err := workprofile.Load(false)
	if err != nil {
		t.Fatalf("加载 Registry 失败: %v", err)
	}
	service := &Service{profiles: registry}
	if got := service.resolveWorkProfile("source", "", ""); got.ID != workprofile.LegacyAuto {
		t.Fatalf("Feature Flag 关闭时不应切换 Profile: %s", got.ID)
	}
}

func TestMissionWorkProfileSelection(t *testing.T) {
	registry, err := workprofile.Load(true)
	if err != nil {
		t.Fatalf("加载 Registry 失败: %v", err)
	}
	service := &Service{
		profiles: registry,
		cfg:      config.Config{MultiProfileEnabled: true},
	}
	source := service.resolveWorkProfileForMission(missionExecution{
		Plan:  missionPlan{SourceRoots: []string{"/tmp/source.zip"}},
		Phase: missionPhaseSourceAudit,
	})
	if source.ID != workprofile.SourceAudit {
		t.Fatalf("源码任务 Profile 错误: %s", source.ID)
	}
	binary := service.resolveWorkProfileForMission(missionExecution{
		Plan:  missionPlan{AppArtifacts: []string{"/tmp/app.apk"}},
		Phase: missionPhaseAppStatic,
	})
	if binary.ID != workprofile.BinaryStatic {
		t.Fatalf("二进制任务 Profile 错误: %s", binary.ID)
	}
}

func TestWorkProfileResourceClassSlotsAreEnforced(t *testing.T) {
	service := &Service{
		cfg: config.Config{AgentSubagentConcurrency: 4},
	}
	first, err := service.acquireResourceSlot(context.Background(), "cpu")
	if err != nil {
		t.Fatalf("获取第一个 CPU 资源槽失败: %v", err)
	}
	second, err := service.acquireResourceSlot(context.Background(), "cpu")
	if err != nil {
		first()
		t.Fatalf("获取第二个 CPU 资源槽失败: %v", err)
	}
	blockedCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := service.acquireResourceSlot(blockedCtx, "cpu"); err == nil {
		t.Fatal("CPU 资源槽达到上限后不应继续放行")
	}
	first()
	third, err := service.acquireResourceSlot(context.Background(), "cpu")
	if err != nil {
		second()
		t.Fatalf("释放后应重新获得 CPU 资源槽: %v", err)
	}
	second()
	third()
}

func TestMCPUseToolCannotBypassWorkProfile(t *testing.T) {
	registry, err := workprofile.Load(true)
	if err != nil {
		t.Fatalf("加载 Registry 失败: %v", err)
	}
	toolRegistry := newToolRegistry()
	toolRegistry.add(
		"test-server",
		&jsonTool{
			name: "httpx",
			desc: "test",
			run: func(context.Context, string) (string, error) {
				return "should not run", nil
			},
		},
		&schema.ToolInfo{Name: "httpx"},
	)
	service := &Service{profiles: registry, registry: toolRegistry}
	profile := registry.Resolve("source", "", "")
	ctx := workProfileContext(context.Background(), profile)
	result, err := service.runMCPUsetool(
		ctx,
		`{"tool_name":"test-server__httpx","arguments_json":"{}"}`,
	)
	if err == nil || !strings.Contains(err.Error(), "不允许调用") || result != "" {
		t.Fatalf("mcp_use_tool 应被 Work Profile 拒绝: result=%q err=%v", result, err)
	}
}

func TestMainAgentFastToolsUseAssetWorkProfile(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	registry, err := workprofile.Load(true)
	if err != nil {
		t.Fatalf("加载 Registry 失败: %v", err)
	}
	service.profiles = registry
	service.cfg.MultiProfileEnabled = true
	now := time.Now().UTC()
	asset := database.Asset{
		ID: "asset-source-profile", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "源码", Kind: "source", Value: "src/main/java",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	if err := service.db.CreateAsset(ctx, asset); err != nil {
		t.Fatalf("创建源码资产失败: %v", err)
	}
	service.tools = []tool.BaseTool{
		&jsonTool{name: "httpx", desc: "web", run: func(context.Context, string) (string, error) { return "", nil }},
		&jsonTool{name: "exec", desc: "exec", run: func(context.Context, string) (string, error) { return "", nil }},
	}
	ctx = execctx.WithProjectID(ctx, "project-tools")
	ctx = execctx.WithAssetID(ctx, asset.ID)
	names := map[string]bool{}
	for _, item := range service.activeToolsForMode(ctx, agentModeFast) {
		info, infoErr := item.Info(ctx)
		if infoErr == nil && info != nil {
			names[info.Name] = true
		}
	}
	if names["httpx"] {
		t.Fatal("主 Agent Fast 的源码资产不应获得 Web 工具")
	}
	if !names["exec"] {
		t.Fatal("源码审计必须保留命令执行能力")
	}
}

func TestPlannerBudgetGuidanceUsesTaskKind(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	for _, asset := range []database.Asset{
		{
			ID: "asset-budget-web", ProjectID: "project-tools", OwnerUserID: "user-1",
			Name: "Web", Kind: "url", Value: "https://example.com",
			Status: "active", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-budget-source", ProjectID: "project-tools", OwnerUserID: "user-1",
			Name: "Source", Kind: "source", Value: "/workspace/source",
			Status: "active", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := service.db.CreateAsset(ctx, asset); err != nil {
			t.Fatalf("创建预算资产失败: %v", err)
		}
	}

	webCtx := execctx.WithAssetID(ctx, "asset-budget-web")
	webBrief := service.plannerBudgetGuidance(webCtx)
	for _, want := range []string{"总运行时长：120 分钟", "总测试假设：30 条", "最多 10 条"} {
		if !strings.Contains(webBrief, want) {
			t.Fatalf("Web 预算提示缺少 %q: %s", want, webBrief)
		}
	}

	sourceCtx := execctx.WithAssetID(ctx, "asset-budget-source")
	sourceBrief := service.plannerBudgetGuidance(sourceCtx)
	for _, want := range []string{"总运行时长：不限", "总测试假设：不限", "最长 120 分钟", "600 次"} {
		if !strings.Contains(sourceBrief, want) {
			t.Fatalf("源码预算提示缺少 %q: %s", want, sourceBrief)
		}
	}
}
