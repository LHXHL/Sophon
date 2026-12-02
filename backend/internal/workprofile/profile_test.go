package workprofile

import "testing"

func TestRegistryResolveRespectsFeatureFlag(t *testing.T) {
	disabled, err := Load(false)
	if err != nil {
		t.Fatalf("加载关闭状态 Registry 失败: %v", err)
	}
	if got := disabled.Resolve("source", "", ""); got.ID != LegacyAuto {
		t.Fatalf("关闭时源码资产应保持 Legacy，实际 %s", got.ID)
	}
	if got := disabled.Resolve("url", "", ""); got.ID != LegacyAuto {
		t.Fatalf("关闭时 Web 资产应保持 Legacy，实际 %s", got.ID)
	}

	enabled, err := Load(true)
	if err != nil {
		t.Fatalf("加载启用状态 Registry 失败: %v", err)
	}
	cases := []struct {
		assetKind string
		artifact  string
		want      string
	}{
		{"url", "", WebPentest},
		{"domain", "", WebPentest},
		{"source", "", SourceAudit},
		{"artifact", "elf", BinaryStatic},
	}
	for _, item := range cases {
		if got := enabled.Resolve(item.assetKind, item.artifact, ""); got.ID != item.want {
			t.Fatalf("Resolve(%s/%s)=%s, want %s", item.assetKind, item.artifact, got.ID, item.want)
		}
	}
	if got := enabled.Resolve("artifact", "elf", BinaryDynamic); got.ID != BinaryStatic {
		t.Fatalf("未启用的动态 Profile 不应被自动选择: %s", got.ID)
	}
}

func TestRegistryResolveRuntimeBudgetIndependentFromFeatureFlag(t *testing.T) {
	registry, err := Load(false)
	if err != nil {
		t.Fatalf("加载关闭状态 Registry 失败: %v", err)
	}
	cases := []struct {
		name             string
		assetKind        string
		artifact         string
		wantProfile      string
		wantMinutes      int
		wantHypotheses   int
		wantActive       int
		wantWorkerMinute int
		wantWorkerCalls  int
	}{
		{"web", "url", "", WebPentest, 120, 30, 10, 0, 0},
		{"source", "source", "", SourceAudit, 0, 0, 10, 120, 600},
		{"binary", "artifact", "elf", BinaryStatic, 0, 0, 10, 90, 400},
		{"project", "", "", ProjectCorrelation, 0, 0, 10, 60, 300},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			profileID, budget := registry.ResolveRuntimeBudget(
				item.assetKind,
				item.artifact,
				"",
			)
			if profileID != item.wantProfile ||
				budget.Minutes != item.wantMinutes ||
				budget.Hypotheses != item.wantHypotheses ||
				budget.ActiveHypotheses != item.wantActive ||
				budget.WorkerMinutes != item.wantWorkerMinute ||
				budget.WorkerToolCalls != item.wantWorkerCalls {
				t.Fatalf("预算解析错误: profile=%s budget=%+v", profileID, budget)
			}
		})
	}
}

func TestRegistryDeniesCrossProfileTools(t *testing.T) {
	enabled, err := Load(true)
	if err != nil {
		t.Fatalf("加载 Registry 失败: %v", err)
	}
	if enabled.ToolAllowed(SourceAudit, "server__httpx") {
		t.Fatal("源码审计不应允许 httpx")
	}
	if enabled.ToolAllowed(SourceAudit, "server__sqlmap") {
		t.Fatal("源码审计不应允许 sqlmap")
	}
	if !enabled.ToolAllowed(SourceAudit, "server__exec") {
		t.Fatal("源码审计应允许受控 exec 工具")
	}
	if !enabled.ToolAllowed(BinaryStatic, "jadx_decompile") {
		t.Fatal("二进制静态应允许反编译工具")
	}
	if !enabled.ToolAllowed(BinaryStatic, "server__exec") {
		t.Fatal("二进制静态需要 exec 运行 readelf、objdump、strings 等分析命令")
	}
	if !enabled.ToolAllowed(WebPentest, "server__httpx") {
		t.Fatal("Web Profile 不应被源码工具策略误伤")
	}
	if enabled.ToolAllowed("missing-profile", "server__exec") {
		t.Fatal("未知 Profile 必须 fail-closed")
	}
}

func TestLegacyFallbackRemainsUsable(t *testing.T) {
	registry := LegacyFallback()
	if registry.Enabled() {
		t.Fatal("Legacy Fallback 不应启用 Multi Profile")
	}
	if got := registry.Resolve("source", "", ""); got.ID != LegacyAuto {
		t.Fatalf("Legacy Fallback 应解析为 legacy_auto: %s", got.ID)
	}
	if !registry.ToolAllowed(LegacyAuto, "server__httpx") {
		t.Fatal("Legacy Fallback 不应限制现有工具")
	}
	if profileID, budget := registry.ResolveRuntimeBudget("url", "", ""); profileID != WebPentest ||
		budget.Minutes != 120 ||
		budget.Hypotheses != 30 {
		t.Fatalf("Legacy Fallback 仍应保留 Web 总预算: %s %+v", profileID, budget)
	}
	if profileID, budget := registry.ResolveRuntimeBudget("source", "", ""); profileID != SourceAudit ||
		budget.Minutes != 0 ||
		budget.Hypotheses != 0 {
		t.Fatalf("Legacy Fallback 的源码审计不应有总预算: %s %+v", profileID, budget)
	}
}
