package fingerprint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMatcherSupportsYujingRulesAndBooleanExpressions(t *testing.T) {
	tests := []struct {
		name        string
		expression  string
		observation Observation
		want        bool
		wantFields  []string
	}{
		{
			name:       "wowwee header or banner",
			expression: `header="Basic realm=\"Rovio\"" || banner="Basic realm=\"Rovio\""`,
			observation: Observation{
				Header: "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Rovio\"\r\n",
			},
			want:       true,
			wantFields: []string{"header"},
		},
		{
			name:       "fortinet body and path",
			expression: `body="fgt_lang" && body="/sslvpn/portal.html"`,
			observation: Observation{
				Body: `<script>var fgt_lang = "zh"; location.href="/sslvpn/portal.html"</script>`,
			},
			want:       true,
			wantFields: []string{"body"},
		},
		{
			name:        "icon hash numeric",
			expression:  `icon_hash==123456`,
			observation: Observation{IconHash: "123456"},
			want:        true,
			wantFields:  []string{"icon_hash"},
		},
		{
			name:        "precedence and parentheses",
			expression:  `(title="admin" || header="x-product") && !(server="nginx")`,
			observation: Observation{Title: "Admin Portal", Server: "Apache"},
			want:        true,
			wantFields:  []string{"title"},
		},
		{
			name:        "case insensitive contains",
			expression:  `body="POWERED BY SOME"`,
			observation: Observation{Body: "Powered by Some Product"},
			want:        true,
			wantFields:  []string{"body"},
		},
		{
			name:        "regex",
			expression:  `title~="^管理后台\s+v[0-9]+"`,
			observation: Observation{Title: "管理后台 v2"},
			want:        true,
			wantFields:  []string{"title"},
		},
		{
			name:        "service type",
			expression:  `type="service"`,
			observation: Observation{Type: "service"},
			want:        true,
			wantFields:  []string{"type"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, fields, err := evaluateExpression(test.expression, test.observation)
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("匹配结果 = %v, want %v", got, test.want)
			}
			if len(test.wantFields) > 0 && strings.Join(fields, ",") != strings.Join(test.wantFields, ",") {
				t.Fatalf("命中字段 = %v, want %v", fields, test.wantFields)
			}
		})
	}
}

func TestMatcherRejectsInvalidFieldAndRegex(t *testing.T) {
	if _, _, err := evaluateExpression(`unknown="value"`, Observation{}); err == nil {
		t.Fatal("非法字段未被拒绝")
	}
	if _, _, err := evaluateExpression(`title~="["`, Observation{Title: "x"}); err == nil {
		t.Fatal("非法正则未被拒绝")
	}
	if _, _, err := evaluateExpression(`(title="x"`, Observation{Title: "x"}); err == nil {
		t.Fatal("不平衡括号未被拒绝")
	}
}

func TestServiceCRUDPersistsYAMLAndBackup(t *testing.T) {
	dir := t.TempDir()
	service, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	item := Definition{
		Name: "Some-Product", Rules: []string{`header="X-Some-Product"`},
		Enabled: true, Priority: 80, Category: "web",
	}
	if err := service.Upsert(item); err != nil {
		t.Fatal(err)
	}
	item.Rules = []string{`header="X-Some-Product" && body="powered by some"`}
	item.Priority = 90
	if err := service.Upsert(item); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "finger.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "Some-Product") || !strings.Contains(string(raw), "powered by some") {
		t.Fatalf("finger.yaml 未持久化规则: %s", raw)
	}
	backups, err := filepath.Glob(filepath.Join(dir, "finger.yaml.bak.*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) == 0 {
		t.Fatal("修改指纹后未生成备份")
	}

	reloaded, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reloaded.Get("some-product")
	if !ok || got.Priority != 90 || !got.Enabled || len(got.Rules) != 1 {
		t.Fatalf("重新加载指纹错误: %+v", got)
	}
	matches := reloaded.Match(Observation{
		Header: "X-Some-Product: yes",
		Body:   "Powered by Some Product",
	})
	if len(matches) != 1 || matches[0].Name != item.Name || matches[0].Version == "" {
		t.Fatalf("匹配结果错误: %+v", matches)
	}
	if err := reloaded.Delete(item.Name); err != nil {
		t.Fatal(err)
	}
	if _, ok := reloaded.Get(item.Name); ok {
		t.Fatal("删除后指纹仍然存在")
	}
}

func TestServiceImportValidatesAndPreservesMetadata(t *testing.T) {
	service, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Upsert(Definition{
		Name: "Keep-Metadata", Rules: []string{`title="old"`},
		Enabled: false, Priority: 90, Category: "custom",
	}); err != nil {
		t.Fatal(err)
	}
	result, err := service.ImportYAML([]byte(`
Keep-Metadata:
  - 'title="new"'
Imported-Product:
  - 'body="powered by imported"'
`), false)
	if err != nil {
		t.Fatal(err)
	}
	if result.Fingerprints != 2 || result.SkippedRules != 0 {
		t.Fatalf("导入结果 = %+v, want 2 fingerprints", result)
	}
	kept, ok := service.Get("Keep-Metadata")
	if !ok || kept.Enabled || kept.Priority != 90 || kept.Category != "custom" {
		t.Fatalf("导入覆盖了 Sophon 元数据: %+v", kept)
	}
	invalid, err := service.ImportYAML([]byte(`invalid: ["title~=\"[\""]`), false)
	if err == nil {
		t.Fatal("全量无效 YAML 应返回错误")
	}
	if invalid.Fingerprints != 0 || invalid.SkippedRules != 1 {
		t.Fatalf("非法规则未被跳过统计: %+v", invalid)
	}
	if _, ok := service.Get("Keep-Metadata"); !ok {
		t.Fatal("无效替换导入不应清空已有规则")
	}
}

func TestImportYujingFingerprintFile(t *testing.T) {
	path := strings.TrimSpace(os.Getenv("SOPHON_YUJING_FINGER_FILE"))
	if path == "" {
		t.Skip("未设置 SOPHON_YUJING_FINGER_FILE")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	service, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.ImportYAML(raw, true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Fingerprints < 10000 {
		t.Fatalf("Yujing 指纹导入数量异常: %+v", result)
	}
	started := time.Now()
	_ = service.Match(Observation{
		Title:      "Example",
		Header:     "HTTP/1.1 200 OK\r\nServer: nginx\r\n",
		Body:       "<html><body>Example Domain</body></html>",
		Server:     "nginx",
		StatusCode: 200,
	})
	t.Logf(
		"Yujing 指纹导入: fingerprints=%d skipped_rules=%d match_elapsed=%s",
		result.Fingerprints,
		result.SkippedRules,
		time.Since(started),
	)
}

func TestSeedBundledDefaults(t *testing.T) {
	service, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, total := service.List(ListOptions{Page: 1, PageSize: 1}); total != 0 {
		t.Fatalf("新测试服务不应自动注入默认规则: %d", total)
	}
	seeded, err := service.SeedBundledDefaults()
	if err != nil {
		t.Fatal(err)
	}
	if !seeded {
		t.Fatal("空指纹目录未注入内置初始指纹")
	}
	if _, total := service.List(ListOptions{Page: 1, PageSize: 1}); total < 7000 {
		t.Fatalf("内置初始指纹数量异常: %d", total)
	}
	seeded, err = service.SeedBundledDefaults()
	if err != nil {
		t.Fatal(err)
	}
	if seeded {
		t.Fatal("相同初始指纹被重复注入")
	}
}

func TestSeedBundledDefaultsPreservesExistingRules(t *testing.T) {
	dir := t.TempDir()
	raw := []byte("Existing-Custom:\n  - 'title=\"custom\"'\n")
	if err := os.WriteFile(filepath.Join(dir, "finger.yaml"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	service, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	seeded, err := service.SeedBundledDefaults()
	if err != nil {
		t.Fatal(err)
	}
	if seeded {
		t.Fatal("已有用户指纹不应被初始库覆盖")
	}
	if _, ok := service.Get("Existing-Custom"); !ok {
		t.Fatal("已有用户指纹丢失")
	}
}
