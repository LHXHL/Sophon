package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
	fingerprintpkg "sophon/internal/fingerprint"

	"github.com/cloudwego/eino/components/tool"
)

func TestHTTPRequestToolWritesCompactHTTPProfile(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	asset := database.Asset{
		ID: "asset-http-request", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "HTTP 目标", Kind: "url", Value: "https://a.com",
		Status: "active", Source: database.AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}
	fingerprintService, err := fingerprintpkg.New(filepath.Join(t.TempDir(), "fingerprints"))
	if err != nil {
		t.Fatal(err)
	}
	if err := fingerprintService.Upsert(fingerprintpkg.Definition{
		Name: "HTTP-Test-Product", Rules: []string{`header="X-Some-Product"`},
		Enabled: true, Priority: 80, Category: "test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := fingerprintService.Upsert(fingerprintpkg.Definition{
		Name: "Cookie-Header-Product", Rules: []string{`header="Set-Cookie: session=secret"`},
		Enabled: true, Priority: 70, Category: "test",
	}); err != nil {
		t.Fatal(err)
	}
	service.SetFingerprintService(fingerprintService)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/final?token=secret", http.StatusFound)
		case "/favicon.ico":
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write([]byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x01})
		case "/final":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Server", "nginx")
			w.Header().Set("X-Some-Product", "yes")
			w.Header().Set("Set-Cookie", "session=secret; Path=/; HttpOnly")
			_, _ = fmt.Fprint(w, `<html><head><title>HTTP 测试</title></head><body>Powered by Some Product secret body</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	asset.Value = server.URL + "/"
	if err := service.db.CreateAsset(context.Background(), asset); err != nil {
		t.Fatal(err)
	}

	httpTool := findSubAgentTool(t, []tool.BaseTool{service.httpRequestTool()}, httpRequestToolName)
	output, err := httpTool.InvokableRun(ctx, `{
		"asset_ids":["asset-http-request"],
		"include_screenshot":false
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "secret body") ||
		strings.Contains(output, "token=secret") ||
		strings.Contains(output, "Set-Cookie") ||
		strings.Contains(output, "raw_header") {
		t.Fatalf("Agent 输出泄露 Header/Body: %s", output)
	}
	var payload httpRequestBatchResult
	if err := json.Unmarshal([]byte(output), &payload); err != nil {
		t.Fatalf("解析 http_request 输出失败: %v\n%s", err, output)
	}
	if len(payload.Results) != 1 ||
		payload.Results[0].Title != "HTTP 测试" ||
		payload.Results[0].StatusCode != 200 ||
		payload.Results[0].BodyLength <= 0 ||
		len(payload.Results[0].RedirectChain) < 2 ||
		len(payload.Results[0].Fingerprints) != 2 ||
		payload.Results[0].FingerprintCount != 2 ||
		payload.Results[0].Fingerprints[0].Name != "HTTP-Test-Product" ||
		payload.Results[0].Fingerprints[1].Name != "Cookie-Header-Product" {
		t.Fatalf("http_request 精简结果错误: %+v", payload)
	}
	profile, err := service.db.GetAssetHTTPProfile(context.Background(), "project-tools", asset.ID)
	if err != nil {
		t.Fatal(err)
	}
	if profile.StatusCode != 200 || profile.Title != "http 测试" ||
		profile.BodyLength <= 0 || profile.BodyHash == "" {
		t.Fatalf("HTTP Profile 写回错误: %+v", profile)
	}
	observations, total, err := service.db.ListLatestHTTPObservations(context.Background(), database.HTTPObservationFilter{
		OwnerUserID: asset.OwnerUserID,
		ProjectID:   asset.ProjectID,
		Limit:       10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(observations) != 1 {
		t.Fatalf("HTTP 观测未落库: total=%d items=%+v", total, observations)
	}
	observation := observations[0]
	if strings.Contains(observation.HeaderSanitized, "secret") ||
		!strings.Contains(observation.HeaderSanitized, "session=***") {
		t.Fatalf("Header 未脱敏: %s", observation.HeaderSanitized)
	}
	if observation.BodyMMH3 == "" || observation.FaviconMD5 == "" {
		t.Fatalf("HTTP 观测哈希错误: %+v", observation)
	}
}

func TestHTTPRequestToolWithEmbeddedHTTPX(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Integration-Product", "sophon")
		_, _ = fmt.Fprint(w, `<html><head><title>HTTP Integration</title></head><body>ok</body></html>`)
	}))
	defer server.Close()
	service, ctx := openProjectToolService(t, true)
	fingerprintService, err := fingerprintpkg.New(filepath.Join(t.TempDir(), "integration-fingerprints"))
	if err != nil {
		t.Fatal(err)
	}
	if err := fingerprintService.Upsert(fingerprintpkg.Definition{
		Name: "Sophon-Integration", Rules: []string{`header="X-Integration-Product: sophon"`},
		Enabled: true, Priority: 90, Category: "test",
	}); err != nil {
		t.Fatal(err)
	}
	service.SetFingerprintService(fingerprintService)
	now := time.Now().UTC()
	asset := database.Asset{
		ID: "asset-http-request-integration", ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "本地 HTTP 服务", Kind: "url", Value: server.URL,
		Status: "active", Source: database.AssetSourceManual, Criticality: "medium",
		CreatedAt: now, UpdatedAt: now,
	}
	if err := service.db.CreateAsset(context.Background(), asset); err != nil {
		t.Fatal(err)
	}
	httpTool := findSubAgentTool(t, []tool.BaseTool{service.httpRequestTool()}, httpRequestToolName)
	output, err := httpTool.InvokableRun(ctx, `{
		"asset_ids":["asset-http-request-integration"],
		"include_screenshot":false
	}`)
	if err != nil {
		t.Fatal(err)
	}
	var payload httpRequestBatchResult
	if err := json.Unmarshal([]byte(output), &payload); err != nil {
		t.Fatalf("解析 http_request 输出失败: %v\n%s", err, output)
	}
	if len(payload.Results) != 1 ||
		payload.Results[0].StatusCode != 200 ||
		payload.Results[0].Title == "" ||
		payload.Results[0].BodyLength <= 0 ||
		len(payload.Results[0].Fingerprints) != 1 ||
		payload.Results[0].Fingerprints[0].Name != "Sophon-Integration" {
		t.Fatalf("真实 httpx 探测结果错误: %+v", payload)
	}
	if strings.Contains(output, "<html") || strings.Contains(output, "raw_header") {
		t.Fatalf("真实 http_request 输出泄露 Body/Header: %s", output)
	}
}

func TestEmbeddedHTTPXScreenshotIntegration(t *testing.T) {
	if strings.TrimSpace(os.Getenv("SOPHON_HTTPX_SCREENSHOT_INTEGRATION")) != "1" {
		t.Skip("未启用内置 HTTP Runner 截图集成测试")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<html><head><title>Screenshot Integration</title></head><body><h1>ok</h1></body></html>`)
	}))
	defer server.Close()
	service, _ := openProjectToolService(t, true)
	results, err := service.runEmbeddedHTTPX(context.Background(), []string{server.URL}, true)
	if err != nil {
		t.Fatalf("内置 Runner 截图失败: %v", err)
	}
	for _, result := range results {
		if len(result.ScreenshotBytes) >= 8 &&
			string(result.ScreenshotBytes[:8]) == "\x89PNG\r\n\x1a\n" {
			return
		}
	}
	t.Fatalf("内置 Runner 未返回有效 PNG 截图: %+v", results)
}
