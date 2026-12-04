package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"sophon/internal/database"
	fingerprintpkg "sophon/internal/fingerprint"

	"github.com/gin-gonic/gin"
)

func TestFingerprintHandlerCRUDAndRuleTest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.Open(filepath.Join(t.TempDir(), "fingerprint-handler.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	service, err := fingerprintpkg.New(filepath.Join(t.TempDir(), "fingerprints"))
	if err != nil {
		t.Fatal(err)
	}
	handler := NewFingerprintHandler(db, service, nil)
	user := &database.User{ID: "user-1", Username: "tester", Role: "admin", Enabled: true}

	createCtx, create := fingerprintTestContext(
		http.MethodPost,
		"/api/fingerprints",
		map[string]any{
			"name":     "Fortinet-sslvpn",
			"rules":    []string{`body="fgt_lang" && body="/sslvpn/portal.html"`},
			"enabled":  true,
			"priority": 85,
			"category": "vpn",
		},
		user,
	)
	handler.Create(createCtx)
	if create.Code != http.StatusCreated {
		t.Fatalf("创建指纹失败: %d %s", create.Code, create.Body.String())
	}

	listCtx, list := fingerprintTestContext(http.MethodGet, "/api/fingerprints?page=1&page_size=10", nil, user)
	handler.List(listCtx)
	if list.Code != http.StatusOK {
		t.Fatalf("列表失败: %d %s", list.Code, list.Body.String())
	}
	var listed struct {
		Items []fingerprintpkg.Definition `json:"items"`
		Total int                         `json:"total"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if listed.Total != 1 || len(listed.Items) != 1 || listed.Items[0].Version == "" {
		t.Fatalf("列表结果错误: %+v", listed)
	}

	testCtx, test := fingerprintTestContext(
		http.MethodPost,
		"/api/fingerprints/test",
		map[string]any{
			"name":  "Fortinet-sslvpn",
			"rules": []string{`body="fgt_lang" && body="/sslvpn/portal.html"`},
			"observation": map[string]any{
				"body": `<script>var fgt_lang="zh"; location="/sslvpn/portal.html"</script>`,
			},
		},
		user,
	)
	handler.Test(testCtx)
	if test.Code != http.StatusOK {
		t.Fatalf("测试规则失败: %d %s", test.Code, test.Body.String())
	}
	var tested struct {
		Matched bool `json:"matched"`
	}
	if err := json.Unmarshal(test.Body.Bytes(), &tested); err != nil {
		t.Fatal(err)
	}
	if !tested.Matched {
		t.Fatalf("规则应命中: %s", test.Body.String())
	}

	invalidCtx, invalid := fingerprintTestContext(
		http.MethodPost,
		"/api/fingerprints",
		map[string]any{
			"name":  "invalid",
			"rules": []string{`title~="["`},
		},
		user,
	)
	handler.Create(invalidCtx)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("非法正则被接受: %d %s", invalid.Code, invalid.Body.String())
	}

	deleteRequestCtx, deleteCtx := fingerprintTestContext(
		http.MethodDelete,
		"/api/fingerprints/Fortinet-sslvpn",
		nil,
		user,
	)
	deleteRequestCtx.Params = gin.Params{{Key: "name", Value: "Fortinet-sslvpn"}}
	handler.Delete(deleteRequestCtx)
	if deleteCtx.Code != http.StatusOK {
		t.Fatalf("删除指纹失败: %d %s", deleteCtx.Code, deleteCtx.Body.String())
	}

	var auditCount int
	if err := db.QueryRowContext(
		context.Background(),
		`SELECT COUNT(*) FROM audit_logs WHERE user_id = ? AND action LIKE 'fingerprint.%'`,
		user.ID,
	).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount < 3 {
		t.Fatalf("指纹审计不足: %d", auditCount)
	}
}

func TestFingerprintRematchRequeuesProfilesWithoutObservations(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.Open(filepath.Join(t.TempDir(), "fingerprint-rematch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	service, err := fingerprintpkg.New(filepath.Join(t.TempDir(), "fingerprints"))
	if err != nil {
		t.Fatal(err)
	}
	rematcher := &fakeFingerprintRematcher{}
	handler := NewFingerprintHandler(db, service, rematcher)
	ctx := context.Background()
	now := time.Now().UTC()
	project := database.Project{
		ID: "project-rematch", OwnerUserID: "user-1", Name: "rematch",
		Scope: "https://rematch.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateProject(ctx, project); err != nil {
		t.Fatal(err)
	}
	asset := database.Asset{
		ID: "asset-rematch", ProjectID: project.ID, OwnerUserID: project.OwnerUserID,
		Name: "rematch", Kind: "url", Value: "https://rematch.example.com", Status: "active",
		Source: database.AssetSourceManual, Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateAsset(ctx, asset); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, database.AssetHTTPProfile{
		ProjectID: project.ID, AssetID: asset.ID, OwnerUserID: project.OwnerUserID,
		InputURL: asset.Value, FinalURL: asset.Value, StatusCode: 200, Title: "ready",
		BodyLength: 10, BodyHash: "hash", ProbeState: database.AssetHTTPProbeReady,
	}); err != nil {
		t.Fatal(err)
	}
	handler.runRematch(&database.User{ID: project.OwnerUserID, Username: "tester"}, project.ID)
	if len(rematcher.projects) != 1 || rematcher.projects[0] != project.ID {
		t.Fatalf("未触发 HTTP 重探: %+v", rematcher.projects)
	}
	profile, err := db.GetAssetHTTPProfile(ctx, project.ID, asset.ID)
	if err != nil {
		t.Fatal(err)
	}
	if profile.ProbeState != database.AssetHTTPProbeStale {
		t.Fatalf("HTTP 画像未标记 stale: %+v", profile)
	}
	state := handler.rematchStatus(project.OwnerUserID)
	if state.Requeued != 1 || state.Error != "" {
		t.Fatalf("重新匹配状态错误: %+v", state)
	}
}

func TestFingerprintRematchQueuesRerunWhenRunning(t *testing.T) {
	service, err := fingerprintpkg.New(filepath.Join(t.TempDir(), "fingerprints"))
	if err != nil {
		t.Fatal(err)
	}
	handler := NewFingerprintHandler(nil, service, nil)
	user := &database.User{ID: "user-rerun", Username: "tester"}
	handler.rematches[user.ID] = fingerprintRematchState{Running: true}
	if !handler.startRematch(user, "project-1", true) {
		t.Fatal("运行中的重新匹配没有接受续跑请求")
	}
	state := handler.rematchStatus(user.ID)
	if !state.RerunRequested || state.rerunProjectID != "project-1" {
		t.Fatalf("续跑状态错误: %+v", state)
	}
	if !handler.startRematch(user, "project-2", true) {
		t.Fatal("第二个续跑请求没有接受")
	}
	state = handler.rematchStatus(user.ID)
	if !state.RerunRequested || !state.rerunGlobal {
		t.Fatalf("不同项目的续跑请求应升级为全局续跑: %+v", state)
	}
}

func TestFingerprintWakeContinuesAfterProjectFailure(t *testing.T) {
	rematcher := &fakeFingerprintRematcher{failProjects: map[string]bool{"project-1": true}}
	handler := NewFingerprintHandler(nil, nil, rematcher)
	err := handler.wakeRematchProjects(context.Background(), "user-1", map[string]bool{
		"project-1": true,
		"project-2": true,
	})
	if err == nil {
		t.Fatal("项目唤醒失败未被返回")
	}
	if len(rematcher.projects) != 2 {
		t.Fatalf("一个项目失败后未继续唤醒其他项目: %+v", rematcher.projects)
	}
}

type fakeFingerprintRematcher struct {
	projects     []string
	failProjects map[string]bool
}

func (f *fakeFingerprintRematcher) RequestAssetHTTPTriage(
	_ context.Context,
	_ string,
	projectID string,
) error {
	f.projects = append(f.projects, projectID)
	if f.failProjects[projectID] {
		return fmt.Errorf("wake failed")
	}
	return nil
}

func fingerprintTestContext(
	method string,
	path string,
	body any,
	user *database.User,
) (*gin.Context, *httptest.ResponseRecorder) {
	recorder := httptest.NewRecorder()
	ginCtx, _ := gin.CreateTestContext(recorder)
	var payload []byte
	if body != nil {
		payload, _ = json.Marshal(body)
	}
	ginCtx.Request = httptest.NewRequest(method, path, bytes.NewReader(payload))
	ginCtx.Request.Header.Set("Content-Type", "application/json")
	ginCtx.Set("sophon.user", user)
	return ginCtx, recorder
}
