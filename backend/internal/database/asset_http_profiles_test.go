package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAssetHTTPProfileMigrationAddsEvidenceRefs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "asset-http-profile-migration.db")
	raw, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatalf("打开旧数据库失败: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE asset_http_profiles (
		project_id TEXT NOT NULL,
		asset_id TEXT NOT NULL,
		owner_user_id TEXT NOT NULL,
		input_url TEXT NOT NULL DEFAULT '',
		final_url TEXT NOT NULL DEFAULT '',
		scheme TEXT NOT NULL DEFAULT '',
		host TEXT NOT NULL DEFAULT '',
		port INTEGER NOT NULL DEFAULT 0,
		status_code INTEGER NOT NULL DEFAULT 0,
		title TEXT NOT NULL DEFAULT '',
		body_length INTEGER NOT NULL DEFAULT 0,
		body_hash TEXT NOT NULL DEFAULT '',
		server TEXT NOT NULL DEFAULT '',
		content_type TEXT NOT NULL DEFAULT '',
		redirect_location TEXT NOT NULL DEFAULT '',
		probe_state TEXT NOT NULL DEFAULT 'pending',
		probe_error TEXT NOT NULL DEFAULT '',
		fingerprint TEXT NOT NULL DEFAULT '',
		duplicate_of_asset_id TEXT NOT NULL DEFAULT '',
		priority_score INTEGER NOT NULL DEFAULT 0,
		priority_reason TEXT NOT NULL DEFAULT '',
		probe_rule_version TEXT NOT NULL DEFAULT 'http-profile-v1',
		probed_at INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		PRIMARY KEY(project_id, asset_id)
	)`); err != nil {
		t.Fatalf("创建旧表失败: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO asset_http_profiles (
			project_id, asset_id, owner_user_id, input_url, final_url, scheme, host, port,
			status_code, title, body_length, body_hash, server, content_type,
			redirect_location, probe_state, probe_error, fingerprint, duplicate_of_asset_id,
			priority_score, priority_reason, probe_rule_version, probed_at, created_at, updated_at
		) VALUES (
			'project-v1', 'asset-v1', 'user-1', 'https://admin.example.com',
			'https://admin.example.com', 'https', 'admin.example.com', 443,
			200, 'Admin', 100, 'body-hash', 'nginx', 'text/html',
			'', 'triage_ready', '', 'v1-fingerprint', '',
			0, '', 'http-profile-v1', 1, 1, 1
		)`,
	); err != nil {
		t.Fatalf("写入旧 Profile 失败: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("关闭旧数据库失败: %v", err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatalf("执行迁移失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var count int
	if err := db.QueryRow(
		`SELECT COUNT(*) FROM pragma_table_info('asset_http_profiles') WHERE name = 'evidence_refs'`,
	).Scan(&count); err != nil {
		t.Fatalf("检查字段失败: %v", err)
	}
	if count != 1 {
		t.Fatalf("asset_http_profiles.evidence_refs 未迁移")
	}
	var score int
	var ruleVersion string
	if err := db.QueryRow(
		`SELECT priority_score, probe_rule_version FROM asset_http_profiles
		 WHERE project_id = ? AND asset_id = ?`,
		"project-v1",
		"asset-v1",
	).Scan(&score, &ruleVersion); err != nil {
		t.Fatalf("读取旧 Profile 评分失败: %v", err)
	}
	if score != 60 || ruleVersion != AssetHTTPProbeRuleVersion {
		t.Fatalf("旧 Profile 未按 v2 重评分: score=%d version=%s", score, ruleVersion)
	}
}

func TestScoreAssetHTTPProfileV2(t *testing.T) {
	tests := []struct {
		name         string
		profile      AssetHTTPProfile
		wantScore    int
		wantReason   string
		rejectReason string
	}{
		{
			name: "high value login page",
			profile: AssetHTTPProfile{
				StatusCode: 200, Title: "Admin Console", BodyLength: 1024,
			},
			wantScore:  60,
			wantReason: "Title 高危关键字 +30",
		},
		{
			name: "forbidden",
			profile: AssetHTTPProfile{
				StatusCode: 403, Title: "Forbidden", BodyLength: 50,
			},
			wantScore:  0,
			wantReason: "HTTP 403 禁止访问 -10",
		},
		{
			name: "not found",
			profile: AssetHTTPProfile{
				StatusCode: 404, Title: "404 Not Found", BodyLength: 5,
			},
			wantScore:  -20,
			wantReason: "Title 错误页 -15",
		},
		{
			name: "keyword word boundary",
			profile: AssetHTTPProfile{
				StatusCode: 200, Title: "Administrator", BodyLength: 100,
			},
			wantScore:    30,
			rejectReason: "Title 高危关键字",
		},
		{
			name: "default nginx page",
			profile: AssetHTTPProfile{
				StatusCode: 200, Title: "Welcome to nginx!", BodyLength: 100,
				Server: "nginx",
			},
			wantScore:  5,
			wantReason: "服务器默认欢迎页 -15",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			score, reason := scoreAssetHTTPProfile(test.profile)
			if score != test.wantScore {
				t.Fatalf("分值错误: got=%d want=%d reason=%s", score, test.wantScore, reason)
			}
			if test.wantReason != "" && !strings.Contains(reason, test.wantReason) {
				t.Fatalf("缺少评分原因 %q: %s", test.wantReason, reason)
			}
			if test.rejectReason != "" && strings.Contains(reason, test.rejectReason) {
				t.Fatalf("不应命中 %q: %s", test.rejectReason, reason)
			}
		})
	}
}

func TestListAssetsNeedingHTTPTriageIncludesUnknownAndStale(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-http-pending.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-http-pending", OwnerUserID: "user-1", Name: "待探测",
		Scope: "in-scope.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, asset := range []Asset{
		{
			ID: "asset-unknown", ProjectID: "project-http-pending", OwnerUserID: "user-1",
			Name: "未知状态", Kind: "url", Value: "https://in-scope.example.com/unknown",
			Status: "unknown", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-stale", ProjectID: "project-http-pending", OwnerUserID: "user-1",
			Name: "旧画像", Kind: "url", Value: "https://in-scope.example.com/stale",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-inactive", ProjectID: "project-http-pending", OwnerUserID: "user-1",
			Name: "停用资产", Kind: "url", Value: "https://in-scope.example.com/inactive",
			Status: "inactive", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-out-of-scope", ProjectID: "project-http-pending", OwnerUserID: "user-1",
			Name: "范围外情报", Kind: "url", Value: "https://outside.example.com/",
			Status: "unknown", Source: AssetSourceFOFA, Criticality: "info",
			CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, asset); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: "project-http-pending", AssetID: "asset-stale", OwnerUserID: "user-1",
		InputURL: "https://in-scope.example.com/stale", FinalURL: "https://in-scope.example.com/stale",
		StatusCode: 200, Title: "旧标题", BodyLength: 100, BodyHash: "stale-body",
		ProbeState: AssetHTTPProbeStale, ProbedAt: now,
	}); err != nil {
		t.Fatalf("写入 stale 画像失败: %v", err)
	}
	items, err := db.ListAssetsNeedingHTTPTriage(
		ctx,
		"project-http-pending",
		"user-1",
		20,
	)
	if err != nil {
		t.Fatalf("读取待探测资产失败: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("待探测资产数量错误: %+v", items)
	}
	found := map[string]bool{}
	for _, item := range items {
		found[item.ID] = true
	}
	if !found["asset-unknown"] || !found["asset-stale"] {
		t.Fatalf("unknown/stale 资产未进入 Triage: %+v", items)
	}
	targets, err := db.ListProjectsWithPendingHTTPTriage(ctx, "", 10)
	if err != nil || len(targets) != 1 ||
		targets[0].ProjectID != "project-http-pending" ||
		targets[0].OwnerUserID != "user-1" {
		t.Fatalf("后台 Triage 项目扫描错误: %+v err=%v", targets, err)
	}
}

func TestHTTPProfilePromotesUnknownAssetToActive(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-http-promote.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-http-promote", OwnerUserID: "user-1", Name: "画像提升",
		Scope: "promote.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	asset := Asset{
		ID: "asset-http-promote", ProjectID: "project-http-promote", OwnerUserID: "user-1",
		Name: "待确认入口", Kind: "url", Value: "https://promote.example.com/",
		Status: "unknown", Source: AssetSourceFOFA, Criticality: "info",
		CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateAsset(ctx, asset); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: asset.ProjectID, AssetID: asset.ID, OwnerUserID: asset.OwnerUserID,
		InputURL: asset.Value, FinalURL: asset.Value, StatusCode: 200,
		Title: "业务系统", BodyLength: 512, BodyHash: "promote-body",
		ProbeState: AssetHTTPProbeReady, ProbedAt: now,
	}); err != nil {
		t.Fatalf("写入 HTTP 画像失败: %v", err)
	}
	stored, err := db.GetAsset(ctx, asset.ID, asset.OwnerUserID)
	if err != nil || stored == nil || stored.Status != "active" {
		t.Fatalf("HTTP Triage 成功后应激活 unknown 资产: %+v err=%v", stored, err)
	}
}

func TestListProjectsWithPendingHTTPTriageUsesCursor(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-http-cursor.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	for index, projectID := range []string{"pending-a", "pending-b"} {
		if err := db.CreateProject(ctx, Project{
			ID: projectID, OwnerUserID: "user-1", Name: projectID,
			Scope: projectID + ".example.com", Status: "active",
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("创建项目失败: %v", err)
		}
		if err := db.CreateAsset(ctx, Asset{
			ID: "asset-" + projectID, ProjectID: projectID, OwnerUserID: "user-1",
			Name: projectID, Kind: "url", Value: "https://" + projectID + ".example.com/",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now.Add(time.Duration(index) * time.Second), UpdatedAt: now,
		}); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	first, err := db.ListProjectsWithPendingHTTPTriage(ctx, "", 1)
	if err != nil || len(first) != 1 || first[0].ProjectID != "pending-a" {
		t.Fatalf("第一页项目错误: %+v err=%v", first, err)
	}
	second, err := db.ListProjectsWithPendingHTTPTriage(ctx, first[0].ProjectID, 1)
	if err != nil || len(second) != 1 || second[0].ProjectID != "pending-b" {
		t.Fatalf("游标后项目错误: %+v err=%v", second, err)
	}
}

func TestSyncHTTPProfileAssetWorkRefreshesPriority(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "http-profile-work-sync.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-http-sync", OwnerUserID: "user-1", Name: "HTTP 同步",
		Scope: "sync.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateAsset(ctx, Asset{
		ID: "asset-http-sync", ProjectID: "project-http-sync", OwnerUserID: "user-1",
		Name: "同步资产", Kind: "domain", Value: "sync.example.com", Status: "active",
		Source: AssetSourceManual, Criticality: "medium", RiskScore: 0,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建资产失败: %v", err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: "project-http-sync", AssetID: "asset-http-sync", OwnerUserID: "user-1",
		FinalURL: "https://sync.example.com", StatusCode: 200, Title: "Admin",
		BodyLength: 100, ProbeState: "triage_ready",
	}); err != nil {
		t.Fatalf("写入 HTTP Profile 失败: %v", err)
	}
	if _, err := db.ExecContext(
		ctx,
		`UPDATE project_asset_work SET priority = 0
		 WHERE project_id = ? AND asset_id = ?`,
		"project-http-sync",
		"asset-http-sync",
	); err != nil {
		t.Fatalf("制造旧优先级失败: %v", err)
	}
	if err := db.syncHTTPProfileAssetWork(ctx); err != nil {
		t.Fatalf("同步 HTTP 工作项失败: %v", err)
	}
	work, err := db.GetProjectAssetWork(ctx, "project-http-sync", "user-1", "asset-http-sync")
	if err != nil || work == nil || work.Priority != 90 {
		t.Fatalf("工作项优先级未刷新: %+v err=%v", work, err)
	}
}
