package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProjectTestResultWorkProfileMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "work-profile-migration.db")
	raw, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatalf("打开旧数据库失败: %v", err)
	}
	_, err = raw.ExecContext(context.Background(), `CREATE TABLE project_test_results (
		id TEXT PRIMARY KEY,
		project_id TEXT NOT NULL,
		asset_id TEXT NOT NULL DEFAULT '',
		dimension TEXT NOT NULL,
		technique TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'untested',
		updated_at INTEGER NOT NULL
	)`)
	if err != nil {
		_ = raw.Close()
		t.Fatalf("创建旧测试表失败: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("关闭旧数据库失败: %v", err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatalf("执行项目测试表迁移失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rows, err := db.QueryContext(context.Background(), `PRAGMA table_info(project_test_results)`)
	if err != nil {
		t.Fatalf("读取迁移后表结构失败: %v", err)
	}
	defer rows.Close()
	columns := map[string]bool{}
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue interface{}
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatalf("扫描迁移后表结构失败: %v", err)
		}
		columns[name] = true
	}
	for _, name := range []string{
		"work_profile",
		"profile_version",
		"surface_kind",
		"resource_class",
		"coverage_schema",
		"evidence_schema",
		"execution_scope",
		"scope_key",
	} {
		if !columns[name] {
			t.Fatalf("迁移后缺少字段 %s: %+v", name, columns)
		}
	}
}

func TestProjectTestResultPersistsWorkProfileFields(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "work-profile.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-profile", OwnerUserID: "user-1", Name: "Profile",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	created, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID:      "project-profile",
		AssetID:        "asset-source",
		Dimension:      "源码数据流",
		Technique:      "static",
		Status:         "untested",
		WorkProfile:    "source_audit",
		ProfileVersion: 1,
		SurfaceKind:    "repository",
		ResourceClass:  "cpu",
		CoverageSchema: "source-dataflow-v1",
		EvidenceSchema: "source-location-v1",
	})
	if err != nil {
		t.Fatalf("写入 Profile Intent 失败: %v", err)
	}
	loaded, err := db.GetProjectTestResultByID(ctx, "project-profile", created.ID)
	if err != nil {
		t.Fatalf("读取 Profile Intent 失败: %v", err)
	}
	if loaded.WorkProfile != "source_audit" ||
		loaded.ProfileVersion != 1 ||
		loaded.SurfaceKind != "repository" ||
		loaded.ResourceClass != "cpu" ||
		loaded.CoverageSchema != "source-dataflow-v1" ||
		loaded.EvidenceSchema != "source-location-v1" {
		t.Fatalf("Work Profile 字段未正确持久化: %+v", loaded)
	}
}

func TestNormalizeBinaryCoverageSpec(t *testing.T) {
	key, spec, err := NormalizeProjectTestCoverage(
		`{"kind":"binary","caseKind":"binary_analysis","authContext":"local","filePath":"samples/demo.apk","symbol":"parseConfig","artifactHash":"sha256:demo","rva":"0x401000"}`,
		"static",
	)
	if err != nil {
		t.Fatalf("二进制 coverage_spec 规范化失败: %v", err)
	}
	if key == "" || !strings.Contains(spec, `"kind":"binary"`) ||
		!strings.Contains(spec, `"rva":"0x401000"`) {
		t.Fatalf("二进制 coverage_spec 结果错误: key=%s spec=%s", key, spec)
	}
}

func TestClaimAssetlessHypothesisDoesNotTakeAssetScopedWork(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "assetless-claim.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-assetless", OwnerUserID: "user-1", Name: "Assetless",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	if err := db.CreateConversation(ctx, Conversation{
		ID: "conv-assetless", OwnerUserID: "user-1", ProjectID: "project-assetless",
		Title: "Assetless", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	assetless, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-assetless", Dimension: "源码审计", Technique: "source",
		Status: "untested", OriginConversationID: "conv-assetless",
		WorkProfile: "source_audit", ResourceClass: "cpu", Priority: 90,
	})
	if err != nil {
		t.Fatalf("创建无资产假设失败: %v", err)
	}
	if _, err := db.UpsertProjectTestResult(ctx, ProjectTestResult{
		ProjectID: "project-assetless", AssetID: "asset-web",
		Dimension: "Web 测试", Technique: "http", Status: "untested",
		OriginConversationID: "conv-assetless", Priority: 100,
	}); err != nil {
		t.Fatalf("创建资产假设失败: %v", err)
	}
	activeAssetless, err := db.CountActiveAssetlessProjectHypothesesForConversation(
		ctx,
		"project-assetless",
		"conv-assetless",
	)
	if err != nil || activeAssetless != 1 {
		t.Fatalf("无资产活跃任务计数错误: count=%d err=%v", activeAssetless, err)
	}
	claimed, err := db.ClaimNextAssetlessProjectHypothesisForConversation(
		ctx,
		"project-assetless",
		"conv-assetless",
	)
	if err != nil || claimed == nil || claimed.ID != assetless.ID {
		t.Fatalf("应只领取无资产源码假设: claimed=%+v err=%v", claimed, err)
	}
}
