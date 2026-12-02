package database

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestAssetHTTPScreenshotLifecycleAndDuplicateReuse(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-screenshot.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.CreateProject(ctx, Project{
		ID: "project-shot", OwnerUserID: "user-1", Name: "截图测试",
		Scope: "in-scope.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	for _, item := range []Asset{
		{
			ID: "asset-shot-representative", ProjectID: "project-shot", OwnerUserID: "user-1",
			Name: "代表资产", Kind: "url", Value: "https://in-scope.example.com/",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-shot-duplicate", ProjectID: "project-shot", OwnerUserID: "user-1",
			Name: "重复资产", Kind: "url", Value: "https://in-scope.example.com/home",
			Status: "active", Source: AssetSourceManual, Criticality: "medium",
			CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := db.CreateAsset(ctx, item); err != nil {
			t.Fatalf("创建资产失败: %v", err)
		}
	}
	for _, item := range []AssetHTTPProfile{
		{
			ProjectID: "project-shot", AssetID: "asset-shot-representative", OwnerUserID: "user-1",
			InputURL: "https://in-scope.example.com/", FinalURL: "https://in-scope.example.com/",
			StatusCode: 200, Title: "Sophon", BodyLength: 100, BodyHash: "same",
			ContentType: "text/html", ProbeState: AssetHTTPProbeReady, ProbedAt: now,
		},
		{
			ProjectID: "project-shot", AssetID: "asset-shot-duplicate", OwnerUserID: "user-1",
			InputURL: "https://in-scope.example.com/home", FinalURL: "https://in-scope.example.com/home",
			StatusCode: 200, Title: "Sophon", BodyLength: 100, BodyHash: "same",
			ContentType: "text/html", ProbeState: AssetHTTPProbeReady, ProbedAt: now,
		},
	} {
		if _, err := db.UpsertAssetHTTPProfile(ctx, item); err != nil {
			t.Fatalf("写入 HTTP 画像失败: %v", err)
		}
	}
	targets, err := db.ListAssetScreenshotTargets(ctx, 10)
	if err != nil {
		t.Fatalf("读取截图队列失败: %v", err)
	}
	if len(targets) != 1 || targets[0].Asset.ID != "asset-shot-representative" {
		t.Fatalf("截图队列应只包含代表资产: %+v", targets)
	}
	attempt, err := db.BeginAssetScreenshotAttempt(
		ctx,
		"project-shot",
		"asset-shot-representative",
	)
	if err != nil || attempt != 1 {
		t.Fatalf("开始截图尝试失败: attempt=%d err=%v", attempt, err)
	}
	if err := db.CompleteAssetScreenshot(
		ctx,
		"project-shot",
		"asset-shot-representative",
		"user-1/asset-shot-representative.png",
		2048,
	); err != nil {
		t.Fatalf("标记截图完成失败: %v", err)
	}
	record, err := db.GetAssetScreenshotRecord(ctx, "asset-shot-representative", "user-1")
	if err != nil || record.File != "user-1/asset-shot-representative.png" || record.Size != 2048 {
		t.Fatalf("读取代表资产截图失败: %+v err=%v", record, err)
	}
	duplicateRecord, err := db.GetAssetScreenshotRecord(ctx, "asset-shot-duplicate", "user-1")
	if err != nil || duplicateRecord.AssetID != "asset-shot-representative" {
		t.Fatalf("重复资产应复用代表截图: %+v err=%v", duplicateRecord, err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: "project-shot", AssetID: "asset-shot-duplicate", OwnerUserID: "user-1",
		InputURL: "https://in-scope.example.com/home", FinalURL: "https://in-scope.example.com/home",
		StatusCode: 200, Title: "Sophon", BodyLength: 100, BodyHash: "same",
		ContentType: "text/html", ProbeState: AssetHTTPProbeReady, ProbedAt: now.Add(time.Second),
	}); err != nil {
		t.Fatalf("重新写入重复资产画像失败: %v", err)
	}
	var duplicateState string
	if err := db.QueryRow(
		`SELECT screenshot_state FROM asset_http_profiles
		 WHERE project_id = ? AND asset_id = ?`,
		"project-shot",
		"asset-shot-duplicate",
	).Scan(&duplicateState); err != nil || duplicateState != AssetScreenshotReady {
		t.Fatalf("重复资产截图状态未同步代表资产: state=%s err=%v", duplicateState, err)
	}
	refs, err := db.ListProjectScreenshotFileRefs(ctx, "project-shot", "user-1")
	if err != nil || len(refs) != 1 || refs[0].RelativePath != record.File {
		t.Fatalf("项目截图删除清单错误: %+v err=%v", refs, err)
	}
}

func TestAssetHTTPScreenshotMigrationAddsColumns(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "asset-screenshot-migration.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, column := range []string{
		"screenshot_state",
		"screenshot_file",
		"screenshot_size",
		"screenshot_error",
		"screenshot_attempts",
		"screenshot_retry_at",
		"screenshot_captured_at",
	} {
		var count int
		if err := db.QueryRow(
			`SELECT COUNT(*) FROM pragma_table_info('asset_http_profiles') WHERE name = ?`,
			column,
		).Scan(&count); err != nil {
			t.Fatalf("检查字段 %s 失败: %v", column, err)
		}
		if count != 1 {
			t.Fatalf("asset_http_profiles.%s 未迁移", column)
		}
	}
}
