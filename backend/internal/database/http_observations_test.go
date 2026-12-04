package database

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestHTTPObservationFingerprintHydrationAndAssetDelete(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "http-observations.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	var indexCount int
	if err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM sqlite_master
		 WHERE type = 'index' AND name = 'idx_http_probe_observations_project_asset'`,
	).Scan(&indexCount); err != nil {
		t.Fatal(err)
	}
	if indexCount != 1 {
		t.Fatal("HTTP Observation project/asset 复合索引未创建")
	}
	now := time.Now().UTC()
	project := Project{
		ID: "project-http-observations", OwnerUserID: "user-1", Name: "观测",
		Scope: "https://example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateProject(ctx, project); err != nil {
		t.Fatal(err)
	}
	asset := Asset{
		ID: "asset-http-observations", ProjectID: project.ID, OwnerUserID: project.OwnerUserID,
		Name: "example", Kind: "url", Value: "https://example.com", Status: "active",
		Source: AssetSourceManual, Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateAsset(ctx, asset); err != nil {
		t.Fatal(err)
	}
	observation, err := db.SaveHTTPObservation(ctx, HTTPObservation{
		ProjectID: project.ID, AssetID: asset.ID, OwnerUserID: project.OwnerUserID,
		InputURL: asset.Value, FinalURL: asset.Value, StatusCode: 200, Title: "Example",
		HeaderSanitized: "Server: nginx\r\n", BodyPreview: "hello", BodySHA256: "body-sha",
	})
	if err != nil {
		t.Fatal(err)
	}
	if observation.ID == "" {
		t.Fatal("观测 ID 为空")
	}
	if err := db.UpsertAssetFingerprints(ctx, *observation, []AssetFingerprintMatch{{
		Name: "Example-Web", Category: "web", Priority: 80, RuleVersion: "v1",
		MatchedFields: []string{"title"}, Evidence: "title=example",
	}}); err != nil {
		t.Fatal(err)
	}
	refs, refTotal, err := db.ListLatestHTTPObservationRefs(ctx, HTTPObservationFilter{
		OwnerUserID: project.OwnerUserID,
		ProjectID:   project.ID,
		Limit:       10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if refTotal != 1 || len(refs) != 1 || refs[0].ID != observation.ID {
		t.Fatalf("Observation 引用分页错误: total=%d refs=%+v", refTotal, refs)
	}
	details, err := db.GetHTTPObservationsByIDs(
		ctx,
		project.OwnerUserID,
		[]string{refs[0].ID},
	)
	if err != nil {
		t.Fatal(err)
	}
	if loaded, ok := details[observation.ID]; !ok ||
		loaded.BodyPreview != "hello" || loaded.AssetID != asset.ID {
		t.Fatalf("按 ID 批量加载 Observation 错误: %+v", details)
	}
	items, total, err := db.ListAssetsFiltered(ctx, AssetFilter{
		OwnerUserID: project.OwnerUserID,
		ProjectID:   project.ID,
		Limit:       20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(items) != 1 || len(items[0].HTTPFingerprints) != 1 {
		t.Fatalf("资产指纹未批量附着: total=%d items=%+v", total, items)
	}
	if got := items[0].HTTPFingerprints[0]; got.Name != "Example-Web" ||
		got.Priority != 80 || len(got.MatchedFields) != 1 {
		t.Fatalf("资产指纹摘要错误: %+v", got)
	}
	if err := db.MarkFingerprintUnavailable(ctx, "Example-Web"); err != nil {
		t.Fatal(err)
	}
	items, _, err = db.ListAssetsFiltered(ctx, AssetFilter{
		OwnerUserID: project.OwnerUserID,
		ProjectID:   project.ID,
		Limit:       20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || len(items[0].HTTPFingerprints) != 0 {
		t.Fatalf("已删除规则的历史命中不应继续展示: %+v", items)
	}
	if _, err := db.DeleteAsset(ctx, asset.ID, project.OwnerUserID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"http_probe_observations", "asset_fingerprints"} {
		var count int
		if err := db.QueryRowContext(
			ctx,
			"SELECT COUNT(*) FROM "+table+" WHERE project_id = ? AND asset_id = ?",
			project.ID,
			asset.ID,
		).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("%s 未随资产删除，剩余 %d", table, count)
		}
	}
}

func TestHTTPProfilesMissingObservationsCanBeRequeued(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "http-profile-backfill.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	now := time.Now().UTC()
	project := Project{
		ID: "project-http-backfill", OwnerUserID: "user-1", Name: "回填",
		Scope: "https://missing.example.com", Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateProject(ctx, project); err != nil {
		t.Fatal(err)
	}
	asset := Asset{
		ID: "asset-http-backfill", ProjectID: project.ID, OwnerUserID: project.OwnerUserID,
		Name: "missing", Kind: "url", Value: "https://missing.example.com", Status: "active",
		Source: AssetSourceManual, Criticality: "medium", CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateAsset(ctx, asset); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertAssetHTTPProfile(ctx, AssetHTTPProfile{
		ProjectID: project.ID, AssetID: asset.ID, OwnerUserID: project.OwnerUserID,
		InputURL: asset.Value, FinalURL: asset.Value, StatusCode: 200, Title: "ready",
		BodyLength: 10, BodyHash: "hash", ProbeState: AssetHTTPProbeReady,
	}); err != nil {
		t.Fatal(err)
	}
	targets, err := db.ListHTTPProfilesMissingObservations(ctx, project.OwnerUserID, project.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].ProjectID != project.ID || targets[0].Count != 1 {
		t.Fatalf("缺少 Observation 的 HTTP 画像识别错误: %+v", targets)
	}
	marked, err := db.MarkHTTPProfilesMissingObservationsStale(
		ctx,
		project.OwnerUserID,
		project.ID,
		"需要重探",
	)
	if err != nil {
		t.Fatal(err)
	}
	if marked != 1 {
		t.Fatalf("标记数量 = %d, want 1", marked)
	}
	profile, err := db.GetAssetHTTPProfile(ctx, project.ID, asset.ID)
	if err != nil {
		t.Fatal(err)
	}
	if profile.ProbeState != AssetHTTPProbeStale || profile.ProbeError != "需要重探" {
		t.Fatalf("HTTP 画像未进入重探状态: %+v", profile)
	}
}
