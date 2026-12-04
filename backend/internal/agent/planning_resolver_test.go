package agent

import (
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
)

func TestPlanningEvidenceResolverResolvesFactAndFinding(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	assetID := "asset-planning-resolver"
	if err := service.db.CreateAsset(ctx, database.Asset{
		ID: assetID, ProjectID: "project-tools", OwnerUserID: "user-1",
		Name: "resolver", Kind: "url", Value: "https://resolver.example/",
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	fact, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: "fact-planning-resolver", ProjectID: "project-tools", AssetID: assetID,
		FactType: "general", Key: "infra/source-map",
		Summary: "source map", Body: "route map", Evidence: "artifact:routes",
		Confidence: 90, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	finding := database.Vulnerability{
		ID: "finding-planning-resolver", ProjectID: "project-tools", AssetID: assetID,
		OwnerUserID: "user-1", Title: "confirmed issue",
		Severity: "high", Status: "confirmed", VerificationState: "verified",
		VulnerabilityType: "Unauthorized Access", Target: "https://resolver.example/admin",
		Evidence: "confirmed response", Confidence: 90,
		CreatedAt: now, UpdatedAt: now,
	}
	finding.Fingerprint = database.VulnerabilityFingerprint(finding)
	if _, _, err := service.db.CreateOrMergeVulnerability(ctx, finding); err != nil {
		t.Fatal(err)
	}

	resolver := NewPlanningEvidenceResolver(service)
	items, err := resolver.Resolve(ctx, "user-1", "project-tools", assetID, []string{
		"fact:" + fact.ID,
		fact.Key,
		"finding:" + finding.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	factItem := items["fact:"+fact.ID]
	if factItem.Reference.Type != "fact" ||
		factItem.FactKey != fact.Key ||
		!factItem.Confirmed {
		t.Fatalf("Fact 证据解析错误: %+v", factItem)
	}
	if items[fact.Key].FactKey != fact.Key {
		t.Fatalf("Fact key 证据解析错误: %+v", items[fact.Key])
	}
	findingItem := items["finding:"+finding.ID]
	if findingItem.Reference.Type != "finding" || !findingItem.Confirmed {
		t.Fatalf("Finding 证据解析错误: %+v", findingItem)
	}
}

func TestPlanningEvidenceResolverRejectsCrossAssetFact(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	now := time.Now().UTC()
	for _, asset := range []database.Asset{
		{
			ID: "asset-resolver-scope-a", ProjectID: "project-tools", OwnerUserID: "user-1",
			Name: "a", Kind: "url", Value: "https://a.example/",
			Status: "active", CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "asset-resolver-scope-b", ProjectID: "project-tools", OwnerUserID: "user-1",
			Name: "b", Kind: "url", Value: "https://b.example/",
			Status: "active", CreatedAt: now, UpdatedAt: now,
		},
	} {
		if err := service.db.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	fact, err := service.db.UpsertProjectFact(ctx, database.ProjectFact{
		ID: "fact-resolver-other-asset", ProjectID: "project-tools",
		AssetID: "asset-resolver-scope-b", FactType: "general",
		Key: "infra/other", Summary: "other", Body: "other body",
		Evidence: "other evidence", Confidence: 90, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewPlanningEvidenceResolver(service).Resolve(
		ctx,
		"user-1",
		"project-tools",
		"asset-resolver-scope-a",
		[]string{"fact:" + fact.ID},
	)
	if err == nil || !strings.Contains(err.Error(), "不属于当前任务范围") {
		t.Fatalf("跨资产 Fact 必须拒绝: %v", err)
	}
}
