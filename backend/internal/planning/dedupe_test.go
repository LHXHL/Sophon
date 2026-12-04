package planning

import "testing"

func TestFindDuplicateDirectionByCoverageAndSemanticText(t *testing.T) {
	existing := ExistingDirection{
		HypothesisID: "hypothesis-1",
		AssetID:      "asset-1",
		Objective:    "验证匿名 keys 批量读取配置",
		Technique:    "batch verification",
		Status:       "untested",
		TestSurface: &TestSurface{
			Endpoint:      "https://example.test/api/getkeys",
			Method:        "GET",
			Parameter:     "keys",
			AuthContext:   "anonymous",
			TestCase:      "batch",
			TestDimension: "config_read",
		},
	}
	coverageCandidate := CompiledDirection{
		LocalKey:  "candidate-1",
		AssetID:   "asset-1",
		Dimension: "different wording",
		Technique: "different",
		TestSurface: &TestSurface{
			Endpoint:      "https://example.test/api/getkeys",
			Method:        "GET",
			Parameter:     "keys",
			AuthContext:   "anonymous",
			TestCase:      "batch",
			TestDimension: "config_read",
		},
	}
	match, ok := FindDuplicateDirection(coverageCandidate, []ExistingDirection{existing})
	if !ok || match.Existing.HypothesisID != "hypothesis-1" || match.Score != 1 {
		t.Fatalf("相同 coverage case 应判重复: %+v ok=%t", match, ok)
	}

	semanticCandidate := CompiledDirection{
		LocalKey:  "candidate-2",
		AssetID:   "asset-1",
		Dimension: "验证匿名 keys 批量读取配置项",
		Technique: "batch verification",
	}
	match, ok = FindDuplicateDirection(semanticCandidate, []ExistingDirection{existing})
	if !ok || match.Score < 0.8 {
		t.Fatalf("高度相似目标和同一技术应判重复: %+v ok=%t", match, ok)
	}
}

func TestFindDuplicateDirectionUsesEvidenceOverlap(t *testing.T) {
	existing := ExistingDirection{
		HypothesisID: "hypothesis-2",
		AssetID:      "asset-1",
		Objective:    "验证凭据读取管理数据",
		Technique:    "manual",
		Status:       "suspicious",
		EvidenceRefs: []Reference{{Type: ReferenceFact, ID: "fact-credential"}},
	}
	candidate := CompiledDirection{
		LocalKey:    "candidate",
		AssetID:     "asset-1",
		Dimension:   "验证凭据读取管理数据影响",
		Technique:   "manual",
		LineageRefs: []Reference{{Type: ReferenceFact, ID: "fact-credential"}},
	}
	match, ok := FindDuplicateDirection(candidate, []ExistingDirection{existing})
	if !ok || match.Existing.HypothesisID != "hypothesis-2" {
		t.Fatalf("共享证据的高相似方向应判重复: %+v ok=%t", match, ok)
	}
}

func TestFindDuplicateDirectionAllowsRetryAfterBlocked(t *testing.T) {
	existing := ExistingDirection{
		HypothesisID: "hypothesis-blocked",
		AssetID:      "asset-1",
		Objective:    "验证管理接口未授权访问",
		Technique:    "manual",
		Status:       "blocked",
	}
	candidate := CompiledDirection{
		LocalKey:  "candidate",
		AssetID:   "asset-1",
		Dimension: "验证管理接口未授权访问",
		Technique: "manual",
	}
	if match, ok := FindDuplicateDirection(candidate, []ExistingDirection{existing}); ok {
		t.Fatalf("blocked 方向不应被误判为已完成覆盖: %+v", match)
	}
}

func TestFindDuplicateDirectionRequiresSameTechnique(t *testing.T) {
	existing := ExistingDirection{
		HypothesisID: "hypothesis-3",
		AssetID:      "asset-1",
		Objective:    "验证管理接口未授权访问",
		Technique:    "http",
		Status:       "untested",
	}
	candidate := CompiledDirection{
		LocalKey:  "candidate",
		AssetID:   "asset-1",
		Dimension: "验证管理接口未授权访问",
		Technique: "source-review",
	}
	if match, ok := FindDuplicateDirection(candidate, []ExistingDirection{existing}); ok {
		t.Fatalf("不同验证技术不应仅因标题相似判重复: %+v", match)
	}
}

func TestFindDuplicateDirectionAllowsRecheckWithNovelEvidence(t *testing.T) {
	existing := ExistingDirection{
		HypothesisID: "hypothesis-done",
		AssetID:      "asset-1",
		Objective:    "验证管理接口未授权访问",
		Technique:    "manual",
		Status:       "tested_clean",
		EvidenceRefs: []Reference{{Type: ReferenceFact, ID: "fact-old"}},
	}
	candidate := CompiledDirection{
		LocalKey:    "candidate",
		AssetID:     "asset-1",
		Dimension:   "验证管理接口未授权访问",
		Technique:   "manual",
		LineageRefs: []Reference{{Type: ReferenceFact, ID: "fact-new"}},
	}
	if match, ok := FindDuplicateDirection(candidate, []ExistingDirection{existing}); ok {
		t.Fatalf("新增证据应允许有限复测: %+v", match)
	}
}
