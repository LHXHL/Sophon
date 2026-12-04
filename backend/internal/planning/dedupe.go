package planning

import (
	"strings"
	"unicode"
)

type ExistingDirection struct {
	HypothesisID string       `json:"hypothesis_id"`
	IntentID     string       `json:"intent_id,omitempty"`
	AssetID      string       `json:"asset_id,omitempty"`
	Objective    string       `json:"objective"`
	Technique    string       `json:"technique,omitempty"`
	Status       string       `json:"status"`
	EvidenceRefs []Reference  `json:"evidence_refs,omitempty"`
	TestSurface  *TestSurface `json:"test_surface,omitempty"`
}

type DuplicateMatch struct {
	Existing ExistingDirection `json:"existing"`
	Reason   string            `json:"reason"`
	Score    float64           `json:"score"`
}

func FindDuplicateDirection(
	candidate CompiledDirection,
	existing []ExistingDirection,
) (DuplicateMatch, bool) {
	for _, item := range existing {
		if !samePlanningAsset(candidate.AssetID, item.AssetID) {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(item.Status))
		switch status {
		case "blocked", "exhausted", "stopped":
			continue
		}
		if (status == "tested_clean" || status == "suspicious" || status == "confirmed") &&
			hasNovelPlanningEvidence(candidate.LineageRefs, item.EvidenceRefs) {
			continue
		}
		if sameTestSurface(candidate.TestSurface, item.TestSurface) {
			return DuplicateMatch{
				Existing: item,
				Reason:   "相同 endpoint/method/parameter/test_case/test_dimension 已存在",
				Score:    1,
			}, true
		}
		objectiveScore := directionSimilarity(candidate.Dimension, item.Objective)
		sameTechnique := strings.EqualFold(
			strings.TrimSpace(candidate.Technique),
			strings.TrimSpace(item.Technique),
		)
		if objectiveScore >= 0.88 && sameTechnique {
			return DuplicateMatch{
				Existing: item,
				Reason:   "目标语义和验证技术高度重复",
				Score:    objectiveScore,
			}, true
		}
		if objectiveScore >= 0.68 &&
			planningReferenceOverlap(candidate.LineageRefs, item.EvidenceRefs) {
			return DuplicateMatch{
				Existing: item,
				Reason:   "目标语义与已有方向共享证据，疑似重复",
				Score:    objectiveScore,
			}, true
		}
	}
	return DuplicateMatch{}, false
}

func hasNovelPlanningEvidence(candidate, existing []Reference) bool {
	if len(candidate) == 0 {
		return false
	}
	existingSet := make(map[string]bool, len(existing))
	for _, item := range existing {
		existingSet[string(item.Type)+":"+item.ID] = true
	}
	for _, item := range candidate {
		if !existingSet[string(item.Type)+":"+item.ID] {
			return true
		}
	}
	return false
}

func samePlanningAsset(left, right string) bool {
	return strings.EqualFold(strings.TrimSpace(left), strings.TrimSpace(right))
}

func sameTestSurface(left, right *TestSurface) bool {
	if left == nil || right == nil {
		return false
	}
	if left.Endpoint == "" && right.Endpoint == "" &&
		left.TestCase == "" && right.TestCase == "" {
		return false
	}
	return strings.TrimSpace(left.Endpoint) == strings.TrimSpace(right.Endpoint) &&
		strings.EqualFold(strings.TrimSpace(left.Method), strings.TrimSpace(right.Method)) &&
		strings.TrimSpace(left.Parameter) == strings.TrimSpace(right.Parameter) &&
		normalizedSurfaceAuth(left.AuthContext) == normalizedSurfaceAuth(right.AuthContext) &&
		strings.TrimSpace(left.TestCase) == strings.TrimSpace(right.TestCase) &&
		strings.TrimSpace(left.TestDimension) == strings.TrimSpace(right.TestDimension)
}

func normalizedSurfaceAuth(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return "unknown"
	}
	return value
}

func directionSimilarity(left, right string) float64 {
	leftTokens := directionTokens(left)
	rightTokens := directionTokens(right)
	if len(leftTokens) == 0 || len(rightTokens) == 0 {
		return 0
	}
	intersection := 0
	for token := range leftTokens {
		if rightTokens[token] {
			intersection++
		}
	}
	return float64(2*intersection) / float64(len(leftTokens)+len(rightTokens))
}

func directionTokens(value string) map[string]bool {
	value = strings.ToLower(strings.TrimSpace(value))
	result := make(map[string]bool)
	var word []rune
	var cjk []rune
	flushWord := func() {
		if len(word) > 0 {
			result[string(word)] = true
			word = word[:0]
		}
	}
	flushCJK := func() {
		if len(cjk) == 1 {
			result[string(cjk)] = true
		}
		for index := 0; index+1 < len(cjk); index++ {
			result[string(cjk[index:index+2])] = true
		}
		cjk = cjk[:0]
	}
	for _, char := range value {
		switch {
		case unicode.Is(unicode.Han, char):
			flushWord()
			cjk = append(cjk, char)
		case unicode.IsLetter(char) || unicode.IsDigit(char):
			flushCJK()
			word = append(word, char)
		default:
			flushWord()
			flushCJK()
		}
	}
	flushWord()
	flushCJK()
	return result
}

func planningReferenceOverlap(left, right []Reference) bool {
	leftSet := make(map[string]bool, len(left))
	for _, item := range left {
		leftSet[string(item.Type)+":"+item.ID] = true
	}
	for _, item := range right {
		if leftSet[string(item.Type)+":"+item.ID] {
			return true
		}
	}
	return false
}
