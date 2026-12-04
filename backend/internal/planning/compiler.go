package planning

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

type ResolvedEvidence struct {
	Reference Reference `json:"reference"`
	FactKey   string    `json:"fact_key,omitempty"`
	Confirmed bool      `json:"confirmed"`
}

type CompileRequest struct {
	UserID           string                      `json:"user_id"`
	ConversationID   string                      `json:"conversation_id"`
	ProjectID        string                      `json:"project_id"`
	AssetID          string                      `json:"asset_id,omitempty"`
	WorkProfile      string                      `json:"work_profile,omitempty"`
	AnalysisPhase    string                      `json:"analysis_phase,omitempty"`
	Decision         PlanningDecision            `json:"decision"`
	ResolvedEvidence map[string]ResolvedEvidence `json:"resolved_evidence"`
}

type CompiledPlanningDecision struct {
	DecisionID       string              `json:"decision_id"`
	Directions       []CompiledDirection `json:"directions"`
	ClosedDirections []ClosedDirection   `json:"closed_directions,omitempty"`
}

type CompiledDirection struct {
	LocalKey         string       `json:"local_key"`
	AssetID          string       `json:"asset_id,omitempty"`
	Dimension        string       `json:"dimension"`
	Technique        string       `json:"technique"`
	AnalysisPhase    string       `json:"analysis_phase,omitempty"`
	WorkProfile      string       `json:"work_profile,omitempty"`
	Requires         []string     `json:"requires"`
	Produces         []string     `json:"produces"`
	DependsOn        []string     `json:"depends_on"`
	ResolvedFactKeys []string     `json:"resolved_fact_keys,omitempty"`
	LineageRefs      []Reference  `json:"lineage_refs"`
	Rationale        string       `json:"rationale"`
	ExpectedEvidence []string     `json:"expected_evidence"`
	SuccessCondition string       `json:"success_condition"`
	StopCondition    string       `json:"stop_condition"`
	TestSurface      *TestSurface `json:"test_surface,omitempty"`
	Priority         int          `json:"priority"`
	Required         bool         `json:"required"`
	AutoFollowup     bool         `json:"auto_followup"`
}

type DecisionCompiler interface {
	Compile(ctx context.Context, request CompileRequest) (*CompiledPlanningDecision, error)
}

type DeterministicDecisionCompiler struct{}

func (DeterministicDecisionCompiler) Compile(
	_ context.Context,
	request CompileRequest,
) (*CompiledPlanningDecision, error) {
	decision := request.Decision
	decision.Normalize()
	if err := decision.Validate(); err != nil {
		return nil, err
	}
	phase := strings.ToLower(strings.TrimSpace(request.AnalysisPhase))
	switch phase {
	case "", "inventory", "mapping", "analysis", "verification":
	default:
		return nil, fmt.Errorf("analysis_phase 必须是 inventory/mapping/analysis/verification")
	}
	projectID := strings.TrimSpace(request.ProjectID)
	if projectID == "" {
		return nil, fmt.Errorf("compile project_id 不能为空")
	}
	orderedCandidates, err := orderCandidateDirections(decision.CandidateDirections)
	if err != nil {
		return nil, err
	}

	outputKeys := make(map[string]string, len(orderedCandidates))
	for _, candidate := range orderedCandidates {
		assetID := firstNonEmptyString(strings.TrimSpace(candidate.AssetID), strings.TrimSpace(request.AssetID))
		candidatePhase := effectiveCandidateAnalysisPhase(candidate, phase)
		outputKeys[candidate.LocalKey] = compileDirectionOutputKey(
			projectID,
			assetID,
			candidatePhase,
			candidate,
		)
	}
	seenOutputKeys := make(map[string]string, len(outputKeys))
	for localKey, outputKey := range outputKeys {
		if producer, ok := seenOutputKeys[outputKey]; ok {
			return nil, fmt.Errorf(
				"方向 %s 与 %s 产生相同 Fact key %s，必须拆分或调整 analysis_phase",
				producer,
				localKey,
				outputKey,
			)
		}
		seenOutputKeys[outputKey] = localKey
	}

	result := &CompiledPlanningDecision{
		DecisionID:       compileDecisionID(request),
		Directions:       make([]CompiledDirection, 0, len(orderedCandidates)),
		ClosedDirections: append([]ClosedDirection(nil), decision.ClosedDirections...),
	}
	for _, candidate := range orderedCandidates {
		assetID := firstNonEmptyString(strings.TrimSpace(candidate.AssetID), strings.TrimSpace(request.AssetID))
		lineage := make([]Reference, 0)
		lineage = append(lineage, candidate.EvidenceRefs...)
		requires := make([]string, 0)
		dependsOn := make([]string, 0)
		resolvedFactKeys := make([]string, 0)
		seenRequires := make(map[string]bool)
		for _, prerequisite := range candidate.Prerequisites {
			switch prerequisite.Kind {
			case PrerequisiteDirection:
				producerKey := outputKeys[prerequisite.Ref]
				if producerKey == "" {
					return nil, fmt.Errorf(
						"direction %s 引用了未知前置方向 %s",
						candidate.LocalKey,
						prerequisite.Ref,
					)
				}
				if !seenRequires[producerKey] {
					seenRequires[producerKey] = true
					requires = append(requires, producerKey)
				}
				dependsOn = appendUniqueString(dependsOn, prerequisite.Ref)
			case PrerequisiteEvidence:
				resolved, ok := resolveEvidencePrerequisite(request.ResolvedEvidence, prerequisite.Ref)
				if !ok {
					return nil, fmt.Errorf(
						"direction %s 的证据前置 %s 无法解析",
						candidate.LocalKey,
						prerequisite.Ref,
					)
				}
				lineage = appendUniqueReference(lineage, resolved.Reference)
				switch resolved.Reference.Type {
				case ReferenceFact:
					factKey := strings.TrimSpace(resolved.FactKey)
					if factKey == "" {
						return nil, fmt.Errorf(
							"direction %s 的事实前置 %s 缺少 Fact key",
							candidate.LocalKey,
							prerequisite.Ref,
						)
					}
					if !resolved.Confirmed {
						return nil, fmt.Errorf(
							"direction %s 的事实前置 %s 尚未确认；未确认 Fact 不能作为已满足前置，请改用 direction 依赖",
							candidate.LocalKey,
							prerequisite.Ref,
						)
					}
					resolvedFactKeys = appendUniqueString(resolvedFactKeys, factKey)
				case ReferenceFinding:
					if !resolved.Confirmed {
						return nil, fmt.Errorf(
							"direction %s 的 Finding 前置 %s 尚未确认，不能编译为可执行任务",
							candidate.LocalKey,
							prerequisite.Ref,
						)
					}
				default:
					return nil, fmt.Errorf(
						"direction %s 的 evidence 前置只允许 fact 或 finding: %s",
						candidate.LocalKey,
						prerequisite.Ref,
					)
				}
			}
		}
		technique := "planning_direction"
		if candidate.TestSurface != nil && candidate.TestSurface.TestDimension != "" {
			technique = candidate.TestSurface.TestDimension
		}
		candidatePhase := effectiveCandidateAnalysisPhase(candidate, phase)
		result.Directions = append(result.Directions, CompiledDirection{
			LocalKey:         candidate.LocalKey,
			AssetID:          assetID,
			Dimension:        candidate.Objective,
			Technique:        technique,
			AnalysisPhase:    candidatePhase,
			WorkProfile:      strings.TrimSpace(request.WorkProfile),
			Requires:         requires,
			Produces:         []string{outputKeys[candidate.LocalKey]},
			DependsOn:        dependsOn,
			ResolvedFactKeys: resolvedFactKeys,
			LineageRefs:      lineage,
			Rationale:        candidate.WhyNow,
			ExpectedEvidence: append([]string(nil), candidate.ExpectedEvidence...),
			SuccessCondition: candidate.SuccessCondition,
			StopCondition:    candidate.StopCondition,
			TestSurface:      cloneTestSurface(candidate.TestSurface),
			Priority:         candidate.Priority,
			Required:         candidate.Required,
			AutoFollowup:     candidate.AutoFollowup,
		})
	}
	return result, nil
}

func effectiveCandidateAnalysisPhase(candidate CandidateDirection, fallback string) string {
	if phase := strings.ToLower(strings.TrimSpace(candidate.AnalysisPhase)); phase != "" {
		return phase
	}
	return strings.ToLower(strings.TrimSpace(fallback))
}

func orderCandidateDirections(values []CandidateDirection) ([]CandidateDirection, error) {
	byKey := make(map[string]CandidateDirection, len(values))
	order := make([]string, 0, len(values))
	for _, candidate := range values {
		byKey[candidate.LocalKey] = candidate
		order = append(order, candidate.LocalKey)
	}
	state := make(map[string]int, len(values))
	ordered := make([]CandidateDirection, 0, len(values))
	var visit func(string) error
	visit = func(key string) error {
		switch state[key] {
		case 1:
			return fmt.Errorf("candidate_directions 形成循环依赖，涉及方向 %s", key)
		case 2:
			return nil
		}
		candidate, ok := byKey[key]
		if !ok {
			return fmt.Errorf("candidate_directions 缺少方向 %s", key)
		}
		state[key] = 1
		for _, prerequisite := range candidate.Prerequisites {
			if prerequisite.Kind != PrerequisiteDirection {
				continue
			}
			if err := visit(prerequisite.Ref); err != nil {
				return err
			}
		}
		state[key] = 2
		ordered = append(ordered, candidate)
		return nil
	}
	for _, key := range order {
		if err := visit(key); err != nil {
			return nil, err
		}
	}
	return ordered, nil
}

func compileDirectionOutputKey(
	projectID string,
	assetID string,
	phase string,
	candidate CandidateDirection,
) string {
	if phase == "inventory" {
		return "infra/artifact/inventory"
	}
	hash := sha256.Sum256([]byte(strings.Join([]string{
		projectID,
		assetID,
		strings.ToLower(candidate.LocalKey),
		strings.ToLower(candidate.Objective),
		strings.Join(candidate.ExpectedEvidence, "\x00"),
	}, "\x00")))
	suffix := fmt.Sprintf("%x", hash[:8])
	switch phase {
	case "mapping":
		return "business/plan-mapping-" + suffix
	case "analysis":
		return "note/plan-analysis-" + suffix
	case "verification":
		return "exploit/plan-verification-" + suffix
	default:
		return "note/plan-direction-" + suffix
	}
}

func compileDecisionID(request CompileRequest) string {
	encoded := request.Decision
	encoded.Normalize()
	decisionJSON, _ := json.Marshal(encoded)
	payload := strings.Join([]string{
		strings.TrimSpace(request.ProjectID),
		strings.TrimSpace(request.AssetID),
		strings.TrimSpace(request.WorkProfile),
		strings.TrimSpace(request.AnalysisPhase),
		string(decisionJSON),
	}, "\x00")
	evidenceKeys := make([]string, 0, len(request.ResolvedEvidence))
	for key := range request.ResolvedEvidence {
		evidenceKeys = append(evidenceKeys, key)
	}
	sort.Strings(evidenceKeys)
	for _, key := range evidenceKeys {
		value := request.ResolvedEvidence[key]
		payload += "\x00" + strings.TrimSpace(key) + ":" +
			string(value.Reference.Type) + ":" + value.Reference.ID +
			":" + value.FactKey + ":" + fmt.Sprintf("%t", value.Confirmed)
	}
	sum := sha256.Sum256([]byte(payload))
	return fmt.Sprintf("decision-%x", sum[:12])
}

func resolveEvidencePrerequisite(
	values map[string]ResolvedEvidence,
	ref string,
) (ResolvedEvidence, bool) {
	ref = strings.TrimSpace(ref)
	if value, ok := values[ref]; ok {
		return value, true
	}
	for _, prefix := range []string{"fact:", "finding:"} {
		if value, ok := values[prefix+ref]; ok {
			return value, true
		}
	}
	return ResolvedEvidence{}, false
}

func appendUniqueReference(values []Reference, ref Reference) []Reference {
	for _, item := range values {
		if item.Type == ref.Type && item.ID == ref.ID {
			return values
		}
	}
	return append(values, ref)
}

func appendUniqueString(values []string, value string) []string {
	for _, item := range values {
		if item == value {
			return values
		}
	}
	return append(values, value)
}

func cloneTestSurface(value *TestSurface) *TestSurface {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
