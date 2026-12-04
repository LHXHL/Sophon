package planning

import (
	"fmt"
	"strings"
)

const (
	MaxCandidateDirections   = 4
	MaxClosedDirections      = 20
	MaxMetGoals              = 20
	MaxEvidenceRefsPerItem   = 32
	MaxPrerequisitesPerItem  = 16
	MaxExpectedEvidenceItems = 20
)

func (brief *PlanningBrief) Normalize() {
	if brief == nil {
		return
	}
	if brief.SchemaVersion <= 0 {
		brief.SchemaVersion = CurrentSchemaVersion
	}
	brief.Scope.Kind = ScopeKind(strings.ToLower(strings.TrimSpace(string(brief.Scope.Kind))))
	brief.Scope.ProjectID = strings.TrimSpace(brief.Scope.ProjectID)
	brief.Scope.AssetID = strings.TrimSpace(brief.Scope.AssetID)
	brief.Scope.StateVersion = strings.TrimSpace(brief.Scope.StateVersion)
	brief.ProjectContext.Goals = nonNilSlice(brief.ProjectContext.Goals)
	brief.ProjectContext.Constraints = nonNilSlice(brief.ProjectContext.Constraints)
	brief.Evidence.Confirmed = nonNilSlice(brief.Evidence.Confirmed)
	brief.Evidence.Provisional = nonNilSlice(brief.Evidence.Provisional)
	brief.Evidence.Disputed = nonNilSlice(brief.Evidence.Disputed)
	brief.Findings = nonNilSlice(brief.Findings)
	brief.Unknowns = nonNilSlice(brief.Unknowns)
	brief.DeadEnds = nonNilSlice(brief.DeadEnds)
	brief.Coverage.UncoveredDimensions = nonNilSlice(brief.Coverage.UncoveredDimensions)
	brief.ActiveWork = nonNilSlice(brief.ActiveWork)
	brief.RecentOutcomes = nonNilSlice(brief.RecentOutcomes)
	brief.Runtime.Capabilities = nonNilSlice(brief.Runtime.Capabilities)
}

func (brief PlanningBrief) Validate() error {
	if brief.SchemaVersion != CurrentSchemaVersion {
		return fmt.Errorf("planning_brief.schema_version 必须是 %d", CurrentSchemaVersion)
	}
	if !brief.Scope.Kind.Valid() {
		return fmt.Errorf("planning_brief.scope.kind 必须是 project 或 asset")
	}
	if brief.Scope.ProjectID == "" {
		return fmt.Errorf("planning_brief.scope.project_id 不能为空")
	}
	if brief.Scope.StateVersion == "" {
		return fmt.Errorf("planning_brief.scope.state_version 不能为空")
	}
	if brief.Scope.GeneratedAt.IsZero() {
		return fmt.Errorf("planning_brief.scope.generated_at 不能为空")
	}
	if brief.Scope.Kind == ScopeAsset && brief.Scope.AssetID == "" {
		return fmt.Errorf("资产级 PlanningBrief 必须包含 asset_id")
	}
	if brief.Scope.Kind == ScopeAsset && brief.AssetContext == nil {
		return fmt.Errorf("资产级 PlanningBrief 必须包含 asset_context")
	}
	if brief.AssetContext != nil {
		if brief.AssetContext.ID == "" {
			return fmt.Errorf("planning_brief.asset_context.id 不能为空")
		}
		if brief.Scope.AssetID != "" && brief.AssetContext.ID != brief.Scope.AssetID {
			return fmt.Errorf("planning_brief.asset_context.id 与 scope.asset_id 不一致")
		}
	}
	if err := validateBriefEvidence("confirmed", brief.Evidence.Confirmed); err != nil {
		return err
	}
	if err := validateBriefEvidence("provisional", brief.Evidence.Provisional); err != nil {
		return err
	}
	if err := validateBriefEvidence("disputed", brief.Evidence.Disputed); err != nil {
		return err
	}
	for index, item := range brief.Findings {
		if item.ID == "" || item.Title == "" {
			return fmt.Errorf("planning_brief.findings[%d] 缺少 id 或 title", index)
		}
		if item.Confidence < 0 || item.Confidence > 100 {
			return fmt.Errorf("planning_brief.findings[%d].confidence 必须在 0-100", index)
		}
		if err := validateReferences(item.EvidenceRefs); err != nil {
			return fmt.Errorf("planning_brief.findings[%d].evidence_refs 无效: %w", index, err)
		}
	}
	for index, item := range brief.Unknowns {
		if item.Description == "" || item.MissingEvidence == "" {
			return fmt.Errorf("planning_brief.unknowns[%d] 缺少 description 或 missing_evidence", index)
		}
		if err := validateReferences(item.SourceRefs); err != nil {
			return fmt.Errorf("planning_brief.unknowns[%d].source_refs 无效: %w", index, err)
		}
	}
	for index, item := range brief.DeadEnds {
		if item.Direction == "" || item.Reason == "" {
			return fmt.Errorf("planning_brief.dead_ends[%d] 缺少 direction 或 reason", index)
		}
		if item.Confidence < 0 || item.Confidence > 100 {
			return fmt.Errorf("planning_brief.dead_ends[%d].confidence 必须在 0-100", index)
		}
		if err := validateReferences(item.EvidenceRefs); err != nil {
			return fmt.Errorf("planning_brief.dead_ends[%d].evidence_refs 无效: %w", index, err)
		}
	}
	for index, item := range brief.ActiveWork {
		if item.HypothesisID == "" || item.Objective == "" || item.Status == "" {
			return fmt.Errorf("planning_brief.active_work[%d] 缺少 hypothesis_id、objective 或 status", index)
		}
	}
	for index, item := range brief.RecentOutcomes {
		if item.HypothesisID == "" || item.Objective == "" || item.Status == "" {
			return fmt.Errorf("planning_brief.recent_outcomes[%d] 缺少 hypothesis_id、objective 或 status", index)
		}
		if err := validateReferences(item.EvidenceRefs); err != nil {
			return fmt.Errorf("planning_brief.recent_outcomes[%d].evidence_refs 无效: %w", index, err)
		}
	}
	return nil
}

func (decision *PlanningDecision) Normalize() {
	if decision == nil {
		return
	}
	if decision.SchemaVersion <= 0 {
		decision.SchemaVersion = CurrentSchemaVersion
	}
	decision.Disposition = Disposition(strings.ToLower(strings.TrimSpace(string(decision.Disposition))))
	decision.Reasoning = strings.TrimSpace(decision.Reasoning)
	decision.GoalAssessment.UnmetGoals = normalizeStrings(decision.GoalAssessment.UnmetGoals)
	decision.GoalAssessment.MetGoals = nonNilSlice(decision.GoalAssessment.MetGoals)
	decision.CandidateDirections = nonNilSlice(decision.CandidateDirections)
	decision.ClosedDirections = nonNilSlice(decision.ClosedDirections)
	for index := range decision.GoalAssessment.MetGoals {
		item := &decision.GoalAssessment.MetGoals[index]
		item.GoalID = strings.TrimSpace(item.GoalID)
		item.Reason = strings.TrimSpace(item.Reason)
		normalizeReferences(item.EvidenceRefs)
	}
	for index := range decision.CandidateDirections {
		candidate := &decision.CandidateDirections[index]
		candidate.LocalKey = strings.TrimSpace(candidate.LocalKey)
		if candidate.LocalKey == "" {
			candidate.LocalKey = fmt.Sprintf("direction-%d", index+1)
		}
		candidate.AssetID = strings.TrimSpace(candidate.AssetID)
		candidate.Objective = strings.TrimSpace(candidate.Objective)
		candidate.WhyNow = strings.TrimSpace(candidate.WhyNow)
		candidate.SuccessCondition = strings.TrimSpace(candidate.SuccessCondition)
		candidate.StopCondition = strings.TrimSpace(candidate.StopCondition)
		candidate.AnalysisPhase = strings.ToLower(strings.TrimSpace(candidate.AnalysisPhase))
		candidate.ExpectedEvidence = normalizeStrings(candidate.ExpectedEvidence)
		normalizeReferences(candidate.EvidenceRefs)
		for prerequisiteIndex := range candidate.Prerequisites {
			item := &candidate.Prerequisites[prerequisiteIndex]
			item.Kind = PrerequisiteKind(strings.ToLower(strings.TrimSpace(string(item.Kind))))
			item.Ref = strings.TrimSpace(item.Ref)
			item.Description = strings.TrimSpace(item.Description)
		}
		if candidate.TestSurface != nil {
			candidate.TestSurface.Endpoint = strings.TrimSpace(candidate.TestSurface.Endpoint)
			candidate.TestSurface.Method = strings.ToUpper(strings.TrimSpace(candidate.TestSurface.Method))
			candidate.TestSurface.Parameter = strings.TrimSpace(candidate.TestSurface.Parameter)
			candidate.TestSurface.AuthContext = strings.ToLower(strings.TrimSpace(candidate.TestSurface.AuthContext))
			candidate.TestSurface.TestCase = strings.TrimSpace(candidate.TestSurface.TestCase)
			candidate.TestSurface.TestDimension = strings.TrimSpace(candidate.TestSurface.TestDimension)
		}
	}
	for index := range decision.ClosedDirections {
		item := &decision.ClosedDirections[index]
		item.AssetID = strings.TrimSpace(item.AssetID)
		item.Direction = strings.TrimSpace(item.Direction)
		item.Reason = strings.TrimSpace(item.Reason)
		normalizeReferences(item.EvidenceRefs)
	}
}

func (decision PlanningDecision) Validate() error {
	if decision.SchemaVersion != CurrentSchemaVersion {
		return fmt.Errorf("planning_decision.schema_version 必须是 %d", CurrentSchemaVersion)
	}
	if !decision.Disposition.Valid() {
		return fmt.Errorf("planning_decision.disposition 不合法")
	}
	if decision.Reasoning == "" {
		return fmt.Errorf("planning_decision.reasoning 不能为空")
	}
	if len(decision.CandidateDirections) > MaxCandidateDirections {
		return fmt.Errorf("candidate_directions 不能超过 %d 个", MaxCandidateDirections)
	}
	if len(decision.ClosedDirections) > MaxClosedDirections {
		return fmt.Errorf("closed_directions 不能超过 %d 个", MaxClosedDirections)
	}
	switch decision.Disposition {
	case DispositionExplore, DispositionDeepen, DispositionPivot:
		if len(decision.CandidateDirections) == 0 {
			return fmt.Errorf("%s 至少需要一个 candidate_direction", decision.Disposition)
		}
	case DispositionWait, DispositionStop:
		if len(decision.CandidateDirections) > 0 {
			return fmt.Errorf("%s 不应注册新的 candidate_directions", decision.Disposition)
		}
	case DispositionComplete:
		if len(decision.CandidateDirections) > 0 {
			return fmt.Errorf("complete 不应包含 candidate_directions")
		}
		if len(decision.GoalAssessment.MetGoals) == 0 {
			return fmt.Errorf("complete 必须提供已证明的 met_goals")
		}
	}
	if err := validateGoalAssessment(decision.GoalAssessment); err != nil {
		return err
	}
	localKeys := make(map[string]bool, len(decision.CandidateDirections))
	for index, candidate := range decision.CandidateDirections {
		if candidate.LocalKey == "" {
			return fmt.Errorf("candidate_directions[%d].local_key 不能为空", index)
		}
		if localKeys[candidate.LocalKey] {
			return fmt.Errorf("candidate_directions local_key 重复: %s", candidate.LocalKey)
		}
		localKeys[candidate.LocalKey] = true
	}
	for index, candidate := range decision.CandidateDirections {
		if err := validateCandidateDirection(index, candidate, localKeys); err != nil {
			return err
		}
	}
	for index, item := range decision.ClosedDirections {
		if item.Direction == "" || item.Reason == "" {
			return fmt.Errorf("closed_directions[%d] 必须包含 direction 和 reason", index)
		}
		if item.Confidence < 0 || item.Confidence > 100 {
			return fmt.Errorf("closed_directions[%d].confidence 必须在 0-100", index)
		}
		if err := validateReferences(item.EvidenceRefs); err != nil {
			return fmt.Errorf("closed_directions[%d].evidence_refs 无效: %w", index, err)
		}
		if len(item.EvidenceRefs) == 0 {
			return fmt.Errorf("closed_directions[%d] 必须提供证据引用", index)
		}
		if item.Confidence < 60 {
			return fmt.Errorf("closed_directions[%d].confidence 不能低于 60", index)
		}
	}
	return nil
}

func validateBriefEvidence(label string, items []Evidence) error {
	for index, item := range items {
		if item.ID == "" || item.Summary == "" {
			return fmt.Errorf("planning_brief.evidence.%s[%d] 缺少 id 或 summary", label, index)
		}
		if item.Confidence < 0 || item.Confidence > 100 {
			return fmt.Errorf("planning_brief.evidence.%s[%d].confidence 必须在 0-100", label, index)
		}
		if err := validateReferences(item.SourceRefs); err != nil {
			return fmt.Errorf("planning_brief.evidence.%s[%d].source_refs 无效: %w", label, index, err)
		}
	}
	return nil
}

func validateGoalAssessment(assessment GoalAssessment) error {
	if len(assessment.MetGoals) > MaxMetGoals {
		return fmt.Errorf("goal_assessment.met_goals 不能超过 %d 个", MaxMetGoals)
	}
	goalIDs := make(map[string]bool, len(assessment.MetGoals))
	for index, item := range assessment.MetGoals {
		if item.GoalID == "" {
			return fmt.Errorf("goal_assessment.met_goals[%d].goal_id 不能为空", index)
		}
		if goalIDs[item.GoalID] {
			return fmt.Errorf("goal_assessment.met_goals goal_id 重复: %s", item.GoalID)
		}
		goalIDs[item.GoalID] = true
		if item.Reason == "" {
			return fmt.Errorf("goal_assessment.met_goals[%d].reason 不能为空", index)
		}
		if len(item.EvidenceRefs) == 0 {
			return fmt.Errorf("goal_assessment.met_goals[%d] 必须提供确认证据", index)
		}
		for refIndex, ref := range item.EvidenceRefs {
			if ref.Type != ReferenceFact && ref.Type != ReferenceFinding {
				return fmt.Errorf(
					"goal_assessment.met_goals[%d].evidence_refs[%d] 只能是 fact 或 finding",
					index,
					refIndex,
				)
			}
			if err := validateReference(ref); err != nil {
				return fmt.Errorf("goal_assessment.met_goals[%d].evidence_refs[%d] 无效: %w", index, refIndex, err)
			}
		}
	}
	return nil
}

func validateCandidateDirection(
	index int,
	candidate CandidateDirection,
	localKeys map[string]bool,
) error {
	prefix := fmt.Sprintf("candidate_directions[%d]", index)
	if candidate.Objective == "" {
		return fmt.Errorf("%s.objective 不能为空", prefix)
	}
	if candidate.WhyNow == "" {
		return fmt.Errorf("%s.why_now 不能为空", prefix)
	}
	if candidate.SuccessCondition == "" {
		return fmt.Errorf("%s.success_condition 不能为空", prefix)
	}
	if candidate.StopCondition == "" {
		return fmt.Errorf("%s.stop_condition 不能为空", prefix)
	}
	if len(candidate.ExpectedEvidence) == 0 {
		return fmt.Errorf("%s.expected_evidence 不能为空", prefix)
	}
	switch candidate.AnalysisPhase {
	case "", "inventory", "mapping", "analysis", "verification":
	default:
		return fmt.Errorf("%s.analysis_phase 必须是 inventory/mapping/analysis/verification", prefix)
	}
	if len(candidate.ExpectedEvidence) > MaxExpectedEvidenceItems {
		return fmt.Errorf("%s.expected_evidence 不能超过 %d 个", prefix, MaxExpectedEvidenceItems)
	}
	if len(candidate.EvidenceRefs) > MaxEvidenceRefsPerItem {
		return fmt.Errorf("%s.evidence_refs 不能超过 %d 个", prefix, MaxEvidenceRefsPerItem)
	}
	if len(candidate.Prerequisites) > MaxPrerequisitesPerItem {
		return fmt.Errorf("%s.prerequisites 不能超过 %d 个", prefix, MaxPrerequisitesPerItem)
	}
	if candidate.Priority < 0 || candidate.Priority > 100 {
		return fmt.Errorf("%s.priority 必须在 0-100", prefix)
	}
	if err := validateReferences(candidate.EvidenceRefs); err != nil {
		return fmt.Errorf("%s.evidence_refs 无效: %w", prefix, err)
	}
	for prerequisiteIndex, prerequisite := range candidate.Prerequisites {
		if !prerequisite.Kind.Valid() {
			return fmt.Errorf("%s.prerequisites[%d].kind 不合法", prefix, prerequisiteIndex)
		}
		if prerequisite.Ref == "" {
			return fmt.Errorf("%s.prerequisites[%d].ref 不能为空", prefix, prerequisiteIndex)
		}
		if prerequisite.Kind != PrerequisiteDirection {
			continue
		}
		if prerequisite.Ref == candidate.LocalKey {
			return fmt.Errorf("%s.prerequisites[%d] 禁止依赖自身方向", prefix, prerequisiteIndex)
		}
		if !localKeys[prerequisite.Ref] {
			return fmt.Errorf(
				"%s.prerequisites[%d] 引用了本次决策中不存在的方向 %s",
				prefix,
				prerequisiteIndex,
				prerequisite.Ref,
			)
		}
	}
	if candidate.TestSurface != nil {
		if candidate.TestSurface.TestCase == "" {
			return fmt.Errorf("%s.test_surface.test_case 不能为空", prefix)
		}
		if candidate.TestSurface.TestDimension == "" {
			return fmt.Errorf("%s.test_surface.test_dimension 不能为空", prefix)
		}
	}
	return nil
}

func validateReferences(refs []Reference) error {
	for index, ref := range refs {
		if err := validateReference(ref); err != nil {
			return fmt.Errorf("[%d]: %w", index, err)
		}
	}
	return nil
}

func validateReference(ref Reference) error {
	if ref.ID == "" {
		return fmt.Errorf("reference id 不能为空")
	}
	switch ref.Type {
	case ReferenceFact,
		ReferenceFinding,
		ReferenceIntent,
		ReferenceHypothesis,
		ReferenceGoal,
		ReferenceArtifact,
		ReferenceTool,
		ReferenceConversation:
		return nil
	default:
		return fmt.Errorf("reference type %q 不合法", ref.Type)
	}
}

func normalizeReferences(refs []Reference) {
	for index := range refs {
		refs[index].Type = ReferenceType(strings.ToLower(strings.TrimSpace(string(refs[index].Type))))
		refs[index].ID = strings.TrimSpace(refs[index].ID)
	}
}

func normalizeStrings(values []string) []string {
	result := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	return result
}

func nonNilSlice[T any](values []T) []T {
	if values == nil {
		return make([]T, 0)
	}
	return values
}
