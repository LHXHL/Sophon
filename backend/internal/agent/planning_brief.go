package agent

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
	"sophon/internal/planning"
)

const (
	planningBriefConfirmedEvidenceLimit = 20
	planningBriefProvisionalLimit       = 10
	planningBriefDisputedLimit          = 5
	planningBriefFindingLimit           = 10
	planningBriefUnknownLimit           = 10
	planningBriefDeadEndLimit           = 10
	planningBriefActiveWorkLimit        = 10
	planningBriefRecentOutcomeLimit     = 10
	planningBriefCoverageLimit          = 20
	planningBriefTextRunes              = 240
	planningBriefGoalLimit              = 5
	planningBriefGoalEvidenceLimit      = 8
	planningBriefConstraintLimit        = 20
)

type PlanningBriefBuilder struct {
	service *Service
	now     func() time.Time
}

var _ planning.BriefBuilder = (*PlanningBriefBuilder)(nil)

func NewPlanningBriefBuilder(service *Service) *PlanningBriefBuilder {
	return &PlanningBriefBuilder{
		service: service,
		now:     func() time.Time { return time.Now().UTC() },
	}
}

func (builder *PlanningBriefBuilder) BuildBrief(
	ctx context.Context,
	request planning.BriefRequest,
) (*planning.PlanningBrief, error) {
	if builder == nil || builder.service == nil || builder.service.db == nil {
		return nil, fmt.Errorf("PlanningBriefBuilder 不可用")
	}
	request.UserID = strings.TrimSpace(request.UserID)
	request.ConversationID = strings.TrimSpace(request.ConversationID)
	request.ProjectID = strings.TrimSpace(request.ProjectID)
	request.AssetID = strings.TrimSpace(request.AssetID)
	if request.UserID == "" || request.ProjectID == "" {
		return nil, fmt.Errorf("构建 PlanningBrief 需要 user_id 和 project_id")
	}
	scopeKind := request.ScopeKind
	if scopeKind == "" {
		if request.AssetID == "" {
			scopeKind = planning.ScopeProject
		} else {
			scopeKind = planning.ScopeAsset
		}
	}
	if !scopeKind.Valid() {
		return nil, fmt.Errorf("PlanningBrief scope_kind 不合法")
	}
	if scopeKind == planning.ScopeAsset && request.AssetID == "" {
		return nil, fmt.Errorf("资产级 PlanningBrief 需要 asset_id")
	}
	if scopeKind == planning.ScopeProject && request.AssetID != "" {
		return nil, fmt.Errorf("项目级 PlanningBrief 不接受 asset_id")
	}

	db := builder.service.db
	project, err := db.GetProject(ctx, request.ProjectID, request.UserID)
	if err != nil {
		return nil, fmt.Errorf("读取 PlanningBrief 项目失败: %w", err)
	}
	now := builder.now()
	versionParts := []string{
		"project:" + project.ID + ":" + fmt.Sprintf("%d", project.UpdatedAt.UnixNano()),
	}
	constraints := splitProjectConstraints(project)
	constraintsTruncated := len(constraints) > planningBriefConstraintLimit
	constraints = briefTake(constraints, planningBriefConstraintLimit)
	brief := &planning.PlanningBrief{
		SchemaVersion: planning.CurrentSchemaVersion,
		Scope: planning.Scope{
			Kind:        scopeKind,
			ProjectID:   project.ID,
			AssetID:     request.AssetID,
			GeneratedAt: now,
		},
		ProjectContext: planning.ProjectContext{
			Name:        project.Name,
			Description: project.Description,
			Constraints: constraints,
			Goals:       make([]planning.Goal, 0),
		},
		Evidence: planning.EvidenceContext{
			Confirmed:   make([]planning.Evidence, 0),
			Provisional: make([]planning.Evidence, 0),
			Disputed:    make([]planning.Evidence, 0),
		},
		Findings:       make([]planning.FindingContext, 0),
		Unknowns:       make([]planning.UnknownContext, 0),
		DeadEnds:       make([]planning.DeadEndContext, 0),
		ActiveWork:     make([]planning.ActiveWork, 0),
		RecentOutcomes: make([]planning.RecentOutcome, 0),
		Runtime: planning.RuntimeContext{
			Capabilities: make([]string, 0),
		},
	}

	var asset *database.Asset
	var work *database.ProjectAssetWork
	var httpProfile *database.AssetHTTPProfile
	if scopeKind == planning.ScopeAsset {
		asset, err = db.GetAsset(ctx, request.AssetID, request.UserID)
		if err != nil {
			return nil, fmt.Errorf("读取 PlanningBrief 资产失败: %w", err)
		}
		if asset == nil || asset.ProjectID != project.ID {
			return nil, fmt.Errorf("资产不存在或不属于当前项目")
		}
		work, err = db.GetProjectAssetWork(ctx, project.ID, request.UserID, asset.ID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("读取资产工作状态失败: %w", err)
		}
		httpProfile, err = db.GetAssetHTTPProfile(ctx, project.ID, asset.ID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("读取资产 HTTP Profile 失败: %w", err)
		}
		brief.AssetContext = planningAssetContext(*asset, work, httpProfile)
		versionParts = append(versionParts,
			"asset:"+asset.ID+":"+fmt.Sprintf("%d", asset.UpdatedAt.UnixNano()),
		)
		if work != nil {
			versionParts = append(versionParts, "work:"+fmt.Sprintf("%d", work.UpdatedAt.UnixNano()))
		}
		if httpProfile != nil {
			versionParts = append(versionParts, "http:"+fmt.Sprintf("%d", httpProfile.UpdatedAt.UnixNano()))
		}
	}

	nodes, err := planningGraphNodes(ctx, db, project.ID, request.AssetID)
	if err != nil {
		return nil, fmt.Errorf("读取 PlanningBrief 图节点失败: %w", err)
	}
	edges, err := db.ListProjectGraphEdges(ctx, project.ID)
	if err != nil {
		return nil, fmt.Errorf("读取 PlanningBrief 图边失败: %w", err)
	}
	var goalsTruncated bool
	brief.ProjectContext.Goals, goalsTruncated = planningGoals(nodes, edges)
	for _, node := range nodes {
		versionParts = append(versionParts, "node:"+node.ID+":"+fmt.Sprintf("%d", node.UpdatedAt.UnixNano()))
	}

	facts, err := planningFacts(ctx, db, project.ID, request.AssetID)
	if err != nil {
		return nil, fmt.Errorf("读取 PlanningBrief 事实失败: %w", err)
	}
	for _, fact := range facts {
		versionParts = append(versionParts, "fact:"+fact.ID+":"+fmt.Sprintf("%d", fact.UpdatedAt.UnixNano()))
	}
	var evidenceTruncated bool
	brief.Evidence, evidenceTruncated = planningEvidence(facts)

	findings, _, err := db.ListVulnerabilitiesFiltered(ctx, database.VulnerabilityFilter{
		OwnerUserID: request.UserID,
		ProjectID:   project.ID,
		AssetID:     request.AssetID,
		Limit:       200,
	})
	if err != nil {
		return nil, fmt.Errorf("读取 PlanningBrief 漏洞失败: %w", err)
	}
	var findingsTruncated bool
	brief.Findings, findingsTruncated = planningFindings(findings)
	for _, finding := range findings {
		versionParts = append(versionParts, "finding:"+finding.ID+":"+fmt.Sprintf("%d", finding.UpdatedAt.UnixNano()))
	}

	coverage, err := db.ProjectCoverage(ctx, project.ID, request.UserID)
	if err != nil {
		return nil, fmt.Errorf("读取 PlanningBrief 覆盖率失败: %w", err)
	}
	var coverageTruncated bool
	brief.Coverage, coverageTruncated = planningCoverage(coverage, request.AssetID)

	testResults, err := planningTestResults(ctx, db, project.ID, request.AssetID)
	if err != nil {
		return nil, fmt.Errorf("读取 PlanningBrief 测试结果失败: %w", err)
	}
	for _, item := range testResults {
		versionParts = append(versionParts, "hypothesis:"+item.ID+":"+fmt.Sprintf("%d", item.UpdatedAt.UnixNano()))
	}
	var workTruncated bool
	brief.ActiveWork, brief.RecentOutcomes, workTruncated = planningWork(testResults)
	var deadEndsTruncated bool
	brief.DeadEnds, deadEndsTruncated = planningDeadEnds(facts, testResults, scopeKind)

	gaps, _, err := db.ListEvidenceGaps(ctx, database.EvidenceGapFilter{
		ProjectID: project.ID,
		AssetID:   request.AssetID,
		Limit:     50,
	})
	if err != nil {
		return nil, fmt.Errorf("读取 PlanningBrief 证据缺口失败: %w", err)
	}
	if request.AssetID != "" {
		for _, gap := range gaps {
			if gap.Kind == "fact" {
				brief.Coverage.Summary.EvidenceGaps++
			}
		}
	}
	var unknownsTruncated bool
	brief.Unknowns, unknownsTruncated = planningUnknowns(brief.ProjectContext.Goals, gaps)
	brief.Runtime = builder.planningRuntime(ctx, project, asset, work)
	brief.Scope.StateVersion = planningStateVersion(ctx, db, brief, versionParts)
	brief.Truncated = evidenceTruncated ||
		findingsTruncated ||
		coverageTruncated ||
		workTruncated ||
		deadEndsTruncated ||
		unknownsTruncated ||
		goalsTruncated ||
		constraintsTruncated

	brief.Normalize()
	if err := brief.Validate(); err != nil {
		return nil, fmt.Errorf("PlanningBrief 校验失败: %w", err)
	}
	if encoded, err := json.Marshal(brief); err == nil {
		brief.EstimatedTokens = max(1, len(encoded)/4)
	}
	return brief, nil
}

func splitProjectConstraints(project *database.Project) []string {
	if project == nil {
		return []string{}
	}
	value := strings.TrimSpace(project.Constraints)
	if value == "" {
		value = database.ProjectConstraintsText(project.Goals)
	}
	if value == "" {
		return []string{}
	}
	return normalizeBriefStrings(strings.Split(value, "\n"))
}

func planningAssetContext(
	asset database.Asset,
	work *database.ProjectAssetWork,
	profile *database.AssetHTTPProfile,
) *planning.AssetContext {
	result := &planning.AssetContext{
		ID:           asset.ID,
		Label:        firstNonEmpty(asset.Name, asset.Value),
		Kind:         asset.Kind,
		Value:        asset.Value,
		Status:       asset.Status,
		Criticality:  asset.Criticality,
		RiskScore:    asset.RiskScore,
		Fingerprints: make([]string, 0),
	}
	if work != nil {
		result.AuthorizationState = work.AuthorizationState
		result.WorkState = work.WorkState
		result.WorkStateReason = truncateProjectText(work.StateReason, planningBriefTextRunes)
	}
	if profile != nil {
		result.HTTPStatus = profile.StatusCode
		result.HTTPTitle = truncateProjectText(profile.Title, planningBriefTextRunes)
		result.HTTPBodyLength = profile.BodyLength
		if value := strings.TrimSpace(profile.Fingerprint); value != "" {
			result.Fingerprints = append(result.Fingerprints, truncateProjectText(value, planningBriefTextRunes))
		}
	}
	for _, fingerprint := range asset.HTTPFingerprints {
		result.Fingerprints = append(result.Fingerprints, fingerprint.Name)
	}
	result.Fingerprints = normalizeBriefStrings(result.Fingerprints)
	return result
}

func planningGraphNodes(
	ctx context.Context,
	db *database.DB,
	projectID string,
	assetID string,
) ([]database.GraphNode, error) {
	if assetID == "" {
		return db.ListProjectGraphNodes(ctx, projectID)
	}
	return db.ListProjectGraphNodesByAsset(ctx, projectID, assetID)
}

func planningGoals(
	nodes []database.GraphNode,
	edges []database.GraphEdge,
) ([]planning.Goal, bool) {
	kindByID := make(map[string]string, len(nodes))
	for _, node := range nodes {
		kindByID[node.ID] = node.Kind
	}
	refsByGoal := make(map[string][]planning.Reference)
	for _, edge := range edges {
		if edge.Rel != "proves" {
			continue
		}
		refType := planning.ReferenceFact
		if kindByID[edge.SrcID] == "finding" {
			refType = planning.ReferenceFinding
		}
		if len(refsByGoal[edge.DstID]) < planningBriefGoalEvidenceLimit {
			refsByGoal[edge.DstID] = append(refsByGoal[edge.DstID], planning.Reference{
				Type: refType,
				ID:   edge.SrcID,
			})
		}
	}
	result := make([]planning.Goal, 0)
	for _, node := range nodes {
		if node.Kind != "goal" {
			continue
		}
		result = append(result, planning.Goal{
			ID:           node.ID,
			Title:        truncateProjectText(node.Title, planningBriefTextRunes),
			Status:       node.Status,
			AssetID:      node.AssetID,
			EvidenceRefs: briefTake(refsByGoal[node.ID], planningBriefGoalEvidenceLimit),
		})
	}
	sort.SliceStable(result, func(i, j int) bool {
		if planningBriefGoalStatusRank(result[i].Status) != planningBriefGoalStatusRank(result[j].Status) {
			return planningBriefGoalStatusRank(result[i].Status) <
				planningBriefGoalStatusRank(result[j].Status)
		}
		return result[i].Title < result[j].Title
	})
	return briefTake(result, planningBriefGoalLimit),
		len(result) > planningBriefGoalLimit
}

func planningBriefGoalStatusRank(status string) int {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "open":
		return 0
	case "met":
		return 1
	case "abandoned":
		return 2
	default:
		return 3
	}
}

func planningFacts(
	ctx context.Context,
	db *database.DB,
	projectID string,
	assetID string,
) ([]database.ProjectFact, error) {
	if assetID == "" {
		return db.ListProjectFacts(ctx, projectID)
	}
	return db.ListProjectFactsByAsset(ctx, projectID, assetID)
}

func planningEvidence(facts []database.ProjectFact) (planning.EvidenceContext, bool) {
	sortedFacts := append([]database.ProjectFact(nil), facts...)
	sort.SliceStable(sortedFacts, func(i, j int) bool {
		if sortedFacts[i].Pinned != sortedFacts[j].Pinned {
			return sortedFacts[i].Pinned
		}
		if sortedFacts[i].Priority != sortedFacts[j].Priority {
			return sortedFacts[i].Priority > sortedFacts[j].Priority
		}
		if sortedFacts[i].Confidence != sortedFacts[j].Confidence {
			return sortedFacts[i].Confidence > sortedFacts[j].Confidence
		}
		return sortedFacts[i].UpdatedAt.After(sortedFacts[j].UpdatedAt)
	})
	result := planning.EvidenceContext{
		Confirmed:   make([]planning.Evidence, 0),
		Provisional: make([]planning.Evidence, 0),
		Disputed:    make([]planning.Evidence, 0),
	}
	truncated := false
	for _, fact := range sortedFacts {
		item := planning.Evidence{
			ID:         fact.ID,
			Key:        fact.Key,
			AssetID:    fact.AssetID,
			Summary:    truncateProjectText(projectFactSummary(fact), planningBriefTextRunes),
			Body:       truncateProjectText(fact.Body, planningBriefTextRunes),
			Confidence: fact.Confidence,
			SourceRefs: planningFactReferences(fact),
			UpdatedAt:  fact.UpdatedAt,
		}
		switch database.ProjectFactLifecycleStatus(fact) {
		case database.ProjectFactLifecycleConfirmed:
			if len(result.Confirmed) < planningBriefConfirmedEvidenceLimit {
				result.Confirmed = append(result.Confirmed, item)
			} else {
				truncated = true
			}
		case database.ProjectFactLifecycleProvisional:
			if len(result.Provisional) < planningBriefProvisionalLimit {
				result.Provisional = append(result.Provisional, item)
			} else {
				truncated = true
			}
		case database.ProjectFactLifecycleDisputed, database.ProjectFactLifecycleInvalidated:
			if len(result.Disputed) < planningBriefDisputedLimit {
				result.Disputed = append(result.Disputed, item)
			} else {
				truncated = true
			}
		}
	}
	return result, truncated
}

func planningFactReferences(fact database.ProjectFact) []planning.Reference {
	refs := []planning.Reference{{Type: planning.ReferenceFact, ID: fact.ID}}
	for _, token := range strings.Fields(fact.Relation) {
		kind, id, ok := strings.Cut(token, ":")
		if !ok || strings.TrimSpace(id) == "" {
			continue
		}
		switch strings.ToLower(kind) {
		case "intent":
			refs = append(refs, planning.Reference{Type: planning.ReferenceIntent, ID: id})
		case "finding":
			refs = append(refs, planning.Reference{Type: planning.ReferenceFinding, ID: id})
		}
	}
	if fact.SourceType == "conversation" && fact.SourceID != "" {
		refs = append(refs, planning.Reference{Type: planning.ReferenceConversation, ID: fact.SourceID})
	}
	return refs
}

func planningFindings(findings []database.Vulnerability) ([]planning.FindingContext, bool) {
	sortedFindings := append([]database.Vulnerability(nil), findings...)
	sort.SliceStable(sortedFindings, func(i, j int) bool {
		if planningSeverityRank(sortedFindings[i].Severity) != planningSeverityRank(sortedFindings[j].Severity) {
			return planningSeverityRank(sortedFindings[i].Severity) > planningSeverityRank(sortedFindings[j].Severity)
		}
		if sortedFindings[i].Confidence != sortedFindings[j].Confidence {
			return sortedFindings[i].Confidence > sortedFindings[j].Confidence
		}
		return sortedFindings[i].UpdatedAt.After(sortedFindings[j].UpdatedAt)
	})
	result := make([]planning.FindingContext, 0, minInt(len(sortedFindings), planningBriefFindingLimit))
	for _, finding := range sortedFindings {
		if len(result) >= planningBriefFindingLimit {
			break
		}
		result = append(result, planning.FindingContext{
			ID:                finding.ID,
			AssetID:           finding.AssetID,
			Title:             truncateProjectText(finding.Title, planningBriefTextRunes),
			Severity:          finding.Severity,
			Status:            finding.Status,
			VerificationState: finding.VerificationState,
			Confidence:        finding.Confidence,
			Impact:            truncateProjectText(finding.Impact, planningBriefTextRunes),
			EvidenceRefs:      planningReferencesFromStrings(finding.EvidenceRefs),
			UpdatedAt:         finding.UpdatedAt,
		})
	}
	return result, len(sortedFindings) > planningBriefFindingLimit
}

func planningCoverage(
	coverage *database.ProjectCoverage,
	assetID string,
) (planning.CoverageContext, bool) {
	result := planning.CoverageContext{
		UncoveredDimensions: make([]planning.CoverageDimension, 0),
	}
	if coverage == nil {
		return result, false
	}
	if assetID == "" {
		result.Summary = planning.CoverageSummary{
			AssetsTotal:     coverage.AssetsTotal,
			AssetsTested:    coverage.AssetsTested,
			AssetsCovered:   coverage.AssetsCovered,
			TestsTotal:      coverage.TestsTotal,
			TestsCovered:    coverage.TestsCovered,
			TestsOpen:       coverage.TestsOpen,
			TestsBlocked:    coverage.TestsBlocked,
			TestsSuspicious: coverage.TestsSuspicious,
			TestsExhausted:  coverage.TestsExhausted,
			EvidenceGaps:    coverage.FactsWithoutEvidence + coverage.FindingsWithoutEvidence,
		}
	} else {
		for _, item := range coverage.AssetCoverage {
			if item.AssetID != assetID {
				continue
			}
			result.Summary = planning.CoverageSummary{
				AssetsTotal:     1,
				AssetsTested:    boolInt(item.TestsTotal > 0 || item.Findings > 0),
				AssetsCovered:   boolInt(item.Status == "covered"),
				TestsTotal:      item.TestsTotal,
				TestsCovered:    item.TestsCovered,
				TestsOpen:       item.TestsOpen,
				TestsBlocked:    item.TestsBlocked,
				TestsSuspicious: item.TestsSuspicious,
				TestsExhausted:  item.TestsExhausted,
				EvidenceGaps:    item.FindingsWithoutEvidence,
			}
			break
		}
	}
	truncated := false
	for _, target := range coverage.AllTargets {
		if len(result.UncoveredDimensions) >= planningBriefCoverageLimit {
			truncated = true
			break
		}
		if assetID != "" && target.AssetID != "" && target.AssetID != assetID {
			continue
		}
		result.UncoveredDimensions = append(result.UncoveredDimensions, planning.CoverageDimension{
			AssetID:   target.AssetID,
			Dimension: truncateProjectText(target.Label, planningBriefTextRunes),
			Status:    target.Kind,
			Reason:    truncateProjectText(target.Reason, planningBriefTextRunes),
		})
	}
	return result, truncated
}

func planningTestResults(
	ctx context.Context,
	db *database.DB,
	projectID string,
	assetID string,
) ([]database.ProjectTestResult, error) {
	if assetID == "" {
		return db.ListProjectTestResults(ctx, projectID, 500)
	}
	return db.ListProjectTestResultsByAsset(ctx, projectID, assetID, 200)
}

func planningWork(
	items []database.ProjectTestResult,
) ([]planning.ActiveWork, []planning.RecentOutcome, bool) {
	active := make([]planning.ActiveWork, 0)
	recent := make([]planning.RecentOutcome, 0)
	for _, item := range items {
		switch item.ExecutionState {
		case database.ProjectExecutionOpen,
			database.ProjectExecutionRunning,
			database.ProjectExecutionPaused:
			active = append(active, planning.ActiveWork{
				HypothesisID:    item.ID,
				IntentID:        item.IntentID,
				AssetID:         item.AssetID,
				Objective:       truncateProjectText(item.Dimension, planningBriefTextRunes),
				Status:          item.Status,
				ExpectedOutcome: truncateProjectText(item.Expected, planningBriefTextRunes),
				StateReason:     truncateProjectText(item.StateReason, planningBriefTextRunes),
				Priority:        item.Priority,
				UpdatedAt:       item.UpdatedAt,
			})
		}
		if database.IsProjectTestResultTerminal(item.Status) ||
			item.Status == "suspicious" {
			finishedAt := item.LastFinishedAt
			if finishedAt.IsZero() {
				finishedAt = item.UpdatedAt
			}
			recent = append(recent, planning.RecentOutcome{
				HypothesisID: item.ID,
				IntentID:     item.IntentID,
				AssetID:      item.AssetID,
				Objective:    truncateProjectText(item.Dimension, planningBriefTextRunes),
				Status:       item.Status,
				Conclusion:   truncateProjectText(firstNonEmpty(item.Result, item.StateReason), planningBriefTextRunes),
				EvidenceRefs: planningReferencesFromStrings(item.EvidenceRefs),
				FinishedAt:   finishedAt,
			})
		}
	}
	sort.SliceStable(active, func(i, j int) bool {
		if active[i].Priority != active[j].Priority {
			return active[i].Priority > active[j].Priority
		}
		return active[i].UpdatedAt.After(active[j].UpdatedAt)
	})
	sort.SliceStable(recent, func(i, j int) bool {
		return recent[i].FinishedAt.After(recent[j].FinishedAt)
	})
	return briefTake(active, planningBriefActiveWorkLimit),
		briefTake(recent, planningBriefRecentOutcomeLimit),
		len(active) > planningBriefActiveWorkLimit ||
			len(recent) > planningBriefRecentOutcomeLimit
}

func planningDeadEnds(
	facts []database.ProjectFact,
	tests []database.ProjectTestResult,
	scopeKind planning.ScopeKind,
) ([]planning.DeadEndContext, bool) {
	result := make([]planning.DeadEndContext, 0)
	for _, fact := range facts {
		switch fact.SubjectType {
		case auditSubjectCell:
			var payload struct {
				ConclusionState string   `json:"conclusion_state"`
				Result          string   `json:"result"`
				EvidenceRefs    []string `json:"evidence_refs"`
			}
			if json.Unmarshal([]byte(fact.Body), &payload) != nil ||
				payload.ConclusionState != "NOT_EXPLOITABLE" {
				continue
			}
			result = append(result, planning.DeadEndContext{
				ID:         fact.ID,
				AssetID:    fact.AssetID,
				Direction:  truncateProjectText(fact.SubjectKey, planningBriefTextRunes),
				Reason:     truncateProjectText(firstNonEmpty(payload.Result, fact.Summary), planningBriefTextRunes),
				Confidence: fact.Confidence,
				EvidenceRefs: append(
					planningReferencesFromStrings(payload.EvidenceRefs),
					planning.Reference{Type: planning.ReferenceFact, ID: fact.ID},
				),
				RecordedAt: fact.UpdatedAt,
			})
		case auditSubjectCheckpoint:
			if scopeKind == planning.ScopeAsset {
				continue
			}
			var payload struct {
				ActiveHypothesisID string   `json:"active_hypothesis_id"`
				RuledOutDirections []string `json:"ruled_out_directions"`
				EvidenceRefs       []string `json:"evidence_refs"`
			}
			if json.Unmarshal([]byte(fact.Body), &payload) != nil {
				continue
			}
			for _, direction := range payload.RuledOutDirections {
				result = append(result, planning.DeadEndContext{
					ID:         fact.ID,
					Direction:  truncateProjectText(direction, planningBriefTextRunes),
					Reason:     "审计断点明确排除该方向",
					Confidence: fact.Confidence,
					EvidenceRefs: append(
						planningReferencesFromStrings(payload.EvidenceRefs),
						planning.Reference{Type: planning.ReferenceFact, ID: fact.ID},
					),
					RecordedAt: fact.UpdatedAt,
				})
			}
		}
	}
	for _, item := range tests {
		if item.Status != "tested_clean" ||
			(strings.TrimSpace(item.Evidence) == "" && len(item.EvidenceRefs) == 0) {
			continue
		}
		finishedAt := item.LastFinishedAt
		if finishedAt.IsZero() {
			finishedAt = item.UpdatedAt
		}
		result = append(result, planning.DeadEndContext{
			ID:           item.ID,
			AssetID:      item.AssetID,
			Direction:    truncateProjectText(item.Dimension+"/"+item.Technique, planningBriefTextRunes),
			Reason:       truncateProjectText(firstNonEmpty(item.Result, item.Evidence), planningBriefTextRunes),
			Confidence:   item.Confidence,
			EvidenceRefs: planningReferencesFromStrings(item.EvidenceRefs),
			RecordedAt:   finishedAt,
		})
	}
	sort.SliceStable(result, func(i, j int) bool {
		return result[i].RecordedAt.After(result[j].RecordedAt)
	})
	seen := make(map[string]bool)
	deduped := make([]planning.DeadEndContext, 0, len(result))
	truncated := false
	for _, item := range result {
		key := strings.ToLower(item.AssetID + "\x00" + item.Direction)
		if seen[key] {
			continue
		}
		if len(deduped) >= planningBriefDeadEndLimit {
			truncated = true
			continue
		}
		seen[key] = true
		deduped = append(deduped, item)
	}
	return deduped, truncated
}

func planningUnknowns(
	goals []planning.Goal,
	gaps []database.EvidenceGap,
) ([]planning.UnknownContext, bool) {
	result := make([]planning.UnknownContext, 0)
	for _, goal := range goals {
		if goal.Status == "met" || goal.Status == "abandoned" {
			continue
		}
		result = append(result, planning.UnknownContext{
			ID:              "goal-gap-" + goal.ID,
			AssetID:         goal.AssetID,
			GoalID:          goal.ID,
			Description:     "Goal 尚未完成：" + goal.Title,
			MissingEvidence: "尚未由当前项目内的 confirmed fact 或 finding 证明",
			Importance:      80,
		})
	}
	for _, gap := range gaps {
		kind := planning.ReferenceFact
		if gap.Kind == "finding" {
			kind = planning.ReferenceFinding
		}
		result = append(result, planning.UnknownContext{
			ID:              gap.ID,
			AssetID:         gap.AssetID,
			Description:     truncateProjectText(gap.Title, planningBriefTextRunes),
			MissingEvidence: truncateProjectText(firstNonEmpty(gap.Summary, "缺少可验证证据"), planningBriefTextRunes),
			Importance:      planningImportance(gap.Severity, gap.Kind),
			SourceRefs:      []planning.Reference{{Type: kind, ID: gap.ID}},
		})
	}
	return briefTake(result, planningBriefUnknownLimit),
		len(result) > planningBriefUnknownLimit
}

func (builder *PlanningBriefBuilder) planningRuntime(
	ctx context.Context,
	project *database.Project,
	asset *database.Asset,
	work *database.ProjectAssetWork,
) planning.RuntimeContext {
	result := planning.RuntimeContext{
		Capabilities: make([]string, 0),
	}
	if asset != nil {
		profile := builder.service.resolveWorkProfileForAsset(asset)
		result.WorkProfile = profile.ID
		if profile.ResourceClass != "" {
			result.Capabilities = append(result.Capabilities, "resource:"+profile.ResourceClass)
		}
		result.AssetStatus = asset.Status
	}
	if info, ok := execctx.Subagent(ctx); ok {
		result.CapabilityMode = normalizeSubagentMode(info.Mode)
	}
	if work != nil {
		result.Authorization = work.AuthorizationState
		result.AssetStatus = firstNonEmpty(result.AssetStatus, work.WorkState)
	}
	if result.Authorization == "" && project != nil {
		result.Authorization = project.Scope
	}
	if asset != nil {
		exhausted, reason, err := builder.service.assetFocusBudgetStatus(
			ctx,
			project.ID,
			asset.ID,
		)
		if err == nil {
			if exhausted {
				result.BudgetStatus = truncateProjectText(reason, planningBriefTextRunes)
			} else {
				result.BudgetStatus = "available"
			}
		}
	}
	if result.BudgetStatus == "" {
		result.BudgetStatus = "not_evaluated"
	}
	return result
}

func planningStateVersion(
	ctx context.Context,
	db *database.DB,
	brief *planning.PlanningBrief,
	parts []string,
) string {
	if brief == nil {
		return ""
	}
	scope := brief.Scope
	scopeKey := database.PlanningProjectScope(scope.ProjectID)
	if scope.Kind == planning.ScopeAsset {
		scopeKey = database.PlanningAssetScope(scope.AssetID)
	}
	if version, err := db.GetPlanningVersion(ctx, scope.ProjectID, scopeKey); err == nil {
		parts = append(parts, fmt.Sprintf("planning:%s:%d", scopeKey, version))
	}
	snapshot := *brief
	snapshot.Scope.StateVersion = ""
	snapshot.Scope.GeneratedAt = time.Time{}
	snapshot.EstimatedTokens = 0
	if encoded, err := json.Marshal(snapshot); err == nil {
		parts = append(parts, "brief:"+string(encoded))
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:12])
}

func planningReferencesFromStrings(values []string) []planning.Reference {
	result := make([]planning.Reference, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		kind, id, ok := strings.Cut(strings.TrimSpace(value), ":")
		if !ok || strings.TrimSpace(id) == "" {
			continue
		}
		refType := planning.ReferenceType(strings.ToLower(strings.TrimSpace(kind)))
		switch refType {
		case "file":
			refType = planning.ReferenceArtifact
		case planning.ReferenceFact,
			planning.ReferenceFinding,
			planning.ReferenceIntent,
			planning.ReferenceHypothesis,
			planning.ReferenceGoal,
			planning.ReferenceArtifact,
			planning.ReferenceTool,
			planning.ReferenceConversation:
		default:
			continue
		}
		key := string(refType) + ":" + strings.TrimSpace(id)
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, planning.Reference{Type: refType, ID: strings.TrimSpace(id)})
	}
	return result
}

func planningSeverityRank(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func planningImportance(severity string, kind string) int {
	value := planningSeverityRank(severity) * 15
	if value <= 0 {
		value = 50
	}
	if kind == "goal" {
		value += 10
	}
	return minInt(100, value)
}

func normalizeBriefStrings(values []string) []string {
	result := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		key := strings.ToLower(value)
		if value == "" || seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, value)
	}
	return result
}

func briefTake[T any](items []T, limit int) []T {
	if limit <= 0 || len(items) <= limit {
		return items
	}
	return items[:limit]
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}
