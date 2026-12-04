package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"

	"sophon/internal/database"
	"sophon/internal/execctx"
	"sophon/internal/planning"
	"sophon/internal/workprofile"
)

type PlanningRegistryService struct {
	service  *Service
	briefs   *PlanningBriefBuilder
	resolver *PlanningEvidenceResolver
	compiler planning.DecisionCompiler
}

var _ planning.PlanningRegistry = (*PlanningRegistryService)(nil)

type PreparedDirection struct {
	AssetID      string
	IntentNode   database.GraphNode
	LineageNodes []database.GraphNode
	Edges        []database.GraphEdge
	Hypothesis   database.ProjectTestResult
	DedupeKey    string
}

type PreparedDirectionRequest struct {
	ProjectID       string
	ScopeKey        string
	LeaseOwner      string
	ExpectedVersion int
	Direction       PreparedDirection
}

func NewPlanningRegistry(service *Service) *PlanningRegistryService {
	return &PlanningRegistryService{
		service:  service,
		briefs:   NewPlanningBriefBuilder(service),
		resolver: NewPlanningEvidenceResolver(service),
		compiler: planning.DeterministicDecisionCompiler{},
	}
}

func (registry *PlanningRegistryService) CommitPreparedDirection(
	ctx context.Context,
	request PreparedDirectionRequest,
) (*database.PlanningWriteResult, error) {
	if registry == nil || registry.service == nil || registry.service.db == nil {
		return nil, fmt.Errorf("PlanningRegistry 不可用")
	}
	request.ProjectID = strings.TrimSpace(request.ProjectID)
	request.ScopeKey = strings.TrimSpace(request.ScopeKey)
	request.LeaseOwner = strings.TrimSpace(request.LeaseOwner)
	if request.ProjectID == "" {
		return nil, fmt.Errorf("PreparedDirection project_id 不能为空")
	}
	if request.ScopeKey != "" || request.LeaseOwner != "" {
		if request.ScopeKey == "" || request.LeaseOwner == "" {
			return nil, fmt.Errorf("PreparedDirection 租约字段不完整")
		}
		return registry.service.db.CreateProjectIntentWithHypothesisGraphGuarded(
			ctx,
			database.PlanningLease{
				ProjectID: request.ProjectID,
				ScopeKey:  request.ScopeKey,
				Owner:     request.LeaseOwner,
			},
			request.ExpectedVersion,
			request.Direction.DedupeKey,
			request.Direction.IntentNode,
			request.Direction.LineageNodes,
			request.Direction.Edges,
			request.Direction.Hypothesis,
		)
	}
	saved, err := registry.service.db.CreateProjectIntentWithHypothesisGraph(
		ctx,
		request.Direction.IntentNode,
		request.Direction.LineageNodes,
		request.Direction.Edges,
		request.Direction.Hypothesis,
	)
	if err != nil {
		return nil, err
	}
	return &database.PlanningWriteResult{
		Hypothesis: *saved,
	}, nil
}

func (registry *PlanningRegistryService) BuildBrief(
	ctx context.Context,
	request planning.BriefRequest,
) (*planning.PlanningBrief, error) {
	if registry == nil || registry.briefs == nil {
		return nil, fmt.Errorf("PlanningRegistry BriefBuilder 不可用")
	}
	return registry.briefs.BuildBrief(ctx, request)
}

func (registry *PlanningRegistryService) SubmitDecision(
	ctx context.Context,
	request planning.DecisionRequest,
) (*planning.PlanningRegistrationResult, error) {
	if registry == nil || registry.service == nil || registry.service.db == nil {
		return nil, fmt.Errorf("PlanningRegistry 不可用")
	}
	request.UserID = strings.TrimSpace(request.UserID)
	request.ConversationID = strings.TrimSpace(request.ConversationID)
	request.Scope.ProjectID = strings.TrimSpace(request.Scope.ProjectID)
	request.Scope.AssetID = strings.TrimSpace(request.Scope.AssetID)
	if request.UserID == "" || request.Scope.ProjectID == "" {
		return nil, fmt.Errorf("提交 PlanningDecision 需要 user_id 和 project_id")
	}
	if !request.Scope.Kind.Valid() {
		return nil, fmt.Errorf("PlanningDecision scope.kind 不合法")
	}
	if request.Scope.Kind == planning.ScopeAsset && request.Scope.AssetID == "" {
		return nil, fmt.Errorf("资产级 PlanningDecision 需要 asset_id")
	}
	if request.Scope.Kind == planning.ScopeProject && request.Scope.AssetID != "" {
		return nil, fmt.Errorf("项目级 PlanningDecision 不接受 asset_id")
	}
	if strings.TrimSpace(request.Control.LeaseOwner) == "" ||
		strings.TrimSpace(request.Control.ScopeKey) == "" {
		return nil, fmt.Errorf("PlanningDecision 提交需要有效规划租约")
	}
	expectedScope := database.PlanningProjectScope(request.Scope.ProjectID)
	if request.Scope.Kind == planning.ScopeAsset {
		expectedScope = database.PlanningAssetScope(request.Scope.AssetID)
	}
	if strings.TrimSpace(request.Control.ScopeKey) != expectedScope {
		return nil, fmt.Errorf(
			"PlanningDecision 租约范围不一致：got=%s want=%s",
			request.Control.ScopeKey,
			expectedScope,
		)
	}
	project, err := registry.service.db.GetProject(
		ctx,
		request.Scope.ProjectID,
		request.UserID,
	)
	if err != nil {
		return nil, fmt.Errorf("读取 PlanningDecision 项目失败: %w", err)
	}
	request.Decision.Normalize()
	if err := request.Decision.Validate(); err != nil {
		return nil, err
	}
	registryCtx := planningRegistryContext(ctx, request)
	if stateVersion := strings.TrimSpace(request.Scope.StateVersion); stateVersion != "" {
		current, briefErr := registry.BuildBrief(ctx, planning.BriefRequest{
			UserID:         request.UserID,
			ConversationID: request.ConversationID,
			ProjectID:      project.ID,
			AssetID:        request.Scope.AssetID,
			ScopeKind:      request.Scope.Kind,
		})
		if briefErr != nil {
			return nil, fmt.Errorf("校验 PlanningBrief 版本失败: %w", briefErr)
		}
		if current.Scope.StateVersion != stateVersion {
			return &planning.PlanningRegistrationResult{
				Status:         planning.RegistrationRejected,
				CurrentVersion: request.Control.ExpectedVersion,
				Message:        "planning_brief_state_changed: 请重新读取 PlanningBrief 后再提交",
			}, nil
		}
	}

	refs := collectPlanningEvidenceRefs(request.Decision)
	resolved, err := registry.resolver.Resolve(
		ctx,
		request.UserID,
		project.ID,
		request.Scope.AssetID,
		refs,
	)
	if err != nil {
		return nil, fmt.Errorf("解析 PlanningDecision 证据失败: %w", err)
	}
	assetID, profile, phase, err := registry.compileSettings(
		ctx,
		request.UserID,
		project.ID,
		request.Scope,
		request.Decision,
	)
	if err != nil {
		return nil, err
	}
	compiled, err := registry.compiler.Compile(ctx, planning.CompileRequest{
		UserID:           request.UserID,
		ConversationID:   request.ConversationID,
		ProjectID:        project.ID,
		AssetID:          assetID,
		WorkProfile:      profile.ID,
		AnalysisPhase:    phase,
		Decision:         request.Decision,
		ResolvedEvidence: resolved,
	})
	if err != nil {
		return nil, fmt.Errorf("编译 PlanningDecision 失败: %w", err)
	}
	result := &planning.PlanningRegistrationResult{
		DecisionID:       compiled.DecisionID,
		CurrentVersion:   request.Control.ExpectedVersion,
		DirectionResults: make([]planning.DirectionRegistrationResult, 0, len(compiled.Directions)),
		GoalResults:      make([]planning.GoalRegistrationResult, 0),
	}
	persistClosedDirections := func() error {
		if len(compiled.ClosedDirections) == 0 {
			return nil
		}
		if err := registry.recordClosedDirections(
			registryCtx,
			request,
			project,
			compiled.ClosedDirections,
		); err != nil {
			return err
		}
		registry.service.syncProjectGraph(registryCtx, project.ID, request.UserID)
		return nil
	}

	if request.Decision.Disposition == planning.DispositionComplete {
		result.GoalResults = registry.provePlanningGoals(registryCtx, request)
		result.Status = aggregatePlanningRegistrationStatus(result)
		result.Message = "PlanningDecision 已完成 Goal 证明"
		if err := persistClosedDirections(); err != nil {
			if result.Status == planning.RegistrationAccepted {
				result.Status = planning.RegistrationPartial
			}
			result.Message += "；DeadEnd 持久化失败：" + err.Error()
		}
		registry.recordPlanningDecisionEvent(registryCtx, request, result)
		registry.refreshCurrentVersion(registryCtx, request, result)
		registry.auditSubmission(registryCtx, request, result)
		return result, nil
	}
	if request.Decision.Disposition == planning.DispositionWait ||
		request.Decision.Disposition == planning.DispositionStop {
		result.Status = planning.RegistrationAccepted
		result.Message = "PlanningDecision 已登记，不创建新任务"
		if err := persistClosedDirections(); err != nil {
			result.Status = planning.RegistrationUncertain
			result.Message = "PlanningDecision 已处理，但 DeadEnd 持久化失败：" + err.Error()
		}
		registry.recordPlanningDecisionEvent(registryCtx, request, result)
		registry.refreshCurrentVersion(registryCtx, request, result)
		registry.auditSubmission(registryCtx, request, result)
		return result, nil
	}

	expectedVersion := request.Control.ExpectedVersion
	producerIntents := make(map[string]string)
	seenDirections, err := registry.existingDirections(
		ctx,
		project.ID,
		request.Scope.AssetID,
	)
	if err != nil {
		return nil, fmt.Errorf("读取方向去重上下文失败: %w", err)
	}
	stopRemaining := false
	for index, direction := range compiled.Directions {
		if stopRemaining {
			result.DirectionResults = append(result.DirectionResults, planning.DirectionRegistrationResult{
				DirectionIndex: index,
				LocalKey:       direction.LocalKey,
				Status:         planning.RegistrationUncertain,
				Reason:         "前序提交结果不确定，禁止直接重试全部方向",
			})
			continue
		}
		if duplicate, ok := planning.FindDuplicateDirection(direction, seenDirections); ok {
			result.DirectionResults = append(result.DirectionResults, planning.DirectionRegistrationResult{
				DirectionIndex: index,
				LocalKey:       direction.LocalKey,
				Status:         planning.RegistrationDuplicate,
				HypothesisID:   duplicate.Existing.HypothesisID,
				IntentID:       duplicate.Existing.IntentID,
				State:          duplicate.Existing.Status,
				Reason:         duplicate.Reason,
			})
			seenDirections = append(seenDirections, planning.ExistingDirection{
				HypothesisID: duplicate.Existing.HypothesisID,
				IntentID:     duplicate.Existing.IntentID,
				AssetID:      direction.AssetID,
				Objective:    direction.Dimension,
				Technique:    direction.Technique,
				Status:       "in_decision",
				EvidenceRefs: direction.LineageRefs,
				TestSurface:  direction.TestSurface,
			})
			if duplicate.Existing.IntentID != "" {
				producerIntents[direction.LocalKey] = duplicate.Existing.IntentID
			}
			continue
		}
		itemResult, nextVersion, stop, submitErr := registry.submitDirection(
			registryCtx,
			request,
			project,
			profile,
			direction,
			producerIntents,
			expectedVersion,
		)
		expectedVersion = nextVersion
		result.CurrentVersion = nextVersion
		if submitErr != nil {
			return nil, submitErr
		}
		itemResult.DirectionIndex = index
		result.DirectionResults = append(result.DirectionResults, itemResult)
		if itemResult.IntentID != "" {
			producerIntents[direction.LocalKey] = itemResult.IntentID
		}
		if itemResult.HypothesisID != "" {
			seenDirections = append(seenDirections, planning.ExistingDirection{
				HypothesisID: itemResult.HypothesisID,
				IntentID:     itemResult.IntentID,
				AssetID:      direction.AssetID,
				Objective:    direction.Dimension,
				Technique:    direction.Technique,
				Status:       "in_decision",
				EvidenceRefs: direction.LineageRefs,
				TestSurface:  direction.TestSurface,
			})
		}
		stopRemaining = stop
	}
	if len(result.DirectionResults) > 0 {
		registry.service.syncProjectGraph(registryCtx, project.ID, request.UserID)
		if handle := registry.service.orchestrationFor(request.ConversationID); handle != nil {
			handle.signalWorkers()
			handle.signalPlanner()
		}
	}
	result.Status = aggregatePlanningRegistrationStatus(result)
	result.Message = planningRegistrationMessage(result)
	if err := persistClosedDirections(); err != nil {
		if result.Status == planning.RegistrationAccepted {
			result.Status = planning.RegistrationPartial
		}
		result.Message += "；DeadEnd 持久化失败：" + err.Error()
	}
	registry.recordPlanningDecisionEvent(registryCtx, request, result)
	registry.refreshCurrentVersion(registryCtx, request, result)
	registry.auditSubmission(registryCtx, request, result)
	return result, nil
}

func (registry *PlanningRegistryService) compileSettings(
	ctx context.Context,
	userID string,
	projectID string,
	scope planning.Scope,
	decision planning.PlanningDecision,
) (string, workprofile.Definition, string, error) {
	assetID := strings.TrimSpace(scope.AssetID)
	for _, candidate := range decision.CandidateDirections {
		candidateAssetID := strings.TrimSpace(candidate.AssetID)
		if candidateAssetID == "" {
			continue
		}
		if assetID == "" {
			assetID = candidateAssetID
			continue
		}
		if candidateAssetID != assetID {
			return "", workprofile.Definition{}, "", fmt.Errorf(
				"单个 PlanningDecision 不能混合多个资产：%s / %s",
				assetID,
				candidateAssetID,
			)
		}
	}
	profile := registry.service.resolveWorkProfile("source", "", workprofile.SourceAudit)
	if assetID != "" {
		validated, err := registry.service.validateProjectAsset(ctx, projectID, userID, assetID)
		if err != nil {
			return "", workprofile.Definition{}, "", err
		}
		assetID = validated
		asset, err := registry.service.db.GetAsset(ctx, assetID, userID)
		if err != nil {
			return "", workprofile.Definition{}, "", err
		}
		profile = registry.service.resolveWorkProfileForAsset(asset)
		if !isAuditWorkProfile(profile) {
			switch strings.ToLower(strings.TrimSpace(asset.Kind)) {
			case "source":
				profile.ID = workprofile.SourceAudit
				profile.Version = 1
			case "artifact":
				profile.ID = workprofile.BinaryStatic
				profile.Version = 1
			}
		}
	}
	phase := registry.planningAnalysisPhase(ctx, projectID, assetID, profile)
	if isAuditWorkProfile(profile) {
		for index, candidate := range decision.CandidateDirections {
			candidatePhase := strings.ToLower(strings.TrimSpace(candidate.AnalysisPhase))
			if candidatePhase != "" && candidatePhase != phase {
				return "", workprofile.Definition{}, "", fmt.Errorf(
					"candidate_directions[%d].analysis_phase=%s 与当前允许阶段 %s 不一致",
					index,
					candidatePhase,
					phase,
				)
			}
		}
	} else {
		for index, candidate := range decision.CandidateDirections {
			if strings.TrimSpace(candidate.AnalysisPhase) != "" {
				return "", workprofile.Definition{}, "", fmt.Errorf(
					"candidate_directions[%d].analysis_phase 只适用于源码/二进制审计",
					index,
				)
			}
		}
	}
	return assetID, profile, phase, nil
}

func (registry *PlanningRegistryService) planningAnalysisPhase(
	ctx context.Context,
	projectID string,
	assetID string,
	profile workprofile.Definition,
) string {
	switch profile.ID {
	case workprofile.SourceAudit:
		facts, err := registry.service.db.ListAuditDependencyFactsByAsset(
			ctx,
			projectID,
			assetID,
		)
		if err == nil {
			hasInventory := false
			hasRouteInventory := false
			for _, fact := range facts {
				if fact.Key == auditFactArtifactInventory &&
					database.ProjectFactLifecycleStatus(fact) == database.ProjectFactLifecycleConfirmed {
					hasInventory = true
				}
				if (fact.Key == "business/route/inventory" || fact.Key == "infra/route/inventory") &&
					database.ProjectFactLifecycleStatus(fact) == database.ProjectFactLifecycleConfirmed {
					hasRouteInventory = true
				}
			}
			if !hasInventory {
				return "inventory"
			}
			if !hasRouteInventory {
				return "mapping"
			}
			return "analysis"
		}
		return "inventory"
	case workprofile.BinaryStatic:
		facts, err := registry.service.db.ListAuditDependencyFactsByAsset(
			ctx,
			projectID,
			assetID,
		)
		if err == nil {
			for _, fact := range facts {
				if fact.Key == auditFactArtifactInventory &&
					database.ProjectFactLifecycleStatus(fact) == database.ProjectFactLifecycleConfirmed {
					return "analysis"
				}
			}
		}
		return "inventory"
	case workprofile.BinaryDynamic:
		facts, err := registry.service.db.ListAuditDependencyFactsByAsset(
			ctx,
			projectID,
			assetID,
		)
		if err == nil {
			for _, fact := range facts {
				if fact.Key == auditFactArtifactInventory &&
					database.ProjectFactLifecycleStatus(fact) == database.ProjectFactLifecycleConfirmed {
					return "verification"
				}
			}
		}
		return "inventory"
	default:
		return ""
	}
}

func (registry *PlanningRegistryService) submitDirection(
	ctx context.Context,
	request planning.DecisionRequest,
	project *database.Project,
	profile workprofile.Definition,
	direction planning.CompiledDirection,
	producerIntents map[string]string,
	expectedVersion int,
) (planning.DirectionRegistrationResult, int, bool, error) {
	result := planning.DirectionRegistrationResult{
		LocalKey: direction.LocalKey,
	}
	assetID := firstNonEmpty(direction.AssetID, request.Scope.AssetID)
	if assetID != "" {
		validated, err := registry.service.validateProjectAsset(
			ctx,
			project.ID,
			request.UserID,
			assetID,
		)
		if err != nil {
			result.Status = planning.RegistrationRejected
			result.Reason = err.Error()
			return result, expectedVersion, false, nil
		}
		assetID = validated
		blocked, err := registry.service.db.ProjectAssetWorkBlocked(ctx, project.ID, assetID)
		if err != nil {
			return result, expectedVersion, true, err
		}
		if blocked {
			result.Status = planning.RegistrationBlocked
			result.Reason = "资产当前被访问阻断"
			return result, expectedVersion, false, nil
		}
	} else {
		allowed, err := registry.service.allowAssetlessSourceAudit(
			ctx,
			project.ID,
			request.UserID,
		)
		if err != nil {
			return result, expectedVersion, true, err
		}
		if !allowed {
			result.Status = planning.RegistrationRejected
			result.Reason = "项目级方向缺少可审计源码或附件"
			return result, expectedVersion, false, nil
		}
	}
	if _, limitMessage, err := registry.service.activeGraphNodeCapacity(
		ctx,
		project.ID,
		"intent",
		assetID,
	); err != nil {
		return result, expectedVersion, true, err
	} else if limitMessage != "" {
		result.Status = planning.RegistrationBlocked
		result.Reason = limitMessage
		return result, expectedVersion, false, nil
	}
	if err := registry.service.validateCampaignAssetScope(ctx, assetID); err != nil {
		result.Status = planning.RegistrationRejected
		result.Reason = err.Error()
		return result, expectedVersion, false, nil
	}

	intentNode, lineageNodes, edges, hypothesis, err := registry.buildDirectionWork(
		ctx,
		request,
		project,
		profile,
		direction,
		assetID,
		producerIntents,
	)
	if err != nil {
		return result, expectedVersion, true, err
	}
	if err := registry.service.ensureExecutionScopeForIntent(
		ctx,
		request.UserID,
		project.ID,
		&hypothesis,
	); err != nil {
		return result, expectedVersion, true, err
	}
	applyWorkProfileToHypothesis(&hypothesis, profile)
	dedupeKey := database.ProjectHypothesisDedupeKey(
		project.ID,
		assetID,
		hypothesis.Dimension,
		hypothesis.Technique,
		hypothesis.CoverageKey,
		hypothesis.AnalysisPhase,
	)
	lease := database.PlanningLease{
		ProjectID: project.ID,
		ScopeKey:  request.Control.ScopeKey,
		Owner:     request.Control.LeaseOwner,
	}
	saved, writeErr := registry.CommitPreparedDirection(
		ctx,
		PreparedDirectionRequest{
			ProjectID:       project.ID,
			ScopeKey:        lease.ScopeKey,
			LeaseOwner:      lease.Owner,
			ExpectedVersion: expectedVersion,
			Direction: PreparedDirection{
				AssetID:      assetID,
				IntentNode:   intentNode,
				LineageNodes: lineageNodes,
				Edges:        edges,
				Hypothesis:   hypothesis,
				DedupeKey:    dedupeKey,
			},
		},
	)
	if writeErr != nil {
		var conflict *database.PlanningVersionConflictError
		switch {
		case errors.As(writeErr, &conflict):
			result.Status = planning.RegistrationRejected
			result.Reason = "planning_state_changed"
			return result, conflict.Current, true, nil
		case errors.Is(writeErr, database.ErrPlanningLeaseLost):
			result.Status = planning.RegistrationRejected
			result.Reason = "planning_lease_lost"
			return result, expectedVersion, true, nil
		case errors.Is(writeErr, database.ErrProjectHypothesisDependency):
			result.Status = planning.RegistrationBlocked
			result.Reason = writeErr.Error()
			return result, expectedVersion, false, nil
		default:
			result.Status = planning.RegistrationUncertain
			result.Reason = writeErr.Error()
			return result, expectedVersion, true, nil
		}
	}
	if saved.Duplicate {
		result.Status = planning.RegistrationDuplicate
		result.Reason = "相同方向已存在"
	} else {
		result.Status = planning.RegistrationAccepted
	}
	result.HypothesisID = saved.Hypothesis.ID
	result.IntentID = saved.Hypothesis.IntentID
	result.State = saved.Hypothesis.Status
	if saved.Hypothesis.Status == "blocked" {
		registry.service.auditAuditDAG(
			ctx,
			"audit_dag.dependency_blocked",
			project.ID,
			assetID,
			fmt.Sprintf(
				"hypothesis=%s requires=%s reason=%s",
				saved.Hypothesis.ID,
				strings.Join(saved.Hypothesis.Requires, ","),
				saved.Hypothesis.StateReason,
			),
		)
	}
	registry.service.auditWorkProfileSelection(
		ctx,
		request.UserID,
		project.ID,
		assetID,
		profile,
		"planning_registry="+direction.LocalKey,
	)
	return result, saved.CurrentVersion, false, nil
}

func (registry *PlanningRegistryService) buildDirectionWork(
	ctx context.Context,
	request planning.DecisionRequest,
	project *database.Project,
	profile workprofile.Definition,
	direction planning.CompiledDirection,
	assetID string,
	producerIntents map[string]string,
) (
	database.GraphNode,
	[]database.GraphNode,
	[]database.GraphEdge,
	database.ProjectTestResult,
	error,
) {
	now := time.Now().UTC()
	coverageKey, coverageSpec, err := compilePlanningCoverage(direction.TestSurface)
	if err != nil {
		return database.GraphNode{}, nil, nil, database.ProjectTestResult{}, err
	}
	parents, lineageNodes, goalIDs, textRefs, err := registry.directionLineage(
		ctx,
		request.UserID,
		project.ID,
		assetID,
		direction.LineageRefs,
	)
	if err != nil {
		return database.GraphNode{}, nil, nil, database.ProjectTestResult{}, err
	}
	ready, missing := registry.dependenciesReady(ctx, project.ID, assetID, direction.Requires)
	status := "untested"
	executionState := database.ProjectExecutionOpen
	intentStatus := "open"
	stateReason := ""
	if !ready {
		status = "blocked"
		executionState = database.ProjectExecutionBlocked
		intentStatus = "blocked"
		stateReason = "dependency_wait:" + strings.Join(missing, ",")
	}
	intentID := randomID()
	detail := strings.TrimSpace(direction.Rationale)
	if len(textRefs) > 0 {
		if detail != "" {
			detail += "\n\n"
		}
		detail += "证据引用：" + strings.Join(textRefs, "、")
	}
	intentNode := database.GraphNode{
		ID:         intentID,
		ProjectID:  project.ID,
		Kind:       "intent",
		Title:      truncateProjectText(direction.Dimension+" · "+direction.Technique, projectToolShortText),
		Detail:     truncateProjectText(detail, projectToolLongText),
		Status:     intentStatus,
		Confidence: 70,
		AssetID:    assetID,
		Source:     "planning-registry",
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	edges := make([]database.GraphEdge, 0, len(parents)+len(goalIDs)+len(direction.DependsOn)+1)
	for _, parent := range parents {
		edges = append(edges, database.GraphEdge{
			ID:        randomID(),
			ProjectID: project.ID,
			SrcID:     parent.ID,
			DstID:     intentNode.ID,
			Rel:       "derived_from",
			CreatedAt: now,
		})
	}
	for _, goalID := range goalIDs {
		edges = append(edges, database.GraphEdge{
			ID:        randomID(),
			ProjectID: project.ID,
			SrcID:     goalID,
			DstID:     intentNode.ID,
			Rel:       "spawns",
			CreatedAt: now,
		})
	}
	for _, dependency := range direction.DependsOn {
		producerIntentID := producerIntents[dependency]
		if producerIntentID == "" {
			continue
		}
		edges = append(edges, database.GraphEdge{
			ID:        randomID(),
			ProjectID: project.ID,
			SrcID:     producerIntentID,
			DstID:     intentNode.ID,
			Rel:       "depends_on",
			CreatedAt: now,
		})
	}
	if len(edges) == 0 {
		if rootID := registry.service.latestIntentSourceRootID(ctx, project.ID, assetID); rootID != "" {
			edges = append(edges, database.GraphEdge{
				ID:        randomID(),
				ProjectID: project.ID,
				SrcID:     rootID,
				DstID:     intentNode.ID,
				Rel:       "spawns",
				CreatedAt: now,
			})
		}
	}
	hypothesis := database.ProjectTestResult{
		ProjectID:            project.ID,
		AssetID:              assetID,
		Dimension:            truncateProjectText(direction.Dimension, projectToolShortText),
		Technique:            truncateProjectText(direction.Technique, projectToolShortText),
		CoverageKey:          coverageKey,
		CoverageSpec:         coverageSpec,
		Status:               status,
		ExecutionState:       executionState,
		StateReason:          stateReason,
		IntentID:             intentNode.ID,
		OriginConversationID: request.ConversationID,
		OriginRunID:          execctx.RunID(ctx),
		Rationale:            truncateProjectText(direction.Rationale, projectToolLongText),
		Expected:             truncateProjectText(strings.Join(direction.ExpectedEvidence, "；"), projectToolLongText),
		AnalysisPhase:        direction.AnalysisPhase,
		Requires:             append([]string(nil), direction.Requires...),
		Produces:             append([]string(nil), direction.Produces...),
		Priority:             direction.Priority,
		Required:             direction.Required,
		RequiredSpecified:    true,
		CreatedAt:            now,
	}
	applyWorkProfileToHypothesis(&hypothesis, profile)
	return intentNode, lineageNodes, edges, hypothesis, nil
}

func (registry *PlanningRegistryService) directionLineage(
	ctx context.Context,
	userID string,
	projectID string,
	assetID string,
	refs []planning.Reference,
) ([]database.GraphNode, []database.GraphNode, []string, []string, error) {
	parents := make([]database.GraphNode, 0)
	lineageNodes := make([]database.GraphNode, 0)
	goalIDs := make([]string, 0)
	textRefs := make([]string, 0)
	seenParents := make(map[string]bool)
	seenLineage := make(map[string]bool)
	seenGoals := make(map[string]bool)
	for _, ref := range refs {
		ref.ID = strings.TrimSpace(ref.ID)
		if ref.ID == "" {
			continue
		}
		switch ref.Type {
		case planning.ReferenceFact:
			fact, err := registry.service.db.GetProjectFactByID(ctx, projectID, ref.ID)
			if err != nil && strings.Contains(ref.ID, "/") {
				fact, err = registry.service.db.GetProjectFactByKey(ctx, projectID, assetID, ref.ID)
			}
			if err != nil || fact == nil || !planningFactAssetCompatible(assetID, fact.AssetID) {
				return nil, nil, nil, nil, fmt.Errorf("Fact lineage %s 不存在或越界", ref.ID)
			}
			status := database.ProjectFactLifecycleStatus(*fact)
			node := database.GraphNode{
				ID: randomID(), ProjectID: projectID, Kind: "fact",
				Title: fact.Key, Detail: truncateProjectText(fact.Body, projectToolLongText),
				Status: status, Confidence: fact.Confidence, AssetID: fact.AssetID,
				Source: "planning-registry", SourceRefID: fact.ID,
				CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
			}
			lineageKey := "fact:" + fact.ID
			if !seenLineage[lineageKey] {
				seenLineage[lineageKey] = true
				lineageNodes = append(lineageNodes, node)
			}
			if !seenParents[lineageKey] {
				seenParents[lineageKey] = true
				parents = append(parents, node)
			}
		case planning.ReferenceFinding:
			finding, err := registry.service.db.GetVulnerability(ctx, ref.ID, userID)
			if err != nil || finding == nil || finding.ProjectID != projectID ||
				!planningFindingAssetCompatible(assetID, finding.AssetID) {
				return nil, nil, nil, nil, fmt.Errorf("Finding lineage %s 不存在或越界", ref.ID)
			}
			node := database.GraphNode{
				ID: randomID(), ProjectID: projectID, Kind: "finding",
				Title: finding.Title, Detail: truncateProjectText(finding.Description, projectToolLongText),
				Status: finding.Status, Severity: finding.Severity, Confidence: finding.Confidence,
				AssetID: finding.AssetID, Source: "planning-registry", SourceRefID: finding.ID,
				CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
			}
			lineageKey := "finding:" + finding.ID
			if !seenLineage[lineageKey] {
				seenLineage[lineageKey] = true
				lineageNodes = append(lineageNodes, node)
			}
			if !seenParents[lineageKey] {
				seenParents[lineageKey] = true
				parents = append(parents, node)
			}
		case planning.ReferenceIntent:
			node, err := registry.service.db.GetProjectGraphNode(ctx, ref.ID, projectID)
			if err != nil || node == nil || node.Kind != "intent" ||
				!graphAssetScopeCompatible(assetID, node.AssetID) {
				return nil, nil, nil, nil, fmt.Errorf("Intent lineage %s 不存在或越界", ref.ID)
			}
			if !seenParents[node.ID] {
				seenParents[node.ID] = true
				parents = append(parents, *node)
			}
		case planning.ReferenceHypothesis:
			hypothesis, err := registry.service.db.GetProjectTestResultByID(ctx, projectID, ref.ID)
			if err != nil || hypothesis == nil ||
				!graphAssetScopeCompatible(assetID, hypothesis.AssetID) ||
				hypothesis.IntentID == "" {
				return nil, nil, nil, nil, fmt.Errorf("Hypothesis lineage %s 不存在或越界", ref.ID)
			}
			node, err := registry.service.db.GetProjectGraphNode(ctx, hypothesis.IntentID, projectID)
			if err != nil || node == nil {
				return nil, nil, nil, nil, fmt.Errorf("Hypothesis lineage %s 的 intent 不存在", ref.ID)
			}
			if !seenParents[node.ID] {
				seenParents[node.ID] = true
				parents = append(parents, *node)
			}
		case planning.ReferenceGoal:
			node, err := registry.service.db.GetProjectGraphNode(ctx, ref.ID, projectID)
			if err != nil || node == nil || node.Kind != "goal" ||
				!graphAssetScopeCompatible(assetID, node.AssetID) {
				return nil, nil, nil, nil, fmt.Errorf("Goal lineage %s 不存在或越界", ref.ID)
			}
			if !seenGoals[node.ID] {
				seenGoals[node.ID] = true
				goalIDs = append(goalIDs, node.ID)
			}
		case planning.ReferenceArtifact, planning.ReferenceTool, planning.ReferenceConversation:
			textRefs = append(textRefs, string(ref.Type)+":"+ref.ID)
		}
	}
	return parents, lineageNodes, goalIDs, normalizeBriefStrings(textRefs), nil
}

func (registry *PlanningRegistryService) dependenciesReady(
	ctx context.Context,
	projectID string,
	assetID string,
	requires []string,
) (bool, []string) {
	missing := make([]string, 0)
	for _, key := range normalizeBriefStrings(requires) {
		fact, err := registry.service.db.GetProjectFactByKey(ctx, projectID, assetID, key)
		if err != nil || fact == nil ||
			database.ProjectFactLifecycleStatus(*fact) != database.ProjectFactLifecycleConfirmed {
			missing = append(missing, key)
		}
	}
	return len(missing) == 0, missing
}

func (registry *PlanningRegistryService) existingDirections(
	ctx context.Context,
	projectID string,
	assetID string,
) ([]planning.ExistingDirection, error) {
	items, err := registry.service.db.ListProjectTestResultsForDedupe(
		ctx,
		projectID,
		assetID,
		5000,
	)
	if err != nil {
		return nil, err
	}
	result := make([]planning.ExistingDirection, 0, len(items))
	for _, item := range items {
		var surface *planning.TestSurface
		if strings.TrimSpace(item.CoverageSpec) != "" &&
			strings.TrimSpace(item.CoverageSpec) != "{}" {
			var spec database.ProjectTestCoverageSpec
			if json.Unmarshal([]byte(item.CoverageSpec), &spec) == nil {
				surface = &planning.TestSurface{
					Endpoint:      spec.Endpoint,
					Method:        spec.Method,
					Parameter:     spec.Parameter,
					AuthContext:   spec.AuthContext,
					TestCase:      firstNonEmpty(spec.TestCase, spec.CaseKind),
					TestDimension: spec.TestDimension,
				}
			}
		}
		result = append(result, planning.ExistingDirection{
			HypothesisID: item.ID,
			IntentID:     item.IntentID,
			AssetID:      item.AssetID,
			Objective:    item.Dimension,
			Technique:    item.Technique,
			Status:       item.Status,
			EvidenceRefs: planningReferencesFromStrings(item.EvidenceRefs),
			TestSurface:  surface,
		})
	}
	return result, nil
}

func compilePlanningCoverage(surface *planning.TestSurface) (string, string, error) {
	if surface == nil {
		return "", "", nil
	}
	kind := "manual"
	if surface.Endpoint != "" || surface.Method != "" {
		kind = "http"
	}
	spec := database.ProjectTestCoverageSpec{
		Kind:          kind,
		Method:        surface.Method,
		Endpoint:      surface.Endpoint,
		AuthContext:   firstNonEmpty(surface.AuthContext, "unknown"),
		Parameter:     surface.Parameter,
		TestCase:      surface.TestCase,
		TestDimension: surface.TestDimension,
	}
	encoded, err := json.Marshal(spec)
	if err != nil {
		return "", "", err
	}
	return database.NormalizeProjectTestCoverage(string(encoded), surface.TestDimension)
}

func (registry *PlanningRegistryService) provePlanningGoals(
	ctx context.Context,
	request planning.DecisionRequest,
) []planning.GoalRegistrationResult {
	results := make([]planning.GoalRegistrationResult, 0)
	prover, ok := registry.service.proveGoalTool().(tool.InvokableTool)
	if !ok {
		return append(results, planning.GoalRegistrationResult{
			Status: planning.RegistrationRejected,
			Reason: "Goal 证明工具不可用",
		})
	}
	for _, goal := range request.Decision.GoalAssessment.MetGoals {
		result := planning.GoalRegistrationResult{GoalID: goal.GoalID}
		var evidenceID string
		for _, ref := range goal.EvidenceRefs {
			if ref.Type == planning.ReferenceFact || ref.Type == planning.ReferenceFinding {
				evidenceID = ref.ID
				break
			}
		}
		if evidenceID == "" {
			result.Status = planning.RegistrationRejected
			result.Reason = "Goal 证明缺少 fact/finding 证据"
			results = append(results, result)
			continue
		}
		payload, _ := json.Marshal(map[string]interface{}{
			"goal_id":     goal.GoalID,
			"evidence_id": evidenceID,
			"reason":      goal.Reason,
		})
		if _, err := prover.InvokableRun(ctx, string(payload)); err != nil {
			result.Status = planning.RegistrationRejected
			result.Reason = err.Error()
		} else {
			result.Status = planning.RegistrationAccepted
			result.ProvedAt = time.Now().UTC()
		}
		results = append(results, result)
	}
	return results
}

func (registry *PlanningRegistryService) recordClosedDirections(
	ctx context.Context,
	request planning.DecisionRequest,
	project *database.Project,
	items []planning.ClosedDirection,
) error {
	for _, item := range items {
		assetID := strings.TrimSpace(item.AssetID)
		if request.Scope.Kind == planning.ScopeAsset {
			if assetID != "" && assetID != request.Scope.AssetID {
				return fmt.Errorf("closed_direction 资产 %s 与当前资产焦点不一致", assetID)
			}
			assetID = request.Scope.AssetID
		}
		if assetID == "" {
			return fmt.Errorf("项目级 closed_direction 必须指定 asset_id")
		}
		validatedAssetID, err := registry.service.validateProjectAsset(
			ctx,
			project.ID,
			request.UserID,
			assetID,
		)
		if err != nil {
			return err
		}
		assetID = validatedAssetID
		payload, _ := json.Marshal(map[string]interface{}{
			"reason":        item.Reason,
			"evidence_refs": item.EvidenceRefs,
		})
		hash := sha256.Sum256([]byte(
			assetID + "\x00" + item.Direction + "\x00" + item.Reason,
		))
		key, err := normalizeProjectFactKey(
			"note/planning-dead-end-"+hex.EncodeToString(hash[:8]),
			"note",
			"note",
		)
		if err != nil {
			return err
		}
		evidenceRefs := make([]string, 0, len(item.EvidenceRefs))
		for _, ref := range item.EvidenceRefs {
			evidenceRefs = append(evidenceRefs, string(ref.Type)+":"+ref.ID)
		}
		now := time.Now().UTC()
		_, err = registry.service.db.UpsertProjectFact(ctx, database.ProjectFact{
			ID: randomID(), ProjectID: project.ID, AssetID: assetID,
			FactType: "note", Key: key,
			Summary: truncateProjectText(item.Direction, projectToolShortText),
			Body:    string(payload), Evidence: strings.Join(evidenceRefs, " "),
			Confidence: item.Confidence, MemoryKind: "note", Priority: 80,
			SourceType: "planning_registry", SourceID: request.ConversationID,
			ObservedAt: now, CreatedAt: now, UpdatedAt: now,
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func collectPlanningEvidenceRefs(decision planning.PlanningDecision) []string {
	result := make([]string, 0)
	seen := make(map[string]bool)
	appendRef := func(ref planning.Reference) {
		if ref.Type != planning.ReferenceFact && ref.Type != planning.ReferenceFinding {
			return
		}
		value := string(ref.Type) + ":" + strings.TrimSpace(ref.ID)
		if strings.TrimSpace(ref.ID) == "" || seen[value] {
			return
		}
		seen[value] = true
		result = append(result, value)
	}
	for _, candidate := range decision.CandidateDirections {
		for _, ref := range candidate.EvidenceRefs {
			appendRef(ref)
		}
		for _, prerequisite := range candidate.Prerequisites {
			if prerequisite.Kind == planning.PrerequisiteEvidence {
				value := strings.TrimSpace(prerequisite.Ref)
				if value != "" && !seen[value] {
					seen[value] = true
					result = append(result, value)
				}
			}
		}
	}
	for _, goal := range decision.GoalAssessment.MetGoals {
		for _, ref := range goal.EvidenceRefs {
			appendRef(ref)
		}
	}
	for _, closed := range decision.ClosedDirections {
		for _, ref := range closed.EvidenceRefs {
			appendRef(ref)
		}
	}
	return result
}

func aggregatePlanningRegistrationStatus(
	result *planning.PlanningRegistrationResult,
) planning.RegistrationStatus {
	if result == nil {
		return planning.RegistrationRejected
	}
	accepted := 0
	rejected := 0
	uncertain := 0
	total := len(result.DirectionResults) + len(result.GoalResults)
	if total == 0 {
		return planning.RegistrationAccepted
	}
	for _, item := range result.DirectionResults {
		switch item.Status {
		case planning.RegistrationAccepted, planning.RegistrationDuplicate:
			accepted++
		case planning.RegistrationUncertain:
			uncertain++
		default:
			rejected++
		}
	}
	for _, item := range result.GoalResults {
		if item.Status == planning.RegistrationAccepted {
			accepted++
		} else if item.Status == planning.RegistrationUncertain {
			uncertain++
		} else {
			rejected++
		}
	}
	switch {
	case accepted == total:
		return planning.RegistrationAccepted
	case accepted > 0:
		return planning.RegistrationPartial
	case uncertain > 0:
		return planning.RegistrationUncertain
	default:
		return planning.RegistrationRejected
	}
}

func planningRegistrationMessage(result *planning.PlanningRegistrationResult) string {
	if result == nil {
		return ""
	}
	if result.Message != "" {
		return result.Message
	}
	return fmt.Sprintf(
		"PlanningDecision 注册完成：status=%s，directions=%d，goals=%d",
		result.Status,
		len(result.DirectionResults),
		len(result.GoalResults),
	)
}

func (registry *PlanningRegistryService) refreshCurrentVersion(
	ctx context.Context,
	request planning.DecisionRequest,
	result *planning.PlanningRegistrationResult,
) {
	if registry == nil || registry.service == nil || registry.service.db == nil || result == nil {
		return
	}
	version, err := registry.service.db.GetPlanningVersion(
		ctx,
		request.Scope.ProjectID,
		request.Control.ScopeKey,
	)
	if err == nil {
		result.CurrentVersion = version
	}
}

func planningRegistryContext(
	ctx context.Context,
	request planning.DecisionRequest,
) context.Context {
	ctx = execctx.WithUserID(ctx, request.UserID)
	ctx = execctx.WithProjectID(ctx, request.Scope.ProjectID)
	if request.ConversationID != "" {
		ctx = execctx.WithConversationID(ctx, request.ConversationID)
	}
	if request.Scope.AssetID != "" {
		ctx = execctx.WithAssetID(ctx, request.Scope.AssetID)
	}
	return ctx
}

func (registry *PlanningRegistryService) auditSubmission(
	ctx context.Context,
	request planning.DecisionRequest,
	result *planning.PlanningRegistrationResult,
) {
	if registry == nil || registry.service == nil || registry.service.db == nil || result == nil {
		return
	}
	username := request.UserID
	if user, err := registry.service.db.GetUserByID(ctx, request.UserID); err == nil && user != nil {
		username = user.Username
	}
	detail := fmt.Sprintf(
		"decision=%s disposition=%s status=%s directions=%d goals=%d",
		result.DecisionID,
		request.Decision.Disposition,
		result.Status,
		len(result.DirectionResults),
		len(result.GoalResults),
	)
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := registry.service.db.AddAuditLog(auditCtx, database.AuditLog{
		UserID:       request.UserID,
		Username:     username,
		Action:       "planning.decision.submit",
		ResourceType: "project",
		ResourceID:   request.Scope.ProjectID,
		Result:       string(result.Status),
		Detail:       detail,
	}); err != nil {
		log.Printf("agent: 写入 PlanningDecision 审计失败 project=%s: %v", request.Scope.ProjectID, err)
	}
}

func (registry *PlanningRegistryService) recordPlanningDecisionEvent(
	ctx context.Context,
	request planning.DecisionRequest,
	result *planning.PlanningRegistrationResult,
) {
	if registry == nil || registry.service == nil || result == nil {
		return
	}
	if _, err := registry.service.recordMissionEvent(
		ctx,
		"planning.decision_committed",
		"planning_decision",
		result.DecisionID,
		map[string]interface{}{
			"decisionId":     result.DecisionID,
			"status":         result.Status,
			"currentVersion": result.CurrentVersion,
			"disposition":    request.Decision.Disposition,
			"directions":     result.DirectionResults,
		},
		"planning:"+result.DecisionID,
	); err != nil {
		log.Printf("agent planning: 写入 MissionEvent 失败 decision=%s: %v", result.DecisionID, err)
		result.Message += "；MissionEvent 写入失败"
	}
}
