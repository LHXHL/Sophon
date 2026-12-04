package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"sophon/internal/database"
	"sophon/internal/execctx"
	"sophon/internal/workprofile"
)

const (
	maxHypothesesPerPlan   = 4
	assetAccessBlockLimit  = 2
	assetAccessBlockWindow = 10 * time.Minute
	accessBlockReasonTag   = "[access_block:"
)

type hypothesisInput struct {
	AssetID          string          `json:"asset_id"`
	ParentIDs        []string        `json:"parent_ids"`
	Dimension        string          `json:"dimension"`
	Technique        string          `json:"technique"`
	Rationale        string          `json:"rationale"`
	ExpectedEvidence string          `json:"expected_evidence"`
	AnalysisPhase    string          `json:"analysis_phase"`
	Requires         []string        `json:"requires"`
	Produces         []string        `json:"produces"`
	Priority         int             `json:"priority"`
	Required         *bool           `json:"required"`
	CoverageSpec     json.RawMessage `json:"coverage_spec"`
}

type hypothesisBatchItemResult struct {
	Index        int    `json:"index"`
	Status       string `json:"status"`
	Duplicate    bool   `json:"duplicate,omitempty"`
	HypothesisID string `json:"hypothesis_id,omitempty"`
	IntentID     string `json:"intent_id,omitempty"`
	CurrentState string `json:"current_state,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

type hypothesisBatchResult struct {
	Code           string                      `json:"code"`
	CurrentVersion int                         `json:"current_version"`
	Committed      int                         `json:"committed"`
	NotAttempted   int                         `json:"not_attempted"`
	Uncertain      int                         `json:"uncertain"`
	Message        string                      `json:"message"`
	Results        []hypothesisBatchItemResult `json:"results"`
}

func newHypothesisBatchResults(count int) []hypothesisBatchItemResult {
	results := make([]hypothesisBatchItemResult, count)
	for index := range results {
		results[index] = hypothesisBatchItemResult{
			Index:  index,
			Status: "not_attempted",
			Reason: "尚未处理",
		}
	}
	return results
}

func markHypothesisBatchNotAttempted(
	results []hypothesisBatchItemResult,
	index int,
	reason string,
) {
	if index < 0 || index >= len(results) {
		return
	}
	results[index].Status = "not_attempted"
	results[index].Reason = strings.TrimSpace(reason)
}

func markHypothesisBatchUncertain(
	results []hypothesisBatchItemResult,
	index int,
	reason string,
) {
	if index < 0 || index >= len(results) {
		return
	}
	results[index].Status = "uncertain"
	results[index].Reason = strings.TrimSpace(reason)
}

func markHypothesisBatchCommitted(
	results []hypothesisBatchItemResult,
	index int,
	hypothesis database.ProjectTestResult,
	duplicate bool,
) {
	if index < 0 || index >= len(results) {
		return
	}
	results[index].Status = "committed"
	results[index].Duplicate = duplicate
	results[index].HypothesisID = hypothesis.ID
	results[index].IntentID = hypothesis.IntentID
	results[index].CurrentState = hypothesis.Status
	results[index].Reason = ""
}

var highRiskUploadEntryAliases = []struct {
	name    string
	markers []string
}{
	{name: "ScpSupRegHandler", markers: []string{"scpsupreghandler", "supregattach"}},
	{name: "FileUpload.ashx", markers: []string{"fileupload.ashx", "fileupload.processrequest"}},
	{name: "MOBFileUpload", markers: []string{"mobfileupload"}},
	{name: "KDFileProxyHandler", markers: []string{"kdfileproxyhandler", "*.kdfile"}},
	{name: "UEditor up.ashx", markers: []string{"ueditor", "up.ashx"}},
	{name: "MobileUpload", markers: []string{"mobileupload"}},
	{name: "SaveHttpRequestFile", markers: []string{"savehttprequestfile"}},
}

var uploadEvidenceLocatorPattern = regexp.MustCompile(
	`(?i)(?:IL_[0-9A-F]{4}|rva\s*=\s*0x[0-9A-F]+|\.(?:cs|ashx|aspx|config)\s*:\s*\d+|line\s+\d+)`,
)

func (s *Service) planHypothesesTool() tool.BaseTool {
	return &jsonTool{
		name: "project_plan_hypotheses",
		desc: "批量规划结构化安全测试假设。每个假设包含资产、测试维度、技术、依据、预期证据和优先级。源码/二进制任务必须使用 analysis_phase（inventory/mapping/analysis/verification），首批只能有 inventory；后续阶段用 requires 声明依赖的 Fact key，未满足时进入 blocked，由有效 confirmed Fact 自动解锁。requires/produces 必须形成同作用域无环 DAG，且每个 Fact key 只能有一个生产任务。写入受规划租约、快照版本和同级去重保护；返回逐项 committed/not_attempted/uncertain 结果。",
		params: map[string]*schema.ParameterInfo{
			"hypotheses_json": stringParam(
				`JSON 数组，单次最多 4 个。源码/二进制示例：[{"dimension":"JAR 解包与框架/依赖/配置清单","technique":"artifact_inventory","analysis_phase":"inventory","produces":["infra/artifact/inventory","infra/dependency/inventory","infra/config/inventory"],"rationale":"先建立审计对象模型","expected_evidence":"包结构、依赖和配置清单","priority":95},{"dimension":"Controller 路由与鉴权映射","technique":"route_auth_mapping","analysis_phase":"mapping","requires":["infra/artifact/inventory","infra/dependency/inventory"],"produces":["business/route/inventory","auth/components"],"rationale":"基于 Inventory 再做入口映射","expected_evidence":"路由表、鉴权规则和匿名入口","priority":90}]；未满足 requires 的假设会保持 blocked。parent_ids 只表示来源关系，不表示依赖。coverage_spec 应写 endpoint、method、parameter、test_case、test_dimension；服务端生成稳定 case_id。`,
				true,
			),
		},
		run: func(ctx context.Context, raw string) (string, error) {
			var request struct {
				HypothesesJSON string `json:"hypotheses_json"`
			}
			if err := decodeToolArgs(raw, &request); err != nil {
				return "", err
			}
			s.graphWriteMu.Lock()
			defer s.graphWriteMu.Unlock()
			_, userID, projectID, err := s.currentProject(ctx)
			if err != nil {
				return "", err
			}
			var inputs []hypothesisInput
			if err := json.Unmarshal([]byte(strings.TrimSpace(request.HypothesesJSON)), &inputs); err != nil {
				return "", fmt.Errorf("hypotheses_json 解析失败: %w", err)
			}
			if len(inputs) == 0 || len(inputs) > maxHypothesesPerPlan {
				return "", fmt.Errorf("单次必须规划 1-%d 个假设", maxHypothesesPerPlan)
			}
			results := newHypothesisBatchResults(len(inputs))
			maxHypotheses := s.configSnapshot().AgentMaxHypotheses
			total, err := s.db.CountProjectHypotheses(ctx, projectID)
			if err != nil {
				return "", fmt.Errorf("读取假设数量失败: %w", err)
			}
			if maxHypotheses > 0 {
				if total >= maxHypotheses {
					reason := fmt.Sprintf("活跃假设已达到上限 %d", maxHypotheses)
					for index := range results {
						markHypothesisBatchNotAttempted(results, index, reason)
					}
					return encodeHypothesisBatchToolResult(
						"hypothesis_batch_result",
						0,
						reason+"。不要再新增假设；请使用 project_record_fact 和 project_record_test 写回事实与测试结果。",
						results,
					), nil
				}
				if remaining := maxHypotheses - total; remaining < len(inputs) {
					for index := remaining; index < len(inputs); index++ {
						markHypothesisBatchNotAttempted(
							results,
							index,
							fmt.Sprintf("活跃假设容量只剩 %d 个", remaining),
						)
					}
					inputs = inputs[:remaining]
				}
			}
			skipped := 0
			planned := 0
			convergenceSkipped := false
			budgetMessage := ""
			assetlessSourceAudit, err := s.allowAssetlessSourceAudit(ctx, projectID, userID)
			if err != nil {
				return "", err
			}
			activeHypotheses, err := s.db.ListActiveProjectHypotheses(ctx, projectID)
			if err != nil {
				return "", fmt.Errorf("读取现有假设失败: %w", err)
			}
			registry := NewPlanningRegistry(s)
			plannedDimensions := make([]hypothesisDimensionRef, 0, len(activeHypotheses))
			auditInventoryPlanned := map[string]bool{}
			for _, item := range activeHypotheses {
				switch item.ExecutionState {
				case database.ProjectExecutionOpen,
					database.ProjectExecutionRunning,
					database.ProjectExecutionPaused:
					if item.AnalysisPhase == "inventory" {
						auditInventoryPlanned[strings.TrimSpace(item.AssetID)] = true
					}
					plannedDimensions = append(plannedDimensions, hypothesisDimensionRef{
						AssetID:     item.AssetID,
						Dimension:   item.Dimension,
						CoverageKey: item.CoverageKey,
					})
				}
			}
			for index, input := range inputs {
				scopeAssetID := currentAssetID(ctx)
				if scopeAssetID != "" &&
					strings.TrimSpace(input.AssetID) != "" &&
					!strings.EqualFold(strings.TrimSpace(input.AssetID), scopeAssetID) {
					skipped++
					markHypothesisBatchNotAttempted(
						results,
						index,
						fmt.Sprintf("当前资产焦点只允许规划资产 %s 的假设", scopeAssetID),
					)
					continue
				}
				assetID := firstNonEmpty(input.AssetID, currentAssetID(ctx))
				if assetID != "" {
					assetID, err = s.validateProjectAsset(ctx, projectID, userID, assetID)
					if err != nil {
						skipped++
						markHypothesisBatchNotAttempted(results, index, err.Error())
						continue
					}
					blocked, blockedErr := s.db.ProjectAssetWorkBlocked(ctx, projectID, assetID)
					if blockedErr != nil {
						return "", fmt.Errorf("读取资产阻断状态失败: %w", blockedErr)
					}
					if blocked {
						skipped++
						markHypothesisBatchNotAttempted(results, index, "资产当前被阻断，不能规划新假设")
						continue
					}
				} else if !assetlessSourceAudit {
					skipped++
					markHypothesisBatchNotAttempted(
						results,
						index,
						"asset_id 不能为空；只有源码/App 任务或存在上传附件时才能创建项目级审计假设",
					)
					continue
				}
				profile := s.resolveWorkProfile("", "", "")
				if assetID != "" {
					asset, assetErr := s.db.GetAsset(ctx, assetID, userID)
					if assetErr != nil {
						return "", fmt.Errorf("读取资产 Work Profile 失败: %w", assetErr)
					}
					profile = s.resolveWorkProfileForAsset(asset)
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
				} else {
					profile = s.resolveWorkProfile("source", "", workprofile.SourceAudit)
				}
				dependencyDecision, dependencyErr := s.resolveAuditDependencyDecision(
					ctx,
					projectID,
					assetID,
					profile,
					input.AnalysisPhase,
					input.Requires,
					input.Produces,
				)
				if dependencyErr != nil {
					skipped++
					markHypothesisBatchNotAttempted(results, index, dependencyErr.Error())
					continue
				}
				if isAuditWorkProfile(profile) {
					if !dependencyDecision.InventoryReady &&
						dependencyDecision.Phase != "inventory" {
						skipped++
						markHypothesisBatchNotAttempted(results, index, "审计 Inventory 尚未完成")
						continue
					}
					if dependencyDecision.Phase == "inventory" &&
						auditInventoryPlanned[assetID] {
						skipped++
						markHypothesisBatchNotAttempted(results, index, "当前资产已存在 Inventory 假设")
						continue
					}
				}
				parentNodes, err := s.resolveHypothesisParents(
					ctx,
					projectID,
					assetID,
					input.ParentIDs,
				)
				if err != nil {
					skipped++
					markHypothesisBatchNotAttempted(results, index, err.Error())
					continue
				}
				dimension := truncateProjectText(input.Dimension, projectToolShortText)
				technique := truncateProjectText(input.Technique, projectToolShortText)
				if dimension == "" {
					skipped++
					markHypothesisBatchNotAttempted(results, index, "dimension 不能为空")
					continue
				}
				if isConvergenceOnlyDimension(dimension) {
					skipped++
					convergenceSkipped = true
					markHypothesisBatchNotAttempted(results, index, "已拦截收敛写回型重复意图")
					continue
				}
				coverageKey, coverageSpec, err := database.NormalizeProjectTestCoverage(
					string(input.CoverageSpec),
					technique,
				)
				if err != nil {
					skipped++
					markHypothesisBatchNotAttempted(results, index, err.Error())
					continue
				}
				if coverageKey != "" && plannedCoverageKeyExists(plannedDimensions, assetID, coverageKey) {
					skipped++
					markHypothesisBatchNotAttempted(results, index, "相同 coverage case 已存在")
					continue
				}
				if coverageKey == "" && overlappingHypothesisIndex(plannedDimensions, assetID, dimension) >= 0 {
					skipped++
					markHypothesisBatchNotAttempted(results, index, "已有相同测试维度的假设")
					continue
				}
				entries := highRiskUploadEntries(dimension + "\n" + technique + "\n" + input.Rationale)
				if len(entries) > 1 {
					skipped++
					markHypothesisBatchNotAttempted(results, index, fmt.Sprintf(
						"上传假设包含多个高风险入口（%s）。必须为每个入口单独建立假设，分别验证鉴权、文件名、路径、扩展名和落盘影响",
						strings.Join(entries, "、"),
					))
					continue
				}
				priority := input.Priority
				if priority <= 0 {
					priority = 60
				}
				if priority > 100 {
					priority = 100
				}
				required := true
				if input.Required != nil {
					required = *input.Required
				}
				var existing *database.ProjectTestResult
				var existingErr error
				if coverageKey != "" {
					existing, existingErr = s.db.GetProjectTestResultByCoverageKey(
						ctx,
						projectID,
						assetID,
						coverageKey,
					)
				} else {
					existing, existingErr = s.db.GetProjectTestResult(
						ctx,
						projectID,
						assetID,
						dimension,
						technique,
					)
				}
				if existingErr == nil && existing != nil {
					markHypothesisBatchCommitted(results, index, *existing, true)
					continue
				} else if existingErr != nil && !errors.Is(existingErr, sql.ErrNoRows) {
					return "", fmt.Errorf("检查已有测试意图失败: %w", existingErr)
				}
				slots, limitMessage, err := s.activeGraphNodeCapacity(
					ctx,
					projectID,
					"intent",
					assetID,
				)
				if err != nil {
					return "", err
				}
				if limitMessage != "" {
					budgetMessage = limitMessage
					markHypothesisBatchNotAttempted(results, index, limitMessage)
					break
				}
				if slots <= 0 {
					budgetMessage = "当前资产探索预算已耗尽，请停止新增假设并汇总残余方向。"
					markHypothesisBatchNotAttempted(results, index, budgetMessage)
					break
				}
				now := time.Now().UTC()
				intentTitle := strings.TrimSpace(dimension)
				if technique != "" {
					intentTitle += " · " + technique
				}
				hypothesisStatus, intentStatus, executionState, stateReason := auditDependencyStatus(
					dependencyDecision,
				)
				intentNode := database.GraphNode{
					ID:         randomID(),
					ProjectID:  projectID,
					Kind:       "intent",
					Title:      truncateProjectText(intentTitle, projectToolShortText),
					Detail:     truncateProjectText(input.Rationale, projectToolLongText),
					Status:     intentStatus,
					Confidence: 70,
					AssetID:    assetID,
					Source:     "planner",
					CreatedAt:  now,
					UpdatedAt:  now,
				}
				edges := make([]database.GraphEdge, 0, len(parentNodes)+1)
				if rootID := s.latestIntentSourceRootID(ctx, projectID, assetID); rootID != "" {
					edges = append(edges, database.GraphEdge{
						ID:        randomID(),
						ProjectID: projectID,
						SrcID:     rootID,
						DstID:     intentNode.ID,
						Rel:       "spawns",
						CreatedAt: now,
					})
				}
				for _, parent := range parentNodes {
					edges = append(edges, database.GraphEdge{
						ID:        randomID(),
						ProjectID: projectID,
						SrcID:     parent.ID,
						DstID:     intentNode.ID,
						Rel:       "derived_from",
						CreatedAt: now,
					})
				}
				hypothesis := database.ProjectTestResult{
					ProjectID:            projectID,
					AssetID:              assetID,
					Dimension:            dimension,
					Technique:            technique,
					CoverageKey:          coverageKey,
					CoverageSpec:         coverageSpec,
					Status:               hypothesisStatus,
					ExecutionState:       executionState,
					StateReason:          stateReason,
					IntentID:             intentNode.ID,
					OriginConversationID: execctx.ConversationID(ctx),
					OriginRunID:          execctx.RunID(ctx),
					Rationale:            truncateProjectText(input.Rationale, projectToolLongText),
					Expected:             truncateProjectText(input.ExpectedEvidence, projectToolLongText),
					AnalysisPhase:        dependencyDecision.Phase,
					Requires:             dependencyDecision.Requires,
					Produces:             dependencyDecision.Produces,
					Priority:             priority,
					Required:             required,
					RequiredSpecified:    true,
					CreatedAt:            now,
				}
				applyWorkProfileToHypothesis(&hypothesis, profile)
				if err := s.ensureExecutionScopeForIntent(
					ctx,
					userID,
					projectID,
					&hypothesis,
				); err != nil {
					return "", err
				}
				dedupeKey := database.ProjectHypothesisDedupeKey(
					projectID,
					assetID,
					dimension,
					technique,
					coverageKey,
					dependencyDecision.Phase,
				)
				preparedRequest := PreparedDirectionRequest{
					ProjectID: projectID,
					Direction: PreparedDirection{
						AssetID:    assetID,
						IntentNode: intentNode,
						Edges:      edges,
						Hypothesis: hypothesis,
						DedupeKey:  dedupeKey,
					},
				}
				var planningState *execctx.PlanningState
				if state, ok := execctx.PlanningStateFromContext(ctx); ok {
					planningState = state
					scopeKey, leaseOwner, version := planningState.Snapshot()
					expectedScope := database.PlanningProjectScope(projectID)
					if assetID != "" {
						expectedScope = database.PlanningAssetScope(assetID)
					}
					if scopeKey != expectedScope {
						return "", fmt.Errorf(
							"规划范围不一致：当前租约 %s，本轮假设范围 %s",
							scopeKey,
							expectedScope,
						)
					}
					preparedRequest.ScopeKey = scopeKey
					preparedRequest.LeaseOwner = leaseOwner
					preparedRequest.ExpectedVersion = version
				}
				guarded, writeErr := registry.CommitPreparedDirection(ctx, preparedRequest)
				if writeErr != nil {
					var conflict *database.PlanningVersionConflictError
					switch {
					case errors.As(writeErr, &conflict):
						if planningState != nil {
							planningState.SetVersion(conflict.Current)
						}
						for pending := index; pending < len(results); pending++ {
							markHypothesisBatchNotAttempted(
								results,
								pending,
								"规划快照已变化，请重新读取后提交",
							)
						}
						return encodeHypothesisBatchToolResult(
							"planning_state_changed",
							conflict.Current,
							"规划快照已变化，请只读取新增事实和假设后重试未写入部分",
							results,
						), nil
					case errors.Is(writeErr, database.ErrPlanningLeaseLost):
						for pending := index; pending < len(results); pending++ {
							markHypothesisBatchNotAttempted(
								results,
								pending,
								"规划租约已失效，本轮禁止继续写入",
							)
						}
						return encodeHypothesisBatchToolResult(
							"planning_lease_lost",
							preparedRequest.ExpectedVersion,
							"规划租约已失效，本轮禁止继续写入",
							results,
						), nil
					case errors.Is(writeErr, database.ErrProjectHypothesisDependency):
						skipped++
						markHypothesisBatchNotAttempted(results, index, writeErr.Error())
						continue
					default:
						for pending := index + 1; pending < len(results); pending++ {
							markHypothesisBatchNotAttempted(results, pending, "前序写入结果不确定")
						}
						markHypothesisBatchUncertain(results, index, writeErr.Error())
						return encodeHypothesisBatchToolResult(
							"hypothesis_batch_uncertain",
							preparedRequest.ExpectedVersion,
							"写入结果不确定，请先查询已提交假设，禁止直接重试同批全部输入",
							results,
						), nil
					}
				}
				if planningState != nil {
					planningState.SetVersion(guarded.CurrentVersion)
				}
				if guarded.Duplicate {
					skipped++
					markHypothesisBatchCommitted(results, index, guarded.Hypothesis, true)
					continue
				}
				savedHypothesis := &guarded.Hypothesis
				markHypothesisBatchCommitted(results, index, *savedHypothesis, false)
				if dependencyDecision.Blocked {
					s.auditAuditDAG(
						ctx,
						"audit_dag.dependency_blocked",
						projectID,
						assetID,
						fmt.Sprintf(
							"hypothesis=%s phase=%s requires=%s reason=%s",
							savedHypothesis.ID,
							dependencyDecision.Phase,
							strings.Join(dependencyDecision.Requires, ","),
							dependencyDecision.Reason,
						),
					)
				}
				if dependencyDecision.Phase == "inventory" {
					auditInventoryPlanned[assetID] = true
				}
				s.auditWorkProfileSelection(
					ctx,
					userID,
					projectID,
					assetID,
					profile,
					"intent="+dimension,
				)
				plannedDimensions = append(plannedDimensions, hypothesisDimensionRef{
					AssetID:     assetID,
					Dimension:   dimension,
					CoverageKey: coverageKey,
				})
				planned++
			}
			if planned > 0 {
				s.syncProjectGraph(ctx, projectID, userID)
			}
			if budgetMessage != "" {
				for index := range results {
					if results[index].Status == "not_attempted" &&
						strings.TrimSpace(results[index].Reason) == "尚未处理" {
						markHypothesisBatchNotAttempted(results, index, budgetMessage)
					}
				}
			}
			_, notAttemptedCount, uncertainCount := hypothesisBatchCounts(results)
			skipped = notAttemptedCount + uncertainCount
			message := fmt.Sprintf("测试假设已规划：写入 %d 个，跳过 %d 个。", planned, skipped)
			if budgetMessage != "" {
				message += " " + budgetMessage + "；后续不要继续新增假设。"
			}
			if maxHypotheses > 0 && total+planned >= maxHypotheses {
				message += fmt.Sprintf(
					" 活跃假设已达到上限 %d；后续不要继续新增假设，直接使用 project_record_fact 和 project_record_test 写回事实与测试结果。",
					maxHypotheses,
				)
			}
			if convergenceSkipped {
				message += " 已拦截“收敛写回”型重复意图；请使用 project_recheck_hypothesis 复用原 hypothesis。"
			}
			if handle := s.orchestrationFor(execctx.ConversationID(ctx)); handle != nil {
				handle.signalWorkers()
			}
			code := "hypothesis_batch_result"
			if uncertainCount > 0 {
				code = "hypothesis_batch_uncertain"
			}
			return encodeHypothesisBatchToolResult(
				code,
				0,
				message,
				results,
			), nil
		},
	}
}

func encodeHypothesisBatchToolResult(
	code string,
	currentVersion int,
	message string,
	results []hypothesisBatchItemResult,
) string {
	committed, notAttempted, uncertain := hypothesisBatchCounts(results)
	encoded, _ := json.Marshal(hypothesisBatchResult{
		Code:           code,
		CurrentVersion: currentVersion,
		Committed:      committed,
		NotAttempted:   notAttempted,
		Uncertain:      uncertain,
		Message:        message,
		Results:        results,
	})
	return string(encoded)
}

func hypothesisBatchCounts(results []hypothesisBatchItemResult) (int, int, int) {
	committed := 0
	notAttempted := 0
	uncertain := 0
	for _, item := range results {
		switch item.Status {
		case "committed":
			committed++
		case "uncertain":
			uncertain++
		default:
			notAttempted++
		}
	}
	return committed, notAttempted, uncertain
}

func isConvergenceOnlyDimension(dimension string) bool {
	value := strings.ToLower(strings.TrimSpace(dimension))
	return strings.Contains(value, "收敛写回") ||
		(strings.Contains(value, "关闭遗留") && strings.Contains(value, "suspicious"))
}

func (s *Service) resolveHypothesisParents(
	ctx context.Context,
	projectID string,
	assetID string,
	parentIDs []string,
) ([]database.GraphNode, error) {
	parents := make([]database.GraphNode, 0, len(parentIDs))
	for _, parentID := range normalizeUniqueStrings(parentIDs) {
		parent, err := s.db.GetProjectGraphNode(ctx, parentID, projectID)
		if err != nil || parent == nil {
			return nil, fmt.Errorf("父节点 %s 不存在或不属于当前项目", parentID)
		}
		switch strings.ToLower(strings.TrimSpace(parent.Kind)) {
		case "fact", "finding", "intent":
		default:
			return nil, fmt.Errorf("父节点 %s 必须是 fact、finding 或 intent", parentID)
		}
		if !graphAssetScopeCompatible(assetID, parent.AssetID) {
			return nil, fmt.Errorf("父节点 %s 与假设目标不属于同一资产范围", parentID)
		}
		parents = append(parents, *parent)
	}
	return parents, nil
}

type hypothesisDimensionRef struct {
	AssetID     string
	Dimension   string
	CoverageKey string
}

func plannedCoverageKeyExists(items []hypothesisDimensionRef, assetID, coverageKey string) bool {
	assetID = strings.TrimSpace(assetID)
	coverageKey = strings.TrimSpace(coverageKey)
	if coverageKey == "" {
		return false
	}
	for _, item := range items {
		if strings.TrimSpace(item.AssetID) == assetID &&
			strings.TrimSpace(item.CoverageKey) == coverageKey {
			return true
		}
	}
	return false
}

func overlappingHypothesisIndex(
	items []hypothesisDimensionRef,
	assetID string,
	dimension string,
) int {
	assetID = strings.TrimSpace(assetID)
	for index, item := range items {
		if strings.TrimSpace(item.AssetID) != assetID {
			continue
		}
		if hypothesisDimensionsOverlap(item.Dimension, dimension) {
			return index
		}
	}
	return -1
}

func hypothesisDimensionsOverlap(left, right string) bool {
	left = canonicalHypothesisDimension(left)
	right = canonicalHypothesisDimension(right)
	if left == "" || right == "" {
		return false
	}
	if left == right {
		return true
	}
	if len([]rune(left)) < 4 || len([]rune(right)) < 4 {
		return false
	}
	return strings.Contains(left, right) || strings.Contains(right, left)
}

func canonicalHypothesisDimension(value string) string {
	var builder strings.Builder
	for _, character := range strings.ToLower(strings.TrimSpace(value)) {
		if unicode.IsLetter(character) || unicode.IsNumber(character) {
			builder.WriteRune(character)
		}
	}
	return builder.String()
}

func highRiskUploadEntries(value string) []string {
	lower := strings.ToLower(value)
	found := make([]string, 0, 2)
	for _, entry := range highRiskUploadEntryAliases {
		for _, marker := range entry.markers {
			if strings.Contains(lower, marker) {
				found = append(found, entry.name)
				break
			}
		}
	}
	return found
}

func (s *Service) listHypothesesTool() tool.BaseTool {
	return &jsonTool{
		name: "project_list_hypotheses",
		desc: "查看当前项目的测试意图，包含执行状态、结果状态、暂停/停止/耗尽原因。",
		params: map[string]*schema.ParameterInfo{
			"status": stringParam("可选：untested/running/paused/blocked/stopped/exhausted/suspicious/confirmed"),
			"query":  stringParam("按维度、技术、依据或预期证据搜索"),
			"limit":  integerParam("返回条数，默认 20，最大 100"),
		},
		run: func(ctx context.Context, raw string) (string, error) {
			var request struct {
				Status string  `json:"status"`
				Query  string  `json:"query"`
				Limit  flexInt `json:"limit"`
			}
			if err := decodeToolArgs(raw, &request); err != nil {
				return "", err
			}
			_, _, projectID, err := s.currentProject(ctx)
			if err != nil {
				return "", err
			}
			limit := int(request.Limit)
			if limit <= 0 || limit > 100 {
				limit = 20
			}
			query := strings.ToLower(strings.TrimSpace(request.Query))
			fetchLimit := limit
			if query != "" {
				fetchLimit = 100
			}
			items, err := s.db.ListProjectHypotheses(ctx, projectID, request.Status, fetchLimit)
			if err != nil {
				return "", fmt.Errorf("读取测试假设失败: %w", err)
			}
			if len(items) == 0 {
				return "当前项目没有待处理的测试假设。", nil
			}
			var builder strings.Builder
			matched := 0
			for _, item := range items {
				if query != "" && !projectTextMatches(query, item.Dimension, item.Technique, item.CoverageSpec, item.Rationale, item.Expected, item.AssetID, item.ID) {
					continue
				}
				if matched >= limit {
					break
				}
				matched++
				builder.WriteString(fmt.Sprintf(
					"- [%s/%s] %s/%s（asset=%s，required=%t，priority=%d，attempts=%d，id=%s）\n",
					orDefaultProjectToolValue(item.ExecutionState, item.Status),
					orDefaultProjectToolValue(item.OutcomeState, "unknown"),
					item.Dimension,
					orDefaultProjectToolValue(item.Technique, "-"),
					item.AssetID,
					item.Required,
					item.Priority,
					item.Attempts,
					item.ID,
				))
				if item.Rationale != "" {
					builder.WriteString("  依据: " + truncateProjectText(item.Rationale, projectToolShortText) + "\n")
				}
				if item.Expected != "" {
					builder.WriteString("  预期证据: " + truncateProjectText(item.Expected, projectToolShortText) + "\n")
				}
				if item.StateReason != "" {
					builder.WriteString("  状态原因: " + truncateProjectText(item.StateReason, projectToolShortText) + "\n")
				}
				if item.CoverageSpec != "" && item.CoverageSpec != "{}" {
					builder.WriteString("  Coverage: " + truncateProjectText(item.CoverageSpec, projectToolShortText) + "\n")
				}
			}
			return capProjectOutput(&builder), nil
		},
	}
}

func (s *Service) startHypothesisTool() tool.BaseTool {
	return &jsonTool{
		name: "project_start_hypothesis",
		desc: "Worker 领取并开始一个测试假设，状态更新为 running 并增加尝试次数。",
		params: map[string]*schema.ParameterInfo{
			"hypothesis_id": stringParam("测试假设 id", true),
		},
		run: func(ctx context.Context, raw string) (string, error) {
			var request struct {
				HypothesisID string `json:"hypothesis_id"`
			}
			if err := decodeToolArgs(raw, &request); err != nil {
				return "", err
			}
			_, _, projectID, err := s.currentProject(ctx)
			if err != nil {
				return "", err
			}
			current, err := s.db.GetProjectTestResultByID(ctx, projectID, request.HypothesisID)
			if err != nil {
				return "", fmt.Errorf("开始测试假设失败: %w", err)
			}
			if err := validateWorkerHypothesisAccess(ctx, current); err != nil {
				return "", err
			}
			item, err := s.db.StartProjectHypothesis(ctx, projectID, request.HypothesisID)
			if err != nil {
				return "", fmt.Errorf("开始测试假设失败: %w", err)
			}
			return fmt.Sprintf(
				"测试假设已开始：%s/%s（attempts=%d，id=%s）",
				item.Dimension,
				orDefaultProjectToolValue(item.Technique, "-"),
				item.Attempts,
				item.ID,
			), nil
		},
	}
}

func (s *Service) completeHypothesisTool() tool.BaseTool {
	return &jsonTool{
		name: "project_complete_hypothesis",
		desc: "完成一个测试意图并写回执行状态、结果状态、结论、证据和关联漏洞。",
		params: map[string]*schema.ParameterInfo{
			"hypothesis_id": stringParam("测试假设 id", true),
			"status":        stringParam("完成状态：tested_clean/blocked/suspicious/confirmed/stopped/exhausted", true),
			"state_reason":  stringParam("执行终态原因，例如 model_error/budget_exhausted/no_evidence/user_stopped"),
			"result":        stringParam("测试结论"),
			"evidence":      stringParam("证据摘要"),
			"evidence_refs": stringArrayParam("证据引用数组；" + evidenceReferenceFormatHint),
			"confidence":    integerParam("置信度 0-100"),
			"finding_id":    stringParam("confirmed 时关联漏洞 id"),
			"block_kind":    stringParam("blocked 时填写 waf/target_unreachable/other；同一资产连续 2 次访问阻断会停止该资产全部意图"),
		},
		run: func(ctx context.Context, raw string) (string, error) {
			var request struct {
				HypothesisID string   `json:"hypothesis_id"`
				Status       string   `json:"status"`
				StateReason  string   `json:"state_reason"`
				BlockKind    string   `json:"block_kind"`
				Result       string   `json:"result"`
				Evidence     string   `json:"evidence"`
				EvidenceRefs []string `json:"evidence_refs"`
				Confidence   flexInt  `json:"confidence"`
				FindingID    string   `json:"finding_id"`
			}
			if err := decodeToolArgs(raw, &request); err != nil {
				return "", err
			}
			_, userID, projectID, err := s.currentProject(ctx)
			if err != nil {
				return "", err
			}
			item, err := s.db.GetProjectTestResultByID(ctx, projectID, request.HypothesisID)
			if err != nil {
				return "", fmt.Errorf("测试假设不存在: %w", err)
			}
			if err := validateWorkerHypothesisAccess(ctx, item); err != nil {
				return "", err
			}
			if item.Status == "stopped" && item.StateReason == database.AssetUserStopReason {
				return "", fmt.Errorf("资产已被用户停止探测，禁止覆盖已停止的测试假设")
			}
			status, ok := database.NormalizeProjectTestResultStatus(request.Status)
			if !ok || !database.IsProjectTestResultTerminal(status) {
				return "", fmt.Errorf("完成状态必须是 tested_clean/blocked/suspicious/confirmed/stopped/exhausted")
			}
			result := truncateProjectText(request.Result, projectToolLongText)
			evidence := truncateProjectText(request.Evidence, projectToolLongText)
			evidenceRefs := append([]string(nil), request.EvidenceRefs...)
			stateReason := strings.TrimSpace(request.StateReason)
			findingID := strings.TrimSpace(request.FindingID)
			if err := s.validateStructuredCoverageEvidence(
				ctx,
				projectID,
				userID,
				*item,
				status,
				evidenceRefs,
			); err != nil {
				return "", err
			}
			switch status {
			case "tested_clean":
				if result == "" || (evidence == "" && len(evidenceRefs) == 0) {
					return "", fmt.Errorf("tested_clean 必须提供测试结论和证据")
				}
				if isUploadAuditHypothesis(*item) {
					if err := validateUploadCleanEvidence(result, evidence, evidenceRefs); err != nil {
						return "", err
					}
				}
			case "blocked":
				if result == "" {
					return "", fmt.Errorf("blocked 必须说明阻断原因")
				}
			case "suspicious":
				if result == "" {
					return "", fmt.Errorf("suspicious 必须提供测试结论")
				}
			case "confirmed":
				if findingID == "" {
					return "", fmt.Errorf("confirmed 必须关联 finding_id")
				}
				if evidence == "" && len(evidenceRefs) == 0 {
					return "", fmt.Errorf("confirmed 必须提供证据")
				}
				resolvedFindingID, _, err := s.validateProjectFindingOrDraftReference(
					ctx,
					projectID,
					userID,
					findingID,
					item.AssetID,
					item.ID,
				)
				if err != nil {
					return "", err
				}
				findingID = resolvedFindingID
				if err := s.validateEvidenceReferences(ctx, projectID, userID, evidenceRefs, "high"); err != nil {
					return "", err
				}
			case "stopped", "exhausted":
				if result == "" && stateReason == "" {
					return "", fmt.Errorf("%s 必须说明原因", status)
				}
			}
			if status == "blocked" {
				blockKind := resolveAccessBlockKind(
					request.BlockKind,
					stateReason,
					result,
					evidence,
				)
				stateReason = formatAccessBlockStateReason(blockKind, stateReason, result)
			}
			item.Status = status
			item.StateReason = stateReason
			item.Result = result
			item.Evidence = evidence
			item.EvidenceRefs = evidenceRefs
			if status == "blocked" || status == "exhausted" {
				item.FailureCategory = classifyFailureCategory(
					stateReason + "\n" + result + "\n" + evidence,
				)
			}
			item.Confidence = clampInt(int(request.Confidence), 0, 100)
			item.FindingID = findingID
			item.UpdatedAt = time.Now().UTC()
			if err := s.ensureWorkProfileForIntent(ctx, userID, projectID, item); err != nil {
				return "", err
			}
			saved, err := s.db.UpsertProjectTestResult(ctx, *item)
			if err != nil {
				return "", fmt.Errorf("完成测试假设失败: %w", err)
			}
			s.syncIntentNodeFromHypothesis(
				ctx,
				projectID,
				saved.IntentID,
				saved.ExecutionState,
				saved.StateReason,
			)
			message := fmt.Sprintf(
				"测试假设已完成：%s/%s，status=%s，confidence=%d（id=%s）",
				saved.Dimension,
				orDefaultProjectToolValue(saved.Technique, "-"),
				saved.Status,
				saved.Confidence,
				saved.ID,
			)
			if saved.Status == "blocked" && saved.AssetID != "" {
				blocked, blockReason, blockErr := s.blockAssetAfterRepeatedAccessFailure(
					ctx,
					projectID,
					userID,
					saved.AssetID,
				)
				if blockErr != nil {
					return "", fmt.Errorf("检查资产级访问阻断失败: %w", blockErr)
				}
				if blocked {
					message += "；" + blockReason
				}
			}
			return message, nil
		},
	}
}

func (s *Service) recheckHypothesisTool() tool.BaseTool {
	return &jsonTool{
		name: "project_recheck_hypothesis",
		desc: "复用已有 suspicious/exhausted/blocked hypothesis 做一次最小复核并追加证据。禁止为了关闭遗留状态而新建“收敛写回”意图。",
		params: map[string]*schema.ParameterInfo{
			"hypothesis_id": stringParam("要复用的原测试 hypothesis id", true),
			"reason":        stringParam("本次收敛复核原因和最小范围", true),
		},
		run: func(ctx context.Context, raw string) (string, error) {
			if info, ok := execctx.Subagent(ctx); ok &&
				strings.EqualFold(strings.TrimSpace(info.Kind), "worker") {
				return "", fmt.Errorf("project_recheck_hypothesis 只允许主 Agent 或 Planner 使用")
			}
			var request struct {
				HypothesisID string `json:"hypothesis_id"`
				Reason       string `json:"reason"`
			}
			if err := decodeToolArgs(raw, &request); err != nil {
				return "", err
			}
			_, _, projectID, err := s.currentProject(ctx)
			if err != nil {
				return "", err
			}
			item, err := s.db.GetProjectTestResultByID(ctx, projectID, request.HypothesisID)
			if err != nil {
				return "", fmt.Errorf("测试假设不存在: %w", err)
			}
			if scopeAssetID := currentAssetID(ctx); scopeAssetID != "" &&
				!strings.EqualFold(scopeAssetID, item.AssetID) {
				return "", fmt.Errorf("当前资产焦点只允许复核资产 %s 的 hypothesis", scopeAssetID)
			}
			if item.AssetID != "" {
				blocked, err := s.db.ProjectAssetWorkBlocked(ctx, projectID, item.AssetID)
				if err != nil {
					return "", err
				}
				if blocked {
					return "", fmt.Errorf("关联资产已被阻断，不能复核 hypothesis")
				}
			}
			reason := strings.TrimSpace(request.Reason)
			reopened, err := s.db.ReopenProjectHypothesisForRecheck(
				ctx,
				projectID,
				execctx.ConversationID(ctx),
				request.HypothesisID,
				reason,
			)
			if err != nil {
				return "", fmt.Errorf("重开原 hypothesis 失败: %w", err)
			}
			s.syncIntentNodeFromHypothesis(
				ctx,
				projectID,
				reopened.IntentID,
				database.ProjectExecutionOpen,
				reason,
			)
			if handle := s.orchestrationFor(execctx.ConversationID(ctx)); handle != nil {
				handle.signalPlanner()
				handle.signalWorkers()
			}
			return fmt.Sprintf(
				"已复用原 hypothesis %s 进入复核，状态 open；资产=%s，意图=%s",
				reopened.ID,
				orDefaultProjectToolValue(reopened.AssetID, "-"),
				orDefaultProjectToolValue(reopened.IntentID, "-"),
			), nil
		},
	}
}

func (s *Service) validateStructuredCoverageEvidence(
	ctx context.Context,
	projectID string,
	userID string,
	item database.ProjectTestResult,
	status string,
	evidenceRefs []string,
) error {
	if strings.TrimSpace(item.CoverageSpec) == "" ||
		strings.TrimSpace(item.CoverageSpec) == "{}" {
		return nil
	}
	switch status {
	case "tested_clean", "suspicious", "confirmed", "exhausted":
	default:
		return nil
	}
	if len(evidenceRefs) == 0 {
		return fmt.Errorf("%s 的结构化 coverage case 必须提供真实执行证据", status)
	}
	severity := "low"
	if status == "confirmed" {
		severity = "high"
	}
	if err := s.validateEvidenceReferences(ctx, projectID, userID, evidenceRefs, severity); err != nil {
		return err
	}
	var spec database.ProjectTestCoverageSpec
	if err := json.Unmarshal([]byte(item.CoverageSpec), &spec); err != nil {
		return fmt.Errorf("coverage_spec 无效: %w", err)
	}
	for _, ref := range evidenceRefs {
		originalRef := strings.TrimSpace(ref)
		lowerRef := strings.ToLower(originalRef)
		if strings.HasPrefix(lowerRef, "tool:") {
			if strings.EqualFold(spec.Kind, "http") {
				if s.coverageToolExecutionMatches(ctx, originalRef, userID, spec) {
					return nil
				}
				continue
			}
			return nil
		}
		if strings.EqualFold(spec.Kind, "http") {
			continue
		}
		if strings.HasPrefix(lowerRef, "artifact:") || strings.HasPrefix(lowerRef, "file:") {
			return nil
		}
	}
	return fmt.Errorf(
		"%s coverage case 缺少匹配的执行证据，HTTP case 必须有匹配 endpoint/parameter 的 tool: 引用",
		item.Dimension,
	)
}

func (s *Service) coverageToolExecutionMatches(
	ctx context.Context,
	ref string,
	userID string,
	spec database.ProjectTestCoverageSpec,
) bool {
	ref = strings.TrimSpace(ref)
	if len(ref) < len("tool:") || !strings.EqualFold(ref[:len("tool:")], "tool:") {
		return false
	}
	id := strings.TrimSpace(ref[len("tool:"):])
	if id == "" {
		return false
	}
	execution, err := s.db.GetToolExecution(ctx, id)
	if err != nil || execution == nil || execution.UserID != userID ||
		(execution.Status != "completed" && execution.Status != "success") {
		return false
	}
	raw, _ := json.Marshal(execution.Arguments)
	payload := strings.ToLower(string(raw) + "\n" + execution.Result)
	endpoint := strings.ToLower(strings.TrimSpace(spec.Endpoint))
	if endpoint == "" {
		return false
	}
	if !coverageMethodMatches(payload, spec.Method) {
		return false
	}
	endpointMatched := strings.Contains(payload, endpoint)
	if parsed, err := urlParseCoverageEndpoint(endpoint); err == nil &&
		parsed != "" && strings.Contains(payload, strings.ToLower(parsed)) {
		endpointMatched = true
	}
	if !endpointMatched {
		return false
	}
	parameter := strings.ToLower(strings.TrimSpace(spec.Parameter))
	return parameter == "" || coverageParameterMatches(payload, parameter)
}

func coverageMethodMatches(payload string, method string) bool {
	method = strings.ToLower(strings.TrimSpace(method))
	if method == "" {
		return true
	}
	explicit := false
	for _, candidate := range []string{"get", "post", "put", "patch", "delete", "head", "options"} {
		if strings.Contains(payload, "-x "+candidate) ||
			strings.Contains(payload, `"method":"`+candidate+`"`) ||
			strings.Contains(payload, `"method": "`+candidate+`"`) ||
			strings.Contains(payload, "requests."+candidate+"(") {
			explicit = true
			if candidate == method {
				return true
			}
		}
	}
	return !explicit
}

func coverageParameterMatches(payload string, parameter string) bool {
	if parameter == "" {
		return true
	}
	for _, marker := range []string{
		parameter + "=",
		`"parameter":"` + parameter + `"`,
		`"parameter": "` + parameter + `"`,
		`"` + parameter + `":`,
		`"` + parameter + `": `,
		"?" + parameter,
		"&" + parameter,
		parameter + "%3d",
		"'" + parameter + "'",
	} {
		if strings.Contains(payload, marker) {
			return true
		}
	}
	return false
}

func urlParseCoverageEndpoint(value string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Path == "" {
		return "", err
	}
	return strings.ToLower(parsed.Path), nil
}

func resolveAccessBlockKind(explicit, stateReason, result, evidence string) string {
	switch kind := strings.ToLower(strings.TrimSpace(explicit)); kind {
	case "waf", "target_unreachable", "other":
		return kind
	}
	text := strings.ToLower(strings.Join([]string{stateReason, result, evidence}, "\n"))
	switch {
	case containsAnyText(text,
		"waf",
		"web application firewall",
		"challenge",
		"cloudflare",
		"云盾",
		"安全狗",
		"雷池",
		"访问被拦截",
		"拦截页",
	):
		return "waf"
	case containsAnyText(text,
		"target_unreachable",
		"unreachable",
		"connection refused",
		"no route to host",
		"no such host",
		"name resolution",
		"dns",
		"timed out",
		"timeout",
		"无法访问",
		"不可达",
		"无法连接",
		"连接被拒绝",
		"拒绝连接",
		"关站",
		"停止服务",
		"超时",
	):
		return "target_unreachable"
	default:
		return "other"
	}
}

func formatAccessBlockStateReason(kind, stateReason, result string) string {
	if kind == "" || kind == "other" {
		return strings.TrimSpace(stateReason)
	}
	reason := strings.TrimSpace(stateReason)
	if reason == "" {
		reason = strings.TrimSpace(result)
	}
	if reason == "" {
		reason = "目标访问受阻"
	}
	return accessBlockReasonTag + kind + "] " + reason
}

func accessBlockKindFromStateReason(stateReason string) string {
	value := strings.ToLower(strings.TrimSpace(stateReason))
	switch {
	case strings.HasPrefix(value, accessBlockReasonTag+"waf]"):
		return "waf"
	case strings.HasPrefix(value, accessBlockReasonTag+"target_unreachable]"):
		return "target_unreachable"
	default:
		return ""
	}
}

func accessBlockKindLabel(kind string) string {
	switch kind {
	case "waf":
		return "WAF 拦截"
	case "target_unreachable":
		return "目标不可达"
	default:
		return "访问受阻"
	}
}

func (s *Service) blockAssetAfterRepeatedAccessFailure(
	ctx context.Context,
	projectID string,
	userID string,
	assetID string,
) (bool, string, error) {
	items, err := s.db.RecentTerminalProjectTestResultsByAsset(
		ctx,
		projectID,
		assetID,
		time.Now().UTC().Add(-assetAccessBlockWindow),
		assetAccessBlockLimit,
	)
	if err != nil {
		return false, "", err
	}
	if len(items) < assetAccessBlockLimit {
		return false, "", nil
	}
	if strings.TrimSpace(items[0].IntentID) == "" ||
		strings.TrimSpace(items[0].IntentID) == strings.TrimSpace(items[1].IntentID) {
		return false, "", nil
	}
	firstKind := ""
	secondKind := ""
	for index := 0; index < assetAccessBlockLimit; index++ {
		if items[index].Status != "blocked" {
			return false, "", nil
		}
		kind := accessBlockKindFromStateReason(items[index].StateReason)
		if kind == "" {
			return false, "", nil
		}
		if index == 0 {
			firstKind = kind
		} else {
			secondKind = kind
		}
	}
	blocked, err := s.db.ProjectAssetWorkBlocked(ctx, projectID, assetID)
	if err != nil || blocked {
		return false, "", err
	}
	label := accessBlockKindLabel(firstKind)
	if secondKind != firstKind {
		label = accessBlockKindLabel(firstKind) + "、" + accessBlockKindLabel(secondKind)
	}
	lastResult := truncateProjectText(items[0].Result, projectToolLongText)
	reason := fmt.Sprintf(
		"资产连续 %d 次访问受阻（%s），已停止该资产全部待办意图。触发测试：%s、%s。最后一次结论：%s",
		assetAccessBlockLimit,
		label,
		items[1].ID,
		items[0].ID,
		orDefaultProjectToolValue(lastResult, "未记录详细结论"),
	)
	count, err := s.db.BlockProjectAssetForAccessFailure(
		ctx,
		projectID,
		userID,
		assetID,
		reason,
	)
	if err != nil {
		return false, "", err
	}
	if count == 0 {
		return false, "", nil
	}
	s.auditAssetWork(ctx, "asset_work.access_blocked", assetID, reason)
	stopped := s.StopAssetWorkers(projectID, assetID, reason)
	if stopped > 0 {
		s.auditAssetWork(
			ctx,
			"asset_work.workers_stopped",
			assetID,
			fmt.Sprintf("资产级阻断后停止 %d 个运行中的 Worker", stopped),
		)
	}
	return true, fmt.Sprintf("已阻断该资产 %d 个未完成意图，停止 %d 个 Worker；%s", count, stopped, reason), nil
}

func validateWorkerHypothesisAccess(ctx context.Context, item *database.ProjectTestResult) error {
	if item == nil {
		return fmt.Errorf("测试假设不存在")
	}
	info, ok := execctx.Subagent(ctx)
	if !ok {
		return nil
	}
	kind := strings.ToLower(strings.TrimSpace(info.Kind))
	if kind != "worker" && kind != "subagent" {
		return nil
	}
	hypothesisID := strings.TrimSpace(info.HypothesisID)
	if kind == "worker" && hypothesisID == "" {
		return fmt.Errorf("当前 Worker 缺少测试假设上下文")
	}
	if hypothesisID != "" && hypothesisID != strings.TrimSpace(item.ID) {
		return fmt.Errorf("当前 Worker 不能操作其他测试假设")
	}
	if intentID := strings.TrimSpace(info.IntentID); intentID != "" &&
		strings.TrimSpace(item.IntentID) != "" &&
		intentID != strings.TrimSpace(item.IntentID) {
		return fmt.Errorf("当前 Worker 不能操作其他意图下的测试假设")
	}
	conversationID := strings.TrimSpace(execctx.ConversationID(ctx))
	if conversationID != "" && strings.TrimSpace(item.OriginConversationID) != "" &&
		conversationID != strings.TrimSpace(item.OriginConversationID) {
		return fmt.Errorf("测试假设属于其他会话")
	}
	return nil
}

func isUploadAuditHypothesis(item database.ProjectTestResult) bool {
	dimension := strings.ToLower(strings.TrimSpace(item.Dimension))
	technique := strings.ToLower(strings.TrimSpace(item.Technique))
	if strings.Contains(dimension, "上传") || strings.Contains(dimension, "upload") {
		return true
	}
	if strings.Contains(technique, "文件上传") || strings.Contains(technique, "file upload") {
		return true
	}
	return len(highRiskUploadEntries(item.Dimension+"\n"+item.Technique)) > 0
}

func validateUploadCleanEvidence(
	result string,
	evidence string,
	refs []string,
) error {
	text := strings.ToLower(strings.TrimSpace(result + "\n" + evidence))
	checks := []struct {
		label   string
		markers []string
	}{
		{
			label:   "Sink（SaveAs/FileStream/File.Move/File.Copy/WriteAllBytes）",
			markers: []string{"saveas", "filestream", "file.move", "file.copy", "writeallbytes", "appendalltext"},
		},
		{
			label:   "Source（Request.Files/HttpPostedFile/FileName）",
			markers: []string{"request.files", "httppostedfile", "get_filename", "filename", "iformfile"},
		},
		{
			label:   "鉴权判断（鉴权/认证/Token/Session/未授权/匿名）",
			markers: []string{"鉴权", "认证", "token", "session", "未授权", "匿名", "登录"},
		},
		{
			label:   "路径与根目录约束（路径/目录/文件名/GetFullPath/Path.Combine/MapPath）",
			markers: []string{"路径", "根目录", "文件名", "目录", "getfullpath", "path.combine", "mappath"},
		},
		{
			label:   "扩展名或内容校验（扩展名/白名单/Content-Type/magic）",
			markers: []string{"扩展名", "白名单", "content-type", "magic", "后缀"},
		},
	}
	missing := make([]string, 0, len(checks)+2)
	for _, check := range checks {
		found := false
		for _, marker := range check.markers {
			if strings.Contains(text, marker) {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, check.label)
		}
	}
	if !uploadEvidenceLocatorPattern.MatchString(text) {
		missing = append(missing, "方法级定位（IL_xxxx、rva=0x...、文件:行号）")
	}
	hasStrongRef := false
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if strings.HasPrefix(ref, "artifact:") || strings.HasPrefix(ref, "tool:") {
			hasStrongRef = true
			break
		}
	}
	if !hasStrongRef {
		missing = append(missing, "artifact/tool 证据引用")
	}
	authRisk := containsAnyMarker(text,
		"未发现鉴权", "未发现认证", "未发现 token", "未发现 session",
		"无鉴权", "无认证", "无 token", "没有鉴权", "缺少鉴权", "未授权", "匿名访问", "auth_check_found=false",
	)
	fileWrite := containsAnyMarker(text, "saveas", "filestream", "file.move", "file.copy", "writeallbytes")
	clientName := containsAnyMarker(text, "request.files.filename", "httppostedfile.filename", "原始文件名", "get_filename")
	if authRisk && fileWrite && clientName {
		missing = append(missing, "证据已显示未授权文件写入，应改为 suspicious/confirmed，不能 tested_clean")
	}
	if len(missing) > 0 {
		return fmt.Errorf(
			"上传类 tested_clean 证据不足，缺少：%s。请在未完成方法级取证时使用 suspicious 或 blocked",
			strings.Join(missing, "、"),
		)
	}
	return nil
}

func containsAnyMarker(text string, markers ...string) bool {
	for _, marker := range markers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// RequalifyLegacyUploadCleanHypotheses 对历史上传类 tested_clean 重新执行证据门禁。
func (s *Service) RequalifyLegacyUploadCleanHypotheses(ctx context.Context) (int, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	items, err := s.db.ListProjectTestResultsByStatus(ctx, "tested_clean", 10000)
	if err != nil {
		return 0, err
	}
	requalified := 0
	for index := range items {
		item := items[index]
		if !isUploadAuditHypothesis(item) {
			continue
		}
		if err := validateUploadCleanEvidence(item.Result, item.Evidence, item.EvidenceRefs); err == nil {
			continue
		} else {
			notice := "[证据门禁复核] " + err.Error()
			item.Status = "suspicious"
			item.Result = truncateProjectText(strings.TrimSpace(item.Result+"\n\n"+notice), projectToolLongText)
			item.Evidence = truncateProjectText(strings.TrimSpace(item.Evidence+"\n\n"+notice), projectToolLongText)
			if item.Confidence > 60 {
				item.Confidence = 60
			}
			item.UpdatedAt = time.Now().UTC()
			if _, err := s.db.UpsertProjectTestResult(ctx, item); err != nil {
				if strings.Contains(err.Error(), "coverage_spec") ||
					strings.Contains(err.Error(), "coverage case") {
					log.Printf("agent: 跳过旧 coverage_spec 不合法的上传证据重分类 hypothesis=%s: %v", item.ID, err)
					continue
				}
				return requalified, err
			}
			requalified++
		}
	}
	return requalified, nil
}

func clampInt(value, minimum, maximum int) int {
	if value < minimum {
		return minimum
	}
	if value > maximum {
		return maximum
	}
	return value
}
