package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"

	"sophon/internal/execctx"
	"sophon/internal/planning"
)

const planningDecisionToolName = "project_submit_planning_decision"

func (s *Service) submitPlanningDecisionTool() tool.BaseTool {
	return &jsonTool{
		name: planningDecisionToolName,
		desc: "提交一轮 PlanningDecision。Planner 只描述 disposition、Goal 评估和候选方向；后端负责证据解析、去重、依赖 DAG、coverage、规划租约、版本冲突、任务创建和逐项注册结果。",
		params: map[string]*schema.ParameterInfo{
			"planning_decision_json": stringParam(
				`PlanningDecision JSON 对象，包含 disposition、reasoning、goal_assessment、candidate_directions 和 closed_directions。不要填写 Hypothesis ID、Fact key、coverage key、planning_version 或租约字段。`,
				true,
			),
			"planning_brief_state_version": stringParam(
				"可选：原样复制当前 PlanningBrief.scope.state_version。用于校验决策是否基于过期态势；不要自行修改或编造。",
			),
		},
		run: func(ctx context.Context, raw string) (string, error) {
			planningState, ok := execctx.PlanningStateFromContext(ctx)
			if !ok || planningState == nil {
				return "", fmt.Errorf("当前 Planner 缺少规划租约状态")
			}
			_, userID, projectID, err := s.currentProject(ctx)
			if err != nil {
				return "", err
			}
			var request struct {
				PlanningDecisionJSON      string `json:"planning_decision_json"`
				PlanningBriefStateVersion string `json:"planning_brief_state_version"`
			}
			if err := decodeToolArgs(raw, &request); err != nil {
				return "", err
			}
			var decision planning.PlanningDecision
			if err := json.Unmarshal(
				[]byte(strings.TrimSpace(request.PlanningDecisionJSON)),
				&decision,
			); err != nil {
				return "", fmt.Errorf("planning_decision_json 解析失败: %w", err)
			}
			decision.Normalize()
			if err := decision.Validate(); err != nil {
				return "", err
			}
			scopeAssetID := strings.TrimSpace(currentAssetID(ctx))
			scopeKind := planning.ScopeProject
			if scopeAssetID != "" {
				scopeKind = planning.ScopeAsset
			}
			leaseScope, leaseOwner, expectedVersion := planningState.Snapshot()
			result, err := NewPlanningRegistry(s).SubmitDecision(ctx, planning.DecisionRequest{
				UserID:         userID,
				ConversationID: execctx.ConversationID(ctx),
				Scope: planning.Scope{
					Kind:         scopeKind,
					ProjectID:    projectID,
					AssetID:      scopeAssetID,
					StateVersion: strings.TrimSpace(request.PlanningBriefStateVersion),
					GeneratedAt:  time.Now().UTC(),
				},
				Decision: decision,
				Control: planning.RegistryControl{
					LeaseOwner:      leaseOwner,
					ScopeKey:        leaseScope,
					ExpectedVersion: expectedVersion,
					IdempotencyKey:  execctx.RunID(ctx),
				},
			})
			if err != nil {
				return "", fmt.Errorf("提交 PlanningDecision 失败: %w", err)
			}
			if result.CurrentVersion >= 0 {
				planningState.SetVersion(result.CurrentVersion)
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				return "", err
			}
			return string(encoded), nil
		},
	}
}
