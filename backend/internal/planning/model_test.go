package planning

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPlanningDecisionNormalizeAndValidate(t *testing.T) {
	decision := PlanningDecision{
		Disposition: " DEEPEN ",
		Reasoning:   " confirmed evidence supports a deeper chain ",
		GoalAssessment: GoalAssessment{
			UnmetGoals: []string{"goal-1", "goal-1"},
		},
		CandidateDirections: []CandidateDirection{
			{
				Objective:        " validate the confirmed credential against the management API ",
				WhyNow:           " a confirmed fact contains a reusable session ",
				EvidenceRefs:     []Reference{{Type: " FACT ", ID: " fact-1 "}},
				ExpectedEvidence: []string{" authenticated management response ", ""},
				SuccessCondition: " management data is returned with the confirmed session ",
				StopCondition:    " one authenticated read is sufficient to establish impact ",
				Priority:         90,
				Required:         true,
			},
		},
	}
	decision.Normalize()
	if decision.SchemaVersion != CurrentSchemaVersion ||
		decision.Disposition != DispositionDeepen ||
		decision.CandidateDirections[0].LocalKey != "direction-1" ||
		decision.CandidateDirections[0].EvidenceRefs[0].Type != ReferenceFact {
		t.Fatalf("PlanningDecision 规范化失败: %+v", decision)
	}
	if err := decision.Validate(); err != nil {
		t.Fatalf("规范化后的 PlanningDecision 应通过校验: %v", err)
	}
}

func TestPlanningDecisionCompleteRequiresConfirmedEvidence(t *testing.T) {
	decision := PlanningDecision{
		SchemaVersion: CurrentSchemaVersion,
		Disposition:   DispositionComplete,
		Reasoning:     " goal evidence is complete ",
		GoalAssessment: GoalAssessment{
			MetGoals: []GoalAssessmentItem{
				{GoalID: "goal-1", Reason: " confirmed finding proves the goal "},
			},
		},
	}
	decision.Normalize()
	if err := decision.Validate(); err == nil || !strings.Contains(err.Error(), "确认证据") {
		t.Fatalf("complete 无证据必须拒绝: %v", err)
	}
	decision.GoalAssessment.MetGoals[0].EvidenceRefs = []Reference{
		{Type: ReferenceFinding, ID: "finding-1"},
	}
	if err := decision.Validate(); err != nil {
		t.Fatalf("带 confirmed finding 的 complete 应通过: %v", err)
	}
}

func TestDirectionPrerequisiteMustReferenceCurrentDecision(t *testing.T) {
	decision := PlanningDecision{
		SchemaVersion: CurrentSchemaVersion,
		Disposition:   DispositionExplore,
		Reasoning:     " explore source and runtime surfaces ",
		CandidateDirections: []CandidateDirection{
			{
				LocalKey:         "runtime",
				Objective:        " verify the runtime chain ",
				WhyNow:           " source review identified a sink ",
				ExpectedEvidence: []string{" runtime output "},
				SuccessCondition: " impact is confirmed ",
				StopCondition:    " the sink is proven unreachable ",
				Priority:         80,
				Prerequisites: []Prerequisite{
					{Kind: PrerequisiteDirection, Ref: "missing-direction"},
				},
			},
		},
	}
	decision.Normalize()
	if err := decision.Validate(); err == nil || !strings.Contains(err.Error(), "不存在的方向") {
		t.Fatalf("不存在的方向前置条件必须拒绝: %v", err)
	}
}

func TestPlanningBriefNormalizeAndValidate(t *testing.T) {
	brief := PlanningBrief{
		Scope: Scope{
			Kind:         ScopeAsset,
			ProjectID:    " project-1 ",
			AssetID:      " asset-1 ",
			StateVersion: " state-v1 ",
			GeneratedAt:  time.Now().UTC(),
		},
		AssetContext: &AssetContext{ID: "asset-1", Label: "target"},
	}
	brief.Normalize()
	if err := brief.Validate(); err != nil {
		t.Fatalf("有效 PlanningBrief 应通过校验: %v", err)
	}
	data, err := json.Marshal(brief)
	if err != nil || !strings.Contains(string(data), `"schema_version":1`) {
		t.Fatalf("PlanningBrief JSON 编码失败: %s err=%v", data, err)
	}
}

func TestRegistrationStatusValidation(t *testing.T) {
	for _, status := range []RegistrationStatus{
		RegistrationAccepted,
		RegistrationPartial,
		RegistrationDuplicate,
		RegistrationBlocked,
		RegistrationRejected,
		RegistrationUncertain,
	} {
		if !status.Valid() {
			t.Fatalf("注册状态应有效: %s", status)
		}
	}
	if RegistrationStatus("unknown").Valid() {
		t.Fatal("未知注册状态必须无效")
	}
}

func TestClosedDirectionRequiresEvidenceAndConfidence(t *testing.T) {
	decision := PlanningDecision{
		SchemaVersion: CurrentSchemaVersion,
		Disposition:   DispositionStop,
		Reasoning:     "path is closed",
		ClosedDirections: []ClosedDirection{
			{Direction: "legacy path", Reason: "absent", Confidence: 90},
		},
	}
	decision.Normalize()
	if err := decision.Validate(); err == nil || !strings.Contains(err.Error(), "证据引用") {
		t.Fatalf("无证据 DeadEnd 必须拒绝: %v", err)
	}
	decision.ClosedDirections[0].EvidenceRefs = []Reference{
		{Type: ReferenceFact, ID: "fact-1"},
	}
	decision.ClosedDirections[0].Confidence = 50
	if err := decision.Validate(); err == nil || !strings.Contains(err.Error(), "不能低于 60") {
		t.Fatalf("低置信 DeadEnd 必须拒绝: %v", err)
	}
}

type testPlanningRegistry struct{}

func (testPlanningRegistry) BuildBrief(context.Context, BriefRequest) (*PlanningBrief, error) {
	return &PlanningBrief{}, nil
}

func (testPlanningRegistry) SubmitDecision(
	context.Context,
	DecisionRequest,
) (*PlanningRegistrationResult, error) {
	return &PlanningRegistrationResult{}, nil
}

var _ PlanningRegistry = testPlanningRegistry{}
