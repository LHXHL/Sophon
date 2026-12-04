package planning

import (
	"context"
	"strings"
	"testing"
)

func TestDeterministicDecisionCompilerCompilesDirectionDependency(t *testing.T) {
	decision := PlanningDecision{
		SchemaVersion: CurrentSchemaVersion,
		Disposition:   DispositionDeepen,
		Reasoning:     "build on the confirmed source map",
		CandidateDirections: []CandidateDirection{
			{
				LocalKey:         "source-map",
				Objective:        "build route and auth map",
				WhyNow:           "the source inventory is available",
				ExpectedEvidence: []string{"route and auth map"},
				SuccessCondition: "each route has an auth decision",
				StopCondition:    "the route set is complete",
				Priority:         90,
				Required:         true,
			},
			{
				LocalKey:         "sink-analysis",
				Objective:        "trace dangerous sinks",
				WhyNow:           "the route map is sufficient",
				ExpectedEvidence: []string{"source to sink trace"},
				SuccessCondition: "a reachable dangerous sink is found",
				StopCondition:    "all reachable sinks are reviewed",
				Prerequisites: []Prerequisite{
					{Kind: PrerequisiteDirection, Ref: "source-map"},
				},
				Priority:     80,
				AutoFollowup: true,
			},
		},
	}
	compiler := DeterministicDecisionCompiler{}
	compiled, err := compiler.Compile(context.Background(), CompileRequest{
		ProjectID:     "project-1",
		AssetID:       "asset-1",
		WorkProfile:   "source_audit",
		AnalysisPhase: "analysis",
		Decision:      decision,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.Directions) != 2 {
		t.Fatalf("编译方向数量错误: %+v", compiled)
	}
	producer := compiled.Directions[0]
	consumer := compiled.Directions[1]
	if len(producer.Produces) != 1 ||
		len(consumer.Requires) != 1 ||
		consumer.Requires[0] != producer.Produces[0] ||
		len(consumer.DependsOn) != 1 ||
		consumer.DependsOn[0] != "source-map" {
		t.Fatalf("方向依赖未编译为 requires/produces: producer=%+v consumer=%+v", producer, consumer)
	}
	if consumer.AutoFollowup != true || consumer.AnalysisPhase != "analysis" {
		t.Fatalf("编译方向丢失 Plan 字段: %+v", consumer)
	}
	if consumer.Rationale != "the route map is sufficient" {
		t.Fatalf("编译方向丢失 rationale: %+v", consumer)
	}
}

func TestDeterministicDecisionCompilerResolvesFactAndFindingEvidence(t *testing.T) {
	decision := PlanningDecision{
		SchemaVersion: CurrentSchemaVersion,
		Disposition:   DispositionExplore,
		Reasoning:     "use confirmed evidence",
		CandidateDirections: []CandidateDirection{
			{
				LocalKey:         "evidence-driven",
				Objective:        "verify the evidence chain",
				WhyNow:           "fact and finding are available",
				ExpectedEvidence: []string{"runtime result"},
				SuccessCondition: "impact is confirmed",
				StopCondition:    "the chain is disproved",
				Prerequisites: []Prerequisite{
					{Kind: PrerequisiteEvidence, Ref: "fact-1"},
					{Kind: PrerequisiteEvidence, Ref: "finding-1"},
				},
				Priority: 70,
			},
		},
	}
	compiled, err := (DeterministicDecisionCompiler{}).Compile(context.Background(), CompileRequest{
		ProjectID: "project-1",
		Decision:  decision,
		ResolvedEvidence: map[string]ResolvedEvidence{
			"fact-1": {
				Reference: Reference{Type: ReferenceFact, ID: "fact-1"},
				FactKey:   "infra/source-map",
				Confirmed: true,
			},
			"finding-1": {
				Reference: Reference{Type: ReferenceFinding, ID: "finding-1"},
				Confirmed: true,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	direction := compiled.Directions[0]
	if len(direction.Requires) != 0 {
		t.Fatalf("已确认 Fact 应作为 lineage，不应伪造任务依赖: %+v", direction)
	}
	if len(direction.ResolvedFactKeys) != 1 || direction.ResolvedFactKeys[0] != "infra/source-map" {
		t.Fatalf("Fact 前置未记录: %+v", direction)
	}
	if len(direction.LineageRefs) != 2 {
		t.Fatalf("证据 lineage 数量错误: %+v", direction.LineageRefs)
	}
}

func TestDeterministicDecisionCompilerRejectsUnconfirmedFactPrerequisite(t *testing.T) {
	decision := PlanningDecision{
		SchemaVersion: CurrentSchemaVersion,
		Disposition:   DispositionExplore,
		Reasoning:     "unconfirmed fact prerequisite",
		CandidateDirections: []CandidateDirection{
			{
				LocalKey:         "invalid-fact",
				Objective:        "invalid fact dependency",
				WhyNow:           "test",
				ExpectedEvidence: []string{"result"},
				SuccessCondition: "result",
				StopCondition:    "stop",
				Prerequisites: []Prerequisite{
					{Kind: PrerequisiteEvidence, Ref: "fact-1"},
				},
				Priority: 50,
			},
		},
	}
	_, err := (DeterministicDecisionCompiler{}).Compile(context.Background(), CompileRequest{
		ProjectID: "project-1",
		Decision:  decision,
		ResolvedEvidence: map[string]ResolvedEvidence{
			"fact-1": {
				Reference: Reference{Type: ReferenceFact, ID: "fact-1"},
				FactKey:   "infra/source-map",
				Confirmed: false,
			},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "尚未确认") {
		t.Fatalf("未确认 Fact 前置必须拒绝: %v", err)
	}
}

func TestDeterministicDecisionCompilerRejectsUnconfirmedFinding(t *testing.T) {
	decision := PlanningDecision{
		SchemaVersion: CurrentSchemaVersion,
		Disposition:   DispositionExplore,
		Reasoning:     "invalid evidence dependency",
		CandidateDirections: []CandidateDirection{
			{
				LocalKey:         "invalid",
				Objective:        "invalid dependency",
				WhyNow:           "test",
				ExpectedEvidence: []string{"result"},
				SuccessCondition: "result",
				StopCondition:    "stop",
				Prerequisites: []Prerequisite{
					{Kind: PrerequisiteEvidence, Ref: "finding-1"},
				},
				Priority: 50,
			},
		},
	}
	_, err := (DeterministicDecisionCompiler{}).Compile(context.Background(), CompileRequest{
		ProjectID: "project-1",
		Decision:  decision,
		ResolvedEvidence: map[string]ResolvedEvidence{
			"finding-1": {
				Reference: Reference{Type: ReferenceFinding, ID: "finding-1"},
				Confirmed: false,
			},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "尚未确认") {
		t.Fatalf("未确认 Finding 前置必须拒绝: %v", err)
	}
}

func TestDeterministicDecisionCompilerDecisionIDIsStable(t *testing.T) {
	request := CompileRequest{
		ProjectID: "project-1",
		AssetID:   "asset-1",
		Decision: PlanningDecision{
			SchemaVersion: CurrentSchemaVersion,
			Disposition:   DispositionExplore,
			Reasoning:     "stable",
			CandidateDirections: []CandidateDirection{
				{
					LocalKey:         "one",
					Objective:        "check one",
					WhyNow:           "reason",
					ExpectedEvidence: []string{"result"},
					SuccessCondition: "done",
					StopCondition:    "stop",
					Priority:         50,
				},
			},
		},
		ResolvedEvidence: map[string]ResolvedEvidence{
			"fact-2": {Reference: Reference{Type: ReferenceFact, ID: "fact-2"}, FactKey: "note/two"},
			"fact-1": {Reference: Reference{Type: ReferenceFact, ID: "fact-1"}, FactKey: "note/one"},
		},
	}
	first, err := (DeterministicDecisionCompiler{}).Compile(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	request.ResolvedEvidence = map[string]ResolvedEvidence{
		"fact-1": {Reference: Reference{Type: ReferenceFact, ID: "fact-1"}, FactKey: "note/one"},
		"fact-2": {Reference: Reference{Type: ReferenceFact, ID: "fact-2"}, FactKey: "note/two"},
	}
	second, err := (DeterministicDecisionCompiler{}).Compile(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if first.DecisionID == "" || first.DecisionID != second.DecisionID {
		t.Fatalf("Decision ID 必须稳定: first=%s second=%s", first.DecisionID, second.DecisionID)
	}
}

func TestDeterministicDecisionCompilerRejectsDuplicateInventoryProducer(t *testing.T) {
	decision := PlanningDecision{
		SchemaVersion: CurrentSchemaVersion,
		Disposition:   DispositionExplore,
		Reasoning:     "two inventory directions",
		CandidateDirections: []CandidateDirection{
			{
				LocalKey:         "inventory-a",
				Objective:        "inventory a",
				WhyNow:           "a",
				ExpectedEvidence: []string{"a"},
				SuccessCondition: "a",
				StopCondition:    "a",
				Priority:         80,
			},
			{
				LocalKey:         "inventory-b",
				Objective:        "inventory b",
				WhyNow:           "b",
				ExpectedEvidence: []string{"b"},
				SuccessCondition: "b",
				StopCondition:    "b",
				Priority:         70,
			},
		},
	}
	_, err := (DeterministicDecisionCompiler{}).Compile(context.Background(), CompileRequest{
		ProjectID:     "project-1",
		AssetID:       "asset-1",
		AnalysisPhase: "inventory",
		Decision:      decision,
	})
	if err == nil || !strings.Contains(err.Error(), "相同 Fact key") {
		t.Fatalf("多个 inventory 生产任务必须被拒绝: %v", err)
	}
}

func TestDeterministicDecisionCompilerRejectsDirectionCycle(t *testing.T) {
	decision := PlanningDecision{
		SchemaVersion: CurrentSchemaVersion,
		Disposition:   DispositionExplore,
		Reasoning:     "cycle",
		CandidateDirections: []CandidateDirection{
			{
				LocalKey:         "a",
				Objective:        "a",
				WhyNow:           "a",
				ExpectedEvidence: []string{"a"},
				SuccessCondition: "a",
				StopCondition:    "a",
				Prerequisites: []Prerequisite{
					{Kind: PrerequisiteDirection, Ref: "b"},
				},
			},
			{
				LocalKey:         "b",
				Objective:        "b",
				WhyNow:           "b",
				ExpectedEvidence: []string{"b"},
				SuccessCondition: "b",
				StopCondition:    "b",
				Prerequisites: []Prerequisite{
					{Kind: PrerequisiteDirection, Ref: "a"},
				},
			},
		},
	}
	_, err := (DeterministicDecisionCompiler{}).Compile(context.Background(), CompileRequest{
		ProjectID:     "project-1",
		AnalysisPhase: "analysis",
		Decision:      decision,
	})
	if err == nil || !strings.Contains(err.Error(), "循环依赖") {
		t.Fatalf("方向循环依赖必须拒绝: %v", err)
	}
}

var _ DecisionCompiler = DeterministicDecisionCompiler{}
