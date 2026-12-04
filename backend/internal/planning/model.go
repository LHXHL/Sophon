package planning

import "time"

const CurrentSchemaVersion = 1

type ScopeKind string

const (
	ScopeProject ScopeKind = "project"
	ScopeAsset   ScopeKind = "asset"
)

func (kind ScopeKind) Valid() bool {
	return kind == ScopeProject || kind == ScopeAsset
}

type ReferenceType string

const (
	ReferenceFact         ReferenceType = "fact"
	ReferenceFinding      ReferenceType = "finding"
	ReferenceIntent       ReferenceType = "intent"
	ReferenceHypothesis   ReferenceType = "hypothesis"
	ReferenceGoal         ReferenceType = "goal"
	ReferenceArtifact     ReferenceType = "artifact"
	ReferenceTool         ReferenceType = "tool"
	ReferenceConversation ReferenceType = "conversation"
)

type Reference struct {
	Type ReferenceType `json:"type"`
	ID   string        `json:"id"`
}

type Scope struct {
	Kind         ScopeKind `json:"kind"`
	ProjectID    string    `json:"project_id"`
	AssetID      string    `json:"asset_id,omitempty"`
	StateVersion string    `json:"state_version"`
	GeneratedAt  time.Time `json:"generated_at"`
}

type PlanningBrief struct {
	SchemaVersion   int              `json:"schema_version"`
	Scope           Scope            `json:"scope"`
	ProjectContext  ProjectContext   `json:"project_context"`
	AssetContext    *AssetContext    `json:"asset_context,omitempty"`
	Evidence        EvidenceContext  `json:"evidence"`
	Findings        []FindingContext `json:"findings"`
	Unknowns        []UnknownContext `json:"unknowns"`
	DeadEnds        []DeadEndContext `json:"dead_ends"`
	Coverage        CoverageContext  `json:"coverage"`
	ActiveWork      []ActiveWork     `json:"active_work"`
	RecentOutcomes  []RecentOutcome  `json:"recent_outcomes"`
	Runtime         RuntimeContext   `json:"runtime"`
	EstimatedTokens int              `json:"estimated_tokens,omitempty"`
	Truncated       bool             `json:"truncated,omitempty"`
}

type ProjectContext struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Goals       []Goal   `json:"goals"`
	Constraints []string `json:"constraints"`
}

type Goal struct {
	ID           string      `json:"id"`
	Title        string      `json:"title"`
	Status       string      `json:"status"`
	AssetID      string      `json:"asset_id,omitempty"`
	EvidenceRefs []Reference `json:"evidence_refs,omitempty"`
}

type AssetContext struct {
	ID                 string            `json:"id"`
	Label              string            `json:"label"`
	Kind               string            `json:"kind"`
	Value              string            `json:"value"`
	Status             string            `json:"status"`
	Criticality        string            `json:"criticality,omitempty"`
	RiskScore          int               `json:"risk_score,omitempty"`
	AuthorizationState string            `json:"authorization_state"`
	WorkState          string            `json:"work_state"`
	WorkStateReason    string            `json:"work_state_reason,omitempty"`
	HTTPStatus         int               `json:"http_status,omitempty"`
	HTTPTitle          string            `json:"http_title,omitempty"`
	HTTPBodyLength     int64             `json:"http_body_length,omitempty"`
	Fingerprints       []string          `json:"fingerprints,omitempty"`
	Attributes         map[string]string `json:"attributes,omitempty"`
}

type EvidenceContext struct {
	Confirmed   []Evidence `json:"confirmed"`
	Provisional []Evidence `json:"provisional"`
	Disputed    []Evidence `json:"disputed"`
}

type Evidence struct {
	ID         string      `json:"id"`
	Key        string      `json:"key,omitempty"`
	AssetID    string      `json:"asset_id,omitempty"`
	Summary    string      `json:"summary"`
	Body       string      `json:"body,omitempty"`
	Confidence int         `json:"confidence"`
	SourceRefs []Reference `json:"source_refs,omitempty"`
	UpdatedAt  time.Time   `json:"updated_at"`
}

type FindingContext struct {
	ID                string      `json:"id"`
	AssetID           string      `json:"asset_id,omitempty"`
	Title             string      `json:"title"`
	Severity          string      `json:"severity"`
	Status            string      `json:"status"`
	VerificationState string      `json:"verification_state"`
	Confidence        int         `json:"confidence"`
	Impact            string      `json:"impact,omitempty"`
	EvidenceRefs      []Reference `json:"evidence_refs,omitempty"`
	UpdatedAt         time.Time   `json:"updated_at"`
}

type UnknownContext struct {
	ID              string      `json:"id,omitempty"`
	AssetID         string      `json:"asset_id,omitempty"`
	GoalID          string      `json:"goal_id,omitempty"`
	Description     string      `json:"description"`
	MissingEvidence string      `json:"missing_evidence"`
	Importance      int         `json:"importance"`
	SourceRefs      []Reference `json:"source_refs,omitempty"`
}

type DeadEndContext struct {
	ID           string      `json:"id,omitempty"`
	AssetID      string      `json:"asset_id,omitempty"`
	Direction    string      `json:"direction"`
	Reason       string      `json:"reason"`
	Confidence   int         `json:"confidence"`
	EvidenceRefs []Reference `json:"evidence_refs,omitempty"`
	RecordedAt   time.Time   `json:"recorded_at"`
}

type CoverageContext struct {
	Summary             CoverageSummary     `json:"summary"`
	UncoveredDimensions []CoverageDimension `json:"uncovered_dimensions"`
}

type CoverageSummary struct {
	AssetsTotal     int `json:"assets_total"`
	AssetsTested    int `json:"assets_tested"`
	AssetsCovered   int `json:"assets_covered"`
	TestsTotal      int `json:"tests_total"`
	TestsCovered    int `json:"tests_covered"`
	TestsOpen       int `json:"tests_open"`
	TestsBlocked    int `json:"tests_blocked"`
	TestsSuspicious int `json:"tests_suspicious"`
	TestsExhausted  int `json:"tests_exhausted"`
	EvidenceGaps    int `json:"evidence_gaps"`
}

type CoverageDimension struct {
	AssetID       string `json:"asset_id,omitempty"`
	Dimension     string `json:"dimension"`
	Endpoint      string `json:"endpoint,omitempty"`
	Method        string `json:"method,omitempty"`
	Parameter     string `json:"parameter,omitempty"`
	TestCase      string `json:"test_case,omitempty"`
	TestDimension string `json:"test_dimension,omitempty"`
	Status        string `json:"status"`
	Reason        string `json:"reason,omitempty"`
}

type ActiveWork struct {
	HypothesisID    string    `json:"hypothesis_id"`
	IntentID        string    `json:"intent_id,omitempty"`
	AssetID         string    `json:"asset_id,omitempty"`
	Objective       string    `json:"objective"`
	Status          string    `json:"status"`
	ExpectedOutcome string    `json:"expected_outcome,omitempty"`
	StateReason     string    `json:"state_reason,omitempty"`
	Priority        int       `json:"priority"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type RecentOutcome struct {
	HypothesisID string      `json:"hypothesis_id"`
	IntentID     string      `json:"intent_id,omitempty"`
	AssetID      string      `json:"asset_id,omitempty"`
	Objective    string      `json:"objective"`
	Status       string      `json:"status"`
	Conclusion   string      `json:"conclusion,omitempty"`
	EvidenceRefs []Reference `json:"evidence_refs,omitempty"`
	FinishedAt   time.Time   `json:"finished_at"`
}

type RuntimeContext struct {
	WorkProfile    string   `json:"work_profile,omitempty"`
	CapabilityMode string   `json:"capability_mode"`
	Capabilities   []string `json:"capabilities"`
	BudgetStatus   string   `json:"budget_status"`
	Authorization  string   `json:"authorization"`
	AssetStatus    string   `json:"asset_status"`
}

type Disposition string

const (
	DispositionExplore  Disposition = "explore"
	DispositionDeepen   Disposition = "deepen"
	DispositionPivot    Disposition = "pivot"
	DispositionWait     Disposition = "wait"
	DispositionStop     Disposition = "stop"
	DispositionComplete Disposition = "complete"
)

func (disposition Disposition) Valid() bool {
	switch disposition {
	case DispositionExplore,
		DispositionDeepen,
		DispositionPivot,
		DispositionWait,
		DispositionStop,
		DispositionComplete:
		return true
	default:
		return false
	}
}

type PlanningDecision struct {
	SchemaVersion       int                  `json:"schema_version"`
	Disposition         Disposition          `json:"disposition"`
	Reasoning           string               `json:"reasoning"`
	GoalAssessment      GoalAssessment       `json:"goal_assessment"`
	CandidateDirections []CandidateDirection `json:"candidate_directions"`
	ClosedDirections    []ClosedDirection    `json:"closed_directions,omitempty"`
}

type GoalAssessment struct {
	MetGoals   []GoalAssessmentItem `json:"met_goals"`
	UnmetGoals []string             `json:"unmet_goals"`
}

type GoalAssessmentItem struct {
	GoalID       string      `json:"goal_id"`
	EvidenceRefs []Reference `json:"evidence_refs"`
	Reason       string      `json:"reason"`
}

type CandidateDirection struct {
	LocalKey         string         `json:"local_key"`
	AssetID          string         `json:"asset_id,omitempty"`
	Objective        string         `json:"objective"`
	WhyNow           string         `json:"why_now"`
	EvidenceRefs     []Reference    `json:"evidence_refs,omitempty"`
	ExpectedEvidence []string       `json:"expected_evidence"`
	SuccessCondition string         `json:"success_condition"`
	StopCondition    string         `json:"stop_condition"`
	Prerequisites    []Prerequisite `json:"prerequisites,omitempty"`
	TestSurface      *TestSurface   `json:"test_surface,omitempty"`
	AnalysisPhase    string         `json:"analysis_phase,omitempty"`
	Priority         int            `json:"priority"`
	Required         bool           `json:"required"`
	AutoFollowup     bool           `json:"auto_followup"`
}

type PrerequisiteKind string

const (
	PrerequisiteEvidence  PrerequisiteKind = "evidence"
	PrerequisiteDirection PrerequisiteKind = "direction"
)

func (kind PrerequisiteKind) Valid() bool {
	return kind == PrerequisiteEvidence || kind == PrerequisiteDirection
}

type Prerequisite struct {
	Kind        PrerequisiteKind `json:"kind"`
	Ref         string           `json:"ref"`
	Description string           `json:"description,omitempty"`
}

type TestSurface struct {
	Endpoint      string `json:"endpoint,omitempty"`
	Method        string `json:"method,omitempty"`
	Parameter     string `json:"parameter,omitempty"`
	AuthContext   string `json:"auth_context,omitempty"`
	TestCase      string `json:"test_case,omitempty"`
	TestDimension string `json:"test_dimension,omitempty"`
}

type ClosedDirection struct {
	AssetID      string      `json:"asset_id,omitempty"`
	Direction    string      `json:"direction"`
	Reason       string      `json:"reason"`
	EvidenceRefs []Reference `json:"evidence_refs,omitempty"`
	Confidence   int         `json:"confidence"`
}
