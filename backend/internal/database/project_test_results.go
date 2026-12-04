package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	ProjectExecutionScopeWebAsset = "web_asset"
	ProjectExecutionScopeArtifact = "artifact"
	ProjectExecutionScopeProject  = "project"
)

type ProjectTestResult struct {
	ID                   string    `json:"id"`
	ProjectID            string    `json:"projectId"`
	AssetID              string    `json:"assetId"`
	ExecutionScope       string    `json:"executionScope,omitempty"`
	ScopeKey             string    `json:"scopeKey,omitempty"`
	Dimension            string    `json:"dimension"`
	Technique            string    `json:"technique"`
	Status               string    `json:"status"`
	ExecutionState       string    `json:"executionState"`
	OutcomeState         string    `json:"outcomeState"`
	StateReason          string    `json:"stateReason"`
	FailureCategory      string    `json:"failureCategory,omitempty"`
	Result               string    `json:"result"`
	Evidence             string    `json:"evidence"`
	EvidenceRefs         []string  `json:"evidenceRefs"`
	Confidence           int       `json:"confidence"`
	FindingID            string    `json:"findingId"`
	IntentID             string    `json:"intentId"`
	OriginConversationID string    `json:"originConversationId"`
	OriginRunID          string    `json:"originRunId"`
	CoverageKey          string    `json:"coverageKey,omitempty"`
	CoverageCaseID       string    `json:"caseId,omitempty"`
	CoverageSpec         string    `json:"coverageSpec,omitempty"`
	WorkProfile          string    `json:"workProfile,omitempty"`
	ProfileVersion       int       `json:"profileVersion,omitempty"`
	SurfaceKind          string    `json:"surfaceKind,omitempty"`
	ResourceClass        string    `json:"resourceClass,omitempty"`
	CoverageSchema       string    `json:"coverageSchema,omitempty"`
	EvidenceSchema       string    `json:"evidenceSchema,omitempty"`
	Rationale            string    `json:"rationale"`
	Expected             string    `json:"expectedEvidence"`
	AnalysisPhase        string    `json:"analysisPhase,omitempty"`
	Requires             []string  `json:"requires,omitempty"`
	Produces             []string  `json:"produces,omitempty"`
	Priority             int       `json:"priority"`
	ParentID             string    `json:"parentFindingId"`
	Attempts             int       `json:"attempts"`
	Required             bool      `json:"required"`
	RequiredSpecified    bool      `json:"-"`
	LastWorkerSessionID  string    `json:"lastWorkerSessionId"`
	LastStartedAt        time.Time `json:"lastStartedAt"`
	LastFinishedAt       time.Time `json:"lastFinishedAt"`
	CreatedAt            time.Time `json:"createdAt"`
	UpdatedAt            time.Time `json:"updatedAt"`
}

// AssetTestCoverage 是按资产聚合后的测试覆盖统计，不受列表分页上限影响。
type AssetTestCoverage struct {
	TestsTotal          int
	TestsCovered        int
	TestsConfirmed      int
	TestsOpen           int
	TestsBlocked        int
	TestsBlockedDebt    int
	TestsAssetBlocked   int
	TestsSuspicious     int
	RequiredTotal       int
	RequiredCovered     int
	RequiredOpen        int
	RequiredBlocked     int
	RequiredBlockedDebt int
	RequiredSuspicious  int
	TestsExhausted      int
	RequiredExhausted   int
}

type ProjectTestCoverageSpec struct {
	CaseID         string `json:"case_id"`
	Kind           string `json:"kind"`
	Method         string `json:"method,omitempty"`
	Endpoint       string `json:"endpoint,omitempty"`
	AuthContext    string `json:"authContext"`
	Parameter      string `json:"parameter,omitempty"`
	CaseKind       string `json:"caseKind,omitempty"`
	TestCase       string `json:"test_case"`
	TestDimension  string `json:"test_dimension"`
	SourceFactID   string `json:"sourceFactId,omitempty"`
	FilePath       string `json:"filePath,omitempty"`
	Symbol         string `json:"symbol,omitempty"`
	ArtifactHash   string `json:"artifactHash,omitempty"`
	RVA            string `json:"rva,omitempty"`
	SampleStrategy string `json:"sampleStrategy,omitempty"`
}

var coverageSpecKinds = map[string]bool{
	"http":       true,
	"source":     true,
	"binary":     true,
	"attachment": true,
	"manual":     true,
}

const AssetAccessBlockedReasonPrefix = "asset_access_blocked"

func IsAssetAccessBlockedReason(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	return strings.HasPrefix(value, AssetAccessBlockedReasonPrefix) ||
		strings.HasPrefix(value, "[access_block:")
}

var coverageSpecCases = map[string]bool{
	"missing":             true,
	"empty":               true,
	"single":              true,
	"batch":               true,
	"bounded_enumeration": true,
	"boundary":            true,
	"source_review":       true,
	"binary_triage":       true,
	"binary_analysis":     true,
}

func NormalizeProjectTestCoverage(raw string, technique string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "{}" || raw == "null" {
		return "", "", nil
	}
	if strings.HasPrefix(raw, `"`) {
		var encoded string
		if err := json.Unmarshal([]byte(raw), &encoded); err != nil {
			return "", "", fmt.Errorf("coverage_spec 字符串解析失败: %w", err)
		}
		raw = strings.TrimSpace(encoded)
	}
	var spec ProjectTestCoverageSpec
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		return "", "", fmt.Errorf("coverage_spec 解析失败: %w", err)
	}
	spec.Kind = strings.ToLower(strings.TrimSpace(spec.Kind))
	spec.Method = strings.ToUpper(strings.TrimSpace(spec.Method))
	spec.Endpoint = normalizeCoverageEndpoint(spec.Endpoint)
	spec.AuthContext = strings.ToLower(strings.TrimSpace(spec.AuthContext))
	spec.Parameter = strings.TrimSpace(spec.Parameter)
	spec.CaseKind = strings.ToLower(strings.TrimSpace(spec.CaseKind))
	spec.TestCase = truncateCoverageText(spec.TestCase, 160)
	spec.TestDimension = truncateCoverageText(spec.TestDimension, 160)
	spec.CaseID = strings.TrimSpace(spec.CaseID)
	spec.SourceFactID = strings.TrimSpace(spec.SourceFactID)
	spec.FilePath = strings.TrimSpace(spec.FilePath)
	spec.Symbol = strings.TrimSpace(spec.Symbol)
	spec.ArtifactHash = strings.TrimSpace(spec.ArtifactHash)
	spec.RVA = strings.TrimSpace(spec.RVA)
	spec.SampleStrategy = strings.TrimSpace(spec.SampleStrategy)
	if spec.Kind == "" {
		switch {
		case spec.Method != "" || spec.Endpoint != "":
			spec.Kind = "http"
		default:
			spec.Kind = "manual"
		}
	}
	if !coverageSpecKinds[spec.Kind] {
		return "", "", fmt.Errorf("coverage_spec.kind 必须是 http/source/binary/attachment/manual")
	}
	if spec.TestCase == "" {
		spec.TestCase = spec.CaseKind
	}
	if spec.CaseKind == "" {
		if coverageSpecCases[spec.TestCase] {
			spec.CaseKind = spec.TestCase
		} else {
			spec.CaseKind = "single"
		}
	}
	if !coverageSpecCases[spec.CaseKind] {
		return "", "", fmt.Errorf("coverage_spec.caseKind 不合法")
	}
	if spec.AuthContext == "" {
		spec.AuthContext = "unknown"
	}
	if spec.TestDimension == "" {
		spec.TestDimension = strings.TrimSpace(technique)
	}
	if spec.TestDimension == "" {
		spec.TestDimension = spec.CaseKind
	}
	if spec.TestCase == "" || spec.TestDimension == "" {
		return "", "", fmt.Errorf("coverage case 必须包含 test_case 和 test_dimension")
	}
	if len(spec.CaseID) > 128 {
		return "", "", fmt.Errorf("coverage_spec.case_id 不能超过 128 字符")
	}
	spec.CaseID = deriveProjectTestCoverageCaseID(spec)
	if spec.Kind == "http" {
		if spec.Method == "" || spec.Endpoint == "" {
			return "", "", fmt.Errorf("HTTP coverage case 必须包含 method 和 endpoint")
		}
		if err := validateExactCoverageEndpoint(spec.Endpoint); err != nil {
			return "", "", err
		}
		if err := validateCoverageParameter(spec.Parameter); err != nil {
			return "", "", err
		}
	}
	legacyCoverageIdentity := spec.TestCase == spec.CaseKind &&
		spec.TestDimension == strings.TrimSpace(technique)
	canonical, err := json.Marshal(spec)
	if err != nil {
		return "", "", fmt.Errorf("coverage_spec 编码失败: %w", err)
	}
	keyCanonical := string(canonical)
	if legacyCoverageIdentity {
		keyCanonical, err = legacyCoverageCanonical(spec)
		if err != nil {
			return "", "", err
		}
	}
	keyInput := keyCanonical + "\n" + strings.TrimSpace(technique)
	sum := sha256.Sum256([]byte(keyInput))
	return fmt.Sprintf("%x", sum[:]), string(canonical), nil
}

func legacyCoverageCanonical(spec ProjectTestCoverageSpec) (string, error) {
	legacy := struct {
		Kind           string `json:"kind"`
		Method         string `json:"method,omitempty"`
		Endpoint       string `json:"endpoint,omitempty"`
		AuthContext    string `json:"authContext"`
		Parameter      string `json:"parameter,omitempty"`
		CaseKind       string `json:"caseKind"`
		SourceFactID   string `json:"sourceFactId,omitempty"`
		FilePath       string `json:"filePath,omitempty"`
		Symbol         string `json:"symbol,omitempty"`
		ArtifactHash   string `json:"artifactHash,omitempty"`
		RVA            string `json:"rva,omitempty"`
		SampleStrategy string `json:"sampleStrategy,omitempty"`
	}{
		Kind:           spec.Kind,
		Method:         spec.Method,
		Endpoint:       spec.Endpoint,
		AuthContext:    spec.AuthContext,
		Parameter:      spec.Parameter,
		CaseKind:       spec.CaseKind,
		SourceFactID:   spec.SourceFactID,
		FilePath:       spec.FilePath,
		Symbol:         spec.Symbol,
		ArtifactHash:   spec.ArtifactHash,
		RVA:            spec.RVA,
		SampleStrategy: spec.SampleStrategy,
	}
	encoded, err := json.Marshal(legacy)
	if err != nil {
		return "", fmt.Errorf("coverage_spec 兼容编码失败: %w", err)
	}
	return string(encoded), nil
}

func truncateCoverageText(value string, limit int) string {
	value = strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
	runes := []rune(value)
	if limit <= 0 || len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}

func deriveProjectTestCoverageCaseID(spec ProjectTestCoverageSpec) string {
	identity := struct {
		Kind           string `json:"kind"`
		Method         string `json:"method"`
		Endpoint       string `json:"endpoint"`
		AuthContext    string `json:"authContext"`
		Parameter      string `json:"parameter"`
		TestCase       string `json:"test_case"`
		TestDimension  string `json:"test_dimension"`
		SourceFactID   string `json:"sourceFactId"`
		FilePath       string `json:"filePath"`
		Symbol         string `json:"symbol"`
		ArtifactHash   string `json:"artifactHash"`
		RVA            string `json:"rva"`
		SampleStrategy string `json:"sampleStrategy"`
	}{
		Kind:           spec.Kind,
		Method:         spec.Method,
		Endpoint:       spec.Endpoint,
		AuthContext:    spec.AuthContext,
		Parameter:      spec.Parameter,
		TestCase:       spec.TestCase,
		TestDimension:  spec.TestDimension,
		SourceFactID:   spec.SourceFactID,
		FilePath:       spec.FilePath,
		Symbol:         spec.Symbol,
		ArtifactHash:   spec.ArtifactHash,
		RVA:            spec.RVA,
		SampleStrategy: spec.SampleStrategy,
	}
	canonical, _ := json.Marshal(identity)
	sum := sha256.Sum256(canonical)
	return fmt.Sprintf("case-%x", sum[:12])
}

func coverageCaseIDFromNormalizedSpec(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var spec ProjectTestCoverageSpec
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		return ""
	}
	return strings.TrimSpace(spec.CaseID)
}

func validateExactCoverageEndpoint(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("HTTP coverage case endpoint 不能为空")
	}
	if strings.ContainsAny(value, "{}…\n\r\t ") || strings.Contains(value, "...") {
		return fmt.Errorf("HTTP coverage case endpoint 必须是单一精确路径，不能包含占位符、多端点或省略号")
	}
	return nil
}

func validateCoverageParameter(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') ||
			(r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') ||
			strings.ContainsRune("_-.$[]", r) {
			continue
		}
		return fmt.Errorf("HTTP coverage case parameter 必须是单一参数名，多个参数必须拆分为独立 case")
	}
	return nil
}

func normalizeCoverageEndpoint(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return value
	}
	parsed.Fragment = ""
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.Host = strings.ToLower(parsed.Host)
	return parsed.String()
}

var projectTestResultStatuses = map[string]bool{
	"untested":     true,
	"running":      true,
	"paused":       true,
	"tested_clean": true,
	"blocked":      true,
	"suspicious":   true,
	"confirmed":    true,
	"stopped":      true,
	"exhausted":    true,
}

const (
	ProjectExecutionOpen      = "open"
	ProjectExecutionRunning   = "running"
	ProjectExecutionPaused    = "paused"
	ProjectExecutionDone      = "done"
	ProjectExecutionStopped   = "stopped"
	ProjectExecutionExhausted = "exhausted"
	ProjectExecutionBlocked   = "blocked"

	ProjectOutcomeUnknown    = "unknown"
	ProjectOutcomeClean      = "clean"
	ProjectOutcomeSuspicious = "suspicious"
	ProjectOutcomeConfirmed  = "confirmed"

	ProjectHypothesisTransientRetryPrefix = "worker_transient_failure_retry"
	ProjectHypothesisServiceRestartPrefix = "worker_service_restart_retry"
	ProjectHypothesisPrioritySwitchPrefix = "[priority_switch] "

	FailureCategoryTargetWAF          = "target_waf"
	FailureCategoryTargetUnreachable  = "target_unreachable"
	FailureCategoryCredentialRequired = "credential_required"
	FailureCategoryPlatformValidation = "platform_validation"
	FailureCategoryWorkerFailure      = "worker_failure"
	FailureCategoryDependencyMissing  = "dependency_missing"
)

func NormalizeFailureCategory(value string) string {
	switch category := strings.ToLower(strings.TrimSpace(value)); category {
	case FailureCategoryTargetWAF,
		FailureCategoryTargetUnreachable,
		FailureCategoryCredentialRequired,
		FailureCategoryPlatformValidation,
		FailureCategoryWorkerFailure,
		FailureCategoryDependencyMissing:
		return category
	default:
		return ""
	}
}

func NormalizeProjectTestResultStatus(value string) (string, bool) {
	status := strings.ToLower(strings.TrimSpace(value))
	switch status {
	case "":
		status = "untested"
	case "open", "pending", "todo", "queued":
		status = "untested"
	case "working", "in_progress", "in-progress":
		status = "running"
	}
	return status, projectTestResultStatuses[status]
}

func NormalizeProjectExecutionScope(value string) (string, bool) {
	switch scope := strings.ToLower(strings.TrimSpace(value)); scope {
	case ProjectExecutionScopeWebAsset, ProjectExecutionScopeArtifact, ProjectExecutionScopeProject:
		return scope, true
	default:
		return "", false
	}
}

func NormalizeProjectExecutionState(value string) (string, bool) {
	switch state := strings.ToLower(strings.TrimSpace(value)); state {
	case "":
		return ProjectExecutionOpen, true
	case ProjectExecutionOpen,
		ProjectExecutionRunning,
		ProjectExecutionPaused,
		ProjectExecutionDone,
		ProjectExecutionStopped,
		ProjectExecutionExhausted,
		ProjectExecutionBlocked:
		return state, true
	default:
		return "", false
	}
}

func NormalizeProjectOutcomeState(value string) (string, bool) {
	switch state := strings.ToLower(strings.TrimSpace(value)); state {
	case "":
		return ProjectOutcomeUnknown, true
	case ProjectOutcomeUnknown,
		ProjectOutcomeClean,
		ProjectOutcomeSuspicious,
		ProjectOutcomeConfirmed:
		return state, true
	default:
		return "", false
	}
}

func projectExecutionStateFromStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "untested":
		return ProjectExecutionOpen
	case "running":
		return ProjectExecutionRunning
	case "paused":
		return ProjectExecutionPaused
	case "blocked":
		return ProjectExecutionBlocked
	case "stopped":
		return ProjectExecutionStopped
	case "exhausted":
		return ProjectExecutionExhausted
	case "tested_clean", "suspicious", "confirmed":
		return ProjectExecutionDone
	default:
		return ProjectExecutionOpen
	}
}

func projectOutcomeStateFromStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "tested_clean":
		return ProjectOutcomeClean
	case "suspicious":
		return ProjectOutcomeSuspicious
	case "confirmed":
		return ProjectOutcomeConfirmed
	default:
		return ProjectOutcomeUnknown
	}
}

func ProjectStatusFromExecution(executionState, outcomeState string) string {
	switch executionState {
	case ProjectExecutionOpen:
		return "untested"
	case ProjectExecutionRunning:
		return "running"
	case ProjectExecutionPaused:
		return "paused"
	case ProjectExecutionStopped:
		return "stopped"
	case ProjectExecutionExhausted:
		return "exhausted"
	case ProjectExecutionBlocked:
		return "blocked"
	case ProjectExecutionDone:
		switch outcomeState {
		case ProjectOutcomeConfirmed:
			return "confirmed"
		case ProjectOutcomeSuspicious:
			return "suspicious"
		default:
			return "tested_clean"
		}
	default:
		return "untested"
	}
}

const projectTestResultColumns = `id, project_id, asset_id, execution_scope, scope_key, dimension, technique, status,
	execution_state, outcome_state, state_reason, failure_category,
	result, evidence, evidence_refs, confidence, finding_id, intent_id,
	coverage_key, coverage_spec, work_profile, profile_version, surface_kind,
	resource_class, coverage_schema, evidence_schema,
	rationale, expected_evidence, analysis_phase, requires_json, produces_json,
	priority, parent_finding_id, attempts, required,
	last_worker_session_id, last_started_at, last_finished_at, created_at, updated_at,
	origin_conversation_id, origin_run_id`

func scanProjectTestResult(scanner rowScanner) (ProjectTestResult, error) {
	var item ProjectTestResult
	var evidenceRefs string
	var requiresJSON, producesJSON string
	var lastStartedAt, lastFinishedAt int64
	var createdAt int64
	var updatedAt int64
	err := scanner.Scan(
		&item.ID,
		&item.ProjectID,
		&item.AssetID,
		&item.ExecutionScope,
		&item.ScopeKey,
		&item.Dimension,
		&item.Technique,
		&item.Status,
		&item.ExecutionState,
		&item.OutcomeState,
		&item.StateReason,
		&item.FailureCategory,
		&item.Result,
		&item.Evidence,
		&evidenceRefs,
		&item.Confidence,
		&item.FindingID,
		&item.IntentID,
		&item.CoverageKey,
		&item.CoverageSpec,
		&item.WorkProfile,
		&item.ProfileVersion,
		&item.SurfaceKind,
		&item.ResourceClass,
		&item.CoverageSchema,
		&item.EvidenceSchema,
		&item.Rationale,
		&item.Expected,
		&item.AnalysisPhase,
		&requiresJSON,
		&producesJSON,
		&item.Priority,
		&item.ParentID,
		&item.Attempts,
		&item.Required,
		&item.LastWorkerSessionID,
		&lastStartedAt,
		&lastFinishedAt,
		&createdAt,
		&updatedAt,
		&item.OriginConversationID,
		&item.OriginRunID,
	)
	if err != nil {
		return item, err
	}
	item.EvidenceRefs = decodeEvidenceRefs(evidenceRefs)
	item.Requires = decodeEvidenceRefs(requiresJSON)
	item.Produces = decodeEvidenceRefs(producesJSON)
	item.CoverageCaseID = coverageCaseIDFromNormalizedSpec(item.CoverageSpec)
	item.RequiredSpecified = true
	if lastStartedAt > 0 {
		item.LastStartedAt = time.Unix(lastStartedAt, 0).UTC()
	}
	if lastFinishedAt > 0 {
		item.LastFinishedAt = time.Unix(lastFinishedAt, 0).UTC()
	}
	item.CreatedAt = time.Unix(createdAt, 0)
	item.UpdatedAt = time.Unix(updatedAt, 0)
	return item, nil
}

type projectTestResultExecer interface {
	ExecContext(context.Context, string, ...interface{}) (sql.Result, error)
	QueryRowContext(context.Context, string, ...interface{}) *sql.Row
}

func (db *DB) UpsertProjectTestResult(
	ctx context.Context,
	item ProjectTestResult,
) (*ProjectTestResult, error) {
	saved, err := upsertProjectTestResult(ctx, db, item)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(saved.CoverageKey) != "" {
		return db.GetProjectTestResultByCoverageKey(
			ctx,
			saved.ProjectID,
			saved.AssetID,
			saved.CoverageKey,
		)
	}
	return db.GetProjectTestResult(
		ctx,
		saved.ProjectID,
		saved.AssetID,
		saved.Dimension,
		saved.Technique,
	)
}

func (db *DB) GetProjectTestResultByCoverageKey(
	ctx context.Context,
	projectID string,
	assetID string,
	coverageKey string,
) (*ProjectTestResult, error) {
	row := db.QueryRowContext(
		ctx,
		`SELECT `+projectTestResultColumns+`
		 FROM project_test_results
		 WHERE project_id = ? AND asset_id = ? AND coverage_key = ?`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
		strings.TrimSpace(coverageKey),
	)
	item, err := scanProjectTestResult(row)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func inferProjectExecutionScope(
	ctx context.Context,
	querier projectTestResultExecer,
	item *ProjectTestResult,
) {
	if item == nil {
		return
	}
	assetID := strings.TrimSpace(item.AssetID)
	scope := ""
	if assetID != "" {
		var kind string
		err := querier.QueryRowContext(
			ctx,
			`SELECT kind FROM assets
			 WHERE id = ? AND project_id = ?`,
			assetID,
			strings.TrimSpace(item.ProjectID),
		).Scan(&kind)
		if err == nil {
			switch strings.ToLower(strings.TrimSpace(kind)) {
			case "url", "domain", "ip", "host":
				scope = ProjectExecutionScopeWebAsset
			case "source", "artifact":
				scope = ProjectExecutionScopeArtifact
			}
		}
	} else {
		switch item.WorkProfile {
		case "source_audit", "binary_static", "binary_dynamic":
			scope = ProjectExecutionScopeArtifact
		default:
			if strings.TrimSpace(item.AnalysisPhase) != "" {
				scope = ProjectExecutionScopeArtifact
			}
		}
	}
	if scope == "" {
		scope = ProjectExecutionScopeProject
	}
	item.ExecutionScope = scope
	if strings.TrimSpace(item.ScopeKey) == "" {
		switch scope {
		case ProjectExecutionScopeWebAsset, ProjectExecutionScopeArtifact:
			if assetID != "" {
				item.ScopeKey = "asset:" + assetID
			}
		}
		if item.ScopeKey == "" && scope == ProjectExecutionScopeArtifact {
			item.ScopeKey = "artifact:project:" + strings.TrimSpace(item.ProjectID)
		}
		if item.ScopeKey == "" {
			item.ScopeKey = "project:" + strings.TrimSpace(item.ProjectID)
		}
	}
}

func upsertProjectTestResult(
	ctx context.Context,
	execer projectTestResultExecer,
	item ProjectTestResult,
) (ProjectTestResult, error) {
	item.ProjectID = strings.TrimSpace(item.ProjectID)
	item.AssetID = strings.TrimSpace(item.AssetID)
	item.ExecutionScope = strings.ToLower(strings.TrimSpace(item.ExecutionScope))
	item.ScopeKey = strings.TrimSpace(item.ScopeKey)
	item.Dimension = strings.TrimSpace(item.Dimension)
	item.Technique = strings.TrimSpace(item.Technique)
	item.Result = strings.TrimSpace(item.Result)
	item.Evidence = strings.TrimSpace(item.Evidence)
	item.FindingID = strings.TrimSpace(item.FindingID)
	item.IntentID = strings.TrimSpace(item.IntentID)
	item.OriginConversationID = strings.TrimSpace(item.OriginConversationID)
	item.OriginRunID = strings.TrimSpace(item.OriginRunID)
	item.Rationale = strings.TrimSpace(item.Rationale)
	item.Expected = strings.TrimSpace(item.Expected)
	item.ParentID = strings.TrimSpace(item.ParentID)
	item.StateReason = strings.TrimSpace(item.StateReason)
	item.FailureCategory = NormalizeFailureCategory(item.FailureCategory)
	item.LastWorkerSessionID = strings.TrimSpace(item.LastWorkerSessionID)
	item.CoverageKey = strings.TrimSpace(item.CoverageKey)
	item.CoverageSpec = strings.TrimSpace(item.CoverageSpec)
	item.WorkProfile = strings.ToLower(strings.TrimSpace(item.WorkProfile))
	if item.WorkProfile == "" {
		item.WorkProfile = "legacy_auto"
	}
	item.SurfaceKind = strings.ToLower(strings.TrimSpace(item.SurfaceKind))
	item.ResourceClass = strings.ToLower(strings.TrimSpace(item.ResourceClass))
	if item.ResourceClass == "" {
		item.ResourceClass = "network"
	}
	item.CoverageSchema = strings.TrimSpace(item.CoverageSchema)
	item.EvidenceSchema = strings.TrimSpace(item.EvidenceSchema)
	if item.ExecutionScope == "" {
		inferProjectExecutionScope(ctx, execer, &item)
	}
	if item.ExecutionScope != "" {
		scope, ok := NormalizeProjectExecutionScope(item.ExecutionScope)
		if !ok {
			return ProjectTestResult{}, fmt.Errorf("执行域不合法")
		}
		item.ExecutionScope = scope
	}
	coverageKey, coverageSpec, err := NormalizeProjectTestCoverage(item.CoverageSpec, item.Technique)
	if err != nil {
		return ProjectTestResult{}, err
	}
	if item.CoverageSpec != "" {
		item.CoverageKey = coverageKey
		item.CoverageSpec = coverageSpec
		item.CoverageCaseID = coverageCaseIDFromNormalizedSpec(coverageSpec)
	} else if item.CoverageKey != "" {
		return ProjectTestResult{}, fmt.Errorf("coverage_key 存在时 coverage_spec 不能为空")
	}
	rawStatus := strings.TrimSpace(item.Status)
	rawExecution := strings.TrimSpace(item.ExecutionState)
	rawOutcome := strings.TrimSpace(item.OutcomeState)
	var (
		status      string
		execution   string
		outcome     string
		statusOK    bool
		executionOK bool
		outcomeOK   bool
	)
	if rawExecution == "" && rawOutcome == "" {
		status, statusOK = NormalizeProjectTestResultStatus(rawStatus)
		if !statusOK {
			return ProjectTestResult{}, fmt.Errorf("测试状态不合法")
		}
		execution = projectExecutionStateFromStatus(status)
		outcome = projectOutcomeStateFromStatus(status)
	} else {
		execution, executionOK = NormalizeProjectExecutionState(rawExecution)
		outcome, outcomeOK = NormalizeProjectOutcomeState(rawOutcome)
		if !executionOK || !outcomeOK {
			return ProjectTestResult{}, fmt.Errorf("测试执行状态或结果状态不合法")
		}
		status = ProjectStatusFromExecution(execution, outcome)
		if rawStatus != "" && rawStatus != status {
			if normalized, ok := NormalizeProjectTestResultStatus(rawStatus); ok &&
				normalized != "untested" && normalized != "running" {
				status = normalized
				execution = projectExecutionStateFromStatus(normalized)
				outcome = projectOutcomeStateFromStatus(normalized)
			}
		}
	}
	if item.ProjectID == "" || item.Dimension == "" {
		return ProjectTestResult{}, fmt.Errorf("项目和测试维度不能为空")
	}
	if item.Confidence < 0 {
		item.Confidence = 0
	}
	if item.Confidence > 100 {
		item.Confidence = 100
	}
	if item.Priority < 0 {
		item.Priority = 0
	}
	if item.Priority > 100 {
		item.Priority = 100
	}
	if item.Attempts < 0 {
		item.Attempts = 0
	}
	if !item.Required && !item.RequiredSpecified && strings.TrimSpace(item.ParentID) == "" {
		item.Required = true
	}
	evidenceRefs, err := encodeEvidenceRefs(item.EvidenceRefs)
	if err != nil {
		return ProjectTestResult{}, err
	}
	requiresJSON, err := encodeEvidenceRefs(item.Requires)
	if err != nil {
		return ProjectTestResult{}, err
	}
	producesJSON, err := encodeEvidenceRefs(item.Produces)
	if err != nil {
		return ProjectTestResult{}, err
	}
	now := time.Now().UTC()
	if item.ID == "" {
		item.ID = newID()
	}
	if item.CreatedAt.IsZero() {
		item.CreatedAt = now
	}
	if execution == ProjectExecutionRunning && item.LastStartedAt.IsZero() {
		item.LastStartedAt = now
	}
	if isTerminalExecutionState(execution) && item.LastFinishedAt.IsZero() {
		item.LastFinishedAt = now
	}
	item.Status = status
	item.ExecutionState = execution
	item.OutcomeState = outcome
	item.CoverageCaseID = coverageCaseIDFromNormalizedSpec(item.CoverageSpec)
	item.UpdatedAt = now
	_, err = execer.ExecContext(
		ctx,
		`INSERT INTO project_test_results (
			id, project_id, asset_id, execution_scope, scope_key, dimension, technique, status,
			execution_state, outcome_state, state_reason, failure_category, result,
			evidence, evidence_refs, confidence, finding_id, intent_id,
			coverage_key, coverage_spec, work_profile, profile_version, surface_kind,
			resource_class, coverage_schema, evidence_schema,
			rationale, expected_evidence, analysis_phase, requires_json, produces_json,
			priority, parent_finding_id, attempts,
			required, last_worker_session_id, last_started_at, last_finished_at,
			created_at, updated_at, origin_conversation_id, origin_run_id
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT DO UPDATE SET
			status = CASE
				WHEN project_test_results.status = 'stopped'
					AND project_test_results.state_reason = 'user_asset_stopped'
				THEN 'stopped'
				WHEN project_test_results.status IN ('tested_clean', 'confirmed', 'blocked', 'suspicious', 'stopped', 'exhausted')
					AND excluded.status IN ('untested', 'running')
				THEN project_test_results.status
				ELSE excluded.status
			END,
			execution_state = CASE
				WHEN project_test_results.status = 'stopped'
					AND project_test_results.state_reason = 'user_asset_stopped'
				THEN 'stopped'
				WHEN project_test_results.execution_state IN ('done', 'blocked', 'stopped', 'exhausted')
					AND excluded.execution_state IN ('open', 'running')
				THEN project_test_results.execution_state
				ELSE excluded.execution_state
			END,
			execution_scope = CASE
				WHEN project_test_results.execution_scope <> '' THEN project_test_results.execution_scope
				WHEN excluded.execution_scope <> '' THEN excluded.execution_scope
				ELSE ''
			END,
			scope_key = CASE
				WHEN project_test_results.scope_key <> '' THEN project_test_results.scope_key
				WHEN excluded.scope_key <> '' THEN excluded.scope_key
				ELSE ''
			END,
			outcome_state = CASE
				WHEN project_test_results.status = 'stopped'
					AND project_test_results.state_reason = 'user_asset_stopped'
				THEN project_test_results.outcome_state
				WHEN project_test_results.outcome_state = 'confirmed' THEN 'confirmed'
				WHEN project_test_results.outcome_state = 'suspicious' AND excluded.outcome_state IN ('unknown', 'clean')
				THEN 'suspicious'
				WHEN project_test_results.outcome_state = 'clean' AND excluded.outcome_state = 'unknown'
				THEN 'clean'
				ELSE excluded.outcome_state
			END,
			state_reason = CASE
				WHEN project_test_results.status = 'stopped'
					AND project_test_results.state_reason = 'user_asset_stopped'
				THEN project_test_results.state_reason
				WHEN excluded.state_reason <> '' THEN excluded.state_reason
				ELSE project_test_results.state_reason
			END,
			failure_category = CASE
				WHEN excluded.failure_category <> '' THEN excluded.failure_category
				WHEN excluded.execution_state IN ('open', 'running', 'done') THEN ''
				ELSE project_test_results.failure_category
			END,
			result = CASE
				WHEN project_test_results.status = 'stopped'
					AND project_test_results.state_reason = 'user_asset_stopped'
				THEN project_test_results.result
				WHEN excluded.result = '' THEN project_test_results.result
				ELSE excluded.result
			END,
			evidence = CASE
				WHEN project_test_results.status = 'stopped'
					AND project_test_results.state_reason = 'user_asset_stopped'
				THEN project_test_results.evidence
				WHEN excluded.evidence = '' THEN project_test_results.evidence
				ELSE excluded.evidence
			END,
			evidence_refs = CASE
				WHEN project_test_results.status = 'stopped'
					AND project_test_results.state_reason = 'user_asset_stopped'
				THEN project_test_results.evidence_refs
				WHEN excluded.evidence_refs IN ('', '[]') THEN project_test_results.evidence_refs
				ELSE excluded.evidence_refs
			END,
			confidence = CASE
				WHEN project_test_results.status = 'stopped'
					AND project_test_results.state_reason = 'user_asset_stopped'
				THEN project_test_results.confidence
				WHEN excluded.confidence > project_test_results.confidence THEN excluded.confidence
				ELSE project_test_results.confidence
			END,
			finding_id = CASE
				WHEN project_test_results.status = 'stopped'
					AND project_test_results.state_reason = 'user_asset_stopped'
				THEN project_test_results.finding_id
				WHEN excluded.finding_id <> '' THEN excluded.finding_id
				ELSE project_test_results.finding_id
			END,
			intent_id = CASE
				WHEN excluded.intent_id <> '' THEN excluded.intent_id
				ELSE project_test_results.intent_id
			END,
			coverage_key = CASE
				WHEN excluded.coverage_key <> '' THEN excluded.coverage_key
				ELSE project_test_results.coverage_key
			END,
			coverage_spec = CASE
				WHEN excluded.coverage_spec NOT IN ('', '{}') THEN excluded.coverage_spec
				ELSE project_test_results.coverage_spec
			END,
			work_profile = CASE
				WHEN excluded.work_profile <> 'legacy_auto' THEN excluded.work_profile
				ELSE project_test_results.work_profile
			END,
			profile_version = CASE
				WHEN excluded.profile_version > 0 THEN excluded.profile_version
				ELSE project_test_results.profile_version
			END,
			surface_kind = CASE
				WHEN excluded.surface_kind <> '' THEN excluded.surface_kind
				ELSE project_test_results.surface_kind
			END,
			resource_class = CASE
				WHEN excluded.resource_class <> 'network' THEN excluded.resource_class
				ELSE project_test_results.resource_class
			END,
			coverage_schema = CASE
				WHEN excluded.coverage_schema <> '' THEN excluded.coverage_schema
				ELSE project_test_results.coverage_schema
			END,
			evidence_schema = CASE
				WHEN excluded.evidence_schema <> '' THEN excluded.evidence_schema
				ELSE project_test_results.evidence_schema
			END,
			rationale = CASE
				WHEN excluded.rationale <> '' THEN excluded.rationale
				ELSE project_test_results.rationale
			END,
			expected_evidence = CASE
				WHEN excluded.expected_evidence <> '' THEN excluded.expected_evidence
				ELSE project_test_results.expected_evidence
			END,
			analysis_phase = CASE
				WHEN excluded.analysis_phase <> '' THEN excluded.analysis_phase
				ELSE project_test_results.analysis_phase
			END,
			requires_json = CASE
				WHEN excluded.requires_json NOT IN ('', '[]') THEN excluded.requires_json
				ELSE project_test_results.requires_json
			END,
			produces_json = CASE
				WHEN excluded.produces_json NOT IN ('', '[]') THEN excluded.produces_json
				ELSE project_test_results.produces_json
			END,
			priority = CASE
				WHEN excluded.priority > project_test_results.priority THEN excluded.priority
				ELSE project_test_results.priority
			END,
			parent_finding_id = CASE
				WHEN excluded.parent_finding_id <> '' THEN excluded.parent_finding_id
				ELSE project_test_results.parent_finding_id
			END,
			attempts = CASE
				WHEN excluded.attempts > project_test_results.attempts THEN excluded.attempts
				ELSE project_test_results.attempts
			END,
			required = CASE
				WHEN project_test_results.required = 1 THEN 1
				ELSE excluded.required
			END,
			last_worker_session_id = CASE
				WHEN excluded.last_worker_session_id <> '' THEN excluded.last_worker_session_id
				ELSE project_test_results.last_worker_session_id
			END,
			last_started_at = CASE
				WHEN excluded.last_started_at > project_test_results.last_started_at
				THEN excluded.last_started_at
				ELSE project_test_results.last_started_at
			END,
			last_finished_at = CASE
				WHEN project_test_results.status = 'stopped'
					AND project_test_results.state_reason = 'user_asset_stopped'
				THEN project_test_results.last_finished_at
				WHEN excluded.last_finished_at > project_test_results.last_finished_at
				THEN excluded.last_finished_at
				ELSE project_test_results.last_finished_at
			END,
			origin_conversation_id = CASE
				WHEN project_test_results.origin_conversation_id <> ''
				THEN project_test_results.origin_conversation_id
				ELSE excluded.origin_conversation_id
			END,
			origin_run_id = CASE
				WHEN project_test_results.origin_run_id <> ''
				THEN project_test_results.origin_run_id
				ELSE excluded.origin_run_id
			END,
			updated_at = CASE
				WHEN project_test_results.status = 'stopped'
					AND project_test_results.state_reason = 'user_asset_stopped'
				THEN project_test_results.updated_at
				ELSE excluded.updated_at
			END`,
		item.ID,
		item.ProjectID,
		item.AssetID,
		item.ExecutionScope,
		item.ScopeKey,
		item.Dimension,
		item.Technique,
		status,
		execution,
		outcome,
		item.StateReason,
		item.FailureCategory,
		item.Result,
		item.Evidence,
		evidenceRefs,
		item.Confidence,
		item.FindingID,
		item.IntentID,
		item.CoverageKey,
		item.CoverageSpec,
		item.WorkProfile,
		item.ProfileVersion,
		item.SurfaceKind,
		item.ResourceClass,
		item.CoverageSchema,
		item.EvidenceSchema,
		item.Rationale,
		item.Expected,
		item.AnalysisPhase,
		requiresJSON,
		producesJSON,
		item.Priority,
		item.ParentID,
		item.Attempts,
		boolToInt(item.Required),
		item.LastWorkerSessionID,
		zeroTimeUnix(item.LastStartedAt),
		zeroTimeUnix(item.LastFinishedAt),
		item.CreatedAt.Unix(),
		item.UpdatedAt.Unix(),
		item.OriginConversationID,
		item.OriginRunID,
	)
	if err != nil {
		return ProjectTestResult{}, err
	}
	return item, nil
}

func (db *DB) GetProjectTestResult(
	ctx context.Context,
	projectID string,
	assetID string,
	dimension string,
	technique string,
) (*ProjectTestResult, error) {
	row := db.QueryRowContext(
		ctx,
		`SELECT `+projectTestResultColumns+`
		 FROM project_test_results
		 WHERE project_id = ? AND asset_id = ? AND dimension = ? AND technique = ?`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
		strings.TrimSpace(dimension),
		strings.TrimSpace(technique),
	)
	item, err := scanProjectTestResult(row)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (db *DB) ListProjectTestResults(
	ctx context.Context,
	projectID string,
	limit int,
) ([]ProjectTestResult, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("项目不能为空")
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT `+projectTestResultColumns+`
		 FROM project_test_results
		 WHERE project_id = ?
		 ORDER BY updated_at DESC, id DESC
		 LIMIT ?`,
		projectID,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectTestResult, 0)
	for rows.Next() {
		item, scanErr := scanProjectTestResult(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) ListProjectTestResultsForDedupe(
	ctx context.Context,
	projectID string,
	assetID string,
	limit int,
) ([]ProjectTestResult, error) {
	projectID = strings.TrimSpace(projectID)
	assetID = strings.TrimSpace(assetID)
	if projectID == "" {
		return nil, fmt.Errorf("项目不能为空")
	}
	if limit <= 0 || limit > 10000 {
		limit = 5000
	}
	query := `SELECT ` + projectTestResultColumns + `
		FROM project_test_results
		WHERE project_id = ?`
	args := []interface{}{projectID}
	if assetID != "" {
		query += ` AND asset_id = ?`
		args = append(args, assetID)
	}
	query += ` ORDER BY updated_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectTestResult, 0)
	for rows.Next() {
		item, scanErr := scanProjectTestResult(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) ListDependencyBlockedProjectHypotheses(
	ctx context.Context,
	projectID string,
	assetID string,
	factKey string,
) ([]ProjectTestResult, error) {
	rows, err := db.QueryContext(
		ctx,
		`SELECT `+projectTestResultColumns+`
		 FROM project_test_results
		 WHERE project_id = ?
		   AND asset_id = ?
		   AND status = 'blocked'
		   AND execution_state = 'blocked'
		   AND (
		     state_reason LIKE 'dependency_wait:%'
		     OR state_reason LIKE 'dependency_reevaluation:%'
		   )
		   AND requires_json NOT IN ('', '[]')
		   AND EXISTS (
		     SELECT 1
		     FROM json_each(
		       CASE WHEN json_valid(project_test_results.requires_json)
		            THEN project_test_results.requires_json ELSE '[]' END
		     )
		     WHERE value = ?
		   )
		 ORDER BY priority DESC, created_at ASC`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
		strings.TrimSpace(factKey),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectTestResult, 0)
	for rows.Next() {
		item, scanErr := scanProjectTestResult(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) ProjectFactKeyUsedByAuditDAG(
	ctx context.Context,
	projectID string,
	factKey string,
) (bool, error) {
	var used bool
	err := db.QueryRowContext(
		ctx,
		`SELECT EXISTS (
		   SELECT 1
		   FROM project_test_results
		   WHERE project_id = ?
		     AND (
		       EXISTS (
		         SELECT 1
		         FROM json_each(
		           CASE WHEN json_valid(project_test_results.requires_json)
		                THEN project_test_results.requires_json ELSE '[]' END
		         )
		         WHERE value = ?
		       )
		       OR EXISTS (
		         SELECT 1
		         FROM json_each(
		           CASE WHEN json_valid(project_test_results.produces_json)
		                THEN project_test_results.produces_json ELSE '[]' END
		         )
		         WHERE value = ?
		       )
		     )
		 )`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(factKey),
		strings.TrimSpace(factKey),
	).Scan(&used)
	return used, err
}

func (db *DB) ProjectIntentProducesFactKey(
	ctx context.Context,
	projectID string,
	assetID string,
	intentID string,
	factKey string,
) (bool, error) {
	var produced bool
	err := db.QueryRowContext(
		ctx,
		`SELECT CASE WHEN COUNT(*) = 1 AND MAX(intent_id) = ? THEN 1 ELSE 0 END
		 FROM (
		   SELECT intent_id
		   FROM project_test_results
		   WHERE project_id = ?
		     AND asset_id = ?
		     AND status NOT IN ('blocked', 'stopped')
		     AND execution_state NOT IN ('blocked', 'stopped')
		     AND EXISTS (
		       SELECT 1
		       FROM json_each(
		         CASE WHEN json_valid(project_test_results.produces_json)
		              THEN project_test_results.produces_json ELSE '[]' END
		       )
		       WHERE value = ?
		     )
		 )`,
		strings.TrimSpace(intentID),
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
		strings.TrimSpace(factKey),
	).Scan(&produced)
	return produced, err
}

func (db *DB) AppendProjectHypothesisProducedFacts(
	ctx context.Context,
	projectID string,
	assetID string,
	intentID string,
	factKeys []string,
) (bool, error) {
	projectID = strings.TrimSpace(projectID)
	assetID = strings.TrimSpace(assetID)
	intentID = strings.TrimSpace(intentID)
	if projectID == "" || intentID == "" {
		return false, fmt.Errorf("项目和 intent 不能为空")
	}
	keys := normalizeEvidenceRefs(factKeys)
	if len(keys) == 0 {
		return false, nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	var hypothesisID, producesJSON string
	if err := tx.QueryRowContext(
		ctx,
		`SELECT id, produces_json
		 FROM project_test_results
		 WHERE project_id = ?
		   AND asset_id = ?
		   AND intent_id = ?
		   AND status NOT IN ('blocked', 'stopped')
		   AND execution_state NOT IN ('blocked', 'stopped')
		 LIMIT 1`,
		projectID,
		assetID,
		intentID,
	).Scan(&hypothesisID, &producesJSON); err != nil {
		if err == sql.ErrNoRows {
			return false, nil
		}
		return false, err
	}
	produced := decodeEvidenceRefs(producesJSON)
	merged := append([]string(nil), produced...)
	seen := make(map[string]bool, len(merged)+len(keys))
	for _, key := range merged {
		seen[strings.TrimSpace(key)] = true
	}
	changed := false
	for _, key := range keys {
		if seen[key] {
			continue
		}
		seen[key] = true
		merged = append(merged, key)
		changed = true
	}
	if !changed {
		return false, nil
	}
	encoded, err := encodeEvidenceRefs(merged)
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET produces_json = ?, updated_at = ?
		 WHERE project_id = ? AND id = ?`,
		encoded,
		time.Now().UTC().Unix(),
		projectID,
		hypothesisID,
	); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (db *DB) ReconcileAuditFactProducerDeclarations(ctx context.Context) (int, error) {
	const metadataKey = "audit_fact_producer_declarations_reconciled_v2"
	if value, ok, err := db.getAppMetadata(ctx, metadataKey); err != nil {
		return 0, err
	} else if ok && strings.TrimSpace(value) == "1" {
		return 0, nil
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT `+projectFactSelectColumns+`
		 FROM project_facts fact
		 WHERE fact.valid_to = 0
		   AND fact.superseded_by = ''
		   AND fact.tainted = 0
		   AND fact.confidence >= 70
		   AND TRIM(fact.body) <> ''
		   AND TRIM(fact.evidence) <> ''
		   AND fact.contradicted_by = ''
		   AND fact.conflict_reason = ''
		   AND fact.relation LIKE '%intent:%'
		   AND (
		     fact.key LIKE '%/inventory'
		     OR EXISTS (
		       SELECT 1
		       FROM project_test_results dependency
		       WHERE dependency.project_id = fact.project_id
		         AND dependency.asset_id = fact.asset_id
		         AND EXISTS (
		           SELECT 1
		           FROM json_each(
		             CASE WHEN json_valid(dependency.requires_json)
		                  THEN dependency.requires_json ELSE '[]' END
		           )
		           WHERE value = fact.key
		         )
		     )
		   )`,
	)
	if err != nil {
		return 0, err
	}
	facts := make([]ProjectFact, 0)
	for rows.Next() {
		item, scanErr := scanProjectFact(rows)
		if scanErr != nil {
			_ = rows.Close()
			return 0, scanErr
		}
		facts = append(facts, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	_ = rows.Close()

	changedByProject := map[string]int{}
	for _, fact := range facts {
		for _, token := range strings.Fields(fact.Relation) {
			intentID := strings.TrimSpace(strings.TrimPrefix(token, "intent:"))
			if intentID == token || intentID == "" {
				continue
			}
			changed, appendErr := db.AppendProjectHypothesisProducedFacts(
				ctx,
				fact.ProjectID,
				fact.AssetID,
				intentID,
				[]string{fact.Key},
			)
			if appendErr != nil {
				return 0, appendErr
			}
			if changed {
				changedByProject[fact.ProjectID]++
			}
		}
	}
	total := 0
	for projectID, count := range changedByProject {
		total += count
		if err := db.AddAuditLog(ctx, AuditLog{
			UserID:       "",
			Username:     "system:audit-dag-migration",
			Action:       "audit_dag.producer_declarations_reconciled",
			ResourceType: "project",
			ResourceID:   projectID,
			Result:       "success",
			Detail:       fmt.Sprintf("updated_hypotheses=%d", count),
		}); err != nil {
			return total, err
		}
	}
	if err := db.setAppMetadata(ctx, metadataKey, "1"); err != nil {
		return total, err
	}
	return total, nil
}

func (db *DB) ReleaseProjectHypothesisDependencies(
	ctx context.Context,
	projectID string,
	hypothesisID string,
	intentID string,
) (bool, error) {
	projectID = strings.TrimSpace(projectID)
	hypothesisID = strings.TrimSpace(hypothesisID)
	intentID = strings.TrimSpace(intentID)
	if projectID == "" || hypothesisID == "" {
		return false, fmt.Errorf("项目和假设不能为空")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC()
	var assetID, stateReason, requiresJSON string
	if err := tx.QueryRowContext(
		ctx,
		`SELECT asset_id, state_reason, requires_json
		 FROM project_test_results
		 WHERE project_id = ? AND id = ?`,
		projectID,
		hypothesisID,
	).Scan(&assetID, &stateReason, &requiresJSON); err != nil {
		return false, err
	}
	stateReason = strings.ToLower(strings.TrimSpace(stateReason))
	if !strings.HasPrefix(stateReason, "dependency_wait:") &&
		!strings.HasPrefix(stateReason, "dependency_reevaluation:") {
		return false, nil
	}
	if strings.TrimSpace(assetID) != "" {
		var workState string
		err := tx.QueryRowContext(
			ctx,
			`SELECT work_state
			 FROM project_asset_work
			 WHERE project_id = ? AND asset_id = ?
			 LIMIT 1`,
			projectID,
			assetID,
		).Scan(&workState)
		if err != nil && err != sql.ErrNoRows {
			return false, err
		}
		switch strings.ToLower(strings.TrimSpace(workState)) {
		case AssetWorkBlocked, AssetWorkAwaitingUser:
			return false, nil
		}
	}
	ready, err := auditDependenciesReady(
		ctx,
		tx,
		projectID,
		assetID,
		requiresJSON,
	)
	if err != nil {
		return false, err
	}
	if !ready {
		return false, nil
	}
	result, err := tx.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET status = 'untested',
		     execution_state = 'open',
		     outcome_state = 'unknown',
		     state_reason = 'dependency_satisfied',
		     updated_at = ?
		 WHERE project_id = ? AND id = ?
		   AND status = 'blocked'
		   AND execution_state = 'blocked'
		   AND (
		     state_reason LIKE 'dependency_wait:%'
		     OR state_reason LIKE 'dependency_reevaluation:%'
		   )`,
		now.Unix(),
		projectID,
		hypothesisID,
	)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if affected == 0 {
		return false, nil
	}
	if intentID != "" {
		result, err := tx.ExecContext(
			ctx,
			`UPDATE project_graph_nodes
			 SET status = 'open', updated_at = ?
			 WHERE project_id = ? AND id = ? AND kind = 'intent' AND status = 'blocked'`,
			now.Unix(),
			projectID,
			intentID,
		)
		if err != nil {
			return false, err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return false, err
		}
		if affected == 0 {
			var status string
			if err := tx.QueryRowContext(
				ctx,
				`SELECT status FROM project_graph_nodes
				 WHERE project_id = ? AND id = ? AND kind = 'intent'`,
				projectID,
				intentID,
			).Scan(&status); err != nil {
				return false, err
			}
			if status != "open" {
				return false, fmt.Errorf("解锁依赖时意图节点状态不同步: %s", status)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// ReblockProjectHypothesesForInvalidDependency keeps not-yet-executed tasks
// from running on a fact that was superseded, disputed, tainted or downgraded.
func (db *DB) ReblockProjectHypothesesForInvalidDependency(
	ctx context.Context,
	projectID string,
	assetID string,
	factKey string,
) ([]ProjectTestResult, error) {
	projectID = strings.TrimSpace(projectID)
	assetID = strings.TrimSpace(assetID)
	factKey = strings.TrimSpace(factKey)
	if projectID == "" || factKey == "" {
		return nil, nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(
		ctx,
		`SELECT id, intent_id, requires_json, status, state_reason
		 FROM project_test_results
		 WHERE project_id = ?
		   AND asset_id = ?
		   AND status IN ('untested', 'paused')
		   AND LOWER(state_reason) NOT LIKE 'user_%'
		   AND EXISTS (
		     SELECT 1
		     FROM json_each(
		       CASE WHEN json_valid(project_test_results.requires_json)
		            THEN project_test_results.requires_json ELSE '[]' END
		     )
		     WHERE value = ?
		   )
		 ORDER BY priority DESC, created_at ASC`,
		projectID,
		assetID,
		factKey,
	)
	if err != nil {
		return nil, err
	}
	type candidate struct {
		id, intentID, requiresJSON, status, stateReason string
	}
	candidates := make([]candidate, 0)
	for rows.Next() {
		var item candidate
		if err := rows.Scan(
			&item.id,
			&item.intentID,
			&item.requiresJSON,
			&item.status,
			&item.stateReason,
		); err != nil {
			_ = rows.Close()
			return nil, err
		}
		candidates = append(candidates, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	now := time.Now().UTC()
	updated := make([]ProjectTestResult, 0)
	for _, item := range candidates {
		ready, readyErr := auditDependenciesReady(
			ctx,
			tx,
			projectID,
			assetID,
			item.requiresJSON,
		)
		if readyErr != nil {
			return nil, readyErr
		}
		if ready {
			continue
		}
		missing, missingErr := missingProjectDependencyKeys(
			ctx,
			tx,
			projectID,
			assetID,
			item.requiresJSON,
		)
		if missingErr != nil {
			return nil, missingErr
		}
		reason := "dependency_reevaluation:" + strings.Join(missing, ",")
		result, updateErr := tx.ExecContext(
			ctx,
			`UPDATE project_test_results
			 SET status = 'blocked',
			     execution_state = 'blocked',
			     outcome_state = 'unknown',
			     state_reason = ?,
			     failure_category = ?,
			     updated_at = ?
			 WHERE project_id = ? AND id = ?
			   AND status IN ('untested', 'paused')
			   AND LOWER(state_reason) NOT LIKE 'user_%'`,
			reason,
			FailureCategoryDependencyMissing,
			now.Unix(),
			projectID,
			item.id,
		)
		if updateErr != nil {
			return nil, updateErr
		}
		affected, affectedErr := result.RowsAffected()
		if affectedErr != nil {
			return nil, affectedErr
		}
		if affected == 0 {
			continue
		}
		if item.intentID != "" {
			if _, updateErr := tx.ExecContext(
				ctx,
				`UPDATE project_graph_nodes
				 SET status = 'blocked', updated_at = ?
				 WHERE project_id = ? AND id = ? AND kind = 'intent'
				   AND status IN ('open', 'paused')`,
				now.Unix(),
				projectID,
				item.intentID,
			); updateErr != nil {
				return nil, updateErr
			}
		}
		saved, loadErr := getProjectTestResultWithQuerier(ctx, tx, projectID, item.id)
		if loadErr != nil {
			return nil, loadErr
		}
		updated = append(updated, *saved)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updated, nil
}

func missingProjectDependencyKeys(
	ctx context.Context,
	querier *sql.Tx,
	projectID string,
	assetID string,
	requiresJSON string,
) ([]string, error) {
	rows, err := querier.QueryContext(
		ctx,
		`SELECT DISTINCT TRIM(required.value) AS key
		 FROM json_each(
		   CASE WHEN json_valid(?) THEN ? ELSE '[]' END
		 ) AS required
		 WHERE TRIM(required.value) <> ''
		   AND NOT EXISTS (
		     SELECT 1
		     FROM project_facts fact
		     WHERE fact.project_id = ?
		       AND fact.asset_id = ?
		       AND fact.key = required.value
		       AND fact.valid_to = 0
		       AND fact.superseded_by = ''
		       AND fact.tainted = 0
		       AND fact.confidence >= 70
		       AND TRIM(fact.body) <> ''
		       AND TRIM(fact.evidence) <> ''
		       AND fact.contradicted_by = ''
		       AND fact.conflict_reason = ''
		   )
		 ORDER BY key`,
		strings.TrimSpace(requiresJSON),
		strings.TrimSpace(requiresJSON),
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make([]string, 0)
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

func auditDependenciesReady(
	ctx context.Context,
	querier projectHypothesisRowQuerier,
	projectID string,
	assetID string,
	requiresJSON string,
) (bool, error) {
	var ready bool
	err := querier.QueryRowContext(
		ctx,
		`SELECT NOT EXISTS (
		   SELECT 1
		   FROM json_each(
		     CASE WHEN json_valid(?) THEN ? ELSE '[]' END
		   ) AS required
		   WHERE TRIM(required.value) <> ''
		     AND NOT EXISTS (
		       SELECT 1
		       FROM project_facts fact
		       WHERE fact.project_id = ?
		         AND fact.asset_id = ?
		         AND fact.key = required.value
		         AND fact.valid_to = 0
		   AND fact.superseded_by = ''
		         AND fact.tainted = 0
		         AND fact.confidence >= 70
		         AND TRIM(fact.body) <> ''
		         AND TRIM(fact.evidence) <> ''
		         AND fact.contradicted_by = ''
		         AND fact.conflict_reason = ''
		     )
		 )`,
		strings.TrimSpace(requiresJSON),
		strings.TrimSpace(requiresJSON),
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
	).Scan(&ready)
	return ready, err
}

// ListProjectTestResultsByStatus 返回所有项目中指定状态的假设，用于启动时证据复核。
func (db *DB) ListProjectTestResultsByStatus(
	ctx context.Context,
	status string,
	limit int,
) ([]ProjectTestResult, error) {
	normalized, ok := NormalizeProjectTestResultStatus(status)
	if !ok {
		return nil, fmt.Errorf("测试状态不合法: %s", status)
	}
	if limit <= 0 || limit > 10000 {
		limit = 5000
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT `+projectTestResultColumns+`
		 FROM project_test_results
		 WHERE status = ?
		 ORDER BY updated_at DESC, id DESC
		 LIMIT ?`,
		normalized,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectTestResult, 0)
	for rows.Next() {
		item, scanErr := scanProjectTestResult(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// ListProjectTestResultsByAsset 返回单个资产的测试与假设，用于资产级上下文。
func (db *DB) ListProjectTestResultsByAsset(
	ctx context.Context,
	projectID string,
	assetID string,
	limit int,
) ([]ProjectTestResult, error) {
	projectID = strings.TrimSpace(projectID)
	assetID = strings.TrimSpace(assetID)
	if projectID == "" || assetID == "" {
		return nil, fmt.Errorf("项目和资产不能为空")
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT `+projectTestResultColumns+`
		 FROM project_test_results
		 WHERE project_id = ? AND asset_id = ?
		 ORDER BY
			CASE status
				WHEN 'running' THEN 0
				WHEN 'suspicious' THEN 1
				WHEN 'blocked' THEN 2
				WHEN 'untested' THEN 3
				WHEN 'confirmed' THEN 4
				ELSE 5
			END,
			priority DESC,
			updated_at DESC,
			id DESC
		 LIMIT ?`,
		projectID,
		assetID,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectTestResult, 0)
	for rows.Next() {
		item, scanErr := scanProjectTestResult(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// AggregateProjectTestCoverage 按资产聚合全部测试结果，避免覆盖率统计被列表 LIMIT 截断。
func (db *DB) AggregateProjectTestCoverage(
	ctx context.Context,
	projectID string,
) (map[string]AssetTestCoverage, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("项目不能为空")
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT
			asset_id,
			COUNT(*),
			COALESCE(SUM(CASE
				WHEN status IN ('tested_clean', 'suspicious', 'confirmed') THEN 1
				ELSE 0
			END), 0),
			COALESCE(SUM(CASE WHEN status = 'confirmed' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status IN ('untested', 'running', 'paused') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE
				WHEN status = 'blocked'
				 AND NOT (LOWER(TRIM(state_reason)) LIKE 'asset_access_blocked%'
				       OR LOWER(TRIM(state_reason)) LIKE '[access_block:%')
				THEN 1 ELSE 0
			END), 0),
			COALESCE(SUM(CASE
				WHEN status = 'blocked'
				 AND (LOWER(TRIM(state_reason)) LIKE 'asset_access_blocked%'
				   OR LOWER(TRIM(state_reason)) LIKE '[access_block:%')
				THEN 1 ELSE 0
			END), 0),
			COALESCE(SUM(CASE WHEN status = 'suspicious' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'exhausted' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN required = 1 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE
				WHEN required = 1 AND status IN ('tested_clean', 'confirmed') THEN 1
				ELSE 0
			END), 0),
			COALESCE(SUM(CASE
				WHEN required = 1 AND status IN ('untested', 'running', 'paused') THEN 1
				ELSE 0
			END), 0),
			COALESCE(SUM(CASE
				WHEN required = 1 AND status = 'blocked' THEN 1
				ELSE 0
			END), 0),
			COALESCE(SUM(CASE
				WHEN required = 1 AND status = 'blocked'
				 AND NOT (LOWER(TRIM(state_reason)) LIKE 'asset_access_blocked%'
				       OR LOWER(TRIM(state_reason)) LIKE '[access_block:%')
				THEN 1 ELSE 0
			END), 0),
			COALESCE(SUM(CASE
				WHEN required = 1 AND status = 'suspicious' THEN 1
				ELSE 0
			END), 0),
			COALESCE(SUM(CASE
				WHEN required = 1 AND status = 'exhausted' THEN 1
				ELSE 0
			END), 0)
		 FROM project_test_results
		 WHERE project_id = ?
		 GROUP BY asset_id`,
		projectID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make(map[string]AssetTestCoverage)
	for rows.Next() {
		var assetID string
		var item AssetTestCoverage
		if err := rows.Scan(
			&assetID,
			&item.TestsTotal,
			&item.TestsCovered,
			&item.TestsConfirmed,
			&item.TestsOpen,
			&item.TestsBlocked,
			&item.TestsBlockedDebt,
			&item.TestsAssetBlocked,
			&item.TestsSuspicious,
			&item.TestsExhausted,
			&item.RequiredTotal,
			&item.RequiredCovered,
			&item.RequiredOpen,
			&item.RequiredBlocked,
			&item.RequiredBlockedDebt,
			&item.RequiredSuspicious,
			&item.RequiredExhausted,
		); err != nil {
			return nil, err
		}
		if strings.TrimSpace(assetID) != "" {
			result[strings.TrimSpace(assetID)] = item
		}
	}
	return result, rows.Err()
}

func (db *DB) ListProjectHypotheses(
	ctx context.Context,
	projectID string,
	status string,
	limit int,
) ([]ProjectTestResult, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("项目不能为空")
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	status = strings.ToLower(strings.TrimSpace(status))
	query := `SELECT ` + projectTestResultColumns + `
		FROM project_test_results
		WHERE project_id = ?
		  AND (
		    execution_state IN ('open', 'running', 'paused')
		    OR status IN ('untested', 'running', 'paused', 'suspicious')
		  )`
	args := []interface{}{projectID}
	if status != "" {
		if _, ok := NormalizeProjectTestResultStatus(status); !ok {
			return nil, fmt.Errorf("测试状态不合法")
		}
		query = `SELECT ` + projectTestResultColumns + `
			FROM project_test_results
			WHERE project_id = ? AND (status = ? OR execution_state = ?)`
		args = append(args, status)
		if execution, ok := NormalizeProjectExecutionState(status); ok {
			args = append(args, execution)
		} else {
			args = append(args, status)
		}
	}
	query += ` ORDER BY
		CASE execution_state
			WHEN 'running' THEN 0
			WHEN 'open' THEN 1
			WHEN 'paused' THEN 2
			ELSE 3
		END,
		priority DESC, updated_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectTestResult, 0)
	for rows.Next() {
		item, scanErr := scanProjectTestResult(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// ListActiveProjectHypotheses returns all open/running/paused hypotheses for
// planner deduplication without a pagination cap.
func (db *DB) ListActiveProjectHypotheses(
	ctx context.Context,
	projectID string,
) ([]ProjectTestResult, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("项目不能为空")
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT `+projectTestResultColumns+`
		 FROM project_test_results
		 WHERE project_id = ?
		   AND execution_state IN ('open', 'running', 'paused')`,
		projectID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectTestResult, 0)
	for rows.Next() {
		item, scanErr := scanProjectTestResult(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) GetProjectTestResultByID(
	ctx context.Context,
	projectID string,
	id string,
) (*ProjectTestResult, error) {
	row := db.QueryRowContext(
		ctx,
		`SELECT `+projectTestResultColumns+`
		 FROM project_test_results
		 WHERE project_id = ? AND id = ?`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(id),
	)
	item, err := scanProjectTestResult(row)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (db *DB) StartProjectHypothesis(
	ctx context.Context,
	projectID string,
	id string,
) (*ProjectTestResult, error) {
	item, err := db.GetProjectTestResultByID(ctx, projectID, id)
	if err != nil {
		return nil, err
	}
	if IsProjectTestResultTerminal(item.Status) {
		return nil, fmt.Errorf("测试已结束，不能重复开始")
	}
	item.Status = "running"
	item.ExecutionState = ProjectExecutionRunning
	item.StateReason = ""
	item.Attempts++
	item.LastStartedAt = time.Now().UTC()
	item.UpdatedAt = time.Now().UTC()
	return db.UpsertProjectTestResult(ctx, *item)
}

// ClaimNextProjectHypothesis atomically moves the highest-priority untested
// hypothesis to running so concurrent workers cannot claim the same work.
func (db *DB) ClaimNextProjectHypothesis(
	ctx context.Context,
	projectID string,
) (*ProjectTestResult, error) {
	return db.claimNextProjectHypothesis(ctx, projectID, "", "", false, "")
}

func (db *DB) ClaimNextProjectHypothesisForConversation(
	ctx context.Context,
	projectID string,
	conversationID string,
) (*ProjectTestResult, error) {
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return nil, nil
	}
	return db.claimNextProjectHypothesis(ctx, projectID, conversationID, "", false, "")
}

func (db *DB) ClaimNextAssetlessProjectHypothesisForConversation(
	ctx context.Context,
	projectID string,
	conversationID string,
) (*ProjectTestResult, error) {
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return nil, nil
	}
	return db.claimNextProjectHypothesis(ctx, projectID, conversationID, "", true, "")
}

func (db *DB) ClaimNextProjectHypothesisForConversationAsset(
	ctx context.Context,
	projectID string,
	conversationID string,
	assetID string,
) (*ProjectTestResult, error) {
	conversationID = strings.TrimSpace(conversationID)
	assetID = strings.TrimSpace(assetID)
	if conversationID == "" || assetID == "" {
		return nil, nil
	}
	return db.claimNextProjectHypothesis(
		ctx,
		projectID,
		conversationID,
		assetID,
		false,
		" AND candidate.execution_scope = '"+ProjectExecutionScopeWebAsset+"'",
	)
}

func (db *DB) ClaimNextNonWebProjectHypothesisForConversation(
	ctx context.Context,
	projectID string,
	conversationID string,
) (*ProjectTestResult, error) {
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return nil, nil
	}
	return db.claimNextProjectHypothesis(
		ctx,
		projectID,
		conversationID,
		"",
		false,
		" AND candidate.execution_scope IN ('"+
			ProjectExecutionScopeArtifact+"','"+
			ProjectExecutionScopeProject+"')",
	)
}

func (db *DB) claimNextProjectHypothesis(
	ctx context.Context,
	projectID string,
	originConversationID string,
	assetID string,
	assetlessOnly bool,
	scopeFilter string,
) (*ProjectTestResult, error) {
	return claimNextProjectHypothesisWithQuerier(
		ctx,
		db,
		projectID,
		originConversationID,
		assetID,
		assetlessOnly,
		scopeFilter,
	)
}

type projectHypothesisRowQuerier interface {
	QueryRowContext(context.Context, string, ...interface{}) *sql.Row
}

func claimNextProjectHypothesisWithQuerier(
	ctx context.Context,
	querier projectHypothesisRowQuerier,
	projectID string,
	originConversationID string,
	assetID string,
	assetlessOnly bool,
	scopeFilter string,
) (*ProjectTestResult, error) {
	now := time.Now().UTC()
	originFilter := ""
	if strings.TrimSpace(originConversationID) != "" {
		originFilter = " AND candidate.origin_conversation_id = ?"
	}
	assetFilter := ""
	if assetlessOnly {
		assetFilter = " AND candidate.asset_id = ''"
	}
	if strings.TrimSpace(assetID) != "" {
		assetFilter = " AND candidate.asset_id = ?"
	}
	query := `UPDATE project_test_results
		 SET status = 'running',
		     execution_state = 'running',
		     state_reason = CASE
		         WHEN state_reason LIKE ? OR state_reason LIKE ? THEN state_reason
		         ELSE ''
		     END,
		     attempts = attempts + 1,
		     last_started_at = ?,
		     updated_at = ?
		 WHERE id = (
			SELECT candidate.id FROM project_test_results AS candidate
			WHERE candidate.project_id = ?
			  ` + originFilter + `
			  ` + assetFilter + `
			  ` + scopeFilter + `
			  AND (candidate.execution_state = 'open' OR candidate.status = 'untested')
			  AND NOT EXISTS (
			    SELECT 1
			    FROM json_each(
			      CASE WHEN json_valid(candidate.requires_json)
			           THEN candidate.requires_json ELSE '[]' END
			    ) AS required
			    WHERE TRIM(required.value) <> ''
			      AND NOT EXISTS (
			        SELECT 1
			        FROM project_facts fact
			        WHERE fact.project_id = candidate.project_id
			          AND fact.asset_id = candidate.asset_id
			          AND fact.key = required.value
			          AND fact.valid_to = 0
			          AND fact.superseded_by = ''
			          AND fact.tainted = 0
			          AND fact.confidence >= 70
			          AND TRIM(fact.body) <> ''
			          AND TRIM(fact.evidence) <> ''
			          AND fact.contradicted_by = ''
			          AND fact.conflict_reason = ''
			      )
			  )
			ORDER BY (
				candidate.priority + MIN(
					30,
					MAX(
						0,
						(CAST(strftime('%s','now') AS INTEGER) - candidate.created_at) / 600
					)
				)
			) DESC,
				candidate.created_at ASC,
				candidate.id ASC
			LIMIT 1
		 )
		 RETURNING ` + projectTestResultColumns
	args := []interface{}{
		ProjectHypothesisTransientRetryPrefix + "%",
		ProjectHypothesisServiceRestartPrefix + "%",
		now.Unix(),
		now.Unix(),
		strings.TrimSpace(projectID),
	}
	if strings.TrimSpace(originConversationID) != "" {
		args = append(args, strings.TrimSpace(originConversationID))
	}
	if strings.TrimSpace(assetID) != "" {
		args = append(args, strings.TrimSpace(assetID))
	}
	row := querier.QueryRowContext(ctx, query, args...)
	item, err := scanProjectTestResult(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

// IncrementProjectHypothesisExecutionAttempt records each additional sub-agent
// execution within the same claimed hypothesis.
func (db *DB) IncrementProjectHypothesisExecutionAttempt(
	ctx context.Context,
	id string,
) error {
	result, err := db.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET attempts = attempts + 1,
		     updated_at = ?
		 WHERE id = ?
		   AND (execution_state = 'running' OR status = 'running')`,
		time.Now().UTC().Unix(),
		strings.TrimSpace(id),
	)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return fmt.Errorf("假设已不在运行状态，不能增加执行次数")
	}
	return nil
}

// ResetProjectHypothesisIfRunning 释放没有 Worker 继续持有的假设，保留尝试次数和已有证据。
func (db *DB) ResetProjectHypothesisIfRunning(
	ctx context.Context,
	id string,
	reason string,
) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	reason = strings.TrimSpace(reason)
	now := time.Now().UTC()
	_, err := db.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET status = 'untested',
		     execution_state = 'open',
		     state_reason = ?,
		     failure_category = '',
		     evidence = CASE
		         WHEN ? = '' OR instr(evidence, ?) > 0 THEN evidence
		         WHEN evidence = '' THEN ?
		         ELSE evidence || char(10) || char(10) || ?
		     END,
		     updated_at = ?
		 WHERE id = ?
		   AND (execution_state = 'running' OR status = 'running')`,
		reason,
		reason,
		reason,
		reason,
		reason,
		now.Unix(),
		id,
	)
	return err
}

func (db *DB) ResetProjectHypothesisAfterInfrastructureFailure(
	ctx context.Context,
	id string,
	reason string,
) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	reason = strings.TrimSpace(reason)
	now := time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET status = 'untested',
		     execution_state = 'open',
		     state_reason = ?,
		     failure_category = '',
		     attempts = MAX(0, attempts - 1),
		     evidence = CASE
		         WHEN ? = '' OR instr(evidence, ?) > 0 THEN evidence
		         WHEN evidence = '' THEN ?
		         ELSE evidence || char(10) || char(10) || ?
		     END,
		     updated_at = ?
		 WHERE id = ?
		   AND (execution_state = 'running' OR status = 'running')`,
		reason,
		reason,
		reason,
		reason,
		reason,
		now.Unix(),
		id,
	)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ReopenProjectHypothesisForRecheck reuses an existing terminal hypothesis for
// one bounded recheck instead of creating a duplicate intent.
func (db *DB) ReopenProjectHypothesisForRecheck(
	ctx context.Context,
	projectID string,
	conversationID string,
	hypothesisID string,
	reason string,
) (*ProjectTestResult, error) {
	projectID = strings.TrimSpace(projectID)
	conversationID = strings.TrimSpace(conversationID)
	hypothesisID = strings.TrimSpace(hypothesisID)
	reason = strings.TrimSpace(reason)
	if projectID == "" || hypothesisID == "" {
		return nil, fmt.Errorf("项目和 hypothesis 不能为空")
	}
	if reason == "" {
		reason = "[recheck] closeout 复核"
	}
	row := db.QueryRowContext(
		ctx,
		`UPDATE project_test_results
		 SET status = 'untested',
		     execution_state = 'open',
		     outcome_state = 'unknown',
		     state_reason = ?,
		     failure_category = '',
		     last_finished_at = 0,
		     updated_at = ?
		 WHERE project_id = ? AND id = ?
		   AND (? = '' OR origin_conversation_id = '' OR origin_conversation_id = ?)
		   AND status IN ('suspicious', 'exhausted', 'blocked')
		 RETURNING `+projectTestResultColumns,
		reason,
		time.Now().UTC().Unix(),
		projectID,
		hypothesisID,
		conversationID,
		conversationID,
	)
	item, err := scanProjectTestResult(row)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

// ResetRunningProjectHypotheses 在服务启动时释放上一次进程遗留的 running 假设。
func (db *DB) ResetRunningProjectHypotheses(
	ctx context.Context,
	reason string,
) (int64, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = ProjectHypothesisServiceRestartPrefix + ": 服务重启导致 Worker 中断，已释放为待重试"
	}
	now := time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET status = 'untested',
		     execution_state = 'open',
		     state_reason = ?,
		     evidence = CASE
		         WHEN instr(evidence, ?) > 0 THEN evidence
		         WHEN evidence = '' THEN ?
		         ELSE evidence || char(10) || char(10) || ?
		     END,
		     updated_at = ?
		 WHERE execution_state = 'running' OR status = 'running'`,
		reason,
		reason,
		reason,
		reason,
		now.Unix(),
	)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (db *DB) PauseRunningProjectHypotheses(
	ctx context.Context,
	projectID string,
	reason string,
) (int64, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "任务暂停，Worker 已释放为可恢复状态"
	}
	result, err := db.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET status = 'paused',
		     execution_state = 'paused',
		     state_reason = ?,
		     updated_at = ?
		 WHERE project_id = ?
		   AND (execution_state = 'running' OR status = 'running')`,
		reason,
		time.Now().UTC().Unix(),
		strings.TrimSpace(projectID),
	)
	if err != nil {
		return 0, err
	}
	_, _ = db.ExecContext(
		ctx,
		`UPDATE project_graph_nodes
		 SET status = 'paused', updated_at = ?
		 WHERE project_id = ? AND kind = 'intent'
		   AND id IN (
		     SELECT intent_id FROM project_test_results
		     WHERE project_id = ? AND execution_state = 'paused' AND intent_id <> ''
		   )`,
		time.Now().UTC().Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(projectID),
	)
	return result.RowsAffected()
}

func (db *DB) ResumePausedProjectHypotheses(
	ctx context.Context,
	projectID string,
	stateReasonPrefixes ...string,
) (int64, error) {
	projectID = strings.TrimSpace(projectID)
	reasonPrefix := ""
	if len(stateReasonPrefixes) > 0 {
		reasonPrefix = strings.TrimSpace(stateReasonPrefixes[0])
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(
		ctx,
		`SELECT intent_id FROM project_test_results
		 WHERE project_id = ?
		   AND (execution_state = 'paused' OR status = 'paused')
		   AND (? = '' OR instr(state_reason, ?) = 1)
		   AND intent_id <> ''`,
		projectID,
		reasonPrefix,
		reasonPrefix,
	)
	if err != nil {
		return 0, err
	}
	intentIDs := make([]string, 0)
	for rows.Next() {
		var intentID string
		if err := rows.Scan(&intentID); err != nil {
			_ = rows.Close()
			return 0, err
		}
		if intentID = strings.TrimSpace(intentID); intentID != "" {
			intentIDs = append(intentIDs, intentID)
		}
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}

	result, err := tx.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET status = 'untested',
		     execution_state = 'open',
		     state_reason = '',
		     updated_at = ?
		 WHERE project_id = ?
		   AND (execution_state = 'paused' OR status = 'paused')
		   AND (? = '' OR instr(state_reason, ?) = 1)`,
		time.Now().UTC().Unix(),
		projectID,
		reasonPrefix,
		reasonPrefix,
	)
	if err != nil {
		return 0, err
	}
	if len(intentIDs) > 0 {
		args := buildIDArgs([]interface{}{time.Now().UTC().Unix(), projectID}, intentIDs)
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE project_graph_nodes
			 SET status = 'open', updated_at = ?
			 WHERE project_id = ? AND kind = 'intent'
			   AND id IN (`+placeholders(len(intentIDs))+`)`,
			args...,
		); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	affected, _ := result.RowsAffected()
	return affected, nil
}

func (db *DB) StopRunningProjectHypotheses(
	ctx context.Context,
	projectID string,
	reason string,
) (int64, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "用户停止任务"
	}
	now := time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET status = 'stopped',
		     execution_state = 'stopped',
		     state_reason = ?,
		     last_finished_at = ?,
		     updated_at = ?
		 WHERE project_id = ?
		   AND (execution_state IN ('running', 'paused') OR status IN ('running', 'paused'))`,
		reason,
		now.Unix(),
		now.Unix(),
		strings.TrimSpace(projectID),
	)
	if err != nil {
		return 0, err
	}
	_, _ = db.ExecContext(
		ctx,
		`UPDATE project_graph_nodes
		 SET status = 'stopped', updated_at = ?
		 WHERE project_id = ? AND kind = 'intent'
		   AND id IN (
		     SELECT intent_id FROM project_test_results
		     WHERE project_id = ? AND execution_state = 'stopped' AND intent_id <> ''
		   )`,
		now.Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(projectID),
	)
	return result.RowsAffected()
}

func (db *DB) CountProjectHypotheses(ctx context.Context, projectID string) (int, error) {
	var count int
	err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM project_test_results
		 WHERE project_id = ?
		   AND (
		     execution_state IN ('open', 'running', 'paused')
		     OR status IN ('untested', 'running', 'paused', 'suspicious')
		   )`,
		strings.TrimSpace(projectID),
	).Scan(&count)
	return count, err
}

func (db *DB) CountActiveProjectHypotheses(
	ctx context.Context,
	projectID string,
) (int, error) {
	var count int
	err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM project_test_results
		 WHERE project_id = ?
		   AND (
		     execution_state IN ('open', 'running', 'paused')
		     OR status IN ('untested', 'running', 'paused')
		   )`,
		strings.TrimSpace(projectID),
	).Scan(&count)
	return count, err
}

func (db *DB) CountActiveProjectHypothesesForConversation(
	ctx context.Context,
	projectID string,
	conversationID string,
) (int, error) {
	var count int
	err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM project_test_results
		 WHERE project_id = ?
		   AND origin_conversation_id = ?
		   AND (
		     execution_state IN ('open', 'running', 'paused')
		     OR status IN ('untested', 'running', 'paused')
		   )`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(conversationID),
	).Scan(&count)
	return count, err
}

func (db *DB) CountActiveAssetlessProjectHypothesesForConversation(
	ctx context.Context,
	projectID string,
	conversationID string,
) (int, error) {
	var count int
	err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM project_test_results
		 WHERE project_id = ?
		   AND origin_conversation_id = ?
		   AND asset_id = ''
		   AND (
		     execution_state IN ('open', 'running', 'paused')
		     OR status IN ('untested', 'running', 'paused')
		   )`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(conversationID),
	).Scan(&count)
	return count, err
}

func (db *DB) CountActiveProjectHypothesesForConversationAsset(
	ctx context.Context,
	projectID string,
	conversationID string,
	assetID string,
) (int, error) {
	var count int
	err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM project_test_results
		 WHERE project_id = ?
		   AND origin_conversation_id = ?
		   AND asset_id = ?
		   AND (
		     execution_state IN ('open', 'running', 'paused')
		     OR status IN ('untested', 'running', 'paused')
		   )`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(conversationID),
		strings.TrimSpace(assetID),
	).Scan(&count)
	return count, err
}

func (db *DB) CountProjectHypothesesForAssetSince(
	ctx context.Context,
	projectID string,
	assetID string,
	since time.Time,
) (int, error) {
	var count int
	err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM project_test_results
		 WHERE project_id = ? AND asset_id = ? AND created_at >= ?`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
		since.Unix(),
	).Scan(&count)
	return count, err
}

func (db *DB) CountActiveRequiredProjectHypothesesForConversation(
	ctx context.Context,
	projectID string,
	conversationID string,
) (int, error) {
	var count int
	err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM project_test_results
		 WHERE project_id = ?
		   AND origin_conversation_id = ?
		   AND required = 1
		   AND (
		     execution_state IN ('open', 'running', 'paused')
		     OR status IN ('untested', 'running', 'paused')
		   )`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(conversationID),
	).Scan(&count)
	return count, err
}

func (db *DB) PauseRunningProjectHypothesesForConversation(
	ctx context.Context,
	projectID string,
	conversationID string,
	reason string,
) (int64, error) {
	projectID = strings.TrimSpace(projectID)
	conversationID = strings.TrimSpace(conversationID)
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "任务暂停，Worker 已释放为可恢复状态"
	}
	now := time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET status = 'paused',
		     execution_state = 'paused',
		     state_reason = ?,
		     updated_at = ?
		 WHERE project_id = ?
		   AND origin_conversation_id = ?
		   AND (execution_state = 'running' OR status = 'running')`,
		reason,
		now.Unix(),
		projectID,
		conversationID,
	)
	if err != nil {
		return 0, err
	}
	_, _ = db.ExecContext(
		ctx,
		`UPDATE project_graph_nodes
		 SET status = 'paused', updated_at = ?
		 WHERE project_id = ? AND kind = 'intent'
		   AND id IN (
		     SELECT intent_id FROM project_test_results
		     WHERE project_id = ? AND origin_conversation_id = ?
		       AND execution_state = 'paused' AND intent_id <> ''
		   )`,
		now.Unix(),
		projectID,
		projectID,
		conversationID,
	)
	return result.RowsAffected()
}

func (db *DB) ResumePausedProjectHypothesesForConversation(
	ctx context.Context,
	projectID string,
	conversationID string,
	stateReasonPrefixes ...string,
) (int64, error) {
	projectID = strings.TrimSpace(projectID)
	conversationID = strings.TrimSpace(conversationID)
	reasonPrefix := ""
	if len(stateReasonPrefixes) > 0 {
		reasonPrefix = strings.TrimSpace(stateReasonPrefixes[0])
	}
	now := time.Now().UTC()
	rows, err := db.QueryContext(
		ctx,
		`SELECT intent_id FROM project_test_results
		 WHERE project_id = ?
		   AND origin_conversation_id = ?
		   AND (execution_state = 'paused' OR status = 'paused')
		   AND (? = '' OR instr(state_reason, ?) = 1)
		   AND intent_id <> ''`,
		projectID,
		conversationID,
		reasonPrefix,
		reasonPrefix,
	)
	if err != nil {
		return 0, err
	}
	intentIDs := make([]string, 0)
	for rows.Next() {
		var intentID string
		if err := rows.Scan(&intentID); err != nil {
			_ = rows.Close()
			return 0, err
		}
		if intentID = strings.TrimSpace(intentID); intentID != "" {
			intentIDs = append(intentIDs, intentID)
		}
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	result, err := db.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET status = 'untested',
		     execution_state = 'open',
		     state_reason = '',
		     updated_at = ?
		 WHERE project_id = ?
		   AND origin_conversation_id = ?
		   AND (execution_state = 'paused' OR status = 'paused')
		   AND (? = '' OR instr(state_reason, ?) = 1)`,
		now.Unix(),
		projectID,
		conversationID,
		reasonPrefix,
		reasonPrefix,
	)
	if err != nil {
		return 0, err
	}
	if len(intentIDs) > 0 {
		args := buildIDArgs([]interface{}{now.Unix(), projectID}, intentIDs)
		if _, err := db.ExecContext(
			ctx,
			`UPDATE project_graph_nodes
			 SET status = 'open', updated_at = ?
			 WHERE project_id = ? AND kind = 'intent'
			   AND id IN (`+placeholders(len(intentIDs))+`)`,
			args...,
		); err != nil {
			return 0, err
		}
	}
	return result.RowsAffected()
}

func (db *DB) ResumePriorityPausedProjectHypothesesForAsset(
	ctx context.Context,
	projectID string,
	conversationID string,
	assetID string,
) (int64, error) {
	projectID = strings.TrimSpace(projectID)
	conversationID = strings.TrimSpace(conversationID)
	assetID = strings.TrimSpace(assetID)
	if projectID == "" || conversationID == "" || assetID == "" {
		return 0, fmt.Errorf("项目、会话和资产不能为空")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(
		ctx,
		`SELECT intent_id FROM project_test_results
		 WHERE project_id = ? AND origin_conversation_id = ? AND asset_id = ?
		   AND (execution_state = 'paused' OR status = 'paused')
		   AND instr(state_reason, ?) = 1
		   AND intent_id <> ''`,
		projectID,
		conversationID,
		assetID,
		ProjectHypothesisPrioritySwitchPrefix,
	)
	if err != nil {
		return 0, err
	}
	intentIDs := make([]string, 0)
	for rows.Next() {
		intentID := ""
		if err := rows.Scan(&intentID); err != nil {
			_ = rows.Close()
			return 0, err
		}
		if intentID = strings.TrimSpace(intentID); intentID != "" {
			intentIDs = append(intentIDs, intentID)
		}
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	result, err := tx.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET status = 'untested',
		     execution_state = 'open',
		     state_reason = '',
		     updated_at = ?
		 WHERE project_id = ? AND origin_conversation_id = ? AND asset_id = ?
		   AND (execution_state = 'paused' OR status = 'paused')
		   AND instr(state_reason, ?) = 1`,
		now.Unix(),
		projectID,
		conversationID,
		assetID,
		ProjectHypothesisPrioritySwitchPrefix,
	)
	if err != nil {
		return 0, err
	}
	if len(intentIDs) > 0 {
		args := buildIDArgs([]interface{}{now.Unix(), projectID}, intentIDs)
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE project_graph_nodes
			 SET status = 'open', updated_at = ?
			 WHERE project_id = ? AND kind = 'intent'
			   AND id IN (`+placeholders(len(intentIDs))+`)`,
			args...,
		); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	affected, _ := result.RowsAffected()
	return affected, nil
}

func (db *DB) StopRunningProjectHypothesesForConversation(
	ctx context.Context,
	projectID string,
	conversationID string,
	reason string,
) (int64, error) {
	projectID = strings.TrimSpace(projectID)
	conversationID = strings.TrimSpace(conversationID)
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "用户停止任务"
	}
	now := time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET status = 'stopped',
		     execution_state = 'stopped',
		     state_reason = ?,
		     last_finished_at = ?,
		     updated_at = ?
		 WHERE project_id = ?
		   AND origin_conversation_id = ?
		   AND (execution_state IN ('running', 'paused') OR status IN ('running', 'paused'))`,
		reason,
		now.Unix(),
		now.Unix(),
		projectID,
		conversationID,
	)
	if err != nil {
		return 0, err
	}
	_, _ = db.ExecContext(
		ctx,
		`UPDATE project_graph_nodes
		 SET status = 'stopped', updated_at = ?
		 WHERE project_id = ? AND kind = 'intent'
		   AND id IN (
		     SELECT intent_id FROM project_test_results
		     WHERE project_id = ? AND origin_conversation_id = ?
		       AND execution_state = 'stopped' AND intent_id <> ''
		   )`,
		now.Unix(),
		projectID,
		projectID,
		conversationID,
	)
	return result.RowsAffected()
}

func (db *DB) ReassignActiveProjectHypothesesToConversation(
	ctx context.Context,
	projectID string,
	conversationID string,
	runID string,
) (int64, error) {
	projectID = strings.TrimSpace(projectID)
	conversationID = strings.TrimSpace(conversationID)
	runID = strings.TrimSpace(runID)
	if projectID == "" || conversationID == "" {
		return 0, fmt.Errorf("项目和会话不能为空")
	}
	result, err := db.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET origin_conversation_id = ?,
		     origin_run_id = CASE WHEN ? <> '' THEN ? ELSE origin_run_id END,
		     updated_at = ?
		 WHERE project_id = ?
		   AND (
		     execution_state IN ('open', 'paused')
		     OR status IN ('untested', 'paused')
		   )`,
		conversationID,
		runID,
		runID,
		time.Now().UTC().Unix(),
		projectID,
	)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

type ProjectHypothesisHandoff struct {
	Count                 int64
	SourceConversationIDs []string
}

// ReassignOrphanedProjectHypothesesToConversation 接管所属会话已删除的未完成任务。
func (db *DB) ReassignOrphanedProjectHypothesesToConversation(
	ctx context.Context,
	projectID string,
	conversationID string,
	ownerUserID string,
	runID string,
) (ProjectHypothesisHandoff, error) {
	handoff := ProjectHypothesisHandoff{}
	projectID = strings.TrimSpace(projectID)
	conversationID = strings.TrimSpace(conversationID)
	ownerUserID = strings.TrimSpace(ownerUserID)
	runID = strings.TrimSpace(runID)
	if projectID == "" || conversationID == "" || ownerUserID == "" {
		return handoff, fmt.Errorf("项目、会话和用户不能为空")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return handoff, err
	}
	defer func() { _ = tx.Rollback() }()

	var targetCount int
	if err := tx.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM conversations
		 WHERE id = ? AND project_id = ? AND owner_user_id = ?`,
		conversationID,
		projectID,
		ownerUserID,
	).Scan(&targetCount); err != nil {
		return handoff, err
	}
	if targetCount == 0 {
		return handoff, fmt.Errorf("目标会话不属于当前项目和用户")
	}

	now := time.Now().UTC().Unix()
	orphanClause := `project_id = ?
		AND (execution_state IN ('open', 'running', 'paused')
			OR status IN ('untested', 'running', 'paused'))
		AND origin_conversation_id <> ''
		AND NOT EXISTS (
			SELECT 1 FROM conversations c
			WHERE c.id = project_test_results.origin_conversation_id
		)`
	rows, err := tx.QueryContext(
		ctx,
		`SELECT DISTINCT origin_conversation_id
		 FROM project_test_results
		 WHERE `+orphanClause+`
		 ORDER BY origin_conversation_id`,
		projectID,
	)
	if err != nil {
		return handoff, err
	}
	for rows.Next() {
		var sourceID string
		if err := rows.Scan(&sourceID); err != nil {
			_ = rows.Close()
			return handoff, err
		}
		sourceID = strings.TrimSpace(sourceID)
		if sourceID == "" {
			sourceID = "(unassigned)"
		}
		handoff.SourceConversationIDs = append(handoff.SourceConversationIDs, sourceID)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return handoff, err
	}
	_ = rows.Close()
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE project_graph_nodes
		 SET status = 'open', updated_at = ?
		 WHERE project_id = ? AND kind = 'intent'
		   AND id IN (
		     SELECT intent_id FROM project_test_results
		     WHERE `+orphanClause+` AND intent_id <> ''
		   )`,
		now,
		projectID,
		projectID,
	); err != nil {
		return ProjectHypothesisHandoff{}, err
	}
	result, err := tx.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET origin_conversation_id = ?,
		     origin_run_id = CASE WHEN ? <> '' THEN ? ELSE origin_run_id END,
		     status = CASE
		         WHEN status IN ('running', 'paused') THEN 'untested'
		         ELSE status
		     END,
		     execution_state = 'open',
		     state_reason = '',
		     last_worker_session_id = '',
		     updated_at = ?
		 WHERE `+orphanClause,
		conversationID,
		runID,
		runID,
		now,
		projectID,
	)
	if err != nil {
		return ProjectHypothesisHandoff{}, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return ProjectHypothesisHandoff{}, err
	}
	handoff.Count = affected
	if err := tx.Commit(); err != nil {
		return ProjectHypothesisHandoff{}, err
	}
	return handoff, nil
}

func (db *DB) ReassignPausedLegacyProjectHypothesesToConversation(
	ctx context.Context,
	projectID string,
	conversationID string,
	runID string,
) (int64, error) {
	projectID = strings.TrimSpace(projectID)
	conversationID = strings.TrimSpace(conversationID)
	runID = strings.TrimSpace(runID)
	if projectID == "" || conversationID == "" {
		return 0, fmt.Errorf("项目和会话不能为空")
	}
	result, err := db.ExecContext(
		ctx,
		`UPDATE project_test_results
		 SET origin_conversation_id = ?,
		     origin_run_id = CASE WHEN ? <> '' THEN ? ELSE origin_run_id END,
		     updated_at = ?
		 WHERE project_id = ?
		   AND origin_conversation_id = ''
		   AND (execution_state = 'paused' OR status = 'paused')`,
		conversationID,
		runID,
		runID,
		time.Now().UTC().Unix(),
		projectID,
	)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (db *DB) CountRunningProjectHypotheses(
	ctx context.Context,
	projectID string,
) (int, error) {
	var count int
	err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM project_test_results
		 WHERE project_id = ?
		   AND (execution_state = 'running' OR status = 'running')`,
		strings.TrimSpace(projectID),
	).Scan(&count)
	return count, err
}

func IsProjectTestResultCovered(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "tested_clean", "suspicious", "confirmed":
		return true
	default:
		return false
	}
}

func IsProjectTestResultTerminal(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "tested_clean", "confirmed", "blocked", "suspicious", "stopped", "exhausted":
		return true
	default:
		return false
	}
}

func isTerminalExecutionState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case ProjectExecutionDone,
		ProjectExecutionBlocked,
		ProjectExecutionStopped,
		ProjectExecutionExhausted:
		return true
	default:
		return false
	}
}

func zeroTimeUnix(value time.Time) int64 {
	if value.IsZero() {
		return 0
	}
	return value.Unix()
}
