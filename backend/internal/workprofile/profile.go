package workprofile

import (
	_ "embed"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	LegacyAuto          = "legacy_auto"
	WebPentest          = "web_pentest"
	SourceAudit         = "source_audit"
	BinaryStatic        = "binary_static"
	BinaryDynamic       = "binary_dynamic"
	ProjectCorrelation  = "project_correlation"
	DefaultResourceName = "network"
)

//go:embed profiles/catalog.yaml
var catalogYAML []byte

type Budget struct {
	Minutes          int `yaml:"minutes" json:"minutes"`
	Hypotheses       int `yaml:"hypotheses" json:"hypotheses"`
	ActiveHypotheses int `yaml:"active_hypotheses" json:"activeHypotheses"`
	WorkerMinutes    int `yaml:"worker_minutes" json:"workerMinutes"`
	ToolCalls        int `yaml:"tool_calls" json:"toolCalls"`
	WorkerToolCalls  int `yaml:"worker_tool_calls" json:"workerToolCalls"`
}

type Definition struct {
	ID                 string   `yaml:"id" json:"id"`
	Version            int      `yaml:"version" json:"version"`
	Name               string   `yaml:"name" json:"name"`
	Description        string   `yaml:"description" json:"description"`
	AssetKinds         []string `yaml:"asset_kinds" json:"assetKinds"`
	ArtifactKinds      []string `yaml:"artifact_kinds" json:"artifactKinds"`
	SurfaceKinds       []string `yaml:"surface_kinds" json:"surfaceKinds"`
	PromptTemplate     string   `yaml:"prompt_template" json:"promptTemplate"`
	ToolPolicy         string   `yaml:"tool_policy" json:"toolPolicy"`
	CoverageSchema     string   `yaml:"coverage_schema" json:"coverageSchema"`
	EvidenceSchema     string   `yaml:"evidence_schema" json:"evidenceSchema"`
	ResourceClass      string   `yaml:"resource_class" json:"resourceClass"`
	Budget             Budget   `yaml:"budget" json:"budget"`
	Enabled            bool     `yaml:"enabled" json:"enabled"`
	Legacy             bool     `yaml:"legacy" json:"legacy"`
	PlannerInstruction string   `yaml:"planner_instruction" json:"plannerInstruction"`
	WorkerInstruction  string   `yaml:"worker_instruction" json:"workerInstruction"`
	DeniedToolNames    []string `yaml:"denied_tool_names" json:"deniedToolNames"`
}

type catalog struct {
	Profiles []Definition `yaml:"profiles"`
}

type Registry struct {
	enabled     bool
	definitions map[string]Definition
}

func Load(enabled bool) (*Registry, error) {
	var parsed catalog
	if err := yaml.Unmarshal(catalogYAML, &parsed); err != nil {
		return nil, fmt.Errorf("解析 Work Profile Registry 失败: %w", err)
	}
	registry := &Registry{
		enabled:     enabled,
		definitions: make(map[string]Definition, len(parsed.Profiles)),
	}
	for _, item := range parsed.Profiles {
		item.ID = normalizeID(item.ID)
		if item.ID == "" {
			return nil, fmt.Errorf("Work Profile 缺少 id")
		}
		if _, exists := registry.definitions[item.ID]; exists {
			return nil, fmt.Errorf("Work Profile 重复: %s", item.ID)
		}
		if item.Version <= 0 {
			return nil, fmt.Errorf("Work Profile %s 缺少有效 version", item.ID)
		}
		if strings.TrimSpace(item.ResourceClass) == "" {
			item.ResourceClass = DefaultResourceName
		}
		item.AssetKinds = normalizeList(item.AssetKinds)
		item.ArtifactKinds = normalizeList(item.ArtifactKinds)
		item.SurfaceKinds = normalizeList(item.SurfaceKinds)
		item.DeniedToolNames = normalizeList(item.DeniedToolNames)
		registry.definitions[item.ID] = item
	}
	for _, required := range []string{
		LegacyAuto,
		WebPentest,
		SourceAudit,
		BinaryStatic,
		BinaryDynamic,
		ProjectCorrelation,
	} {
		if _, ok := registry.definitions[required]; !ok {
			return nil, fmt.Errorf("Work Profile Registry 缺少 %s", required)
		}
	}
	return registry, nil
}

func LegacyFallback() *Registry {
	if fallback, err := Load(false); err == nil {
		fallback.enabled = false
		return fallback
	}
	definition := Definition{
		ID:            LegacyAuto,
		Version:       1,
		Name:          "Legacy Auto",
		ResourceClass: DefaultResourceName,
		Enabled:       true,
		Legacy:        true,
	}
	return &Registry{
		enabled: false,
		definitions: map[string]Definition{
			LegacyAuto: definition,
		},
	}
}

func (r *Registry) Enabled() bool {
	return r != nil && r.enabled
}

func (r *Registry) Get(id string) (Definition, bool) {
	if r == nil {
		return Definition{}, false
	}
	item, ok := r.definitions[normalizeID(id)]
	return item, ok
}

func (r *Registry) Resolve(assetKind, artifactKind, requested string) Definition {
	return r.resolveDefinition(assetKind, artifactKind, requested, true)
}

// ResolveRuntimeBudget resolves task budgets independently from the tool-policy
// feature flag. This keeps Web budgets unchanged while allowing source, binary
// and project work to use their own limits even when Work Profile is disabled.
func (r *Registry) ResolveRuntimeBudget(
	assetKind string,
	artifactKind string,
	requested string,
) (string, Budget) {
	definition := r.resolveDefinition(assetKind, artifactKind, requested, false)
	return definition.ID, definition.Budget
}

func (r *Registry) resolveDefinition(
	assetKind string,
	artifactKind string,
	requested string,
	requireEnabled bool,
) Definition {
	if r == nil {
		return Definition{ID: LegacyAuto, Version: 1, Legacy: true, ResourceClass: DefaultResourceName}
	}
	if requireEnabled && !r.enabled {
		item, ok := r.definitions[LegacyAuto]
		if ok {
			return item
		}
		return Definition{ID: LegacyAuto, Version: 1, Legacy: true, ResourceClass: DefaultResourceName}
	}
	if requested = normalizeID(requested); requested != "" {
		if item, ok := r.definitions[requested]; ok && item.Enabled {
			return item
		}
	}
	assetKind = normalizeID(assetKind)
	artifactKind = normalizeID(artifactKind)
	for _, id := range []string{WebPentest, SourceAudit, BinaryStatic} {
		item, ok := r.definitions[id]
		if !ok || !item.Enabled {
			continue
		}
		if assetKind != "" && contains(item.AssetKinds, assetKind) {
			if assetKind != "artifact" || artifactKind == "" || contains(item.ArtifactKinds, artifactKind) {
				return item
			}
		}
	}
	if assetKind == "" {
		if item, ok := r.definitions[ProjectCorrelation]; ok && item.Enabled {
			return item
		}
	}
	item, ok := r.definitions[LegacyAuto]
	if ok {
		return item
	}
	return Definition{ID: LegacyAuto, Version: 1, Legacy: true, ResourceClass: DefaultResourceName}
}

func (r *Registry) ToolAllowed(profileID, toolName string) bool {
	profile, ok := r.Get(profileID)
	if !ok {
		return false
	}
	if profile.Legacy || profile.ID == WebPentest || !r.Enabled() {
		return true
	}
	name := normalizeToolName(toolName)
	for _, denied := range profile.DeniedToolNames {
		if name == normalizeToolName(denied) {
			return false
		}
	}
	return true
}

func (r *Registry) IDs() []string {
	if r == nil {
		return nil
	}
	items := make([]string, 0, len(r.definitions))
	for id := range r.definitions {
		items = append(items, id)
	}
	sort.Strings(items)
	return items
}

func normalizeID(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func normalizeToolName(value string) string {
	value = normalizeID(value)
	if index := strings.LastIndex(value, "__"); index >= 0 {
		value = value[index+2:]
	}
	switch value {
	case "zhizi_exec":
		return "exec"
	case "zhizi_python", "execute_python_script":
		return "execute-python-script"
	case "install_python_package":
		return "install-python-package"
	}
	return value
}

func normalizeList(values []string) []string {
	result := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		value = normalizeID(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	return result
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
