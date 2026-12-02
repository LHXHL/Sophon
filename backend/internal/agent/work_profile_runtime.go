package agent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"sophon/internal/database"
	"sophon/internal/execctx"
	"sophon/internal/redact"
	"sophon/internal/workprofile"

	"github.com/cloudwego/eino/components/tool"
)

type projectArtifactWorkKey struct{}

func withProjectArtifactWork(ctx context.Context, enabled bool) context.Context {
	return context.WithValue(ctx, projectArtifactWorkKey{}, enabled)
}

func projectArtifactWorkOnly(ctx context.Context) bool {
	enabled, _ := ctx.Value(projectArtifactWorkKey{}).(bool)
	return enabled
}

func missionUsesProjectArtifactWork(execution missionExecution) bool {
	phase := strings.ToLower(strings.TrimSpace(execution.Phase))
	if phase != missionPhaseSourceAudit && phase != missionPhaseAppStatic {
		return false
	}
	return len(normalizeUniqueStrings(execution.Plan.SourceRoots)) > 0 ||
		len(normalizeUniqueStrings(execution.Plan.AppArtifacts)) > 0
}

func (s *Service) workProfileRegistry() *workprofile.Registry {
	if s != nil && s.profiles != nil {
		return s.profiles
	}
	return nil
}

func (s *Service) contextWithResolvedWorkProfile(ctx context.Context) context.Context {
	if s == nil || ctx == nil || !s.configSnapshot().MultiProfileEnabled {
		return ctx
	}
	if _, ok := execctx.WorkProfile(ctx); ok {
		return ctx
	}
	assetID := strings.TrimSpace(execctx.AssetID(ctx))
	userID := strings.TrimSpace(execctx.UserID(ctx))
	if assetID == "" || userID == "" || s.db == nil {
		if execution, ok := missionExecutionFromContext(ctx); ok {
			return workProfileContext(ctx, s.resolveWorkProfileForMission(execution))
		}
		return ctx
	}
	asset, err := s.db.GetAsset(ctx, assetID, userID)
	if err != nil {
		return execctx.WithWorkProfile(ctx, execctx.WorkProfileInfo{
			ID:      "unresolved",
			Enabled: true,
		})
	}
	if projectID := strings.TrimSpace(execctx.ProjectID(ctx)); projectID != "" &&
		strings.TrimSpace(asset.ProjectID) != projectID {
		return execctx.WithWorkProfile(ctx, execctx.WorkProfileInfo{
			ID:      "unresolved",
			Enabled: true,
		})
	}
	return workProfileContext(ctx, s.resolveWorkProfileForAsset(asset))
}

func (s *Service) resolveWorkProfileForMission(
	execution missionExecution,
) workprofile.Definition {
	plan := execution.Plan
	phase := strings.ToLower(strings.TrimSpace(execution.Phase))
	switch phase {
	case missionPhaseRuntimeValidate, missionPhaseRetest, missionPhaseGeneral, "":
		if len(normalizeMissionTargets(plan.PentestTargets)) > 0 {
			return s.resolveWorkProfile("url", "", workprofile.WebPentest)
		}
	}
	if len(normalizeUniqueStrings(plan.AppArtifacts)) > 0 ||
		phase == missionPhaseAppStatic {
		return s.resolveWorkProfile("artifact", "apk", workprofile.BinaryStatic)
	}
	if len(normalizeUniqueStrings(plan.SourceRoots)) > 0 ||
		phase == missionPhaseSourceAudit {
		return s.resolveWorkProfile("source", "", workprofile.SourceAudit)
	}
	if len(normalizeMissionTargets(plan.PentestTargets)) > 0 {
		return s.resolveWorkProfile("url", "", workprofile.WebPentest)
	}
	return s.resolveWorkProfile("", "", workprofile.ProjectCorrelation)
}

func (s *Service) filterProfileTools(ctx context.Context, items []tool.BaseTool) []tool.BaseTool {
	if len(items) == 0 {
		return items
	}
	filtered := make([]tool.BaseTool, 0, len(items))
	for _, item := range items {
		if item == nil {
			continue
		}
		info, err := item.Info(ctx)
		if err != nil || info == nil {
			continue
		}
		if s.profileAllowsTool(ctx, info.Name) {
			filtered = append(filtered, item)
		}
	}
	return filtered
}

func (s *Service) resolveWorkProfile(
	assetKind string,
	artifactKind string,
	requested string,
) workprofile.Definition {
	if registry := s.workProfileRegistry(); registry != nil {
		return registry.Resolve(assetKind, artifactKind, requested)
	}
	return workprofile.Definition{
		ID:            workprofile.LegacyAuto,
		Version:       1,
		Legacy:        true,
		ResourceClass: workprofile.DefaultResourceName,
	}
}

func (s *Service) resolveWorkProfileForAsset(asset *database.Asset) workprofile.Definition {
	if asset == nil {
		return s.resolveWorkProfile("", "", "")
	}
	if artifactKind := s.inferArtifactKind(asset.Value); artifactKind != "" {
		return s.resolveWorkProfile("artifact", artifactKind, "")
	}
	return s.resolveWorkProfile(asset.Kind, "", "")
}

func (s *Service) resolveWorkProfileForWork(
	work *database.ProjectAssetWork,
) workprofile.Definition {
	if work == nil {
		return s.resolveWorkProfile("", "", "")
	}
	if artifactKind := s.inferArtifactKind(work.AssetValue); artifactKind != "" {
		return s.resolveWorkProfile("artifact", artifactKind, "")
	}
	return s.resolveWorkProfile(work.AssetKind, "", "")
}

func (s *Service) resolveWorkProfileForHypothesis(
	hypothesis database.ProjectTestResult,
) workprofile.Definition {
	if strings.TrimSpace(hypothesis.WorkProfile) != "" {
		if registry := s.workProfileRegistry(); registry != nil {
			if item, ok := registry.Get(hypothesis.WorkProfile); ok {
				return item
			}
		}
	}
	return s.resolveWorkProfile("", "", "")
}

func (s *Service) runtimeBudgetForContext(
	ctx context.Context,
) (string, workprofile.Budget) {
	requested := ""
	if info, ok := execctx.WorkProfile(ctx); ok &&
		info.ID != "" &&
		info.ID != workprofile.LegacyAuto {
		requested = info.ID
	}
	assetID := strings.TrimSpace(execctx.AssetID(ctx))
	userID := strings.TrimSpace(execctx.UserID(ctx))
	if s != nil && s.db != nil && assetID != "" && userID != "" {
		if asset, err := s.db.GetAsset(ctx, assetID, userID); err == nil && asset != nil {
			return s.runtimeBudgetForAsset(asset, requested)
		}
	}
	if execution, ok := missionExecutionFromContext(ctx); ok {
		plan := execution.Plan
		phase := strings.ToLower(strings.TrimSpace(execution.Phase))
		if len(normalizeUniqueStrings(plan.SourceRoots)) > 0 ||
			phase == missionPhaseSourceAudit {
			return s.resolveRuntimeBudget("source", "", requested)
		}
		if len(normalizeUniqueStrings(plan.AppArtifacts)) > 0 ||
			phase == missionPhaseAppStatic {
			artifactKind := ""
			if len(plan.AppArtifacts) > 0 {
				artifactKind = s.inferArtifactKind(plan.AppArtifacts[0])
			}
			return s.resolveRuntimeBudget("artifact", artifactKind, requested)
		}
		if len(normalizeMissionTargets(plan.PentestTargets)) > 0 {
			return s.resolveRuntimeBudget("url", "", requested)
		}
	}
	return s.resolveRuntimeBudget("", "", requested)
}

func (s *Service) runtimeBudgetForWork(
	work *database.ProjectAssetWork,
) (string, workprofile.Budget) {
	if work == nil {
		return s.resolveRuntimeBudget("", "", "")
	}
	return s.resolveRuntimeBudget(
		work.AssetKind,
		s.inferArtifactKind(work.AssetValue),
		"",
	)
}

func (s *Service) runtimeBudgetForAsset(
	asset *database.Asset,
	requested string,
) (string, workprofile.Budget) {
	if asset == nil {
		return s.resolveRuntimeBudget("", "", requested)
	}
	return s.resolveRuntimeBudget(
		asset.Kind,
		s.inferArtifactKind(asset.Value),
		requested,
	)
}

func (s *Service) runtimeBudgetForAssetID(
	ctx context.Context,
	projectID string,
	assetID string,
	requested string,
) (string, workprofile.Budget) {
	userID := strings.TrimSpace(execctx.UserID(ctx))
	if s != nil && s.db != nil &&
		strings.TrimSpace(assetID) != "" &&
		userID != "" {
		if asset, err := s.db.GetAsset(ctx, assetID, userID); err == nil && asset != nil &&
			(strings.TrimSpace(projectID) == "" ||
				strings.TrimSpace(asset.ProjectID) == strings.TrimSpace(projectID)) {
			return s.runtimeBudgetForAsset(asset, requested)
		}
	}
	return s.resolveRuntimeBudget("", "", requested)
}

func (s *Service) resolveRuntimeBudget(
	assetKind string,
	artifactKind string,
	requested string,
) (string, workprofile.Budget) {
	if registry := s.workProfileRegistry(); registry != nil {
		return registry.ResolveRuntimeBudget(assetKind, artifactKind, requested)
	}
	switch strings.ToLower(strings.TrimSpace(assetKind)) {
	case "ip", "domain", "url":
		return workprofile.WebPentest, workprofile.Budget{
			Minutes:          120,
			Hypotheses:       30,
			ActiveHypotheses: maxActiveIntentsPerAsset,
		}
	case "source":
		return workprofile.SourceAudit, workprofile.Budget{
			ActiveHypotheses: maxActiveIntentsPerAsset,
			WorkerMinutes:    120,
			WorkerToolCalls:  600,
		}
	case "artifact":
		return workprofile.BinaryStatic, workprofile.Budget{
			ActiveHypotheses: maxActiveIntentsPerAsset,
			WorkerMinutes:    90,
			WorkerToolCalls:  400,
		}
	default:
		return workprofile.ProjectCorrelation, workprofile.Budget{
			ActiveHypotheses: maxActiveIntentsPerAsset,
			WorkerMinutes:    60,
			WorkerToolCalls:  300,
		}
	}
}

func (s *Service) plannerBudgetGuidance(ctx context.Context) string {
	profileID, budget := s.runtimeBudgetForContext(ctx)
	active := budget.ActiveHypotheses
	if active <= 0 {
		active = maxActiveIntentsPerAsset
	}
	if profileID == workprofile.WebPentest {
		return fmt.Sprintf(
			"\n\n## 当前资产预算\n- Profile：%s\n- 总运行时长：%d 分钟\n- 总测试假设：%d 条\n- 活跃假设：最多 %d 条\n- 达到任一总预算或服务端拒绝新增后，必须汇总已验证结论、残余方向和未验证风险。",
			profileID,
			budget.Minutes,
			budget.Hypotheses,
			active,
		)
	}
	workerMinutes := budget.WorkerMinutes
	workerCalls := budget.WorkerToolCalls
	if workerMinutes <= 0 {
		workerMinutes = s.configSnapshot().AgentSubagentMaxDuration / 60
	}
	if workerCalls <= 0 {
		workerCalls = s.configSnapshot().AgentSubagentMaxToolCalls
	}
	workerText := fmt.Sprintf(
		"\n- 单个 Worker 最长 %d 分钟、最多 %d 次工具调用；达到单项上限时写回当前证据和残余方向。",
		workerMinutes,
		workerCalls,
	)
	if workerCalls <= 0 {
		workerText = fmt.Sprintf(
			"\n- 单个 Worker 最长 %d 分钟；达到上限时写回当前证据和残余方向。",
			workerMinutes,
		)
	}
	return fmt.Sprintf(
		"\n\n## 当前资产预算\n- Profile：%s\n- 总运行时长：不限\n- 总测试假设：不限\n- 活跃假设：最多 %d 条%s",
		profileID,
		active,
		workerText,
	)
}

func workProfileContext(
	ctx context.Context,
	definition workprofile.Definition,
) context.Context {
	if ctx == nil || strings.TrimSpace(definition.ID) == "" {
		return ctx
	}
	enabled := !definition.Legacy &&
		definition.ID != workprofile.LegacyAuto
	return execctx.WithWorkProfile(ctx, execctx.WorkProfileInfo{
		ID:             definition.ID,
		Version:        definition.Version,
		SurfaceKind:    firstString(definition.SurfaceKinds),
		ResourceClass:  definition.ResourceClass,
		CoverageSchema: definition.CoverageSchema,
		EvidenceSchema: definition.EvidenceSchema,
		ToolPolicy:     definition.ToolPolicy,
		PlannerHint:    definition.PlannerInstruction,
		WorkerHint:     definition.WorkerInstruction,
		Enabled:        enabled,
	})
}

func renderWorkProfileBrief(definition workprofile.Definition) string {
	if definition.ID == "" || definition.Legacy ||
		definition.ID == workprofile.LegacyAuto {
		return ""
	}
	var builder strings.Builder
	builder.WriteString(fmt.Sprintf("\n\n【Work Profile】\n- id：%s\n- version：%d", definition.ID, definition.Version))
	if definition.ResourceClass != "" {
		builder.WriteString("\n- 资源通道：" + definition.ResourceClass)
	}
	if surface := firstString(definition.SurfaceKinds); surface != "" {
		builder.WriteString("\n- Surface：" + surface)
	}
	if definition.CoverageSchema != "" {
		builder.WriteString("\n- Coverage Schema：" + definition.CoverageSchema)
	}
	if definition.EvidenceSchema != "" {
		builder.WriteString("\n- Evidence Schema：" + definition.EvidenceSchema)
	}
	if definition.PlannerInstruction != "" {
		builder.WriteString("\n- Planner 约束：" + definition.PlannerInstruction)
	}
	if definition.WorkerInstruction != "" {
		builder.WriteString("\n- Worker 约束：" + definition.WorkerInstruction)
	}
	return builder.String()
}

func renderExecWorkProfileBrief(profile execctx.WorkProfileInfo, agentKind string) string {
	if !profile.Enabled || strings.TrimSpace(profile.ID) == "" {
		return ""
	}
	var builder strings.Builder
	builder.WriteString(fmt.Sprintf("\n\n【Work Profile】\n- id：%s\n- version：%d", profile.ID, profile.Version))
	if profile.ResourceClass != "" {
		builder.WriteString("\n- 资源通道：" + profile.ResourceClass)
	}
	if profile.SurfaceKind != "" {
		builder.WriteString("\n- Surface：" + profile.SurfaceKind)
	}
	if profile.CoverageSchema != "" {
		builder.WriteString("\n- Coverage Schema：" + profile.CoverageSchema)
	}
	if profile.EvidenceSchema != "" {
		builder.WriteString("\n- Evidence Schema：" + profile.EvidenceSchema)
	}
	agentKind = strings.ToLower(strings.TrimSpace(agentKind))
	if profile.PlannerHint != "" && (agentKind == "" || agentKind == "planner") {
		builder.WriteString("\n- Planner 约束：" + profile.PlannerHint)
	}
	if profile.WorkerHint != "" && (agentKind == "" || agentKind == "worker") {
		builder.WriteString("\n- Worker 约束：" + profile.WorkerHint)
	}
	return builder.String()
}

func (s *Service) profileAllowsTool(ctx context.Context, toolName string) bool {
	info, ok := execctx.WorkProfile(ctx)
	if !ok || info.ID == "" || info.ID == workprofile.LegacyAuto {
		return true
	}
	registry := s.workProfileRegistry()
	if registry == nil {
		return false
	}
	return registry.ToolAllowed(info.ID, s.plainToolName(toolName))
}

func (s *Service) acquireResourceSlot(
	ctx context.Context,
	resourceClass string,
) (func(), error) {
	if s == nil {
		return func() {}, nil
	}
	resourceClass = strings.ToLower(strings.TrimSpace(resourceClass))
	if resourceClass == "" {
		resourceClass = workprofile.DefaultResourceName
	}
	slots := s.resourceSlot(resourceClass)
	select {
	case slots <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() { <-slots })
		}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Service) resourceSlot(resourceClass string) chan struct{} {
	s.resourceMu.Lock()
	defer s.resourceMu.Unlock()
	if s.resourceSlots == nil {
		s.resourceSlots = map[string]chan struct{}{}
	}
	if slot := s.resourceSlots[resourceClass]; slot != nil {
		return slot
	}
	capacity := s.resourceClassCapacity(resourceClass)
	slot := make(chan struct{}, capacity)
	s.resourceSlots[resourceClass] = slot
	return slot
}

func (s *Service) resourceClassCapacity(resourceClass string) int {
	configured := s.configSnapshot().AgentSubagentConcurrency
	if configured <= 0 {
		configured = 3
	}
	switch strings.ToLower(strings.TrimSpace(resourceClass)) {
	case "sandbox":
		return 1
	case "cpu":
		if configured > 1 {
			return maxInt(1, configured/2)
		}
		return 1
	case "io":
		return maxInt(1, configured-1)
	default:
		return configured
	}
}

func firstString(values []string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func (s *Service) inferArtifactKind(value string) string {
	path := s.resolveArtifactPath(value)
	if path == "" {
		return ""
	}
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	header := make([]byte, 8)
	n, err := io.ReadFull(file, header)
	if err != nil && err != io.ErrUnexpectedEOF {
		return ""
	}
	header = header[:n]
	extension := strings.ToLower(filepath.Ext(path))
	switch {
	case bytes.HasPrefix(header, []byte{0x7f, 'E', 'L', 'F'}):
		return "elf"
	case bytes.HasPrefix(header, []byte{'M', 'Z'}):
		return "pe"
	case bytes.HasPrefix(header, []byte{'d', 'e', 'x', '\n'}):
		return "apk"
	case bytes.HasPrefix(header, []byte{0xca, 0xfe, 0xba, 0xbe}):
		return "jar"
	case bytes.HasPrefix(header, []byte{'P', 'K', 0x03, 0x04}):
		switch extension {
		case ".apk":
			return "apk"
		case ".jar":
			return "jar"
		}
	}
	return ""
}

func (s *Service) resolveArtifactPath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "\r\n\t") {
		return ""
	}
	root := strings.TrimSpace(s.configSnapshot().Storage.ArtifactRoot)
	if root == "" {
		return ""
	}
	if !filepath.IsAbs(value) {
		value = filepath.Join(root, value)
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return ""
	}
	resolvedValue, err := filepath.EvalSymlinks(value)
	if err != nil {
		return ""
	}
	relative, err := filepath.Rel(resolvedRoot, resolvedValue)
	if err != nil || relative == ".." ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return ""
	}
	info, err := os.Stat(resolvedValue)
	if err != nil || info.IsDir() {
		return ""
	}
	return resolvedValue
}

func applyWorkProfileToHypothesis(
	item *database.ProjectTestResult,
	definition workprofile.Definition,
) {
	if item == nil {
		return
	}
	item.WorkProfile = definition.ID
	item.ProfileVersion = definition.Version
	item.SurfaceKind = firstString(definition.SurfaceKinds)
	item.ResourceClass = definition.ResourceClass
	item.CoverageSchema = definition.CoverageSchema
	item.EvidenceSchema = definition.EvidenceSchema
}

func (s *Service) ensureExecutionScopeForIntent(
	ctx context.Context,
	userID string,
	projectID string,
	item *database.ProjectTestResult,
) error {
	if s == nil || s.db == nil || item == nil {
		return nil
	}
	projectID = strings.TrimSpace(projectID)
	assetID := strings.TrimSpace(item.AssetID)
	scope := strings.ToLower(strings.TrimSpace(item.ExecutionScope))
	if scope != "" {
		if normalized, ok := database.NormalizeProjectExecutionScope(scope); ok {
			scope = normalized
		}
	}
	if scope == "" {
		switch {
		case assetID != "":
			asset, err := s.db.GetAsset(ctx, assetID, userID)
			if err != nil {
				return fmt.Errorf("读取资产执行域失败: %w", err)
			}
			if projectID != "" && strings.TrimSpace(asset.ProjectID) != projectID {
				return fmt.Errorf("资产不属于当前项目")
			}
			switch strings.ToLower(strings.TrimSpace(asset.Kind)) {
			case "source", "artifact":
				scope = database.ProjectExecutionScopeArtifact
			case "url", "domain", "ip", "host":
				scope = database.ProjectExecutionScopeWebAsset
			default:
				if item.WorkProfile == workprofile.SourceAudit ||
					item.WorkProfile == workprofile.BinaryStatic ||
					item.WorkProfile == workprofile.BinaryDynamic {
					scope = database.ProjectExecutionScopeArtifact
				}
			}
		case item.WorkProfile == workprofile.SourceAudit ||
			item.WorkProfile == workprofile.BinaryStatic ||
			item.WorkProfile == workprofile.BinaryDynamic ||
			strings.TrimSpace(item.AnalysisPhase) != "":
			scope = database.ProjectExecutionScopeArtifact
		default:
			assets, err := s.db.ListProjectAssets(ctx, projectID, userID)
			if err != nil {
				return fmt.Errorf("读取项目执行域失败: %w", err)
			}
			hasArtifact := false
			hasWebAsset := false
			for _, asset := range assets {
				switch strings.ToLower(strings.TrimSpace(asset.Kind)) {
				case "source", "artifact":
					hasArtifact = true
				case "url", "domain", "ip", "host":
					hasWebAsset = true
				}
			}
			if hasArtifact && !hasWebAsset {
				scope = database.ProjectExecutionScopeArtifact
			}
		}
	}
	if scope == "" {
		scope = database.ProjectExecutionScopeProject
	}
	item.ExecutionScope = scope
	if strings.TrimSpace(item.ScopeKey) == "" {
		switch scope {
		case database.ProjectExecutionScopeWebAsset, database.ProjectExecutionScopeArtifact:
			if assetID != "" {
				item.ScopeKey = "asset:" + assetID
			}
		}
		if item.ScopeKey == "" && scope == database.ProjectExecutionScopeArtifact {
			item.ScopeKey = "artifact:project:" + projectID
		}
		if item.ScopeKey == "" {
			item.ScopeKey = "project:" + projectID
		}
	}
	return nil
}

func (s *Service) ensureWorkProfileForIntent(
	ctx context.Context,
	userID string,
	projectID string,
	item *database.ProjectTestResult,
) error {
	if s == nil || item == nil {
		return nil
	}
	if err := s.ensureExecutionScopeForIntent(ctx, userID, projectID, item); err != nil {
		return err
	}
	registry := s.workProfileRegistry()
	if registry == nil || !registry.Enabled() {
		return nil
	}
	if strings.TrimSpace(item.WorkProfile) != "" &&
		item.WorkProfile != workprofile.LegacyAuto {
		if definition, ok := registry.Get(item.WorkProfile); ok {
			applyWorkProfileToHypothesis(item, definition)
			return nil
		}
	}
	var definition workprofile.Definition
	if assetID := strings.TrimSpace(item.AssetID); assetID != "" {
		asset, err := s.db.GetAsset(ctx, assetID, userID)
		if err != nil {
			return fmt.Errorf("读取资产 Work Profile 失败: %w", err)
		}
		if projectID = strings.TrimSpace(projectID); projectID != "" &&
			strings.TrimSpace(asset.ProjectID) != projectID {
			return fmt.Errorf("资产不属于当前项目")
		}
		definition = s.resolveWorkProfileForAsset(asset)
	} else {
		definition = s.resolveWorkProfile("", "", workprofile.ProjectCorrelation)
	}
	applyWorkProfileToHypothesis(item, definition)
	return nil
}

func (s *Service) auditWorkProfileSelection(
	ctx context.Context,
	userID string,
	projectID string,
	assetID string,
	profile workprofile.Definition,
	detail string,
) {
	if s == nil || s.db == nil || profile.Legacy ||
		profile.ID == "" || profile.ID == workprofile.LegacyAuto {
		return
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := s.db.AddAuditLog(auditCtx, database.AuditLog{
		UserID:       strings.TrimSpace(userID),
		Username:     "system:work-profile-resolver",
		Action:       "work_profile.selected",
		ResourceType: "project",
		ResourceID:   strings.TrimSpace(projectID),
		Result:       "success",
		Detail: redact.Text(fmt.Sprintf(
			"asset=%s profile=%s version=%d resource=%s surface=%s %s",
			strings.TrimSpace(assetID),
			profile.ID,
			profile.Version,
			profile.ResourceClass,
			firstString(profile.SurfaceKinds),
			detail,
		)),
	}); err != nil {
		log.Printf(
			"agent: 记录 Work Profile 选择审计失败 project=%s asset=%s profile=%s: %v",
			projectID,
			assetID,
			profile.ID,
			err,
		)
	}
}

func (s *Service) auditWorkProfileToolDenied(
	ctx context.Context,
	toolName string,
	profileID string,
) {
	if s == nil || s.db == nil {
		return
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	projectID := strings.TrimSpace(execctx.ProjectID(ctx))
	userID := strings.TrimSpace(execctx.UserID(ctx))
	profileID = strings.TrimSpace(profileID)
	if profileID == "" {
		profileID = "unknown"
	}
	if err := s.db.AddAuditLog(auditCtx, database.AuditLog{
		UserID:       userID,
		Username:     "system:work-profile-enforcer",
		Action:       "work_profile.tool_denied",
		ResourceType: "project",
		ResourceID:   projectID,
		Result:       "denied",
		Detail: redact.Text(fmt.Sprintf(
			"profile=%s tool=%s",
			profileID,
			strings.TrimSpace(toolName),
		)),
	}); err != nil {
		log.Printf("agent: 记录 Work Profile 工具拒绝审计失败: %v", err)
	}
}
