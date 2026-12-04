package agent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"sophon/internal/database"
	"sophon/internal/planning"
)

const maxPlanningEvidenceResolve = 100

type PlanningEvidenceResolver struct {
	db *database.DB
}

func NewPlanningEvidenceResolver(service *Service) *PlanningEvidenceResolver {
	if service == nil {
		return &PlanningEvidenceResolver{}
	}
	return &PlanningEvidenceResolver{db: service.db}
}

func (resolver *PlanningEvidenceResolver) Resolve(
	ctx context.Context,
	userID string,
	projectID string,
	assetID string,
	refs []string,
) (map[string]planning.ResolvedEvidence, error) {
	if resolver == nil || resolver.db == nil {
		return nil, fmt.Errorf("PlanningEvidenceResolver 不可用")
	}
	userID = strings.TrimSpace(userID)
	projectID = strings.TrimSpace(projectID)
	assetID = strings.TrimSpace(assetID)
	if userID == "" || projectID == "" {
		return nil, fmt.Errorf("解析规划证据需要 user_id 和 project_id")
	}
	if _, err := resolver.db.GetProject(ctx, projectID, userID); err != nil {
		return nil, fmt.Errorf("读取规划证据所属项目失败: %w", err)
	}
	result := make(map[string]planning.ResolvedEvidence)
	seen := make(map[string]bool)
	resolvedCount := 0
	for _, raw := range refs {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			continue
		}
		if resolvedCount >= maxPlanningEvidenceResolve {
			return nil, fmt.Errorf("规划证据引用不能超过 %d 个", maxPlanningEvidenceResolve)
		}
		seen[raw] = true
		resolved, err := resolver.resolveOne(ctx, userID, projectID, assetID, raw)
		if err != nil {
			return nil, err
		}
		result[raw] = resolved
		result[string(resolved.Reference.Type)+":"+resolved.Reference.ID] = resolved
		resolvedCount++
	}
	return result, nil
}

func (resolver *PlanningEvidenceResolver) resolveOne(
	ctx context.Context,
	userID string,
	projectID string,
	assetID string,
	raw string,
) (planning.ResolvedEvidence, error) {
	kind, value, hasPrefix := strings.Cut(raw, ":")
	kind = strings.ToLower(strings.TrimSpace(kind))
	value = strings.TrimSpace(value)
	if !hasPrefix {
		value = raw
		kind = ""
	}
	switch kind {
	case "fact":
		return resolver.resolveFact(ctx, projectID, assetID, value)
	case "finding":
		return resolver.resolveFinding(ctx, userID, projectID, assetID, value)
	case "":
		if strings.Contains(value, "/") {
			if fact, err := resolver.resolveFact(ctx, projectID, assetID, value); err == nil {
				return fact, nil
			}
		}
		if fact, err := resolver.resolveFact(ctx, projectID, assetID, value); err == nil {
			return fact, nil
		}
		return resolver.resolveFinding(ctx, userID, projectID, assetID, value)
	default:
		return planning.ResolvedEvidence{}, fmt.Errorf(
			"规划证据引用 %s 的类型必须是 fact 或 finding",
			raw,
		)
	}
}

func (resolver *PlanningEvidenceResolver) resolveFact(
	ctx context.Context,
	projectID string,
	assetID string,
	value string,
) (planning.ResolvedEvidence, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return planning.ResolvedEvidence{}, fmt.Errorf("Fact 证据引用不能为空")
	}
	var fact *database.ProjectFact
	var err error
	if strings.Contains(value, "/") {
		fact, err = resolver.db.GetProjectFactByKey(ctx, projectID, assetID, value)
		if (err != nil || fact == nil) && assetID != "" {
			fact, err = resolver.db.GetProjectFactByKey(ctx, projectID, "", value)
		}
	} else {
		fact, err = resolver.db.GetProjectFactByID(ctx, projectID, value)
	}
	if err != nil || fact == nil {
		return planning.ResolvedEvidence{}, fmt.Errorf("Fact 证据 %s 不存在", value)
	}
	if fact.ProjectID != projectID || !planningFactAssetCompatible(assetID, fact.AssetID) {
		return planning.ResolvedEvidence{}, fmt.Errorf("Fact 证据 %s 不属于当前任务范围", value)
	}
	return planning.ResolvedEvidence{
		Reference: planning.Reference{Type: planning.ReferenceFact, ID: fact.ID},
		FactKey:   fact.Key,
		Confirmed: database.ProjectFactLifecycleStatus(*fact) == database.ProjectFactLifecycleConfirmed,
	}, nil
}

func (resolver *PlanningEvidenceResolver) resolveFinding(
	ctx context.Context,
	userID string,
	projectID string,
	assetID string,
	value string,
) (planning.ResolvedEvidence, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return planning.ResolvedEvidence{}, fmt.Errorf("Finding 证据引用不能为空")
	}
	finding, err := resolver.db.GetVulnerability(ctx, value, userID)
	if errors.Is(err, sql.ErrNoRows) || finding == nil {
		return planning.ResolvedEvidence{}, fmt.Errorf("Finding 证据 %s 不存在", value)
	}
	if err != nil {
		return planning.ResolvedEvidence{}, err
	}
	if finding.ProjectID != projectID || !planningFindingAssetCompatible(assetID, finding.AssetID) {
		return planning.ResolvedEvidence{}, fmt.Errorf("Finding 证据 %s 不属于当前任务范围", value)
	}
	confirmed := strings.EqualFold(strings.TrimSpace(finding.Status), "confirmed") ||
		strings.EqualFold(strings.TrimSpace(finding.VerificationState), "verified") ||
		strings.EqualFold(strings.TrimSpace(finding.VerificationState), "exploitable")
	return planning.ResolvedEvidence{
		Reference: planning.Reference{Type: planning.ReferenceFinding, ID: finding.ID},
		Confirmed: confirmed,
	}, nil
}

func planningFactAssetCompatible(scopeAssetID string, factAssetID string) bool {
	scopeAssetID = strings.TrimSpace(scopeAssetID)
	factAssetID = strings.TrimSpace(factAssetID)
	return scopeAssetID == "" || factAssetID == "" || scopeAssetID == factAssetID
}

func planningFindingAssetCompatible(scopeAssetID string, findingAssetID string) bool {
	scopeAssetID = strings.TrimSpace(scopeAssetID)
	findingAssetID = strings.TrimSpace(findingAssetID)
	return scopeAssetID == "" || scopeAssetID == findingAssetID
}
