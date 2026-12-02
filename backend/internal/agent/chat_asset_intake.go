package agent

import (
	"context"
	"fmt"
	"net"
	"strings"

	"sophon/internal/database"
)

type chatAssetIngestSummary struct {
	Created   int
	Duplicate int
	Invalid   int
	Skipped   int
}

// ingestAssetsFromUserMessage persists every valid, authorized asset explicitly
// supplied in the latest user message before any model-dependent work starts.
func (s *Service) ingestAssetsFromUserMessage(
	ctx context.Context,
	project database.Project,
	userID string,
	message string,
) (chatAssetIngestSummary, error) {
	summary := chatAssetIngestSummary{}
	if s == nil || s.db == nil || strings.TrimSpace(message) == "" {
		return summary, nil
	}
	parsed := database.ParseProjectScopeAssets(message)
	if len(parsed) == 0 {
		return summary, nil
	}
	inputs := make([]AssetIntakeInput, 0, len(parsed))
	for _, item := range parsed {
		input, ok := chatAssetIntakeInput(item.Value)
		if !ok {
			continue
		}
		normalized, err := database.NormalizeAssetValue(input.Kind, input.Value)
		if err != nil {
			continue
		}
		candidate := database.Asset{
			ProjectID:     project.ID,
			OwnerUserID:   userID,
			Name:          input.Name,
			Kind:          input.Kind,
			Value:         normalized,
			Status:        "active",
			Source:        database.AssetSourceManual,
			QualityStatus: database.AssetQualityValid,
		}
		if !database.AssetHTTPTriageEligible(project.Scope, candidate) {
			summary.Skipped++
			continue
		}
		input.Value = normalized
		inputs = append(inputs, input)
	}
	if len(inputs) == 0 {
		return summary, nil
	}
	result, err := s.IngestProjectAssets(ctx, userID, project.ID, inputs)
	if err != nil {
		return summary, fmt.Errorf("写入消息资产失败: %w", err)
	}
	summary.Created = result.Created
	summary.Duplicate = result.Duplicate
	summary.Invalid = result.Invalid
	return summary, nil
}

func chatAssetIntakeInput(value string) (AssetIntakeInput, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return AssetIntakeInput{}, false
	}
	kind := ""
	switch {
	case strings.Contains(value, "://"):
		kind = "url"
	case strings.Contains(value, "/") && net.ParseIP(strings.Trim(value, "[]")) == nil:
		// CIDR is a valid project scope but not a supported top-level asset kind.
		return AssetIntakeInput{}, false
	case net.ParseIP(strings.Trim(value, "[]")) != nil:
		kind = "ip"
	default:
		kind = "domain"
	}
	return AssetIntakeInput{
		Name:        value,
		Kind:        kind,
		Value:       value,
		Status:      "active",
		Criticality: "medium",
		Source:      database.AssetSourceManual,
	}, true
}
