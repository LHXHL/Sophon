package agent

import (
	"context"
	"strings"
	"time"

	"sophon/internal/database"
)

// schedulingLayer is the common boundary for asset, hypothesis and resource
// selection. The implementation remains database-backed so existing leases and
// atomic claims remain the source of truth.
type schedulingLayer struct {
	service *Service
}

func (s *Service) scheduler() *schedulingLayer {
	return &schedulingLayer{service: s}
}

func (scheduler *schedulingLayer) ClaimAssetFocus(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	conversationID string,
	leaseOwner string,
	excluded []string,
	ttl time.Duration,
) (*database.ProjectAssetWork, error) {
	if scheduler == nil || scheduler.service == nil || scheduler.service.db == nil {
		return nil, nil
	}
	if len(excluded) > 0 {
		return scheduler.service.db.ClaimNextProjectAssetWorkExcluding(
			ctx,
			projectID,
			ownerUserID,
			conversationID,
			leaseOwner,
			ttl,
			excluded,
		)
	}
	return scheduler.service.db.ClaimNextProjectAssetWork(
		ctx,
		projectID,
		ownerUserID,
		conversationID,
		leaseOwner,
		ttl,
	)
}

func (scheduler *schedulingLayer) ClaimHypothesis(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	conversationID string,
	leaseOwner string,
	assetID string,
	ttl time.Duration,
) (*database.ProjectTestResult, error) {
	if scheduler == nil || scheduler.service == nil || scheduler.service.db == nil {
		return nil, nil
	}
	assetID = strings.TrimSpace(assetID)
	if assetID == "" {
		return scheduler.service.db.ClaimNextNonWebProjectHypothesisForConversation(
			ctx,
			projectID,
			conversationID,
		)
	}
	return scheduler.service.db.ClaimNextProjectHypothesisForConversationAssetLease(
		ctx,
		projectID,
		ownerUserID,
		conversationID,
		leaseOwner,
		assetID,
		ttl,
	)
}

func (scheduler *schedulingLayer) ClaimNonWebHypothesis(
	ctx context.Context,
	projectID string,
	conversationID string,
) (*database.ProjectTestResult, error) {
	if scheduler == nil || scheduler.service == nil || scheduler.service.db == nil {
		return nil, nil
	}
	return scheduler.service.db.ClaimNextNonWebProjectHypothesisForConversation(
		ctx,
		projectID,
		conversationID,
	)
}

func (scheduler *schedulingLayer) AcquireResource(
	ctx context.Context,
	resourceClass string,
) (func(), error) {
	if scheduler == nil || scheduler.service == nil {
		return func() {}, nil
	}
	return scheduler.service.acquireResourceSlot(ctx, resourceClass)
}
