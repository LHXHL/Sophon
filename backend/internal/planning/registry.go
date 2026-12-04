package planning

import (
	"context"
	"time"
)

type BriefRequest struct {
	UserID         string    `json:"user_id"`
	ConversationID string    `json:"conversation_id"`
	ProjectID      string    `json:"project_id"`
	AssetID        string    `json:"asset_id,omitempty"`
	ScopeKind      ScopeKind `json:"scope_kind"`
}

type RegistryControl struct {
	LeaseOwner      string `json:"lease_owner"`
	ScopeKey        string `json:"scope_key"`
	ExpectedVersion int    `json:"expected_version"`
	IdempotencyKey  string `json:"idempotency_key"`
}

type DecisionRequest struct {
	UserID         string           `json:"user_id"`
	ConversationID string           `json:"conversation_id"`
	Scope          Scope            `json:"scope"`
	Decision       PlanningDecision `json:"decision"`
	Control        RegistryControl  `json:"-"`
}

type RegistrationStatus string

const (
	RegistrationAccepted  RegistrationStatus = "accepted"
	RegistrationPartial   RegistrationStatus = "partial"
	RegistrationDuplicate RegistrationStatus = "duplicate"
	RegistrationBlocked   RegistrationStatus = "blocked"
	RegistrationRejected  RegistrationStatus = "rejected"
	RegistrationUncertain RegistrationStatus = "uncertain"
)

func (status RegistrationStatus) Valid() bool {
	switch status {
	case RegistrationAccepted,
		RegistrationPartial,
		RegistrationDuplicate,
		RegistrationBlocked,
		RegistrationRejected,
		RegistrationUncertain:
		return true
	default:
		return false
	}
}

type PlanningRegistrationResult struct {
	DecisionID       string                        `json:"decision_id"`
	Status           RegistrationStatus            `json:"status"`
	CurrentVersion   int                           `json:"current_version"`
	DirectionResults []DirectionRegistrationResult `json:"direction_results"`
	GoalResults      []GoalRegistrationResult      `json:"goal_results,omitempty"`
	Message          string                        `json:"message,omitempty"`
}

type DirectionRegistrationResult struct {
	DirectionIndex int                `json:"direction_index"`
	LocalKey       string             `json:"local_key"`
	Status         RegistrationStatus `json:"status"`
	HypothesisID   string             `json:"hypothesis_id,omitempty"`
	IntentID       string             `json:"intent_id,omitempty"`
	State          string             `json:"state,omitempty"`
	Reason         string             `json:"reason,omitempty"`
}

type GoalRegistrationResult struct {
	GoalID   string             `json:"goal_id"`
	Status   RegistrationStatus `json:"status"`
	Reason   string             `json:"reason,omitempty"`
	ProvedAt time.Time          `json:"proved_at,omitempty"`
}

type BriefBuilder interface {
	BuildBrief(ctx context.Context, request BriefRequest) (*PlanningBrief, error)
}

type PlanningRegistry interface {
	BriefBuilder
	SubmitDecision(ctx context.Context, request DecisionRequest) (*PlanningRegistrationResult, error)
}
