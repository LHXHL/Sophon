package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	AgentOrchestrationRunning             = "running"
	AgentOrchestrationWaitingModel        = "waiting_model"
	AgentOrchestrationPaused              = "paused"
	AgentOrchestrationCompleted           = "completed"
	AgentOrchestrationFailed              = "failed"
	AgentOrchestrationStopped             = "stopped"
	AgentOrchestrationErrorModelTransient = "model_transient"
)

type AgentOrchestration struct {
	ConversationID string    `json:"conversationId"`
	ProjectID      string    `json:"projectId"`
	OwnerUserID    string    `json:"ownerUserId"`
	Status         string    `json:"status"`
	PlanJSON       string    `json:"planJson"`
	Phase          string    `json:"phase"`
	AgentMode      string    `json:"agentMode"`
	RunID          string    `json:"runId"`
	MessageID      string    `json:"messageId"`
	CampaignID     string    `json:"campaignId"`
	CampaignTaskID string    `json:"campaignTaskId"`
	Feedback       []string  `json:"feedback"`
	LastError      string    `json:"lastError"`
	ErrorKind      string    `json:"errorKind"`
	ControlVersion int64     `json:"controlVersion"`
	LeaseOwner     string    `json:"leaseOwner"`
	LeaseUntil     time.Time `json:"leaseUntil"`
	RetryCount     int       `json:"retryCount"`
	NextRetryAt    time.Time `json:"nextRetryAt"`
	StartedAt      time.Time `json:"startedAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

const agentOrchestrationColumns = `conversation_id, project_id, owner_user_id, status, plan_json,
	phase, agent_mode, run_id, message_id, campaign_id, campaign_task_id, feedback_json,
	last_error, error_kind, control_version, lease_owner, lease_until, retry_count,
	next_retry_at, started_at, updated_at`

type agentOrchestrationScanner interface {
	Scan(dest ...interface{}) error
}

func scanAgentOrchestration(scanner agentOrchestrationScanner) (AgentOrchestration, error) {
	var item AgentOrchestration
	var feedbackJSON string
	var leaseUntil, nextRetryAt, startedAt, updatedAt int64
	err := scanner.Scan(
		&item.ConversationID,
		&item.ProjectID,
		&item.OwnerUserID,
		&item.Status,
		&item.PlanJSON,
		&item.Phase,
		&item.AgentMode,
		&item.RunID,
		&item.MessageID,
		&item.CampaignID,
		&item.CampaignTaskID,
		&feedbackJSON,
		&item.LastError,
		&item.ErrorKind,
		&item.ControlVersion,
		&item.LeaseOwner,
		&leaseUntil,
		&item.RetryCount,
		&nextRetryAt,
		&startedAt,
		&updatedAt,
	)
	if err != nil {
		return AgentOrchestration{}, err
	}
	_ = json.Unmarshal([]byte(feedbackJSON), &item.Feedback)
	item.Feedback = nonEmptyStrings(item.Feedback)
	item.LeaseUntil = time.Unix(leaseUntil, 0).UTC()
	item.NextRetryAt = time.Unix(nextRetryAt, 0).UTC()
	item.StartedAt = time.Unix(startedAt, 0).UTC()
	item.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	return item, nil
}

func NormalizeAgentOrchestrationStatus(value string) (string, bool) {
	switch status := strings.ToLower(strings.TrimSpace(value)); status {
	case AgentOrchestrationRunning,
		AgentOrchestrationWaitingModel,
		AgentOrchestrationPaused,
		AgentOrchestrationCompleted,
		AgentOrchestrationFailed,
		AgentOrchestrationStopped:
		return status, true
	default:
		return "", false
	}
}

func (db *DB) UpsertAgentOrchestration(
	ctx context.Context,
	item AgentOrchestration,
) error {
	item.ConversationID = strings.TrimSpace(item.ConversationID)
	item.ProjectID = strings.TrimSpace(item.ProjectID)
	item.OwnerUserID = strings.TrimSpace(item.OwnerUserID)
	if item.ConversationID == "" || item.ProjectID == "" || item.OwnerUserID == "" {
		return fmt.Errorf("编排会话、项目和用户不能为空")
	}
	status, ok := NormalizeAgentOrchestrationStatus(item.Status)
	if !ok {
		return fmt.Errorf("编排状态不合法")
	}
	if strings.TrimSpace(item.PlanJSON) == "" {
		item.PlanJSON = "{}"
	}
	if item.StartedAt.IsZero() {
		item.StartedAt = time.Now().UTC()
	}
	if item.UpdatedAt.IsZero() {
		item.UpdatedAt = item.StartedAt
	}
	feedbackJSON, err := json.Marshal(nonEmptyStrings(item.Feedback))
	if err != nil {
		return fmt.Errorf("编码编排纠偏失败: %w", err)
	}
	leaseUntil := int64(0)
	if !item.LeaseUntil.IsZero() {
		leaseUntil = item.LeaseUntil.Unix()
	}
	nextRetryAt := int64(0)
	if !item.NextRetryAt.IsZero() {
		nextRetryAt = item.NextRetryAt.Unix()
	}
	_, err = db.ExecContext(
		ctx,
		`INSERT INTO agent_orchestrations (
			conversation_id, project_id, owner_user_id, status, plan_json,
			phase, agent_mode, run_id, message_id, campaign_id, campaign_task_id, feedback_json,
			last_error, error_kind, control_version, lease_owner, lease_until, retry_count,
			next_retry_at, started_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(conversation_id) DO UPDATE SET
			project_id = excluded.project_id,
			owner_user_id = excluded.owner_user_id,
			status = excluded.status,
			plan_json = excluded.plan_json,
			phase = excluded.phase,
			agent_mode = excluded.agent_mode,
			run_id = excluded.run_id,
			message_id = excluded.message_id,
			campaign_id = excluded.campaign_id,
			campaign_task_id = excluded.campaign_task_id,
			feedback_json = excluded.feedback_json,
			last_error = excluded.last_error,
			error_kind = excluded.error_kind,
			control_version = agent_orchestrations.control_version + 1,
			lease_owner = excluded.lease_owner,
			lease_until = excluded.lease_until,
			retry_count = excluded.retry_count,
			next_retry_at = excluded.next_retry_at,
			started_at = excluded.started_at,
			updated_at = excluded.updated_at`,
		item.ConversationID,
		item.ProjectID,
		item.OwnerUserID,
		status,
		item.PlanJSON,
		strings.TrimSpace(item.Phase),
		strings.TrimSpace(item.AgentMode),
		strings.TrimSpace(item.RunID),
		strings.TrimSpace(item.MessageID),
		strings.TrimSpace(item.CampaignID),
		strings.TrimSpace(item.CampaignTaskID),
		string(feedbackJSON),
		strings.TrimSpace(item.LastError),
		strings.TrimSpace(item.ErrorKind),
		item.ControlVersion,
		strings.TrimSpace(item.LeaseOwner),
		leaseUntil,
		item.RetryCount,
		nextRetryAt,
		item.StartedAt.Unix(),
		item.UpdatedAt.Unix(),
	)
	return err
}

func (db *DB) GetAgentOrchestration(
	ctx context.Context,
	conversationID string,
) (*AgentOrchestration, error) {
	row := db.QueryRowContext(
		ctx,
		`SELECT `+agentOrchestrationColumns+`
		 FROM agent_orchestrations
		 WHERE conversation_id = ?`,
		strings.TrimSpace(conversationID),
	)
	item, err := scanAgentOrchestration(row)
	if err == sql.ErrNoRows {
		return nil, sql.ErrNoRows
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (db *DB) UpdateAgentOrchestrationState(
	ctx context.Context,
	conversationID string,
	status string,
	lastError string,
	feedback []string,
) error {
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return fmt.Errorf("编排会话不能为空")
	}
	normalized, ok := NormalizeAgentOrchestrationStatus(status)
	if !ok {
		return fmt.Errorf("编排状态不合法")
	}
	feedbackJSON, err := json.Marshal(nonEmptyStrings(feedback))
	if err != nil {
		return fmt.Errorf("编码编排纠偏失败: %w", err)
	}
	result, err := db.ExecContext(
		ctx,
		`UPDATE agent_orchestrations
		 SET status = ?,
		     last_error = ?,
		     feedback_json = ?,
		     error_kind = CASE
		         WHEN ? IN (?, ?, ?) THEN ''
		         WHEN ? = ? THEN ?
		         ELSE error_kind
		     END,
		     control_version = control_version + CASE
		         WHEN ? IN (?, ?) THEN 1
		         ELSE 0
		     END,
		     lease_owner = CASE
		         WHEN ? IN (?, ?, ?, ?, ?) THEN ''
		         ELSE lease_owner
		     END,
		     lease_until = CASE
		         WHEN ? IN (?, ?, ?, ?, ?) THEN 0
		         ELSE lease_until
		     END,
		     retry_count = CASE WHEN ? = ? THEN 0 ELSE retry_count END,
		     next_retry_at = CASE
		         WHEN ? IN (?, ?, ?) THEN 0
		         ELSE next_retry_at
		     END,
		     updated_at = ?
		 WHERE conversation_id = ?`,
		normalized,
		strings.TrimSpace(lastError),
		string(feedbackJSON),
		normalized, AgentOrchestrationRunning, AgentOrchestrationCompleted, AgentOrchestrationFailed,
		normalized, AgentOrchestrationWaitingModel, AgentOrchestrationErrorModelTransient,
		normalized, AgentOrchestrationPaused, AgentOrchestrationStopped,
		normalized, AgentOrchestrationPaused, AgentOrchestrationStopped, AgentOrchestrationFailed,
		AgentOrchestrationCompleted, AgentOrchestrationWaitingModel,
		normalized, AgentOrchestrationPaused, AgentOrchestrationStopped, AgentOrchestrationFailed,
		AgentOrchestrationCompleted, AgentOrchestrationWaitingModel,
		normalized, AgentOrchestrationRunning,
		normalized, AgentOrchestrationRunning, AgentOrchestrationPaused, AgentOrchestrationStopped,
		time.Now().UTC().Unix(),
		conversationID,
	)
	if err != nil {
		return err
	}
	if affected, affectedErr := result.RowsAffected(); affectedErr == nil && affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (db *DB) UpdateAgentOrchestrationStateExpected(
	ctx context.Context,
	conversationID string,
	expectedVersion int64,
	status string,
	lastError string,
	feedback []string,
) (bool, error) {
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return false, fmt.Errorf("编排会话不能为空")
	}
	normalized, ok := NormalizeAgentOrchestrationStatus(status)
	if !ok {
		return false, fmt.Errorf("编排状态不合法")
	}
	feedbackJSON, err := json.Marshal(nonEmptyStrings(feedback))
	if err != nil {
		return false, fmt.Errorf("编码编排纠偏失败: %w", err)
	}
	result, err := db.ExecContext(
		ctx,
		`UPDATE agent_orchestrations
		 SET status = ?,
		     last_error = ?,
		     feedback_json = ?,
		     error_kind = CASE WHEN ? = ? THEN '' ELSE error_kind END,
		     lease_owner = CASE
		         WHEN ? IN (?, ?, ?, ?) THEN ''
		         ELSE lease_owner
		     END,
		     lease_until = CASE
		         WHEN ? IN (?, ?, ?, ?) THEN 0
		         ELSE lease_until
		     END,
		     retry_count = CASE WHEN ? = ? THEN 0 ELSE retry_count END,
		     next_retry_at = CASE WHEN ? = ? THEN 0 ELSE next_retry_at END,
		     updated_at = ?
		 WHERE conversation_id = ?
		   AND control_version = ?
		   AND status IN (?, ?, ?)`,
		normalized,
		strings.TrimSpace(lastError),
		string(feedbackJSON),
		normalized, AgentOrchestrationRunning,
		normalized, AgentOrchestrationPaused, AgentOrchestrationCompleted, AgentOrchestrationFailed, AgentOrchestrationStopped,
		normalized, AgentOrchestrationPaused, AgentOrchestrationCompleted, AgentOrchestrationFailed, AgentOrchestrationStopped,
		normalized, AgentOrchestrationRunning,
		normalized, AgentOrchestrationRunning,
		time.Now().UTC().Unix(),
		conversationID,
		expectedVersion,
		AgentOrchestrationRunning,
		AgentOrchestrationWaitingModel,
		AgentOrchestrationFailed,
	)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (db *DB) WaitAgentOrchestrationForModel(
	ctx context.Context,
	conversationID string,
	expectedVersion int64,
	reason string,
	feedback []string,
) (bool, error) {
	feedbackJSON, err := json.Marshal(nonEmptyStrings(feedback))
	if err != nil {
		return false, fmt.Errorf("编码编排纠偏失败: %w", err)
	}
	now := time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE agent_orchestrations
		 SET status = ?,
		     last_error = ?,
		     error_kind = ?,
		     feedback_json = ?,
		     retry_count = retry_count + 1,
		     next_retry_at = ? + CASE
		         WHEN retry_count >= 3 THEN 300
		         WHEN retry_count >= 2 THEN 120
		         WHEN retry_count >= 1 THEN 60
		         ELSE 30
		     END,
		     lease_owner = '',
		     lease_until = 0,
		     updated_at = ?
		 WHERE conversation_id = ?
		   AND control_version = ?
		   AND status IN (?, ?, ?)`,
		AgentOrchestrationWaitingModel,
		strings.TrimSpace(reason),
		AgentOrchestrationErrorModelTransient,
		string(feedbackJSON),
		now.Unix(),
		now.Unix(),
		strings.TrimSpace(conversationID),
		expectedVersion,
		AgentOrchestrationRunning,
		AgentOrchestrationWaitingModel,
		AgentOrchestrationFailed,
	)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (db *DB) PauseRunningAgentOrchestration(
	ctx context.Context,
	conversationID string,
	reason string,
) (bool, error) {
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return false, fmt.Errorf("编排会话不能为空")
	}
	result, err := db.ExecContext(
		ctx,
		`UPDATE agent_orchestrations
		 SET status = ?,
		     last_error = ?,
		     error_kind = '',
		     control_version = control_version + 1,
		     lease_owner = '',
		     lease_until = 0,
		     retry_count = 0,
		     next_retry_at = 0,
		     updated_at = ?
		 WHERE conversation_id = ? AND status IN (?, ?, ?)`,
		AgentOrchestrationPaused,
		strings.TrimSpace(reason),
		time.Now().UTC().Unix(),
		conversationID,
		AgentOrchestrationRunning,
		AgentOrchestrationWaitingModel,
		AgentOrchestrationFailed,
	)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (db *DB) ArmPausedAgentOrchestration(
	ctx context.Context,
	conversationID string,
	expectedVersion int64,
) (bool, error) {
	result, err := db.ExecContext(
		ctx,
		`UPDATE agent_orchestrations
		 SET status = ?,
		     error_kind = '',
		     control_version = control_version + 1,
		     lease_owner = '',
		     lease_until = 0,
		     retry_count = 0,
		     next_retry_at = 0,
		     updated_at = ?
		 WHERE conversation_id = ?
		   AND status = ?
		   AND control_version = ?`,
		AgentOrchestrationWaitingModel,
		time.Now().UTC().Unix(),
		strings.TrimSpace(conversationID),
		AgentOrchestrationPaused,
		expectedVersion,
	)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (db *DB) ListRecoverableAgentOrchestrations(
	ctx context.Context,
) ([]AgentOrchestration, error) {
	rows, err := db.QueryContext(
		ctx,
		`SELECT `+agentOrchestrationColumns+`
		 FROM agent_orchestrations
		 WHERE status IN (?, ?, ?)
		 ORDER BY updated_at DESC`,
		AgentOrchestrationRunning,
		AgentOrchestrationWaitingModel,
		AgentOrchestrationPaused,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]AgentOrchestration, 0)
	for rows.Next() {
		item, err := scanAgentOrchestration(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) ListAgentOrchestrationsForSupervision(
	ctx context.Context,
	now time.Time,
	limit int,
) ([]AgentOrchestration, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT `+agentOrchestrationColumns+`
		 FROM agent_orchestrations
		 WHERE status IN (?, ?, ?)
		   AND next_retry_at <= ?
		 ORDER BY updated_at ASC
		 LIMIT ?`,
		AgentOrchestrationRunning,
		AgentOrchestrationWaitingModel,
		AgentOrchestrationFailed,
		now.UTC().Unix(),
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]AgentOrchestration, 0)
	for rows.Next() {
		item, err := scanAgentOrchestration(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) AcquireAgentOrchestrationLease(
	ctx context.Context,
	conversationID string,
	owner string,
	expectedVersion int64,
	now time.Time,
	until time.Time,
) (bool, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return false, fmt.Errorf("编排租约所有者不能为空")
	}
	result, err := db.ExecContext(
		ctx,
		`UPDATE agent_orchestrations
		 SET lease_owner = ?, lease_until = ?, updated_at = ?
		 WHERE conversation_id = ?
		   AND control_version = ?
		   AND status IN (?, ?, ?)
		   AND next_retry_at <= ?
		   AND (lease_owner = '' OR lease_until <= ? OR lease_owner = ?)`,
		owner,
		until.UTC().Unix(),
		now.UTC().Unix(),
		strings.TrimSpace(conversationID),
		expectedVersion,
		AgentOrchestrationRunning,
		AgentOrchestrationWaitingModel,
		AgentOrchestrationFailed,
		now.UTC().Unix(),
		now.UTC().Unix(),
		owner,
	)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (db *DB) StartRecoveredAgentOrchestration(
	ctx context.Context,
	item AgentOrchestration,
	expectedVersion int64,
	owner string,
	now time.Time,
) (bool, error) {
	feedbackJSON, err := json.Marshal(nonEmptyStrings(item.Feedback))
	if err != nil {
		return false, fmt.Errorf("编码编排纠偏失败: %w", err)
	}
	leaseUntil := item.LeaseUntil
	if leaseUntil.IsZero() {
		leaseUntil = now.Add(2 * time.Minute)
	}
	result, err := db.ExecContext(
		ctx,
		`UPDATE agent_orchestrations
		 SET status = ?,
		     plan_json = ?,
		     phase = ?,
		     agent_mode = ?,
		     run_id = ?,
		     message_id = ?,
		     campaign_id = ?,
		     campaign_task_id = ?,
		     feedback_json = ?,
		     last_error = '',
		     error_kind = '',
		     lease_owner = ?,
		     lease_until = ?,
		     next_retry_at = 0,
		     started_at = ?,
		     updated_at = ?
		 WHERE conversation_id = ?
		   AND control_version = ?
		   AND lease_owner = ?
		   AND lease_until > ?
		   AND status IN (?, ?, ?)`,
		AgentOrchestrationRunning,
		item.PlanJSON,
		strings.TrimSpace(item.Phase),
		strings.TrimSpace(item.AgentMode),
		strings.TrimSpace(item.RunID),
		strings.TrimSpace(item.MessageID),
		strings.TrimSpace(item.CampaignID),
		strings.TrimSpace(item.CampaignTaskID),
		string(feedbackJSON),
		strings.TrimSpace(owner),
		leaseUntil.UTC().Unix(),
		item.StartedAt.UTC().Unix(),
		now.UTC().Unix(),
		strings.TrimSpace(item.ConversationID),
		expectedVersion,
		strings.TrimSpace(owner),
		now.UTC().Unix(),
		AgentOrchestrationRunning,
		AgentOrchestrationWaitingModel,
		AgentOrchestrationFailed,
	)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (db *DB) MarkAgentOrchestrationHealthy(
	ctx context.Context,
	conversationID string,
	owner string,
	controlVersion int64,
) (bool, error) {
	result, err := db.ExecContext(
		ctx,
		`UPDATE agent_orchestrations
		 SET last_error = '',
		     error_kind = '',
		     retry_count = 0,
		     next_retry_at = 0,
		     updated_at = ?
		 WHERE conversation_id = ?
		   AND status = ?
		   AND control_version = ?
		   AND lease_owner = ?`,
		time.Now().UTC().Unix(),
		strings.TrimSpace(conversationID),
		AgentOrchestrationRunning,
		controlVersion,
		strings.TrimSpace(owner),
	)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (db *DB) RenewAgentOrchestrationLease(
	ctx context.Context,
	conversationID string,
	owner string,
	controlVersion int64,
	until time.Time,
) (bool, error) {
	result, err := db.ExecContext(
		ctx,
		`UPDATE agent_orchestrations
		 SET lease_until = ?, updated_at = ?
		 WHERE conversation_id = ?
		   AND status = ?
		   AND control_version = ?
		   AND lease_owner = ?`,
		until.UTC().Unix(),
		time.Now().UTC().Unix(),
		strings.TrimSpace(conversationID),
		AgentOrchestrationRunning,
		controlVersion,
		strings.TrimSpace(owner),
	)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (db *DB) DelayAgentOrchestrationSupervision(
	ctx context.Context,
	conversationID string,
	expectedVersion int64,
	owner string,
	nextRetryAt time.Time,
	reason string,
) (bool, error) {
	result, err := db.ExecContext(
		ctx,
		`UPDATE agent_orchestrations
		 SET lease_owner = '',
		     lease_until = 0,
		     next_retry_at = ?,
		     last_error = ?,
		     updated_at = ?
		 WHERE conversation_id = ?
		   AND control_version = ?
		   AND lease_owner = ?`,
		nextRetryAt.UTC().Unix(),
		strings.TrimSpace(reason),
		time.Now().UTC().Unix(),
		strings.TrimSpace(conversationID),
		expectedVersion,
		strings.TrimSpace(owner),
	)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (db *DB) CountActiveAgentOrchestrationLeases(
	ctx context.Context,
	now time.Time,
) (int, error) {
	var count int
	err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM agent_orchestrations
		 WHERE status = ? AND lease_owner <> '' AND lease_until > ?`,
		AgentOrchestrationRunning,
		now.UTC().Unix(),
	).Scan(&count)
	return count, err
}

func nonEmptyStrings(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			result = append(result, value)
		}
	}
	return result
}
