package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	MissionStatusDraft           = "draft"
	MissionStatusActive          = "active"
	MissionStatusWaitingUser     = "waiting_user"
	MissionStatusWaitingResource = "waiting_resource"
	MissionStatusPaused          = "paused"
	MissionStatusCompleting      = "completing"
	MissionStatusCompleted       = "completed"
	MissionStatusFailed          = "failed"
	MissionStatusCancelled       = "cancelled"

	// MissionControlReasonPrefix marks pauses caused by the Mission control
	// plane, so project lifecycle synchronization cannot silently undo them.
	MissionControlReasonPrefix = "mission_control:"
)

var missionStatuses = map[string]bool{
	MissionStatusDraft:           true,
	MissionStatusActive:          true,
	MissionStatusWaitingUser:     true,
	MissionStatusWaitingResource: true,
	MissionStatusPaused:          true,
	MissionStatusCompleting:      true,
	MissionStatusCompleted:       true,
	MissionStatusFailed:          true,
	MissionStatusCancelled:       true,
}

var (
	ErrMissionCompletionSourceChanged = errors.New("Mission 完成来源状态已变化")
	ErrMissionVersionChanged          = errors.New("Mission 版本已变化")
)

type Mission struct {
	ID                   string    `json:"id"`
	ProjectID            string    `json:"projectId"`
	OwnerUserID          string    `json:"ownerUserId"`
	Objective            string    `json:"objective"`
	Status               string    `json:"status"`
	Phase                string    `json:"phase"`
	Version              int       `json:"version"`
	LastEventSequence    int64     `json:"lastEventSequence"`
	BudgetJSON           string    `json:"-"`
	CompletionPolicyJSON string    `json:"-"`
	Budget               any       `json:"budget,omitempty"`
	CompletionPolicy     any       `json:"completionPolicy,omitempty"`
	WaitingReason        string    `json:"waitingReason,omitempty"`
	LastProgressAt       time.Time `json:"lastProgressAt,omitempty"`
	StartedAt            time.Time `json:"startedAt,omitempty"`
	CompletedAt          time.Time `json:"completedAt,omitempty"`
	CreatedAt            time.Time `json:"createdAt"`
	UpdatedAt            time.Time `json:"updatedAt"`
}

func MissionControlPauseActive(mission *Mission) bool {
	return mission != nil &&
		mission.Status == MissionStatusPaused &&
		strings.HasPrefix(strings.TrimSpace(mission.WaitingReason), MissionControlReasonPrefix)
}

type MissionEvent struct {
	ID             string                 `json:"id"`
	MissionID      string                 `json:"missionId"`
	Sequence       int64                  `json:"sequence"`
	MissionVersion int                    `json:"missionVersion"`
	Kind           string                 `json:"kind"`
	AggregateType  string                 `json:"aggregateType,omitempty"`
	AggregateID    string                 `json:"aggregateId,omitempty"`
	Payload        map[string]interface{} `json:"payload,omitempty"`
	DedupeKey      string                 `json:"dedupeKey,omitempty"`
	CreatedAt      time.Time              `json:"createdAt"`
	ProcessedAt    time.Time              `json:"processedAt,omitempty"`
}

const missionColumns = `id, project_id, owner_user_id, objective, status, phase,
	version, last_event_sequence, budget_json, completion_policy_json,
	waiting_reason, last_progress_at, started_at, completed_at, created_at, updated_at`

func MissionIDForProject(projectID string) string {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return ""
	}
	return "mission-" + projectID
}

func NormalizeMissionStatus(value string) (string, bool) {
	status := strings.ToLower(strings.TrimSpace(value))
	if status == "" {
		status = MissionStatusDraft
	}
	return status, missionStatuses[status]
}

func missionTransitionAllowed(from string, to string) bool {
	if from == to {
		return true
	}
	switch from {
	case MissionStatusDraft:
		return to == MissionStatusActive || to == MissionStatusPaused ||
			to == MissionStatusCompleted || to == MissionStatusCancelled
	case MissionStatusActive:
		return to == MissionStatusWaitingUser || to == MissionStatusWaitingResource ||
			to == MissionStatusPaused || to == MissionStatusCompleting ||
			to == MissionStatusFailed || to == MissionStatusCancelled
	case MissionStatusWaitingUser, MissionStatusWaitingResource:
		return to == MissionStatusActive || to == MissionStatusPaused ||
			to == MissionStatusFailed || to == MissionStatusCancelled
	case MissionStatusPaused:
		return to == MissionStatusActive || to == MissionStatusCompleting ||
			to == MissionStatusFailed || to == MissionStatusCancelled
	case MissionStatusCompleting:
		return to == MissionStatusActive || to == MissionStatusCompleted ||
			to == MissionStatusFailed || to == MissionStatusCancelled
	case MissionStatusCompleted:
		return to == MissionStatusActive || to == MissionStatusCancelled
	default:
		return false
	}
}

func (db *DB) EnsureMissionForProject(
	ctx context.Context,
	projectID string,
	ownerUserID string,
) (*Mission, error) {
	project, err := db.GetProject(ctx, projectID, ownerUserID)
	if err != nil {
		return nil, err
	}
	missionID := MissionIDForProject(project.ID)
	if missionID == "" {
		return nil, fmt.Errorf("项目 ID 不能为空")
	}
	now := time.Now().UTC()
	status := missionStatusForProject(project.Status)
	startedAt := int64(0)
	completedAt := int64(0)
	if status == MissionStatusActive || status == MissionStatusCompleting {
		startedAt = now.Unix()
	}
	if status == MissionStatusCompleted {
		startedAt = now.Unix()
		completedAt = now.Unix()
	}
	objective := strings.TrimSpace(project.Goals)
	_, err = db.ExecContext(
		ctx,
		`INSERT OR IGNORE INTO missions (
			id, project_id, owner_user_id, objective, status, phase, version,
			last_event_sequence, budget_json, completion_policy_json,
			waiting_reason, last_progress_at, started_at, completed_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, '', 1, 0, '{}', '{}', '', ?, ?, ?, ?, ?)`,
		missionID,
		project.ID,
		project.OwnerUserID,
		objective,
		status,
		project.UpdatedAt.Unix(),
		startedAt,
		completedAt,
		now.Unix(),
		now.Unix(),
	)
	if err != nil {
		return nil, fmt.Errorf("创建 Mission 失败: %w", err)
	}
	return db.GetMissionForProject(ctx, project.ID, project.OwnerUserID)
}

func missionStatusForProject(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "active":
		return MissionStatusActive
	case "paused":
		return MissionStatusPaused
	case "done":
		// Project completion is an operator-facing lifecycle status. Mission
		// completion requires the deterministic completion gate.
		return MissionStatusPaused
	case "archived":
		return MissionStatusCancelled
	default:
		return MissionStatusDraft
	}
}

func (db *DB) GetMissionForProject(
	ctx context.Context,
	projectID string,
	ownerUserID string,
) (*Mission, error) {
	row := db.QueryRowContext(
		ctx,
		`SELECT `+missionColumns+`
		 FROM missions
		 WHERE project_id = ? AND owner_user_id = ?
		 ORDER BY created_at DESC, id DESC
		 LIMIT 1`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(ownerUserID),
	)
	item, err := scanMission(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return item, nil
}

func (db *DB) GetMission(ctx context.Context, id string, ownerUserID string) (*Mission, error) {
	row := db.QueryRowContext(
		ctx,
		`SELECT `+missionColumns+`
		 FROM missions
		 WHERE id = ? AND owner_user_id = ?`,
		strings.TrimSpace(id),
		strings.TrimSpace(ownerUserID),
	)
	item, err := scanMission(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return item, nil
}

func (db *DB) TransitionMissionStatus(
	ctx context.Context,
	missionID string,
	ownerUserID string,
	nextStatus string,
	waitingReason string,
	expectedVersion int,
) (*Mission, error) {
	current, err := db.GetMission(ctx, missionID, ownerUserID)
	if err != nil {
		return nil, err
	}
	if current == nil {
		return nil, sql.ErrNoRows
	}
	nextStatus, ok := NormalizeMissionStatus(nextStatus)
	if !ok {
		return nil, fmt.Errorf("Mission 状态不合法")
	}
	if expectedVersion > 0 && current.Version != expectedVersion {
		return nil, fmt.Errorf("Mission 版本冲突: expected=%d current=%d", expectedVersion, current.Version)
	}
	if !missionTransitionAllowed(current.Status, nextStatus) {
		return nil, fmt.Errorf("Mission 状态不允许从 %s 转为 %s", current.Status, nextStatus)
	}
	now := time.Now().UTC()
	startedAt := current.StartedAt
	if current.Status == MissionStatusCompleted && nextStatus == MissionStatusActive {
		startedAt = now
	}
	if startedAt.IsZero() &&
		(nextStatus == MissionStatusActive || nextStatus == MissionStatusCompleting) {
		startedAt = now
	}
	completedAt := current.CompletedAt
	if nextStatus == MissionStatusCompleted {
		completedAt = now
	} else if nextStatus == MissionStatusActive {
		completedAt = time.Time{}
	}
	waitingReason = strings.TrimSpace(waitingReason)
	if nextStatus != MissionStatusWaitingUser &&
		nextStatus != MissionStatusWaitingResource &&
		nextStatus != MissionStatusPaused {
		waitingReason = ""
	}
	result, err := db.ExecContext(
		ctx,
		`UPDATE missions
		 SET status = ?, waiting_reason = ?, version = version + 1,
		     last_progress_at = ?, started_at = ?, completed_at = ?, updated_at = ?
		 WHERE id = ? AND owner_user_id = ? AND version = ?`,
		nextStatus,
		waitingReason,
		now.Unix(),
		zeroTimeUnix(startedAt),
		zeroTimeUnix(completedAt),
		now.Unix(),
		strings.TrimSpace(missionID),
		strings.TrimSpace(ownerUserID),
		current.Version,
	)
	if err != nil {
		return nil, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, fmt.Errorf("Mission 状态已变化")
	}
	return db.GetMission(ctx, missionID, ownerUserID)
}

func (db *DB) UpdateMissionObjective(
	ctx context.Context,
	missionID string,
	ownerUserID string,
	objective string,
	expectedVersion int,
) (*Mission, error) {
	current, err := db.GetMission(ctx, missionID, ownerUserID)
	if err != nil {
		return nil, err
	}
	if current == nil {
		return nil, sql.ErrNoRows
	}
	if expectedVersion > 0 && current.Version != expectedVersion {
		return nil, fmt.Errorf("Mission 版本冲突: expected=%d current=%d", expectedVersion, current.Version)
	}
	now := time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE missions
		 SET objective = ?, version = version + 1, last_progress_at = ?, updated_at = ?
		 WHERE id = ? AND owner_user_id = ? AND version = ?`,
		strings.TrimSpace(objective),
		now.Unix(),
		now.Unix(),
		strings.TrimSpace(missionID),
		strings.TrimSpace(ownerUserID),
		current.Version,
	)
	if err != nil {
		return nil, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, fmt.Errorf("Mission 状态已变化")
	}
	return db.GetMission(ctx, missionID, ownerUserID)
}

func (db *DB) CountPendingAgentTriggersForProject(
	ctx context.Context,
	projectID string,
) (int, error) {
	var count int
	err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*)
		 FROM agent_triggers
		 WHERE project_id = ? AND status IN (?, ?)`,
		strings.TrimSpace(projectID),
		AgentTriggerPending,
		AgentTriggerProcessing,
	).Scan(&count)
	return count, err
}

func (db *DB) CountActiveAgentOrchestrationsForProject(
	ctx context.Context,
	projectID string,
	excludeConversationID string,
) (int, error) {
	var count int
	err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*)
		 FROM agent_orchestrations
		 WHERE project_id = ? AND status IN (?, ?)
		   AND (? = '' OR conversation_id <> ?)`,
		strings.TrimSpace(projectID),
		AgentOrchestrationRunning,
		AgentOrchestrationWaitingModel,
		strings.TrimSpace(excludeConversationID),
		strings.TrimSpace(excludeConversationID),
	).Scan(&count)
	return count, err
}

func (db *DB) MissionCompletionSourceVersion(
	ctx context.Context,
	projectID string,
	excludeConversationID string,
) (string, error) {
	return missionCompletionSourceVersion(ctx, db, projectID, excludeConversationID)
}

// CompleteMissionWithEvent atomically moves a Mission into completed and
// appends the completion event. The expected version prevents a stale
// completion evaluation from overwriting a newer Mission state.
func (db *DB) CompleteMissionWithEvent(
	ctx context.Context,
	missionID string,
	ownerUserID string,
	expectedVersion int,
	expectedSourceVersion string,
	excludeConversationID string,
	event MissionEvent,
) (*Mission, *MissionEvent, error) {
	missionID = strings.TrimSpace(missionID)
	ownerUserID = strings.TrimSpace(ownerUserID)
	event.DedupeKey = strings.TrimSpace(event.DedupeKey)
	event.Kind = strings.TrimSpace(event.Kind)
	if missionID == "" || ownerUserID == "" {
		return nil, nil, fmt.Errorf("Mission 完成事务缺少 mission_id 或 owner")
	}
	if event.Kind == "" || event.DedupeKey == "" {
		return nil, nil, fmt.Errorf("Mission 完成事件缺少 kind 或 dedupe_key")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var currentStatus string
	var currentVersion int
	if err := tx.QueryRowContext(
		ctx,
		`SELECT status, version FROM missions WHERE id = ? AND owner_user_id = ?`,
		missionID,
		ownerUserID,
	).Scan(&currentStatus, &currentVersion); err != nil {
		return nil, nil, err
	}
	if expectedVersion > 0 && currentVersion != expectedVersion {
		return nil, nil, fmt.Errorf(
			"%w: expected=%d current=%d",
			ErrMissionVersionChanged,
			expectedVersion,
			currentVersion,
		)
	}
	if existing, err := getMissionEventByDedupe(ctx, tx, missionID, event.DedupeKey); err == nil {
		if currentStatus != MissionStatusCompleted {
			return nil, nil, fmt.Errorf("Mission 完成事件已存在但 Mission 尚未完成")
		}
		mission, err := getMissionByIDTx(ctx, tx, missionID, ownerUserID)
		if err != nil {
			return nil, nil, err
		}
		return mission, existing, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, nil, err
	}
	if currentStatus != MissionStatusCompleted {
		var projectID string
		if err := tx.QueryRowContext(
			ctx,
			`SELECT project_id FROM missions WHERE id = ? AND owner_user_id = ?`,
			missionID,
			ownerUserID,
		).Scan(&projectID); err != nil {
			return nil, nil, err
		}
		currentSourceVersion, err := missionCompletionSourceVersion(
			ctx,
			tx,
			projectID,
			excludeConversationID,
		)
		if err != nil {
			return nil, nil, err
		}
		if strings.TrimSpace(expectedSourceVersion) == "" ||
			currentSourceVersion != expectedSourceVersion {
			return nil, nil, fmt.Errorf(
				"%w: expected=%s current=%s",
				ErrMissionCompletionSourceChanged,
				expectedSourceVersion,
				currentSourceVersion,
			)
		}
	}

	now := time.Now().UTC()
	if currentStatus != MissionStatusCompleted {
		switch currentStatus {
		case MissionStatusActive,
			MissionStatusPaused,
			MissionStatusWaitingUser,
			MissionStatusWaitingResource,
			MissionStatusCompleting:
		default:
			return nil, nil, fmt.Errorf("Mission 当前状态不允许完成: %s", currentStatus)
		}
		result, err := tx.ExecContext(
			ctx,
			`UPDATE missions
			 SET status = ?, completed_at = ?, last_progress_at = ?, updated_at = ?,
			     started_at = CASE WHEN started_at = 0 THEN ? ELSE started_at END,
			     version = version + 1
			 WHERE id = ? AND owner_user_id = ? AND version = ?`,
			MissionStatusCompleted,
			now.Unix(),
			now.Unix(),
			now.Unix(),
			now.Unix(),
			missionID,
			ownerUserID,
			currentVersion,
		)
		if err != nil {
			return nil, nil, err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return nil, nil, err
		}
		if affected == 0 {
			return nil, nil, ErrMissionVersionChanged
		}
	}

	event.MissionID = missionID
	event.AggregateType = strings.TrimSpace(event.AggregateType)
	event.AggregateID = strings.TrimSpace(event.AggregateID)
	if event.AggregateType == "" || event.AggregateID == "" {
		event.AggregateType = "mission"
		event.AggregateID = missionID
	}
	saved, err := db.AppendMissionEventTx(ctx, tx, event)
	if err != nil {
		return nil, nil, err
	}
	mission, err := getMissionByIDTx(ctx, tx, missionID, ownerUserID)
	if err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return mission, saved, nil
}

type missionCompletionQueryer interface {
	QueryRowContext(context.Context, string, ...interface{}) *sql.Row
}

func missionCompletionSourceVersion(
	ctx context.Context,
	queryer missionCompletionQueryer,
	projectID string,
	excludeConversationID string,
) (string, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return "", fmt.Errorf("Mission 完成来源版本缺少项目")
	}
	var builder strings.Builder
	queries := []struct {
		name string
		sql  string
		args []interface{}
	}{
		{
			name: "project",
			sql:  `SELECT COUNT(*), COALESCE(SUM(updated_at), 0), COALESCE(MAX(updated_at), 0) FROM projects WHERE id = ?`,
			args: []interface{}{projectID},
		},
		{
			name: "goals",
			sql:  `SELECT COUNT(*), COALESCE(SUM(updated_at), 0), COALESCE(MAX(updated_at), 0) FROM project_graph_nodes WHERE project_id = ? AND kind = 'goal'`,
			args: []interface{}{projectID},
		},
		{
			name: "assets",
			sql:  `SELECT COUNT(*), COALESCE(SUM(updated_at), 0), COALESCE(MAX(updated_at), 0) FROM assets WHERE project_id = ?`,
			args: []interface{}{projectID},
		},
		{
			name: "hypotheses",
			sql:  `SELECT COUNT(*), COALESCE(SUM(updated_at), 0), COALESCE(MAX(updated_at), 0) FROM project_test_results WHERE project_id = ?`,
			args: []interface{}{projectID},
		},
		{
			name: "facts",
			sql:  `SELECT COUNT(*), COALESCE(SUM(updated_at), 0), COALESCE(MAX(updated_at), 0) FROM project_facts WHERE project_id = ?`,
			args: []interface{}{projectID},
		},
		{
			name: "findings",
			sql:  `SELECT COUNT(*), COALESCE(SUM(updated_at), 0), COALESCE(MAX(updated_at), 0) FROM vulnerabilities WHERE project_id = ?`,
			args: []interface{}{projectID},
		},
		{
			name: "pending_triggers",
			sql:  `SELECT COUNT(*), COALESCE(SUM(created_at), 0), COALESCE(MAX(created_at), 0) FROM agent_triggers WHERE project_id = ? AND status IN (?, ?)`,
			args: []interface{}{projectID, AgentTriggerPending, AgentTriggerProcessing},
		},
		{
			name: "active_orchestrations",
			sql:  `SELECT COUNT(*), COALESCE(SUM(updated_at), 0), COALESCE(MAX(updated_at), 0) FROM agent_orchestrations WHERE project_id = ? AND status IN (?, ?) AND (? = '' OR conversation_id <> ?)`,
			args: []interface{}{projectID, AgentOrchestrationRunning, AgentOrchestrationWaitingModel, strings.TrimSpace(excludeConversationID), strings.TrimSpace(excludeConversationID)},
		},
	}
	for _, query := range queries {
		var count, sum, max int64
		if err := queryer.QueryRowContext(ctx, query.sql, query.args...).Scan(&count, &sum, &max); err != nil {
			return "", fmt.Errorf("读取 Mission 完成来源 %s 失败: %w", query.name, err)
		}
		builder.WriteString(query.name)
		builder.WriteString(fmt.Sprintf(":%d:%d:%d|", count, sum, max))
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(builder.String()))), nil
}

func (db *DB) SyncMissionForProjectStatus(
	ctx context.Context,
	projectID string,
	ownerUserID string,
) (*Mission, error) {
	mission, err := db.EnsureMissionForProject(ctx, projectID, ownerUserID)
	if err != nil {
		return nil, err
	}
	project, err := db.GetProject(ctx, projectID, ownerUserID)
	if err != nil {
		return nil, err
	}
	target := missionStatusForProject(project.Status)
	reason := ""
	if target == MissionStatusActive &&
		mission.Status == MissionStatusPaused &&
		strings.HasPrefix(mission.WaitingReason, MissionControlReasonPrefix) {
		return mission, nil
	}
	if target == MissionStatusDraft && mission.Status != MissionStatusDraft {
		target = MissionStatusPaused
		reason = "项目状态变更为" + project.Status
	}
	if mission.Status == target ||
		mission.Status == MissionStatusCancelled ||
		mission.Status == MissionStatusFailed {
		return mission, nil
	}
	if mission.Status == MissionStatusCompleted && target != MissionStatusActive {
		return mission, nil
	}
	if target == MissionStatusPaused {
		reason = "项目状态变更为" + project.Status
	}
	return db.TransitionMissionStatus(
		ctx,
		mission.ID,
		ownerUserID,
		target,
		reason,
		mission.Version,
	)
}

func (db *DB) BackfillProjectMissions(ctx context.Context) (int, error) {
	rows, err := db.QueryContext(
		ctx,
		`SELECT p.id, p.owner_user_id
		 FROM projects p
		 LEFT JOIN missions m ON m.project_id = p.id
		 WHERE m.id IS NULL
		 ORDER BY p.created_at ASC`,
	)
	if err != nil {
		return 0, err
	}
	type projectRef struct {
		id, ownerID string
	}
	items := make([]projectRef, 0)
	for rows.Next() {
		var item projectRef
		if err := rows.Scan(&item.id, &item.ownerID); err != nil {
			_ = rows.Close()
			return 0, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	_ = rows.Close()
	created := 0
	for _, item := range items {
		if _, err := db.EnsureMissionForProject(ctx, item.id, item.ownerID); err != nil {
			return created, err
		}
		created++
	}
	return created, nil
}

func (db *DB) AppendMissionEvent(
	ctx context.Context,
	event MissionEvent,
) (*MissionEvent, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	saved, err := db.AppendMissionEventTx(ctx, tx, event)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return saved, nil
}

func (db *DB) AppendMissionEventTx(
	ctx context.Context,
	tx *sql.Tx,
	event MissionEvent,
) (*MissionEvent, error) {
	event.MissionID = strings.TrimSpace(event.MissionID)
	event.Kind = strings.TrimSpace(event.Kind)
	event.AggregateType = strings.TrimSpace(event.AggregateType)
	event.AggregateID = strings.TrimSpace(event.AggregateID)
	event.DedupeKey = strings.TrimSpace(event.DedupeKey)
	if event.MissionID == "" || event.Kind == "" {
		return nil, fmt.Errorf("MissionEvent 缺少 mission_id 或 kind")
	}
	if event.DedupeKey != "" {
		existing, err := getMissionEventByDedupe(ctx, tx, event.MissionID, event.DedupeKey)
		if err == nil {
			return existing, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	payload := event.Payload
	if payload == nil {
		payload = map[string]interface{}{}
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("编码 MissionEvent 失败: %w", err)
	}
	if len(payloadJSON) > 64<<10 {
		return nil, fmt.Errorf("MissionEvent payload 超过 64 KiB")
	}
	if event.ID == "" {
		event.ID = newID()
	}
	now := time.Now().UTC()
	if event.CreatedAt.IsZero() {
		event.CreatedAt = now
	}
	result, err := tx.ExecContext(
		ctx,
		`UPDATE missions
		 SET last_event_sequence = last_event_sequence + 1,
		     version = version + 1,
		     last_progress_at = ?,
		     updated_at = ?
		 WHERE id = ?`,
		event.CreatedAt.Unix(),
		event.CreatedAt.Unix(),
		event.MissionID,
	)
	if err != nil {
		return nil, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, sql.ErrNoRows
	}
	if err := tx.QueryRowContext(
		ctx,
		`SELECT last_event_sequence, version FROM missions WHERE id = ?`,
		event.MissionID,
	).Scan(&event.Sequence, &event.MissionVersion); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO mission_events (
			id, mission_id, sequence, mission_version, kind,
			aggregate_type, aggregate_id, payload_json, dedupe_key,
			created_at, processed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		event.ID,
		event.MissionID,
		event.Sequence,
		event.MissionVersion,
		event.Kind,
		event.AggregateType,
		event.AggregateID,
		string(payloadJSON),
		event.DedupeKey,
		event.CreatedAt.Unix(),
		zeroTimeUnix(event.ProcessedAt),
	); err != nil {
		return nil, err
	}
	event.Payload = payload
	return &event, nil
}

func (db *DB) ListMissionEventsAfter(
	ctx context.Context,
	missionID string,
	afterSequence int64,
	limit int,
) ([]MissionEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT id, mission_id, sequence, mission_version, kind,
		        aggregate_type, aggregate_id, payload_json, dedupe_key,
		        created_at, processed_at
		 FROM mission_events
		 WHERE mission_id = ? AND sequence > ?
		 ORDER BY sequence ASC
		 LIMIT ?`,
		strings.TrimSpace(missionID),
		afterSequence,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]MissionEvent, 0)
	for rows.Next() {
		var item MissionEvent
		var payloadJSON string
		var createdAt, processedAt int64
		if err := rows.Scan(
			&item.ID,
			&item.MissionID,
			&item.Sequence,
			&item.MissionVersion,
			&item.Kind,
			&item.AggregateType,
			&item.AggregateID,
			&payloadJSON,
			&item.DedupeKey,
			&createdAt,
			&processedAt,
		); err != nil {
			return nil, err
		}
		item.Payload = map[string]interface{}{}
		_ = json.Unmarshal([]byte(payloadJSON), &item.Payload)
		item.CreatedAt = time.Unix(createdAt, 0).UTC()
		if processedAt > 0 {
			item.ProcessedAt = time.Unix(processedAt, 0).UTC()
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) ListPendingMissionEvents(
	ctx context.Context,
	missionID string,
	limit int,
) ([]MissionEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT id, mission_id, sequence, mission_version, kind,
		        aggregate_type, aggregate_id, payload_json, dedupe_key,
		        created_at, processed_at
		 FROM mission_events
		 WHERE mission_id = ? AND processed_at = 0
		 ORDER BY sequence ASC
		 LIMIT ?`,
		strings.TrimSpace(missionID),
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]MissionEvent, 0)
	for rows.Next() {
		var item MissionEvent
		var payloadJSON string
		var createdAt, processedAt int64
		if err := rows.Scan(
			&item.ID,
			&item.MissionID,
			&item.Sequence,
			&item.MissionVersion,
			&item.Kind,
			&item.AggregateType,
			&item.AggregateID,
			&payloadJSON,
			&item.DedupeKey,
			&createdAt,
			&processedAt,
		); err != nil {
			return nil, err
		}
		item.Payload = map[string]interface{}{}
		_ = json.Unmarshal([]byte(payloadJSON), &item.Payload)
		item.CreatedAt = time.Unix(createdAt, 0).UTC()
		if processedAt > 0 {
			item.ProcessedAt = time.Unix(processedAt, 0).UTC()
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) MarkMissionEventsProcessed(
	ctx context.Context,
	missionID string,
	throughSequence int64,
) error {
	_, err := db.ExecContext(
		ctx,
		`UPDATE mission_events
		 SET processed_at = ?
		 WHERE mission_id = ? AND sequence <= ? AND processed_at = 0`,
		time.Now().UTC().Unix(),
		strings.TrimSpace(missionID),
		throughSequence,
	)
	return err
}

func (db *DB) MarkMissionEventProcessed(
	ctx context.Context,
	eventID string,
) error {
	eventID = strings.TrimSpace(eventID)
	if eventID == "" {
		return nil
	}
	_, err := db.ExecContext(
		ctx,
		`UPDATE mission_events
		 SET processed_at = ?
		 WHERE id = ? AND processed_at = 0`,
		time.Now().UTC().Unix(),
		eventID,
	)
	return err
}

func (db *DB) PruneProcessedMissionEvents(
	ctx context.Context,
	before time.Time,
	limit int,
) (int64, error) {
	if limit <= 0 || limit > 10000 {
		limit = 5000
	}
	result, err := db.ExecContext(
		ctx,
		`DELETE FROM mission_events
		 WHERE id IN (
			SELECT id FROM mission_events
			WHERE processed_at > 0 AND processed_at < ?
			ORDER BY processed_at ASC
			LIMIT ?
		 )`,
		before.UTC().Unix(),
		limit,
	)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func getMissionEventByDedupe(
	ctx context.Context,
	queryer interface {
		QueryRowContext(context.Context, string, ...interface{}) *sql.Row
	},
	missionID string,
	dedupeKey string,
) (*MissionEvent, error) {
	var item MissionEvent
	var payloadJSON string
	var createdAt, processedAt int64
	err := queryer.QueryRowContext(
		ctx,
		`SELECT id, mission_id, sequence, mission_version, kind,
		        aggregate_type, aggregate_id, payload_json, dedupe_key,
		        created_at, processed_at
		 FROM mission_events
		 WHERE mission_id = ? AND dedupe_key = ?`,
		missionID,
		dedupeKey,
	).Scan(
		&item.ID,
		&item.MissionID,
		&item.Sequence,
		&item.MissionVersion,
		&item.Kind,
		&item.AggregateType,
		&item.AggregateID,
		&payloadJSON,
		&item.DedupeKey,
		&createdAt,
		&processedAt,
	)
	if err != nil {
		return nil, err
	}
	item.Payload = map[string]interface{}{}
	_ = json.Unmarshal([]byte(payloadJSON), &item.Payload)
	item.CreatedAt = time.Unix(createdAt, 0).UTC()
	if processedAt > 0 {
		item.ProcessedAt = time.Unix(processedAt, 0).UTC()
	}
	return &item, nil
}

func getMissionByIDTx(
	ctx context.Context,
	tx *sql.Tx,
	missionID string,
	ownerUserID string,
) (*Mission, error) {
	row := tx.QueryRowContext(
		ctx,
		`SELECT `+missionColumns+`
		 FROM missions
		 WHERE id = ? AND owner_user_id = ?`,
		strings.TrimSpace(missionID),
		strings.TrimSpace(ownerUserID),
	)
	return scanMission(row)
}

func scanMission(scanner rowScanner) (*Mission, error) {
	var item Mission
	var lastProgressAt, startedAt, completedAt, createdAt, updatedAt int64
	if err := scanner.Scan(
		&item.ID,
		&item.ProjectID,
		&item.OwnerUserID,
		&item.Objective,
		&item.Status,
		&item.Phase,
		&item.Version,
		&item.LastEventSequence,
		&item.BudgetJSON,
		&item.CompletionPolicyJSON,
		&item.WaitingReason,
		&lastProgressAt,
		&startedAt,
		&completedAt,
		&createdAt,
		&updatedAt,
	); err != nil {
		return nil, err
	}
	item.LastProgressAt = unixTimeOrZero(lastProgressAt)
	item.StartedAt = unixTimeOrZero(startedAt)
	item.CompletedAt = unixTimeOrZero(completedAt)
	item.CreatedAt = time.Unix(createdAt, 0).UTC()
	item.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	_ = json.Unmarshal([]byte(item.BudgetJSON), &item.Budget)
	_ = json.Unmarshal([]byte(item.CompletionPolicyJSON), &item.CompletionPolicy)
	return &item, nil
}
