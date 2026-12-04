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
	AgentTaskTypeMain    = "main"
	AgentTaskTypePlanner = "planner"
	AgentTaskTypeWorker  = "worker"

	AgentTaskRecordPlan       = "plan"
	AgentTaskRecordCheckpoint = "checkpoint"
	AgentTaskRecordFinal      = "final"

	AgentTaskStatusActive     = "active"
	AgentTaskStatusCompleted  = "completed"
	AgentTaskStatusFailed     = "failed"
	AgentTaskStatusBlocked    = "blocked"
	AgentTaskStatusSuperseded = "superseded"
)

type AgentTaskMemory struct {
	ID             string          `json:"id"`
	ProjectID      string          `json:"projectId"`
	OwnerUserID    string          `json:"ownerUserId"`
	ConversationID string          `json:"conversationId,omitempty"`
	TaskType       string          `json:"taskType"`
	AgentRole      string          `json:"agentRole"`
	TaskKey        string          `json:"taskKey"`
	RecordType     string          `json:"recordType"`
	Version        int             `json:"version"`
	Status         string          `json:"status"`
	Summary        string          `json:"summary"`
	PayloadJSON    string          `json:"-"`
	Payload        json.RawMessage `json:"payload,omitempty"`
	Iteration      int             `json:"iteration,omitempty"`
	SourceRef      string          `json:"sourceRef,omitempty"`
	CreatedAt      time.Time       `json:"createdAt"`
	UpdatedAt      time.Time       `json:"updatedAt"`
}

type AgentTaskMemoryFilter struct {
	OwnerUserID string
	ProjectID   string
	TaskKey     string
	TaskType    string
	AgentRole   string
	RecordType  string
	Status      string
	Query       string
	Limit       int
	Offset      int
}

func (db *DB) AppendAgentTaskMemory(
	ctx context.Context,
	item AgentTaskMemory,
) (*AgentTaskMemory, error) {
	item.ProjectID = strings.TrimSpace(item.ProjectID)
	item.OwnerUserID = strings.TrimSpace(item.OwnerUserID)
	item.ConversationID = strings.TrimSpace(item.ConversationID)
	item.TaskType = strings.ToLower(strings.TrimSpace(item.TaskType))
	item.AgentRole = strings.ToLower(strings.TrimSpace(item.AgentRole))
	item.TaskKey = strings.TrimSpace(item.TaskKey)
	item.RecordType = strings.ToLower(strings.TrimSpace(item.RecordType))
	item.Status = strings.ToLower(strings.TrimSpace(item.Status))
	item.Summary = strings.TrimSpace(item.Summary)
	item.PayloadJSON = strings.TrimSpace(item.PayloadJSON)
	item.SourceRef = strings.TrimSpace(item.SourceRef)
	if item.ProjectID == "" || item.OwnerUserID == "" || item.TaskKey == "" {
		return nil, fmt.Errorf("项目、用户和任务键不能为空")
	}
	if !validAgentTaskType(item.TaskType) || !validAgentTaskRole(item.AgentRole) {
		return nil, fmt.Errorf("任务类型或 Agent 角色不合法")
	}
	if !validAgentTaskRecordType(item.RecordType) {
		return nil, fmt.Errorf("任务记录类型不合法")
	}
	if item.Status == "" {
		item.Status = AgentTaskStatusActive
	}
	if !validAgentTaskStatus(item.Status) {
		return nil, fmt.Errorf("任务状态不合法")
	}
	if len([]rune(item.TaskKey)) > 300 {
		return nil, fmt.Errorf("任务键过长")
	}
	if len([]rune(item.Summary)) > 4000 {
		return nil, fmt.Errorf("任务摘要不能超过 4000 字符")
	}
	if item.PayloadJSON == "" {
		item.PayloadJSON = "{}"
	}
	if len([]byte(item.PayloadJSON)) > 16<<10 {
		return nil, fmt.Errorf("任务 Payload 不能超过 16 KiB")
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil || payload == nil {
		return nil, fmt.Errorf("任务 Payload 必须是 JSON 对象")
	}
	if item.Iteration < 0 {
		item.Iteration = 0
	}
	if len([]rune(item.SourceRef)) > 300 {
		item.SourceRef = string([]rune(item.SourceRef)[:300])
	}
	if _, err := db.GetProject(ctx, item.ProjectID, item.OwnerUserID); err != nil {
		return nil, fmt.Errorf("项目不存在或无权访问")
	}
	if item.ConversationID != "" {
		conversation, err := db.GetConversation(ctx, item.ConversationID, item.OwnerUserID)
		if err != nil || conversation.ProjectID != item.ProjectID {
			return nil, fmt.Errorf("会话不属于当前项目")
		}
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(
		ctx,
		`SELECT COALESCE(MAX(version), 0) + 1
		 FROM agent_task_memory
		 WHERE project_id = ? AND task_key = ? AND record_type = ?`,
		item.ProjectID,
		item.TaskKey,
		item.RecordType,
	).Scan(&item.Version); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	item.ID = newID()
	item.CreatedAt = now
	item.UpdatedAt = now
	_, err = tx.ExecContext(
		ctx,
		`INSERT INTO agent_task_memory (
			id, project_id, owner_user_id, conversation_id, task_type, agent_role,
			task_key, record_type, version, status, summary, payload_json,
			iteration, source_ref, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.ID,
		item.ProjectID,
		item.OwnerUserID,
		item.ConversationID,
		item.TaskType,
		item.AgentRole,
		item.TaskKey,
		item.RecordType,
		item.Version,
		item.Status,
		item.Summary,
		item.PayloadJSON,
		item.Iteration,
		item.SourceRef,
		item.CreatedAt.Unix(),
		item.UpdatedAt.Unix(),
	)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	item.Payload = json.RawMessage(append([]byte(nil), item.PayloadJSON...))
	return &item, nil
}

func (db *DB) GetLatestAgentTaskMemory(
	ctx context.Context,
	ownerUserID string,
	projectID string,
	taskKey string,
	recordType string,
) (*AgentTaskMemory, error) {
	recordType = strings.ToLower(strings.TrimSpace(recordType))
	if !validAgentTaskRecordType(recordType) {
		return nil, fmt.Errorf("任务记录类型不合法")
	}
	row := db.QueryRowContext(
		ctx,
		`SELECT `+agentTaskMemoryColumns+`
		 FROM agent_task_memory
		 WHERE owner_user_id = ? AND project_id = ? AND task_key = ? AND record_type = ?
		 ORDER BY version DESC
		 LIMIT 1`,
		strings.TrimSpace(ownerUserID),
		strings.TrimSpace(projectID),
		strings.TrimSpace(taskKey),
		recordType,
	)
	item, err := scanAgentTaskMemory(row)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return &item, nil
}

func (db *DB) ListAgentTaskMemoryHistory(
	ctx context.Context,
	filter AgentTaskMemoryFilter,
) ([]AgentTaskMemory, int, error) {
	limit, offset := normalizeProjectPage(filter.Limit, filter.Offset)
	clauses := []string{"owner_user_id = ?", "project_id = ?", "task_key = ?"}
	args := []interface{}{
		strings.TrimSpace(filter.OwnerUserID),
		strings.TrimSpace(filter.ProjectID),
		strings.TrimSpace(filter.TaskKey),
	}
	if value := strings.ToLower(strings.TrimSpace(filter.RecordType)); value != "" {
		clauses = append(clauses, "record_type = ?")
		args = append(args, value)
	}
	where := " WHERE " + strings.Join(clauses, " AND ")
	var total int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_task_memory`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	pageArgs := append(append([]interface{}(nil), args...), limit, offset)
	rows, err := db.QueryContext(
		ctx,
		`SELECT `+agentTaskMemoryColumns+`
		 FROM agent_task_memory`+where+`
		 ORDER BY created_at DESC, rowid DESC
		 LIMIT ? OFFSET ?`,
		pageArgs...,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := make([]AgentTaskMemory, 0, limit)
	for rows.Next() {
		item, err := scanAgentTaskMemory(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

func (db *DB) ListLatestAgentTaskMemory(
	ctx context.Context,
	filter AgentTaskMemoryFilter,
) ([]AgentTaskMemory, int, error) {
	limit, offset := normalizeProjectPage(filter.Limit, filter.Offset)
	clauses := []string{
		"m.owner_user_id = ?",
		"m.project_id = ?",
		`NOT EXISTS (
			SELECT 1 FROM agent_task_memory newer
			WHERE newer.project_id = m.project_id
			  AND newer.owner_user_id = m.owner_user_id
			  AND newer.task_key = m.task_key
			  AND (
				newer.updated_at > m.updated_at
				OR (newer.updated_at = m.updated_at AND newer.rowid > m.rowid)
			  )
		)`,
	}
	args := []interface{}{strings.TrimSpace(filter.OwnerUserID), strings.TrimSpace(filter.ProjectID)}
	if value := strings.ToLower(strings.TrimSpace(filter.TaskType)); value != "" {
		clauses = append(clauses, "m.task_type = ?")
		args = append(args, value)
	}
	if value := strings.ToLower(strings.TrimSpace(filter.AgentRole)); value != "" {
		clauses = append(clauses, "m.agent_role = ?")
		args = append(args, value)
	}
	if value := strings.ToLower(strings.TrimSpace(filter.Status)); value != "" {
		clauses = append(clauses, "m.status = ?")
		args = append(args, value)
	}
	if value := strings.TrimSpace(filter.Query); value != "" {
		pattern := "%" + escapeLikePattern(value) + "%"
		clauses = append(
			clauses,
			`(m.task_key LIKE ? ESCAPE '\' OR m.summary LIKE ? ESCAPE '\' OR m.task_type LIKE ? ESCAPE '\' OR m.agent_role LIKE ? ESCAPE '\')`,
		)
		args = append(args, pattern, pattern, pattern, pattern)
	}
	where := " WHERE " + strings.Join(clauses, " AND ")
	var total int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_task_memory m`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	pageArgs := append(append([]interface{}(nil), args...), limit, offset)
	rows, err := db.QueryContext(
		ctx,
		`SELECT `+agentTaskMemoryListColumnsAliased+`
		 FROM agent_task_memory m`+where+`
		 ORDER BY m.updated_at DESC, m.rowid DESC
		 LIMIT ? OFFSET ?`,
		pageArgs...,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := make([]AgentTaskMemory, 0, limit)
	for rows.Next() {
		item, err := scanAgentTaskMemory(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

const agentTaskMemoryColumns = `id, project_id, owner_user_id, conversation_id,
	task_type, agent_role, task_key, record_type, version, status, summary,
	payload_json, iteration, source_ref, created_at, updated_at`

const agentTaskMemoryColumnsAliased = `m.id, m.project_id, m.owner_user_id, m.conversation_id,
	m.task_type, m.agent_role, m.task_key, m.record_type, m.version, m.status, m.summary,
	m.payload_json, m.iteration, m.source_ref, m.created_at, m.updated_at`

const agentTaskMemoryListColumnsAliased = `m.id, m.project_id, m.owner_user_id, m.conversation_id,
	m.task_type, m.agent_role, m.task_key, m.record_type, m.version, m.status, m.summary,
	'' AS payload_json, m.iteration, m.source_ref, m.created_at, m.updated_at`

func scanAgentTaskMemory(scanner interface{ Scan(...interface{}) error }) (AgentTaskMemory, error) {
	var item AgentTaskMemory
	var createdAt, updatedAt int64
	err := scanner.Scan(
		&item.ID,
		&item.ProjectID,
		&item.OwnerUserID,
		&item.ConversationID,
		&item.TaskType,
		&item.AgentRole,
		&item.TaskKey,
		&item.RecordType,
		&item.Version,
		&item.Status,
		&item.Summary,
		&item.PayloadJSON,
		&item.Iteration,
		&item.SourceRef,
		&createdAt,
		&updatedAt,
	)
	item.CreatedAt = unixTimeOrZero(createdAt)
	item.UpdatedAt = unixTimeOrZero(updatedAt)
	if json.Valid([]byte(item.PayloadJSON)) {
		item.Payload = json.RawMessage(append([]byte(nil), item.PayloadJSON...))
	}
	return item, err
}

func validAgentTaskType(value string) bool {
	switch value {
	case AgentTaskTypeMain, AgentTaskTypePlanner, AgentTaskTypeWorker:
		return true
	default:
		return false
	}
}

func validAgentTaskRole(value string) bool {
	switch value {
	case "mainagent", "planner", "worker":
		return true
	default:
		return false
	}
}

func validAgentTaskRecordType(value string) bool {
	switch value {
	case AgentTaskRecordPlan, AgentTaskRecordCheckpoint, AgentTaskRecordFinal:
		return true
	default:
		return false
	}
}

func validAgentTaskStatus(value string) bool {
	switch value {
	case AgentTaskStatusActive, AgentTaskStatusCompleted, AgentTaskStatusFailed,
		AgentTaskStatusBlocked, AgentTaskStatusSuperseded:
		return true
	default:
		return false
	}
}

func workerTaskKeys(ids []string) []string {
	result := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" {
			result = append(result, "worker:"+id)
		}
	}
	return result
}
