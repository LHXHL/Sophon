package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrPlanningLeaseBusy = errors.New("planning lease busy")
	ErrPlanningLeaseLost = errors.New("planning lease lost")
)

type PlanningLease struct {
	ProjectID  string
	ScopeKey   string
	Owner      string
	Version    int
	LeaseUntil time.Time
}

type PlanningVersionConflictError struct {
	ProjectID string
	ScopeKey  string
	Expected  int
	Current   int
}

func (e *PlanningVersionConflictError) Error() string {
	if e == nil {
		return "planning version conflict"
	}
	return fmt.Sprintf(
		"planning version conflict scope=%s expected=%d current=%d",
		e.ScopeKey,
		e.Expected,
		e.Current,
	)
}

type PlanningWriteResult struct {
	Hypothesis     ProjectTestResult
	Duplicate      bool
	CurrentVersion int
}

func PlanningAssetScope(assetID string) string {
	assetID = strings.TrimSpace(assetID)
	if assetID == "" {
		return ""
	}
	return "asset:" + assetID
}

func PlanningProjectScope(projectID string) string {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return ""
	}
	return "project:" + projectID
}

func ProjectHypothesisDedupeKey(
	projectID string,
	assetID string,
	dimension string,
	technique string,
	coverageKey string,
	analysisPhase string,
) string {
	parts := []string{
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
		strings.ToLower(strings.Join(strings.Fields(dimension), " ")),
		strings.ToLower(strings.Join(strings.Fields(technique), " ")),
		strings.TrimSpace(coverageKey),
		strings.ToLower(strings.TrimSpace(analysisPhase)),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return fmt.Sprintf("%x", sum[:])
}

func (db *DB) AcquirePlanningLease(
	ctx context.Context,
	projectID string,
	scopeKey string,
	owner string,
	ttl time.Duration,
) (*PlanningLease, error) {
	projectID = strings.TrimSpace(projectID)
	scopeKey = strings.TrimSpace(scopeKey)
	owner = strings.TrimSpace(owner)
	if projectID == "" || scopeKey == "" || owner == "" {
		return nil, fmt.Errorf("项目、规划范围和租约所有者不能为空")
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	now := time.Now().UTC()
	leaseUntil := now.Add(ttl)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(
		ctx,
		`INSERT OR IGNORE INTO agent_planning_scopes (
			project_id, scope_key, version, lease_owner, lease_until, updated_at
		) VALUES (?, ?, 0, '', 0, ?)`,
		projectID,
		scopeKey,
		now.Unix(),
	); err != nil {
		return nil, err
	}
	result, err := tx.ExecContext(
		ctx,
		`UPDATE agent_planning_scopes
		 SET lease_owner = ?, lease_until = ?, updated_at = ?
		 WHERE project_id = ? AND scope_key = ?
		   AND (lease_until <= ? OR lease_owner = ?)`,
		owner,
		leaseUntil.Unix(),
		now.Unix(),
		projectID,
		scopeKey,
		now.Unix(),
		owner,
	)
	if err != nil {
		if planningLeaseBusyError(err) {
			return nil, ErrPlanningLeaseBusy
		}
		return nil, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected == 0 {
		return nil, ErrPlanningLeaseBusy
	}
	lease := PlanningLease{
		ProjectID:  projectID,
		ScopeKey:   scopeKey,
		Owner:      owner,
		LeaseUntil: leaseUntil,
	}
	if err := tx.QueryRowContext(
		ctx,
		`SELECT version FROM agent_planning_scopes
		 WHERE project_id = ? AND scope_key = ? AND lease_owner = ?`,
		projectID,
		scopeKey,
		owner,
	).Scan(&lease.Version); err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrPlanningLeaseBusy
		}
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &lease, nil
}

func (db *DB) RenewPlanningLease(
	ctx context.Context,
	lease PlanningLease,
	ttl time.Duration,
) error {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	now := time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE agent_planning_scopes
		 SET lease_until = ?, updated_at = ?
		 WHERE project_id = ? AND scope_key = ?
		   AND lease_owner = ? AND lease_until >= ?`,
		now.Add(ttl).Unix(),
		now.Unix(),
		strings.TrimSpace(lease.ProjectID),
		strings.TrimSpace(lease.ScopeKey),
		strings.TrimSpace(lease.Owner),
		now.Unix(),
	)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrPlanningLeaseLost
	}
	return nil
}

func (db *DB) ReleasePlanningLease(ctx context.Context, lease PlanningLease) error {
	_, err := db.ExecContext(
		ctx,
		`UPDATE agent_planning_scopes
		 SET lease_owner = '', lease_until = 0, updated_at = ?
		 WHERE project_id = ? AND scope_key = ? AND lease_owner = ?`,
		time.Now().UTC().Unix(),
		strings.TrimSpace(lease.ProjectID),
		strings.TrimSpace(lease.ScopeKey),
		strings.TrimSpace(lease.Owner),
	)
	return err
}

func (db *DB) GetPlanningVersion(
	ctx context.Context,
	projectID string,
	scopeKey string,
) (int, error) {
	var version int
	err := db.QueryRowContext(
		ctx,
		`SELECT version FROM agent_planning_scopes
		 WHERE project_id = ? AND scope_key = ?`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(scopeKey),
	).Scan(&version)
	return version, err
}

func (db *DB) CreateProjectIntentWithHypothesisGuarded(
	ctx context.Context,
	lease PlanningLease,
	expectedVersion int,
	dedupeKey string,
	node GraphNode,
	edges []GraphEdge,
	result ProjectTestResult,
) (*PlanningWriteResult, error) {
	return db.CreateProjectIntentWithHypothesisGraphGuarded(
		ctx,
		lease,
		expectedVersion,
		dedupeKey,
		node,
		nil,
		edges,
		result,
	)
}

func (db *DB) CreateProjectIntentWithHypothesisGraphGuarded(
	ctx context.Context,
	lease PlanningLease,
	expectedVersion int,
	dedupeKey string,
	node GraphNode,
	lineageNodes []GraphNode,
	edges []GraphEdge,
	result ProjectTestResult,
) (*PlanningWriteResult, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var currentVersion int
	var owner string
	var leaseUntil int64
	if err := tx.QueryRowContext(
		ctx,
		`SELECT version, lease_owner, lease_until
		 FROM agent_planning_scopes
		 WHERE project_id = ? AND scope_key = ?`,
		strings.TrimSpace(lease.ProjectID),
		strings.TrimSpace(lease.ScopeKey),
	).Scan(&currentVersion, &owner, &leaseUntil); err != nil {
		if err == sql.ErrNoRows {
			return nil, ErrPlanningLeaseLost
		}
		return nil, err
	}
	now := time.Now().UTC()
	if strings.TrimSpace(owner) != strings.TrimSpace(lease.Owner) ||
		leaseUntil < now.Unix() {
		return nil, ErrPlanningLeaseLost
	}
	if expectedVersion >= 0 && currentVersion != expectedVersion {
		return nil, &PlanningVersionConflictError{
			ProjectID: lease.ProjectID,
			ScopeKey:  lease.ScopeKey,
			Expected:  expectedVersion,
			Current:   currentVersion,
		}
	}
	dedupeKey = strings.TrimSpace(dedupeKey)
	if dedupeKey != "" {
		var existingID string
		err := tx.QueryRowContext(
			ctx,
			`SELECT hypothesis_id FROM project_hypothesis_dedupe
			 WHERE project_id = ? AND dedupe_key = ?`,
			strings.TrimSpace(result.ProjectID),
			dedupeKey,
		).Scan(&existingID)
		switch {
		case err == nil:
			existing, loadErr := getProjectTestResultWithQuerier(
				ctx,
				tx,
				result.ProjectID,
				existingID,
			)
			if loadErr != nil {
				return nil, loadErr
			}
			return &PlanningWriteResult{
				Hypothesis:     *existing,
				Duplicate:      true,
				CurrentVersion: currentVersion,
			}, nil
		case err != sql.ErrNoRows:
			return nil, err
		}
	}

	if err := validateProjectIntentGraphScope(node, lineageNodes, edges, result); err != nil {
		return nil, err
	}
	if err := validateProjectHypothesisDependenciesTx(ctx, tx, result); err != nil {
		return nil, err
	}
	idMap := make(map[string]string, len(lineageNodes)+1)
	for _, lineage := range lineageNodes {
		savedLineage, err := upsertProjectGraphNodeTx(ctx, tx, lineage)
		if err != nil {
			return nil, err
		}
		idMap[lineage.ID] = savedLineage.ID
	}
	savedNode, err := upsertProjectGraphNodeTx(ctx, tx, node)
	if err != nil {
		return nil, err
	}
	idMap[node.ID] = savedNode.ID
	if result.IntentID == "" || result.IntentID == node.ID {
		result.IntentID = savedNode.ID
	}
	if result.Technique == "direct_intent_"+node.ID {
		result.Technique = "direct_intent_" + savedNode.ID
	}
	remappedEdges := remapProjectGraphEdges(edges, idMap)
	if err := validateProjectGraphEdgeNodesTx(ctx, tx, node.ProjectID, remappedEdges); err != nil {
		return nil, err
	}
	for _, edge := range remappedEdges {
		if edge.SrcID == "" || edge.DstID == "" || edge.SrcID == edge.DstID {
			continue
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO project_graph_edges (
				id, project_id, src_id, dst_id, rel, created_at
			) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(project_id, src_id, dst_id, rel) DO NOTHING`,
			edge.ID,
			edge.ProjectID,
			edge.SrcID,
			edge.DstID,
			edge.Rel,
			edge.CreatedAt.Unix(),
		); err != nil {
			return nil, err
		}
	}
	saved, err := upsertProjectTestResult(ctx, tx, result)
	if err != nil {
		return nil, err
	}
	if dedupeKey != "" {
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO project_hypothesis_dedupe (
				project_id, dedupe_key, hypothesis_id, created_at
			) VALUES (?, ?, ?, ?)`,
			strings.TrimSpace(result.ProjectID),
			dedupeKey,
			saved.ID,
			now.Unix(),
		); err != nil {
			return nil, err
		}
	}
	if err := tx.QueryRowContext(
		ctx,
		`SELECT version FROM agent_planning_scopes
		 WHERE project_id = ? AND scope_key = ?`,
		strings.TrimSpace(lease.ProjectID),
		strings.TrimSpace(lease.ScopeKey),
	).Scan(&currentVersion); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &PlanningWriteResult{
		Hypothesis:     saved,
		CurrentVersion: currentVersion,
	}, nil
}

func getProjectTestResultWithQuerier(
	ctx context.Context,
	querier interface {
		QueryRowContext(context.Context, string, ...interface{}) *sql.Row
	},
	projectID string,
	id string,
) (*ProjectTestResult, error) {
	row := querier.QueryRowContext(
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

func (db *DB) backfillProjectHypothesisDedupe(ctx context.Context) error {
	const metadataKey = "project_hypothesis_dedupe_backfill_v1"
	if value, ok, err := db.getAppMetadata(ctx, metadataKey); err != nil {
		return err
	} else if ok && strings.TrimSpace(value) == "1" {
		return nil
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT id, project_id, asset_id, dimension, technique, coverage_key, analysis_phase
		 FROM project_test_results
		 ORDER BY created_at ASC, id ASC`,
	)
	if err != nil {
		return err
	}
	defer rows.Close()
	type item struct {
		id, projectID, assetID, dimension, technique, coverageKey, phase string
	}
	items := make([]item, 0)
	for rows.Next() {
		var value item
		if err := rows.Scan(
			&value.id,
			&value.projectID,
			&value.assetID,
			&value.dimension,
			&value.technique,
			&value.coverageKey,
			&value.phase,
		); err != nil {
			return err
		}
		items = append(items, value)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, value := range items {
		key := ProjectHypothesisDedupeKey(
			value.projectID,
			value.assetID,
			value.dimension,
			value.technique,
			value.coverageKey,
			value.phase,
		)
		if _, err := db.ExecContext(
			ctx,
			`INSERT OR IGNORE INTO project_hypothesis_dedupe (
				project_id, dedupe_key, hypothesis_id, created_at
			) VALUES (?, ?, ?, ?)`,
			value.projectID,
			key,
			value.id,
			time.Now().UTC().Unix(),
		); err != nil {
			return err
		}
	}
	return db.setAppMetadata(ctx, metadataKey, "1")
}

func planningLeaseBusyError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "database is locked") ||
		strings.Contains(message, "database table is locked")
}
