package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

const (
	ArtifactInspectPending    = "pending"
	ArtifactInspectInspecting = "inspecting"
	ArtifactInspectReady      = "ready"
	ArtifactInspectFailed     = "failed"
	ArtifactInspectBlocked    = "blocked"

	ArtifactTrustQuarantined = "quarantined"
	ArtifactTrustReady       = "ready"

	ArtifactOriginMessageUpload   = "message_upload"
	ArtifactOriginProjectUpload   = "project_upload"
	ArtifactOriginURLDownload     = "url_download"
	ArtifactOriginAgentDiscovered = "agent_discovered"
	ArtifactOriginLocalPath       = "local_path"
	ArtifactOriginGitRepository   = "git_repository"
)

type Artifact struct {
	ID             string    `json:"id"`
	AssetID        string    `json:"assetId"`
	ProjectID      string    `json:"projectId"`
	OwnerUserID    string    `json:"ownerUserId"`
	ConversationID string    `json:"conversationId"`
	MessageID      string    `json:"messageId"`
	OriginKind     string    `json:"originKind"`
	OriginRef      string    `json:"originRef"`
	OriginalURL    string    `json:"originalUrl"`
	OriginalName   string    `json:"originalName"`
	StoragePath    string    `json:"storagePath"`
	SHA256         string    `json:"sha256"`
	ManifestHash   string    `json:"manifestHash"`
	SizeBytes      int64     `json:"sizeBytes"`
	MimeType       string    `json:"mimeType"`
	DetectedKind   string    `json:"detectedKind"`
	ArtifactGroup  string    `json:"artifactGroup"`
	TrustState     string    `json:"trustState"`
	InspectState   string    `json:"inspectState"`
	InspectError   string    `json:"inspectError"`
	DuplicateOf    string    `json:"duplicateOf"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

const artifactColumns = `id, asset_id, project_id, owner_user_id, conversation_id, message_id,
	origin_kind, origin_ref, original_url, original_name, storage_path, sha256, manifest_hash,
	size_bytes, mime_type, detected_kind, artifact_group, trust_state, inspect_state,
	inspect_error, duplicate_of, created_at, updated_at`

type artifactScanner interface {
	Scan(dest ...interface{}) error
}

func scanArtifact(scanner artifactScanner) (Artifact, error) {
	var item Artifact
	var createdAt, updatedAt int64
	err := scanner.Scan(
		&item.ID,
		&item.AssetID,
		&item.ProjectID,
		&item.OwnerUserID,
		&item.ConversationID,
		&item.MessageID,
		&item.OriginKind,
		&item.OriginRef,
		&item.OriginalURL,
		&item.OriginalName,
		&item.StoragePath,
		&item.SHA256,
		&item.ManifestHash,
		&item.SizeBytes,
		&item.MimeType,
		&item.DetectedKind,
		&item.ArtifactGroup,
		&item.TrustState,
		&item.InspectState,
		&item.InspectError,
		&item.DuplicateOf,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		return Artifact{}, err
	}
	item.CreatedAt = time.Unix(createdAt, 0).UTC()
	item.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	return item, nil
}

func (db *DB) CreateArtifact(ctx context.Context, item Artifact) (Artifact, error) {
	item.ID = strings.TrimSpace(item.ID)
	item.ProjectID = strings.TrimSpace(item.ProjectID)
	item.OwnerUserID = strings.TrimSpace(item.OwnerUserID)
	item.OriginKind = strings.ToLower(strings.TrimSpace(item.OriginKind))
	if item.ID == "" || item.ProjectID == "" || item.OwnerUserID == "" || item.OriginKind == "" {
		return Artifact{}, fmt.Errorf("制品 id、项目、用户和来源不能为空")
	}
	if item.InspectState == "" {
		item.InspectState = ArtifactInspectPending
	}
	if item.TrustState == "" {
		item.TrustState = ArtifactTrustQuarantined
	}
	now := time.Now().UTC()
	if item.CreatedAt.IsZero() {
		item.CreatedAt = now
	}
	item.UpdatedAt = now
	_, err := db.ExecContext(
		ctx,
		`INSERT INTO artifacts (
			id, asset_id, project_id, owner_user_id, conversation_id, message_id,
			origin_kind, origin_ref, original_url, original_name, storage_path, sha256,
			manifest_hash, size_bytes, mime_type, detected_kind, artifact_group,
			trust_state, inspect_state, inspect_error, duplicate_of, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.ID,
		item.AssetID,
		item.ProjectID,
		item.OwnerUserID,
		item.ConversationID,
		item.MessageID,
		item.OriginKind,
		item.OriginRef,
		item.OriginalURL,
		item.OriginalName,
		item.StoragePath,
		item.SHA256,
		item.ManifestHash,
		item.SizeBytes,
		item.MimeType,
		item.DetectedKind,
		item.ArtifactGroup,
		item.TrustState,
		item.InspectState,
		item.InspectError,
		item.DuplicateOf,
		item.CreatedAt.Unix(),
		item.UpdatedAt.Unix(),
	)
	return item, err
}

func (db *DB) GetArtifact(ctx context.Context, id string) (*Artifact, error) {
	row := db.QueryRowContext(
		ctx,
		`SELECT `+artifactColumns+` FROM artifacts WHERE id = ?`,
		strings.TrimSpace(id),
	)
	item, err := scanArtifact(row)
	if err == sql.ErrNoRows {
		return nil, sql.ErrNoRows
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (db *DB) ListProjectArtifacts(
	ctx context.Context,
	projectID string,
	ownerUserID string,
	limit int,
	offset int,
) ([]Artifact, int, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM artifacts WHERE project_id = ? AND owner_user_id = ?`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(ownerUserID),
	).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT `+artifactColumns+`
		 FROM artifacts
		 WHERE project_id = ? AND owner_user_id = ?
		 ORDER BY created_at DESC
		 LIMIT ? OFFSET ?`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(ownerUserID),
		limit,
		offset,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := make([]Artifact, 0)
	for rows.Next() {
		item, scanErr := scanArtifact(rows)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

func (db *DB) ListPendingArtifacts(ctx context.Context, limit int) ([]Artifact, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT `+artifactColumns+`
		 FROM artifacts
		 WHERE inspect_state IN (?, ?)
		 ORDER BY updated_at ASC
		 LIMIT ?`,
		ArtifactInspectPending,
		ArtifactInspectInspecting,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]Artifact, 0)
	for rows.Next() {
		item, scanErr := scanArtifact(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) UpdateArtifact(ctx context.Context, item Artifact) error {
	item.UpdatedAt = time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE artifacts SET
			asset_id = ?, conversation_id = ?, message_id = ?, origin_ref = ?,
			original_url = ?, original_name = ?, storage_path = ?, sha256 = ?,
			manifest_hash = ?, size_bytes = ?, mime_type = ?, detected_kind = ?,
			artifact_group = ?, trust_state = ?, inspect_state = ?, inspect_error = ?,
			duplicate_of = ?, updated_at = ?
		 WHERE id = ?`,
		item.AssetID,
		item.ConversationID,
		item.MessageID,
		item.OriginRef,
		item.OriginalURL,
		item.OriginalName,
		item.StoragePath,
		item.SHA256,
		item.ManifestHash,
		item.SizeBytes,
		item.MimeType,
		item.DetectedKind,
		item.ArtifactGroup,
		item.TrustState,
		item.InspectState,
		item.InspectError,
		item.DuplicateOf,
		item.UpdatedAt.Unix(),
		item.ID,
	)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (db *DB) FindReadyArtifactByHash(
	ctx context.Context,
	projectID string,
	sha256 string,
	excludeID string,
) (*Artifact, error) {
	row := db.QueryRowContext(
		ctx,
		`SELECT `+artifactColumns+`
		 FROM artifacts
		 WHERE project_id = ? AND sha256 = ? AND inspect_state = ? AND id <> ?
		 ORDER BY created_at ASC LIMIT 1`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(sha256),
		ArtifactInspectReady,
		strings.TrimSpace(excludeID),
	)
	item, err := scanArtifact(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (db *DB) DeleteArtifact(ctx context.Context, id string, ownerUserID string) (bool, error) {
	result, err := db.ExecContext(
		ctx,
		`DELETE FROM artifacts WHERE id = ? AND owner_user_id = ?`,
		strings.TrimSpace(id),
		strings.TrimSpace(ownerUserID),
	)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	return affected > 0, err
}
