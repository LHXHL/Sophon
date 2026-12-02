package database

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	AssetScreenshotPending = "pending"
	AssetScreenshotReady   = "ready"
	AssetScreenshotFailed  = "failed"
	AssetScreenshotStale   = "stale"
)

var ErrAssetScreenshotNotReady = errors.New("资产截图尚未生成")

type AssetScreenshotTarget struct {
	ProjectID    string
	ProjectScope string
	Asset        Asset
	URL          string
	StatusCode   int
	ContentType  string
}

type AssetScreenshotRecord struct {
	ProjectID   string
	AssetID     string
	OwnerUserID string
	State       string
	File        string
	Size        int64
	Error       string
	CapturedAt  time.Time
	DuplicateOf string
}

type AssetScreenshotFileRef struct {
	RelativePath string
	Size         int64
}

func (db *DB) ListAssetScreenshotTargets(
	ctx context.Context,
	limit int,
) ([]AssetScreenshotTarget, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT h.project_id, h.owner_user_id, h.final_url, h.status_code,
		        h.content_type,
		        p.scope,
		        a.id, a.project_id, a.owner_user_id, a.name, a.kind, a.value,
		        a.normalized_value, a.quality_status, a.status, a.source,
		        a.criticality, a.risk_score, a.created_at, a.updated_at
		 FROM asset_http_profiles h
		 JOIN projects p
		   ON p.id = h.project_id AND p.owner_user_id = h.owner_user_id
		 JOIN assets a
		   ON a.id = h.asset_id AND a.project_id = h.project_id AND a.owner_user_id = h.owner_user_id
		 WHERE LOWER(TRIM(p.status)) = 'active'
		   AND h.probe_state = ?
		   AND h.screenshot_state IN (?, ?)
		   AND h.screenshot_retry_at <= ?
		   AND h.duplicate_of_asset_id = ''
		   AND TRIM(h.final_url) <> ''
		 ORDER BY h.priority_score DESC, h.updated_at ASC, h.asset_id ASC
		 LIMIT ?`,
		AssetHTTPProbeReady,
		AssetScreenshotPending,
		AssetScreenshotStale,
		time.Now().UTC().Unix(),
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]AssetScreenshotTarget, 0, limit)
	for rows.Next() {
		var item AssetScreenshotTarget
		var createdAt, updatedAt int64
		if err := rows.Scan(
			&item.ProjectID,
			&item.Asset.OwnerUserID,
			&item.URL,
			&item.StatusCode,
			&item.ContentType,
			&item.ProjectScope,
			&item.Asset.ID,
			&item.Asset.ProjectID,
			&item.Asset.OwnerUserID,
			&item.Asset.Name,
			&item.Asset.Kind,
			&item.Asset.Value,
			&item.Asset.NormalizedValue,
			&item.Asset.QualityStatus,
			&item.Asset.Status,
			&item.Asset.Source,
			&item.Asset.Criticality,
			&item.Asset.RiskScore,
			&createdAt,
			&updatedAt,
		); err != nil {
			return nil, err
		}
		if item.Asset.OwnerUserID == "" {
			return nil, fmt.Errorf("资产截图缺少用户归属: %s", item.Asset.ID)
		}
		item.Asset.CreatedAt = unixTimeOrZero(createdAt)
		item.Asset.UpdatedAt = unixTimeOrZero(updatedAt)
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) BeginAssetScreenshotAttempt(
	ctx context.Context,
	projectID string,
	assetID string,
) (int, error) {
	now := time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE asset_http_profiles
		 SET screenshot_attempts = screenshot_attempts + 1,
		     screenshot_retry_at = 0,
		     screenshot_error = '',
		     updated_at = ?
		 WHERE project_id = ? AND asset_id = ?
		   AND screenshot_state IN (?, ?)`,
		now.Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
		AssetScreenshotPending,
		AssetScreenshotStale,
	)
	if err != nil {
		return 0, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	if affected == 0 {
		return 0, nil
	}
	var attempts int
	if err := db.QueryRowContext(
		ctx,
		`SELECT screenshot_attempts FROM asset_http_profiles
		 WHERE project_id = ? AND asset_id = ?`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
	).Scan(&attempts); err != nil {
		return 0, err
	}
	return attempts, nil
}

func (db *DB) CompleteAssetScreenshot(
	ctx context.Context,
	projectID string,
	assetID string,
	relativePath string,
	size int64,
) error {
	now := time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE asset_http_profiles
		 SET screenshot_state = ?,
		     screenshot_file = ?,
		     screenshot_size = ?,
		     screenshot_error = '',
		     screenshot_retry_at = 0,
		     screenshot_captured_at = ?,
		     updated_at = ?
		 WHERE project_id = ? AND asset_id = ?`,
		AssetScreenshotReady,
		strings.TrimSpace(relativePath),
		size,
		now.Unix(),
		now.Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
	)
	if err != nil {
		return err
	}
	if err := requireAffected(result, nil); err != nil {
		return err
	}
	_, err = db.ExecContext(
		ctx,
		`UPDATE asset_http_profiles
		 SET screenshot_state = ?,
		     screenshot_file = '',
		     screenshot_size = 0,
		     screenshot_error = '',
		     screenshot_retry_at = 0,
		     screenshot_captured_at = ?,
		     updated_at = ?
		 WHERE project_id = ? AND duplicate_of_asset_id = ?`,
		AssetScreenshotReady,
		now.Unix(),
		now.Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
	)
	return err
}

func (db *DB) FailAssetScreenshot(
	ctx context.Context,
	projectID string,
	assetID string,
	reason string,
	retryAt time.Time,
) error {
	state := AssetScreenshotFailed
	retryUnix := int64(0)
	if !retryAt.IsZero() {
		state = AssetScreenshotPending
		retryUnix = retryAt.UTC().Unix()
	}
	now := time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE asset_http_profiles
		 SET screenshot_state = ?,
		     screenshot_error = ?,
		     screenshot_retry_at = ?,
		     updated_at = ?
		 WHERE project_id = ? AND asset_id = ?`,
		state,
		truncateHTTPProfileText(reason, 1000),
		retryUnix,
		now.Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
	)
	if err != nil {
		return err
	}
	if err := requireAffected(result, nil); err != nil {
		return err
	}
	_, err = db.ExecContext(
		ctx,
		`UPDATE asset_http_profiles
		 SET screenshot_state = ?,
		     screenshot_error = ?,
		     screenshot_retry_at = ?,
		     updated_at = ?
		 WHERE project_id = ? AND duplicate_of_asset_id = ?`,
		state,
		truncateHTTPProfileText(reason, 1000),
		retryUnix,
		now.Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
	)
	return err
}

func (db *DB) MarkAssetScreenshotStale(
	ctx context.Context,
	projectID string,
	assetID string,
	reason string,
) error {
	now := time.Now().UTC()
	result, err := db.ExecContext(
		ctx,
		`UPDATE asset_http_profiles
		 SET screenshot_state = ?,
		     screenshot_error = ?,
		     screenshot_retry_at = 0,
		     screenshot_attempts = 0,
		     updated_at = ?
		 WHERE project_id = ? AND asset_id = ?`,
		AssetScreenshotStale,
		truncateHTTPProfileText(reason, 1000),
		now.Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
	)
	if err != nil {
		return err
	}
	if err := requireAffected(result, nil); err != nil {
		return err
	}
	_, err = db.ExecContext(
		ctx,
		`UPDATE asset_http_profiles
		 SET screenshot_state = ?,
		     screenshot_error = ?,
		     screenshot_retry_at = 0,
		     screenshot_attempts = 0,
		     updated_at = ?
		 WHERE project_id = ? AND duplicate_of_asset_id = ?`,
		AssetScreenshotStale,
		truncateHTTPProfileText(reason, 1000),
		now.Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
	)
	return err
}

func (db *DB) GetAssetScreenshotRecord(
	ctx context.Context,
	assetID string,
	ownerUserID string,
) (*AssetScreenshotRecord, error) {
	assetID = strings.TrimSpace(assetID)
	ownerUserID = strings.TrimSpace(ownerUserID)
	seen := make(map[string]bool)
	for depth := 0; depth < 5; depth++ {
		if assetID == "" || seen[assetID] {
			return nil, ErrAssetScreenshotNotReady
		}
		seen[assetID] = true
		var item AssetScreenshotRecord
		var capturedAt int64
		err := db.QueryRowContext(
			ctx,
			`SELECT p.project_id, p.asset_id, p.owner_user_id,
			        p.screenshot_state, p.screenshot_file, p.screenshot_size,
			        p.screenshot_error, p.screenshot_captured_at, p.duplicate_of_asset_id
			 FROM asset_http_profiles p
			 JOIN assets a
			   ON a.id = p.asset_id AND a.project_id = p.project_id AND a.owner_user_id = p.owner_user_id
			 WHERE p.asset_id = ? AND a.owner_user_id = ?`,
			assetID,
			ownerUserID,
		).Scan(
			&item.ProjectID,
			&item.AssetID,
			&item.OwnerUserID,
			&item.State,
			&item.File,
			&item.Size,
			&item.Error,
			&capturedAt,
			&item.DuplicateOf,
		)
		if err != nil {
			return nil, err
		}
		item.CapturedAt = unixTimeOrZero(capturedAt)
		if strings.TrimSpace(item.DuplicateOf) != "" {
			assetID = strings.TrimSpace(item.DuplicateOf)
			continue
		}
		if item.State != AssetScreenshotReady || strings.TrimSpace(item.File) == "" {
			return nil, ErrAssetScreenshotNotReady
		}
		return &item, nil
	}
	return nil, ErrAssetScreenshotNotReady
}

func (db *DB) ListAssetScreenshotFileRefs(
	ctx context.Context,
	assetID string,
	ownerUserID string,
) ([]AssetScreenshotFileRef, error) {
	return db.listScreenshotFileRefs(
		ctx,
		`SELECT p.screenshot_file, p.screenshot_size
		 FROM asset_http_profiles p
		 WHERE p.asset_id = ? AND p.owner_user_id = ?
		   AND TRIM(p.screenshot_file) <> ''`,
		strings.TrimSpace(assetID),
		strings.TrimSpace(ownerUserID),
	)
}

func (db *DB) ListProjectScreenshotFileRefs(
	ctx context.Context,
	projectID string,
	ownerUserID string,
) ([]AssetScreenshotFileRef, error) {
	return db.listScreenshotFileRefs(
		ctx,
		`SELECT p.screenshot_file, p.screenshot_size
		 FROM asset_http_profiles p
		 WHERE p.project_id = ? AND p.owner_user_id = ?
		   AND TRIM(p.screenshot_file) <> ''`,
		strings.TrimSpace(projectID),
		strings.TrimSpace(ownerUserID),
	)
}

func (db *DB) listScreenshotFileRefs(
	ctx context.Context,
	query string,
	args ...interface{},
) ([]AssetScreenshotFileRef, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]AssetScreenshotFileRef, 0)
	for rows.Next() {
		var item AssetScreenshotFileRef
		if err := rows.Scan(&item.RelativePath, &item.Size); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
