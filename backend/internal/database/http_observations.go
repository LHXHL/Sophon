package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const httpObservationRetention = 30 * 24 * time.Hour

type HTTPRedirectHop struct {
	URL        string `json:"url,omitempty"`
	StatusCode int    `json:"statusCode"`
	Location   string `json:"location,omitempty"`
}

type HTTPObservation struct {
	ID                   string            `json:"id"`
	ProjectID            string            `json:"projectId"`
	AssetID              string            `json:"assetId"`
	OwnerUserID          string            `json:"ownerUserId"`
	ProbeRuleVersion     string            `json:"probeRuleVersion"`
	InputURL             string            `json:"inputUrl"`
	FinalURL             string            `json:"finalUrl"`
	StatusCode           int               `json:"statusCode"`
	Title                string            `json:"title"`
	ContentType          string            `json:"contentType"`
	Server               string            `json:"server"`
	Technologies         []string          `json:"technologies"`
	HeaderSanitized      string            `json:"-"`
	HeaderSHA256         string            `json:"headerSha256"`
	BodyPreview          string            `json:"-"`
	BodyPreviewTruncated bool              `json:"bodyPreviewTruncated"`
	BodySHA256           string            `json:"bodySha256"`
	BodyMMH3             string            `json:"bodyMmh3"`
	FaviconMMH3          string            `json:"faviconMmh3"`
	FaviconMD5           string            `json:"faviconMd5"`
	FaviconSize          int64             `json:"faviconSize"`
	FaviconURL           string            `json:"faviconUrl"`
	CertSubject          string            `json:"certSubject"`
	CertIssuer           string            `json:"certIssuer"`
	CertSANs             []string          `json:"certSans"`
	CertText             string            `json:"certText"`
	RedirectChain        []HTTPRedirectHop `json:"redirectChain"`
	ResponseBytes        int64             `json:"responseBytes"`
	CreatedAt            time.Time         `json:"createdAt"`
}

type AssetFingerprintMatch struct {
	Name          string
	Category      string
	Priority      int
	RuleVersion   string
	MatchedFields []string
	Evidence      string
}

type AssetFingerprintSummary struct {
	Name          string    `json:"name"`
	Category      string    `json:"category,omitempty"`
	Priority      int       `json:"priority,omitempty"`
	RuleVersion   string    `json:"ruleVersion,omitempty"`
	MatchedFields []string  `json:"matchedFields,omitempty"`
	LastSeenAt    time.Time `json:"lastSeenAt,omitempty"`
}

type HTTPObservationFilter struct {
	OwnerUserID string
	ProjectID   string
	Limit       int
	Offset      int
}

type HTTPObservationRef struct {
	ID        string
	ProjectID string
	AssetID   string
	CreatedAt time.Time
}

type HTTPProfileBackfillTarget struct {
	ProjectID string
	Count     int64
}

func (db *DB) SaveHTTPObservation(
	ctx context.Context,
	item HTTPObservation,
) (*HTTPObservation, error) {
	item.ProjectID = strings.TrimSpace(item.ProjectID)
	item.AssetID = strings.TrimSpace(item.AssetID)
	item.OwnerUserID = strings.TrimSpace(item.OwnerUserID)
	if item.ProjectID == "" || item.AssetID == "" || item.OwnerUserID == "" {
		return nil, fmt.Errorf("项目、资产和用户不能为空")
	}
	asset, err := db.GetAsset(ctx, item.AssetID, item.OwnerUserID)
	if err != nil {
		return nil, err
	}
	if asset == nil || asset.ProjectID != item.ProjectID {
		return nil, fmt.Errorf("资产不属于当前项目")
	}
	item.ID = strings.TrimSpace(item.ID)
	if item.ID == "" {
		item.ID = newID()
	}
	item.ProbeRuleVersion = truncateHTTPProfileText(item.ProbeRuleVersion, 80)
	item.InputURL = truncateHTTPProfileText(item.InputURL, 4096)
	item.FinalURL = truncateHTTPProfileText(item.FinalURL, 4096)
	item.Title = truncateHTTPProfileText(item.Title, 500)
	item.ContentType = truncateHTTPProfileText(item.ContentType, 200)
	item.Server = truncateHTTPProfileText(item.Server, 200)
	item.HeaderSanitized = truncateTextBytes(item.HeaderSanitized, 1<<20)
	item.BodyPreview = truncateTextBytes(item.BodyPreview, 256<<10)
	item.FaviconURL = truncateHTTPProfileText(item.FaviconURL, 4096)
	item.CertSubject = truncateHTTPProfileText(item.CertSubject, 1000)
	item.CertIssuer = truncateHTTPProfileText(item.CertIssuer, 1000)
	item.CertText = truncateTextBytes(item.CertText, 8<<10)
	if item.StatusCode < 0 || item.StatusCode > 599 {
		item.StatusCode = 0
	}
	if item.ResponseBytes < 0 {
		item.ResponseBytes = 0
	}
	technologies, _ := json.Marshal(normalizeStringSlice(item.Technologies))
	sans, _ := json.Marshal(normalizeStringSlice(item.CertSANs))
	redirects, _ := json.Marshal(item.RedirectChain)
	now := time.Now().UTC()
	if item.CreatedAt.IsZero() {
		item.CreatedAt = now
	}
	_, err = db.ExecContext(
		ctx,
		`INSERT INTO http_probe_observations (
			id, project_id, asset_id, owner_user_id, probe_rule_version, input_url, final_url,
			status_code, title, content_type, server, technologies_json, header_sanitized,
			header_sha256, body_preview, body_preview_truncated, body_sha256, body_mmh3,
			favicon_mmh3, favicon_md5, favicon_size, favicon_url, cert_subject, cert_issuer,
			cert_sans_json, cert_text, redirect_chain_json, response_bytes, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.ID,
		item.ProjectID,
		item.AssetID,
		item.OwnerUserID,
		item.ProbeRuleVersion,
		item.InputURL,
		item.FinalURL,
		item.StatusCode,
		item.Title,
		item.ContentType,
		item.Server,
		string(technologies),
		item.HeaderSanitized,
		item.HeaderSHA256,
		item.BodyPreview,
		item.BodyPreviewTruncated,
		item.BodySHA256,
		item.BodyMMH3,
		item.FaviconMMH3,
		item.FaviconMD5,
		item.FaviconSize,
		item.FaviconURL,
		item.CertSubject,
		item.CertIssuer,
		string(sans),
		item.CertText,
		string(redirects),
		item.ResponseBytes,
		item.CreatedAt.Unix(),
	)
	if err != nil {
		return nil, err
	}
	_, _ = db.ExecContext(
		ctx,
		`DELETE FROM http_probe_observations
		 WHERE owner_user_id = ? AND asset_id = ?
		   AND id IN (
			SELECT id FROM http_probe_observations
			WHERE owner_user_id = ? AND asset_id = ?
			ORDER BY created_at DESC, rowid DESC
			LIMIT -1 OFFSET 20
		   )`,
		item.OwnerUserID,
		item.AssetID,
		item.OwnerUserID,
		item.AssetID,
	)
	return &item, nil
}

func (db *DB) PurgeExpiredHTTPObservations(ctx context.Context) (int64, error) {
	result, err := db.ExecContext(
		ctx,
		`DELETE FROM http_probe_observations WHERE created_at < ?`,
		time.Now().UTC().Add(-httpObservationRetention).Unix(),
	)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (db *DB) UpsertAssetFingerprints(
	ctx context.Context,
	observation HTTPObservation,
	matches []AssetFingerprintMatch,
) error {
	if strings.TrimSpace(observation.ProjectID) == "" ||
		strings.TrimSpace(observation.AssetID) == "" ||
		strings.TrimSpace(observation.OwnerUserID) == "" {
		return fmt.Errorf("项目、资产和用户不能为空")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE asset_fingerprints
		 SET active = 0, updated_at = ?
		 WHERE project_id = ? AND asset_id = ? AND owner_user_id = ?`,
		time.Now().UTC().Unix(),
		observation.ProjectID,
		observation.AssetID,
		observation.OwnerUserID,
	); err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, match := range matches {
		match.Name = strings.TrimSpace(match.Name)
		if match.Name == "" {
			continue
		}
		fields, _ := json.Marshal(normalizeStringSlice(match.MatchedFields))
		_, err := tx.ExecContext(
			ctx,
			`INSERT INTO asset_fingerprints (
				id, project_id, owner_user_id, asset_id, observation_id, fingerprint_name,
				rule_version, category, priority, matched_fields_json, evidence_excerpt,
				rule_available, active, first_seen_at, last_seen_at, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?)
			ON CONFLICT(project_id, asset_id, fingerprint_name) DO UPDATE SET
				observation_id = excluded.observation_id,
				rule_version = excluded.rule_version,
				category = excluded.category,
				priority = excluded.priority,
				matched_fields_json = excluded.matched_fields_json,
				evidence_excerpt = excluded.evidence_excerpt,
				rule_available = 1,
				active = 1,
				last_seen_at = excluded.last_seen_at,
				updated_at = excluded.updated_at`,
			newID(),
			observation.ProjectID,
			observation.OwnerUserID,
			observation.AssetID,
			observation.ID,
			match.Name,
			truncateHTTPProfileText(match.RuleVersion, 80),
			truncateHTTPProfileText(match.Category, 120),
			match.Priority,
			string(fields),
			truncateHTTPProfileText(match.Evidence, 500),
			now.Unix(),
			now.Unix(),
			now.Unix(),
			now.Unix(),
		)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (db *DB) MarkFingerprintUnavailable(ctx context.Context, name string) error {
	_, err := db.ExecContext(
		ctx,
		`UPDATE asset_fingerprints
		 SET rule_available = 0, updated_at = ?
		 WHERE fingerprint_name = ?`,
		time.Now().UTC().Unix(),
		strings.TrimSpace(name),
	)
	return err
}

func (db *DB) ListLatestHTTPObservations(
	ctx context.Context,
	filter HTTPObservationFilter,
) ([]HTTPObservation, int, error) {
	refs, total, err := db.ListLatestHTTPObservationRefs(ctx, filter)
	if err != nil {
		return nil, 0, err
	}
	if len(refs) == 0 {
		return []HTTPObservation{}, total, nil
	}
	ids := make([]string, 0, len(refs))
	for _, ref := range refs {
		ids = append(ids, ref.ID)
	}
	observations := make(map[string]HTTPObservation, len(ids))
	for start := 0; start < len(ids); start += 50 {
		end := start + 50
		if end > len(ids) {
			end = len(ids)
		}
		loaded, err := db.GetHTTPObservationsByIDs(ctx, filter.OwnerUserID, ids[start:end])
		if err != nil {
			return nil, 0, err
		}
		for id, item := range loaded {
			observations[id] = item
		}
	}
	items := make([]HTTPObservation, 0, len(refs))
	for _, ref := range refs {
		if item, ok := observations[ref.ID]; ok {
			items = append(items, item)
		}
	}
	return items, total, nil
}

func (db *DB) ListLatestHTTPObservationRefs(
	ctx context.Context,
	filter HTTPObservationFilter,
) ([]HTTPObservationRef, int, error) {
	owner := strings.TrimSpace(filter.OwnerUserID)
	if owner == "" {
		return nil, 0, fmt.Errorf("用户不能为空")
	}
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	clauses := []string{
		"o.owner_user_id = ?",
		`NOT EXISTS (
			SELECT 1 FROM http_probe_observations newer
			WHERE newer.owner_user_id = o.owner_user_id
			  AND newer.asset_id = o.asset_id
			  AND (newer.created_at > o.created_at OR (newer.created_at = o.created_at AND newer.rowid > o.rowid))
		)`,
	}
	args := []interface{}{owner}
	if projectID := strings.TrimSpace(filter.ProjectID); projectID != "" {
		clauses = append(clauses, "o.project_id = ?")
		args = append(args, projectID)
	}
	where := " WHERE " + strings.Join(clauses, " AND ")
	var total int
	if err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM http_probe_observations o`+where,
		args...,
	).Scan(&total); err != nil {
		return nil, 0, err
	}
	queryArgs := append(append([]interface{}(nil), args...), limit, offset)
	rows, err := db.QueryContext(
		ctx,
		`SELECT o.id, o.project_id, o.asset_id, o.created_at
		 FROM http_probe_observations o`+where+`
		 ORDER BY o.created_at DESC, o.rowid DESC
		 LIMIT ? OFFSET ?`,
		queryArgs...,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := make([]HTTPObservationRef, 0, limit)
	for rows.Next() {
		var item HTTPObservationRef
		var createdAt int64
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.AssetID, &createdAt); err != nil {
			return nil, 0, err
		}
		item.CreatedAt = unixTimeOrZero(createdAt)
		items = append(items, item)
	}
	return items, total, rows.Err()
}

func (db *DB) GetHTTPObservationsByIDs(
	ctx context.Context,
	ownerUserID string,
	ids []string,
) (map[string]HTTPObservation, error) {
	ownerUserID = strings.TrimSpace(ownerUserID)
	if ownerUserID == "" {
		return nil, fmt.Errorf("用户不能为空")
	}
	normalized := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		normalized = append(normalized, id)
	}
	if len(normalized) == 0 {
		return map[string]HTTPObservation{}, nil
	}
	if len(normalized) > 50 {
		return nil, fmt.Errorf("单次最多加载 50 条 HTTP Observation")
	}
	placeholders := strings.TrimSpace(strings.Repeat("?,", len(normalized)))
	placeholders = "(" + placeholders[:len(placeholders)-1] + ")"
	args := make([]interface{}, 0, len(normalized)+1)
	args = append(args, ownerUserID)
	for _, id := range normalized {
		args = append(args, id)
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT id, project_id, asset_id, owner_user_id, probe_rule_version,
		        input_url, final_url, status_code, title, content_type, server,
		        technologies_json, header_sanitized, header_sha256, body_preview,
		        body_preview_truncated, body_sha256, body_mmh3, favicon_mmh3,
		        favicon_md5, favicon_size, favicon_url, cert_subject, cert_issuer,
		        cert_sans_json, cert_text, redirect_chain_json, response_bytes, created_at
		 FROM http_probe_observations
		 WHERE owner_user_id = ? AND id IN `+placeholders,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make(map[string]HTTPObservation, len(normalized))
	for rows.Next() {
		item, err := scanHTTPObservation(rows)
		if err != nil {
			return nil, err
		}
		items[item.ID] = item
	}
	return items, rows.Err()
}

func (db *DB) MarkAssetHTTPProfileStale(
	ctx context.Context,
	projectID string,
	assetID string,
	reason string,
) error {
	result, err := db.ExecContext(
		ctx,
		`UPDATE asset_http_profiles
		 SET probe_state = ?, probe_error = ?, updated_at = ?
		 WHERE project_id = ? AND asset_id = ?`,
		AssetHTTPProbeStale,
		truncateHTTPProfileText(reason, 2000),
		time.Now().UTC().Unix(),
		strings.TrimSpace(projectID),
		strings.TrimSpace(assetID),
	)
	if err != nil {
		return err
	}
	if affected, _ := result.RowsAffected(); affected > 0 {
		return nil
	}
	return sql.ErrNoRows
}

func (db *DB) ListHTTPProfilesMissingObservations(
	ctx context.Context,
	ownerUserID string,
	projectID string,
) ([]HTTPProfileBackfillTarget, error) {
	ownerUserID = strings.TrimSpace(ownerUserID)
	if ownerUserID == "" {
		return nil, fmt.Errorf("用户不能为空")
	}
	clauses := []string{
		"p.owner_user_id = ?",
		"p.probe_state = ?",
		`NOT EXISTS (
			SELECT 1 FROM http_probe_observations o
			WHERE o.project_id = p.project_id AND o.asset_id = p.asset_id
		)`,
	}
	args := []interface{}{ownerUserID, AssetHTTPProbeReady}
	if value := strings.TrimSpace(projectID); value != "" {
		clauses = append(clauses, "p.project_id = ?")
		args = append(args, value)
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT p.project_id, COUNT(*)
		 FROM asset_http_profiles p
		 WHERE `+strings.Join(clauses, " AND ")+`
		 GROUP BY p.project_id
		 ORDER BY p.project_id`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]HTTPProfileBackfillTarget, 0)
	for rows.Next() {
		var item HTTPProfileBackfillTarget
		if err := rows.Scan(&item.ProjectID, &item.Count); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (db *DB) MarkHTTPProfilesMissingObservationsStale(
	ctx context.Context,
	ownerUserID string,
	projectID string,
	reason string,
) (int64, error) {
	ownerUserID = strings.TrimSpace(ownerUserID)
	if ownerUserID == "" {
		return 0, fmt.Errorf("用户不能为空")
	}
	clauses := []string{
		"owner_user_id = ?",
		"probe_state = ?",
		`NOT EXISTS (
			SELECT 1 FROM http_probe_observations o
			WHERE o.project_id = asset_http_profiles.project_id
			  AND o.asset_id = asset_http_profiles.asset_id
		)`,
	}
	args := []interface{}{
		AssetHTTPProbeStale,
		truncateHTTPProfileText(reason, 2000),
		time.Now().UTC().Unix(),
		ownerUserID,
		AssetHTTPProbeReady,
	}
	if value := strings.TrimSpace(projectID); value != "" {
		clauses = append(clauses, "project_id = ?")
		args = append(args, value)
	}
	result, err := db.ExecContext(
		ctx,
		`UPDATE asset_http_profiles
		 SET probe_state = ?, probe_error = ?, updated_at = ?
		 WHERE `+strings.Join(clauses, " AND "),
		args...,
	)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (db *DB) hydrateAssetFingerprints(ctx context.Context, items []Asset) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]string, 0, len(items))
	index := make(map[string]int, len(items))
	owner := ""
	for i := range items {
		if i == 0 {
			owner = strings.TrimSpace(items[i].OwnerUserID)
		}
		ids = append(ids, items[i].ID)
		index[items[i].ID] = i
		items[i].HTTPFingerprints = []AssetFingerprintSummary{}
	}
	placeholders := strings.TrimSpace(strings.Repeat("?,", len(ids)))
	placeholders = "(" + placeholders[:len(placeholders)-1] + ")"
	args := make([]interface{}, 0, len(ids)+1)
	args = append(args, owner)
	for _, id := range ids {
		args = append(args, id)
	}
	rows, err := db.QueryContext(
		ctx,
		`SELECT asset_id, fingerprint_name, category, priority, rule_version,
		        matched_fields_json, last_seen_at
		 FROM asset_fingerprints
		 WHERE owner_user_id = ? AND active = 1 AND rule_available = 1
		   AND asset_id IN `+placeholders+`
		 ORDER BY priority DESC, fingerprint_name ASC`,
		args...,
	)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var assetID, matchedFields string
		var lastSeen int64
		var item AssetFingerprintSummary
		if err := rows.Scan(
			&assetID,
			&item.Name,
			&item.Category,
			&item.Priority,
			&item.RuleVersion,
			&matchedFields,
			&lastSeen,
		); err != nil {
			return err
		}
		_ = json.Unmarshal([]byte(matchedFields), &item.MatchedFields)
		item.LastSeenAt = unixTimeOrZero(lastSeen)
		if position, ok := index[assetID]; ok {
			items[position].HTTPFingerprints = append(items[position].HTTPFingerprints, item)
		}
	}
	return rows.Err()
}

func scanHTTPObservation(scanner interface{ Scan(...interface{}) error }) (HTTPObservation, error) {
	var item HTTPObservation
	var technologies, sans, redirects string
	var createdAt int64
	err := scanner.Scan(
		&item.ID,
		&item.ProjectID,
		&item.AssetID,
		&item.OwnerUserID,
		&item.ProbeRuleVersion,
		&item.InputURL,
		&item.FinalURL,
		&item.StatusCode,
		&item.Title,
		&item.ContentType,
		&item.Server,
		&technologies,
		&item.HeaderSanitized,
		&item.HeaderSHA256,
		&item.BodyPreview,
		&item.BodyPreviewTruncated,
		&item.BodySHA256,
		&item.BodyMMH3,
		&item.FaviconMMH3,
		&item.FaviconMD5,
		&item.FaviconSize,
		&item.FaviconURL,
		&item.CertSubject,
		&item.CertIssuer,
		&sans,
		&item.CertText,
		&redirects,
		&item.ResponseBytes,
		&createdAt,
	)
	if err != nil {
		return item, err
	}
	_ = json.Unmarshal([]byte(technologies), &item.Technologies)
	_ = json.Unmarshal([]byte(sans), &item.CertSANs)
	_ = json.Unmarshal([]byte(redirects), &item.RedirectChain)
	item.CreatedAt = unixTimeOrZero(createdAt)
	return item, nil
}

func truncateTextBytes(value string, max int) string {
	if max <= 0 || len(value) <= max {
		return value
	}
	return strings.ToValidUTF8(value[:max], "")
}

func normalizeStringSlice(values []string) []string {
	result := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	return result
}
