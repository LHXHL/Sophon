package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// CreateProjectIntentWithHypothesis atomically writes the intent node, its
// graph edges, and the corresponding test hypothesis.
func (db *DB) CreateProjectIntentWithHypothesis(
	ctx context.Context,
	node GraphNode,
	edges []GraphEdge,
	result ProjectTestResult,
) (*ProjectTestResult, error) {
	return db.CreateProjectIntentWithHypothesisGraph(
		ctx,
		node,
		nil,
		edges,
		result,
	)
}

func (db *DB) CreateProjectIntentWithHypothesisGraph(
	ctx context.Context,
	node GraphNode,
	lineageNodes []GraphNode,
	edges []GraphEdge,
	result ProjectTestResult,
) (*ProjectTestResult, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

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
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &saved, nil
}

func validateProjectGraphEdgeNodesTx(
	ctx context.Context,
	tx *sql.Tx,
	projectID string,
	edges []GraphEdge,
) error {
	projectID = strings.TrimSpace(projectID)
	checked := make(map[string]bool)
	for _, edge := range edges {
		for _, nodeID := range []string{edge.SrcID, edge.DstID} {
			nodeID = strings.TrimSpace(nodeID)
			if nodeID == "" || checked[nodeID] {
				continue
			}
			checked[nodeID] = true
			var exists bool
			if err := tx.QueryRowContext(
				ctx,
				`SELECT EXISTS(
				   SELECT 1 FROM project_graph_nodes
				   WHERE id = ? AND project_id = ?
				 )`,
				nodeID,
				projectID,
			).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return fmt.Errorf("graph edge 引用了不属于当前项目的节点 %s", nodeID)
			}
		}
	}
	return nil
}

func validateProjectIntentGraphScope(
	node GraphNode,
	lineageNodes []GraphNode,
	edges []GraphEdge,
	result ProjectTestResult,
) error {
	projectID := strings.TrimSpace(node.ProjectID)
	if projectID == "" || strings.TrimSpace(result.ProjectID) != projectID {
		return fmt.Errorf("Intent 与 Hypothesis 的项目范围不一致")
	}
	if strings.ToLower(strings.TrimSpace(node.Kind)) != "intent" {
		return fmt.Errorf("提交节点必须是 intent")
	}
	nodeAssetID := strings.TrimSpace(node.AssetID)
	if strings.TrimSpace(result.AssetID) != nodeAssetID {
		return fmt.Errorf("Intent 与 Hypothesis 的资产范围不一致")
	}
	if intentID := strings.TrimSpace(result.IntentID); intentID != "" && intentID != node.ID {
		return fmt.Errorf("Hypothesis intent_id 与提交的 Intent 不一致")
	}
	seenLineage := make(map[string]bool, len(lineageNodes))
	for _, lineage := range lineageNodes {
		if strings.TrimSpace(lineage.ID) == "" {
			return fmt.Errorf("lineage graph node id 不能为空")
		}
		if seenLineage[lineage.ID] {
			return fmt.Errorf("lineage graph node id 重复: %s", lineage.ID)
		}
		seenLineage[lineage.ID] = true
		if strings.TrimSpace(lineage.ProjectID) != projectID {
			return fmt.Errorf("lineage graph node %s 不属于当前项目", lineage.ID)
		}
		lineageAssetID := strings.TrimSpace(lineage.AssetID)
		if nodeAssetID == "" {
			if lineageAssetID != "" {
				return fmt.Errorf("项目级 Intent 不能引用资产级 lineage %s", lineage.ID)
			}
		} else if lineageAssetID != "" && lineageAssetID != nodeAssetID {
			return fmt.Errorf("lineage graph node %s 资产范围不一致", lineage.ID)
		}
	}
	for _, edge := range edges {
		if strings.TrimSpace(edge.ProjectID) != projectID {
			return fmt.Errorf("graph edge %s 不属于当前项目", edge.ID)
		}
	}
	return nil
}

func remapProjectGraphEdges(edges []GraphEdge, idMap map[string]string) []GraphEdge {
	if len(edges) == 0 || len(idMap) == 0 {
		return edges
	}
	result := make([]GraphEdge, len(edges))
	copy(result, edges)
	for index := range result {
		if value := idMap[result[index].SrcID]; value != "" {
			result[index].SrcID = value
		}
		if value := idMap[result[index].DstID]; value != "" {
			result[index].DstID = value
		}
	}
	return result
}

func upsertProjectGraphNodeTx(
	ctx context.Context,
	tx *sql.Tx,
	item GraphNode,
) (*GraphNode, error) {
	conflictTarget := `(project_id, kind, asset_id, title) WHERE source_ref_id = ''`
	if strings.TrimSpace(item.SourceRefID) != "" {
		conflictTarget = `(project_id, kind, source_ref_id) WHERE source_ref_id <> ''`
	}
	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO project_graph_nodes (
			id, project_id, kind, title, detail, status, confidence, severity,
			asset_id, source, source_ref_id, pos_x, pos_y, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT`+conflictTarget+` DO UPDATE SET
			detail = excluded.detail,
			status = excluded.status,
			confidence = excluded.confidence,
			severity = excluded.severity,
			asset_id = excluded.asset_id,
			source = excluded.source,
			updated_at = excluded.updated_at`,
		item.ID,
		item.ProjectID,
		item.Kind,
		item.Title,
		item.Detail,
		item.Status,
		item.Confidence,
		item.Severity,
		item.AssetID,
		item.Source,
		item.SourceRefID,
		item.PosX,
		item.PosY,
		item.CreatedAt.Unix(),
		item.UpdatedAt.Unix(),
	); err != nil {
		return nil, err
	}
	query := `SELECT id FROM project_graph_nodes
		WHERE project_id = ? AND kind = ? AND asset_id = ? AND title = ?
		  AND source_ref_id = ''`
	args := []interface{}{item.ProjectID, item.Kind, item.AssetID, item.Title}
	if strings.TrimSpace(item.SourceRefID) != "" {
		query = `SELECT id FROM project_graph_nodes
			WHERE project_id = ? AND kind = ? AND source_ref_id = ?`
		args = []interface{}{item.ProjectID, item.Kind, item.SourceRefID}
	}
	var savedID string
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&savedID); err != nil {
		return nil, fmt.Errorf("读取意图节点失败: %w", err)
	}
	item.ID = savedID
	return &item, nil
}
