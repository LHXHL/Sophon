package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

var ErrProjectHypothesisDependency = errors.New("project hypothesis dependency invalid")

type ProjectHypothesisDependencyError struct {
	Reason string
}

func (e *ProjectHypothesisDependencyError) Error() string {
	if e == nil || strings.TrimSpace(e.Reason) == "" {
		return ErrProjectHypothesisDependency.Error()
	}
	return e.Reason
}

func (e *ProjectHypothesisDependencyError) Unwrap() error {
	return ErrProjectHypothesisDependency
}

type dependencyGraphTask struct {
	ID       string
	Requires []string
	Produces []string
}

// validateProjectHypothesisDependenciesTx enforces the producer DAG inside the
// same transaction that writes the hypothesis. Dependencies never cross
// project or asset scope.
func validateProjectHypothesisDependenciesTx(
	ctx context.Context,
	tx *sql.Tx,
	result ProjectTestResult,
) error {
	incoming := dependencyGraphTask{
		ID:       firstDatabaseValue(strings.TrimSpace(result.ID), "__incoming__"),
		Requires: dependencyGraphKeys(result.Requires),
		Produces: dependencyGraphKeys(result.Produces),
	}
	if len(incoming.Requires) == 0 && len(incoming.Produces) == 0 {
		return nil
	}
	produces := map[string]bool{}
	for _, key := range incoming.Produces {
		if produces[key] {
			return dependencyGraphError("produces 中 Fact key 重复: %s", key)
		}
		produces[key] = true
	}
	requires := map[string]bool{}
	for _, key := range incoming.Requires {
		if requires[key] {
			return dependencyGraphError("requires 中 Fact key 重复: %s", key)
		}
		if produces[key] {
			return dependencyGraphError("禁止自依赖：Fact key %s 同时出现在 requires 和 produces", key)
		}
		requires[key] = true
	}

	rows, err := tx.QueryContext(
		ctx,
		`SELECT id, requires_json, produces_json
		 FROM project_test_results
		 WHERE project_id = ? AND asset_id = ?
		   AND (requires_json NOT IN ('', '[]') OR produces_json NOT IN ('', '[]'))`,
		strings.TrimSpace(result.ProjectID),
		strings.TrimSpace(result.AssetID),
	)
	if err != nil {
		return err
	}
	tasks := []dependencyGraphTask{incoming}
	for rows.Next() {
		var item dependencyGraphTask
		var requiresJSON, producesJSON string
		if err := rows.Scan(&item.ID, &requiresJSON, &producesJSON); err != nil {
			_ = rows.Close()
			return err
		}
		item.Requires = dependencyGraphKeys(decodeEvidenceRefs(requiresJSON))
		item.Produces = dependencyGraphKeys(decodeEvidenceRefs(producesJSON))
		tasks = append(tasks, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	producers := map[string][]string{}
	for _, task := range tasks {
		for _, key := range task.Produces {
			producers[key] = append(producers[key], task.ID)
		}
	}
	for _, key := range incoming.Produces {
		for _, producerID := range producers[key] {
			if producerID != incoming.ID {
				return dependencyGraphError(
					"Fact key %s 已有生产者 %s；同一作用域只允许一个生产任务，请复用原 Hypothesis",
					key,
					producerID,
				)
			}
		}
	}
	for _, key := range incoming.Requires {
		if len(producers[key]) == 0 {
			return dependencyGraphError("requires 中的 Fact key %s 没有生产任务", key)
		}
	}

	adjacency := map[string][]string{}
	for _, task := range tasks {
		for _, key := range task.Requires {
			for _, producerID := range producers[key] {
				adjacency[producerID] = append(adjacency[producerID], task.ID)
			}
		}
	}
	visiting := map[string]bool{}
	visited := map[string]bool{}
	var visit func(string) error
	visit = func(id string) error {
		if visiting[id] {
			return dependencyGraphError("requires/produces 形成循环依赖，涉及 Hypothesis %s", id)
		}
		if visited[id] {
			return nil
		}
		visiting[id] = true
		for _, next := range adjacency[id] {
			if err := visit(next); err != nil {
				return err
			}
		}
		visiting[id] = false
		visited[id] = true
		return nil
	}
	for _, task := range tasks {
		if err := visit(task.ID); err != nil {
			return err
		}
	}
	return nil
}

func dependencyGraphKeys(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(value), "fact:"))
		if value != "" {
			result = append(result, value)
		}
	}
	return result
}

func dependencyGraphError(format string, args ...interface{}) error {
	return &ProjectHypothesisDependencyError{Reason: fmt.Sprintf(format, args...)}
}

func firstDatabaseValue(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
