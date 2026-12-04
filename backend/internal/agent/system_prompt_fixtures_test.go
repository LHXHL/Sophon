package agent

import (
	"context"
	"path/filepath"

	agentrolepkg "sophon/internal/agentrole"
)

var (
	testSystemPromptRegistry            = mustLoadSystemPromptRegistry()
	mainAgentPrompt                     = mustTestSystemPrompt(SystemMainAgentID)
	retestAgentPrompt                   = mustTestSystemPrompt(SystemRetestAgentID)
	deepPathPlannerAgentPrompt          = mustTestSystemPrompt(SystemDeepPathPlannerID)
	deepPathWorkerAgentPrompt           = mustTestSystemPrompt(SystemDeepPathWorkerID)
	vulnerabilityReviewerPrompt         = mustTestSystemPrompt(SystemVulnerabilityReviewerID)
	vulnerabilityWriterPrompt           = mustTestSystemPrompt(SystemVulnerabilityWriterID)
	missionPolicyAgentPrompt            = mustTestSystemPrompt(SystemMissionPolicyAgentID)
	pentSubAgentPrompt                  = deepPathWorkerAgentPrompt
	mainAgentFastModeInstruction        = mustTestSystemRuntimePrompt(SystemMainAgentID, "fast")
	mainAgentCoordinatedModeInstruction = mustTestSystemRuntimePrompt(SystemMainAgentID, "coordinated")
)

func mustLoadSystemPromptRegistry() *agentrolepkg.Registry {
	registry := agentrolepkg.NewRegistry(filepath.Join("..", "..", "..", "roles"), nil)
	if err := registry.Initialize(context.Background()); err != nil {
		panic(err)
	}
	return registry
}

func mustTestSystemPrompt(id string) string {
	role, err := testSystemPromptRegistry.Get(context.Background(), id)
	if err != nil || role == nil || role.Prompt == "" {
		panic("missing system Agent prompt: " + id)
	}
	return role.Prompt
}

func mustTestSystemRuntimePrompt(id string, key string) string {
	value, err := testSystemPromptRegistry.RuntimePrompt(context.Background(), id, key)
	if err != nil {
		panic(err)
	}
	return value
}
