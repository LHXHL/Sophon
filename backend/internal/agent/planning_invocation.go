package agent

import (
	"fmt"
	"strings"

	"sophon/internal/database"
)

const (
	planningInvocationStrategic   = "strategic"
	planningInvocationIncremental = "incremental"
)

type planningInvocation struct {
	Kind   string
	Reason string
}

func resolvePlanningInvocation(
	firstRound bool,
	triggers []database.AgentTrigger,
	missionEvents []database.MissionEvent,
	activeHypotheses int,
) planningInvocation {
	if firstRound {
		return planningInvocation{
			Kind:   planningInvocationStrategic,
			Reason: "Mission 首轮规划",
		}
	}
	for _, event := range missionEvents {
		switch event.Kind {
		case "mission.completion_rejected",
			"mission.activate",
			"mission.resume",
			"mission.update_objective",
			"goal.proved":
			return planningInvocation{
				Kind:   planningInvocationStrategic,
				Reason: "Mission 级事件 " + event.Kind,
			}
		}
	}
	for _, trigger := range triggers {
		switch trigger.Kind {
		case database.AgentTriggerGoal,
			database.AgentTriggerGoalEdit,
			database.AgentTriggerGoalDelete,
			database.AgentTriggerHeartbeat:
			return planningInvocation{
				Kind:   planningInvocationStrategic,
				Reason: "Trigger " + trigger.Kind,
			}
		}
	}
	if activeHypotheses == 0 {
		return planningInvocation{
			Kind:   planningInvocationStrategic,
			Reason: "当前没有活跃 Hypothesis",
		}
	}
	return planningInvocation{
		Kind:   planningInvocationIncremental,
		Reason: "消费 Worker Outcome 或局部反馈",
	}
}

func renderPlanningInvocation(invocation planningInvocation) string {
	return fmt.Sprintf(
		"\n\n【Planning Invocation】\n- kind：%s\n- reason：%s\n",
		strings.TrimSpace(invocation.Kind),
		strings.TrimSpace(invocation.Reason),
	)
}

func renderUntrustedPlannerData(label string, text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	cleaned, patterns := prepareUntrustedText(text)
	nonce := newFenceNonce()
	var builder strings.Builder
	builder.WriteString("\n\n")
	builder.WriteString(fenceNotice(nonce))
	builder.WriteString("\n\n")
	if banner := injectionWarningBanner(patterns); banner != "" {
		builder.WriteString(banner)
		builder.WriteString("\n")
	}
	builder.WriteString(wrapUntrustedBlock(cleaned, label, nonce))
	return builder.String()
}

func renderMissionStateBrief(state *missionStateSnapshot) string {
	if state == nil {
		return ""
	}
	var builder strings.Builder
	builder.WriteString("\n\n【MissionState 摘要】\n")
	builder.WriteString("- mission：")
	builder.WriteString(orDefaultProjectToolValue(state.Mission.ID, "-"))
	builder.WriteString("\n- lifecycle：")
	builder.WriteString(orDefaultProjectToolValue(state.Mission.LifecycleStatus, "-"))
	builder.WriteString("\n- version：")
	builder.WriteString(state.Version)
	builder.WriteString("\n- mode/phase：")
	builder.WriteString(orDefaultProjectToolValue(state.Mission.Mode, "-"))
	builder.WriteString(" / ")
	builder.WriteString(orDefaultProjectToolValue(state.Mission.Phase, "-"))
	builder.WriteString(fmt.Sprintf(
		"\n- goals/active hypotheses/pending triggers：%d / %d / %d",
		len(state.Goals),
		len(state.ActiveHypotheses),
		state.PendingTriggers,
	))
	builder.WriteString(fmt.Sprintf(
		"\n- assets tested/covered/untested：%d / %d / %d",
		state.Progress.AssetsTested,
		state.Progress.AssetsCovered,
		state.Progress.AssetsUntested,
	))
	builder.WriteString(fmt.Sprintf(
		"\n- tests covered/open/blocked/suspicious：%d / %d / %d / %d",
		state.Progress.TestsCovered,
		state.Progress.TestsOpen,
		state.Progress.TestsBlocked,
		state.Progress.TestsSuspicious,
	))
	builder.WriteString(fmt.Sprintf(
		"\n- findings confirmed/evidence gaps：%d / %d",
		state.Progress.FindingsConfirmed,
		state.Progress.EvidenceGaps,
	))
	if state.Assets.Focus != nil {
		builder.WriteString("\n- asset focus：")
		builder.WriteString(state.Assets.Focus.Name)
		builder.WriteString("（")
		builder.WriteString(state.Assets.Focus.WorkState)
		builder.WriteString("，priority=")
		builder.WriteString(fmt.Sprintf("%d", state.Assets.Focus.Priority))
		builder.WriteString("）")
	}
	if state.Budget.Exhausted {
		builder.WriteString("\n- budget exhausted：")
		builder.WriteString(orDefaultProjectToolValue(state.Budget.Reason, "是"))
	}
	if state.Completion != nil && len(state.Completion.MissingChecks) > 0 {
		builder.WriteString("\n- completion missing：")
		builder.WriteString(truncateProjectText(strings.Join(state.Completion.MissingChecks, "；"), 1200))
	}
	return builder.String()
}
