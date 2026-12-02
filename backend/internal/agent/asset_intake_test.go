package agent

import (
	"context"
	"testing"
	"time"

	"sophon/internal/database"
)

func TestAssetIntakeNormalizesDedupQueuesAndWakesProject(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	projectCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handle := newBackgroundOrchestration(cancel)
	handle.projectID = "project-tools"
	service.orchestrations = map[string]*backgroundOrchestration{
		"conversation-asset-intake": handle,
	}

	result, err := service.IngestProjectAssets(
		ctx,
		"user-1",
		"project-tools",
		[]AssetIntakeInput{
			{Name: "主站", Kind: "url", Value: "https://a.com", Source: database.AssetSourceManual},
			{Name: "默认端口", Kind: "url", Value: "https://a.com:443", Source: database.AssetSourceManual},
			{Name: "HTTP", Kind: "url", Value: "http://a.com", Source: database.AssetSourceManual},
		},
	)
	if err != nil {
		t.Fatalf("资产摄入失败: %v", err)
	}
	if result.Created != 2 || result.Duplicate != 1 || len(result.Assets) != 2 {
		t.Fatalf("归一化去重结果错误: %+v", result)
	}
	work, err := service.db.ListProjectAssetWork(ctx, "project-tools", "user-1")
	if err != nil || len(work) != 1 || work[0].AssetKind != "url" {
		t.Fatalf("资产工作队列未同步: %+v err=%v", work, err)
	}
	if projectCtx.Err() != nil {
		t.Fatal("测试上下文异常")
	}
	select {
	case <-handle.plannerChannel():
	case <-time.After(time.Second):
		t.Fatal("资产摄入后未唤醒 Planner")
	}
	select {
	case <-handle.workerChannel():
	case <-time.After(time.Second):
		t.Fatal("资产摄入后未唤醒 Worker")
	}
	select {
	case <-service.assetTriageWakeChannel():
	case <-time.After(time.Second):
		t.Fatal("资产摄入后未唤醒 HTTP Triage")
	}
}

func TestWakeProjectOrchestrationsIgnoresOtherProjects(t *testing.T) {
	service := &Service{}
	firstCancel := func() {}
	secondCancel := func() {}
	first := newBackgroundOrchestration(firstCancel)
	first.projectID = "project-a"
	second := newBackgroundOrchestration(secondCancel)
	second.projectID = "project-b"
	service.orchestrations = map[string]*backgroundOrchestration{
		"conversation-a": first,
		"conversation-b": second,
	}
	if count := service.WakeProjectOrchestrations("project-a"); count != 1 {
		t.Fatalf("项目唤醒数量错误: %d", count)
	}
	select {
	case <-first.plannerChannel():
	case <-time.After(time.Second):
		t.Fatal("匹配项目未被唤醒")
	}
	select {
	case <-second.plannerChannel():
		t.Fatal("其他项目不应被唤醒")
	default:
	}
}

func TestEnsureMissionTargetAssetsNormalizesChatTargets(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	service.ensureMissionTargetAssets(ctx, "user-1", "project-tools", []string{
		"https://chat.example.com/login",
		"10.8.0.61",
		"domain.example.com",
		"10.0.0.0/24",
		"*.wild.example.com",
	})
	assets, err := service.db.ListProjectAssets(ctx, "project-tools", "user-1")
	if err != nil {
		t.Fatalf("读取资产失败: %v", err)
	}
	if len(assets) != 3 {
		t.Fatalf("对话目标资产数量错误: %+v", assets)
	}
	kinds := map[string]bool{}
	for _, asset := range assets {
		kinds[asset.Kind] = true
		if asset.Source != database.AssetSourceManual || asset.Status != "active" {
			t.Fatalf("对话目标资产来源或状态错误: %+v", asset)
		}
	}
	if !kinds["url"] || !kinds["ip"] || !kinds["domain"] {
		t.Fatalf("对话目标类型未正确识别: %+v", assets)
	}
}
