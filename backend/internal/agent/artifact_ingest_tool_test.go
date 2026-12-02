package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"sophon/internal/artifacts"
	"sophon/internal/database"

	"github.com/cloudwego/eino/components/tool"
)

func TestArtifactIngestToolRegistersAgentDiscovery(t *testing.T) {
	service, ctx := openProjectToolService(t, true)
	root := t.TempDir()
	service.cfg.Storage.ArtifactRoot = root
	manager := artifacts.NewManager(service.db, artifacts.Options{Root: root})
	service.SetArtifactManager(manager)
	path := filepath.Join(root, "tmp", "workspace", "discovered.zip")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("创建工作区失败: %v", err)
	}
	if err := os.WriteFile(path, []byte{'P', 'K', 3, 4, 0, 0, 0, 0}, 0o600); err != nil {
		t.Fatalf("写入发现制品失败: %v", err)
	}
	ingestTool := newArtifactIngestTool(service)
	invokable, ok := ingestTool.(tool.InvokableTool)
	if !ok {
		t.Fatal("制品接入工具不可调用")
	}
	result, err := invokable.InvokableRun(
		ctx,
		`{"locator":"`+path+`","original_name":"discovered.zip","origin_ref":"execution-1","evidence_refs":["tool:1"]}`,
	)
	if err != nil || result == "" {
		t.Fatalf("Agent 登记制品失败: result=%q err=%v", result, err)
	}
	items, total, err := service.db.ListProjectArtifacts(
		context.Background(),
		"project-tools",
		"user-1",
		10,
		0,
	)
	if err != nil || total != 1 || len(items) != 1 {
		t.Fatalf("Agent 发现制品未入库: total=%d items=%+v err=%v", total, items, err)
	}
	if items[0].OriginKind != database.ArtifactOriginAgentDiscovered {
		t.Fatalf("Agent 发现来源错误: %+v", items[0])
	}
}
