package agent

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
)

func TestIngestAssetsFromUserMessagePersistsAllAuthorizedURLs(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "chat-message-assets.db"))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	project := database.Project{
		ID:          "project-message-assets",
		OwnerUserID: "user-1",
		Name:        "消息资产",
		Scope:       "example.com\nexample.org",
		Status:      "active",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := db.CreateProject(ctx, project); err != nil {
		t.Fatalf("创建项目失败: %v", err)
	}
	service := &Service{db: db}
	var message strings.Builder
	message.WriteString("测试资产：")
	for index := 0; index < 205; index++ {
		message.WriteString(fmt.Sprintf(
			" https://asset-%03d.example.com/path/%d",
			index,
			index,
		))
	}
	message.WriteString(" https://out-of-scope.example.net/ignored\n")

	summary, err := service.ingestAssetsFromUserMessage(ctx, project, "user-1", message.String())
	if err != nil {
		t.Fatalf("消息资产入库失败: %v", err)
	}
	if summary.Created != 205 || summary.Duplicate != 0 || summary.Skipped < 1 {
		t.Fatalf("消息资产统计错误: %+v", summary)
	}
	assets, err := db.ListProjectAssets(ctx, project.ID, "user-1")
	if err != nil {
		t.Fatalf("读取项目资产失败: %v", err)
	}
	if len(assets) != 205 {
		t.Fatalf("应写入 205 个资产，实际 %d", len(assets))
	}
	foundFullPath := false
	for _, asset := range assets {
		if asset.Kind == "url" &&
			asset.Value == "https://asset-204.example.com/path/204" {
			foundFullPath = true
			break
		}
	}
	if !foundFullPath {
		t.Fatal("消息中的完整 URL 路径未被保留")
	}

	summary, err = service.ingestAssetsFromUserMessage(ctx, project, "user-1", message.String())
	if err != nil {
		t.Fatalf("重复消息资产入库失败: %v", err)
	}
	if summary.Created != 0 || summary.Duplicate != 205 {
		t.Fatalf("重复消息资产应按值去重: %+v", summary)
	}
}
