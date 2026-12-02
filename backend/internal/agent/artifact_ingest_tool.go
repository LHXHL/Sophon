package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"sophon/internal/artifacts"
	"sophon/internal/database"
	"sophon/internal/execctx"
	"sophon/internal/redact"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

const artifactIngestToolName = "project_register_artifact"

func newArtifactIngestTool(service *Service) tool.BaseTool {
	return &jsonTool{
		name: artifactIngestToolName,
		desc: "登记项目源码或二进制制品。支持工作区内文件路径和公网 http/https 下载链接；" +
			"平台会异步执行隔离、哈希、识别、去重和资产创建。",
		params: map[string]*schema.ParameterInfo{
			"locator":       stringParam("工作区文件路径或公网 http/https 下载链接", true),
			"original_name": stringParam("原始文件名，可留空"),
			"origin_ref":    stringParam("发现来源或工具记录标识，可留空"),
			"evidence_refs": stringArrayParam("关联证据引用，可留空"),
		},
		run: func(ctx context.Context, raw string) (string, error) {
			if service == nil || service.artifactManager == nil {
				return "", fmt.Errorf("制品接入服务不可用")
			}
			var request struct {
				Locator      string   `json:"locator"`
				OriginalName string   `json:"original_name"`
				OriginRef    string   `json:"origin_ref"`
				EvidenceRefs []string `json:"evidence_refs"`
			}
			if err := decodeToolArgs(raw, &request); err != nil {
				return "", err
			}
			if strings.TrimSpace(request.Locator) == "" {
				return "", fmt.Errorf("locator 不能为空")
			}
			_, userID, projectID, err := service.currentProject(ctx)
			if err != nil {
				return "", err
			}
			register := artifacts.RegisterRequest{
				ProjectID:      projectID,
				OwnerUserID:    userID,
				ConversationID: execctx.ConversationID(ctx),
				MessageID:      execctx.MessageID(ctx),
				OriginKind:     database.ArtifactOriginAgentDiscovered,
				OriginRef:      strings.TrimSpace(request.OriginRef),
				Locator:        strings.TrimSpace(request.Locator),
				OriginalName:   strings.TrimSpace(request.OriginalName),
			}
			parsed, parseErr := url.Parse(register.Locator)
			var item *database.Artifact
			if parseErr == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") {
				item, err = service.artifactManager.RegisterURL(ctx, register)
			} else {
				item, err = service.artifactManager.RegisterPath(ctx, register)
			}
			if err != nil {
				return "", err
			}
			auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			_ = service.db.AddAuditLog(auditCtx, database.AuditLog{
				UserID:       userID,
				Username:     "agent:artifact-ingest",
				Action:       "artifact.registered",
				ResourceType: "artifact",
				ResourceID:   item.ID,
				Result:       "success",
				Detail: redact.Text(fmt.Sprintf(
					"origin=%s locator=%s evidenceRefs=%d",
					item.OriginKind,
					item.OriginalURL+item.StoragePath,
					len(request.EvidenceRefs),
				)),
			})
			encoded, _ := json.Marshal(map[string]interface{}{
				"artifactId":   item.ID,
				"status":       item.InspectState,
				"trustState":   item.TrustState,
				"originKind":   item.OriginKind,
				"message":      "制品已进入异步接入队列",
				"evidenceRefs": request.EvidenceRefs,
			})
			return string(encoded), nil
		},
	}
}
