package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	agentpkg "sophon/internal/agent"
	agentrolepkg "sophon/internal/agentrole"
	artifactspkg "sophon/internal/artifacts"
	"sophon/internal/auth"
	"sophon/internal/config"
	"sophon/internal/database"
	fingerprintpkg "sophon/internal/fingerprint"
	"sophon/internal/handler"
	knowledgepkg "sophon/internal/knowledge"
	"sophon/internal/mcpclient"
	authmiddleware "sophon/internal/middleware"
	"sophon/internal/observability"
	rbacpkg "sophon/internal/rbac"
	storagepkg "sophon/internal/storage"
	"sophon/internal/task"
	"sophon/internal/toolcatalog"
	zhizipkg "sophon/internal/zhizi"

	"github.com/cloudwego/eino/components/tool"
	"github.com/gin-gonic/gin"
)

type App struct {
	config    config.Config
	router    *gin.Engine
	db        *database.DB
	mcp       *mcpclient.Manager
	storage   *storagepkg.Service
	tasks     *task.Manager
	events    *observability.Emitter
	agent     *agentpkg.Service
	artifacts *artifactspkg.Manager
}

func New(cfg config.Config) (*App, error) {
	gin.SetMode(gin.ReleaseMode)

	router := gin.New()
	router.Use(gin.Logger(), gin.Recovery())
	_ = router.SetTrustedProxies([]string{"127.0.0.1", "::1"})

	db, err := database.Open(filepath.Join(cfg.DataDir, "sophon.db"))
	if err != nil {
		return nil, err
	}
	httpObservationCleanupCtx, httpObservationCleanupCancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	if removed, cleanupErr := db.PurgeExpiredHTTPObservations(httpObservationCleanupCtx); cleanupErr != nil {
		log.Printf("http observation cleanup: %v", cleanupErr)
	} else if removed > 0 {
		log.Printf("http observation cleanup: 已清理 %d 条过期观测", removed)
	}
	httpObservationCleanupCancel()
	recoverInterruptedAgentRuns(context.Background(), db)
	if paused, err := db.PauseRunningCampaigns(context.Background()); err != nil {
		log.Printf("campaign recovery: %v", err)
	} else if paused > 0 {
		log.Printf("campaign recovery: 已暂停 %d 个运行中的批量任务", paused)
	}
	if affected, err := db.FailRunningToolExecutions(
		context.Background(),
		"服务重启导致执行中断",
	); err != nil {
		log.Printf("tool execution recovery: %v", err)
	} else if affected > 0 {
		log.Printf("tool execution recovery: 已清理 %d 条遗留 running 记录", affected)
	}
	if released, err := db.RecoverZhiziLeasesOnStartup(context.Background()); err != nil {
		log.Printf("zhizi lease recovery: %v", err)
	} else if released > 0 {
		log.Printf("zhizi lease recovery: 已释放 %d 条遗留租约", released)
	}
	if recovered, err := db.RecoverZhiziNodeInitStatesOnStartup(context.Background()); err != nil {
		log.Printf("zhizi init recovery: %v", err)
	} else if recovered > 0 {
		log.Printf("zhizi init recovery: 已标记 %d 个中断的初始化任务", recovered)
	}
	if affected, err := db.InterruptRunningToolJobs(
		context.Background(),
		"服务重启导致 Job 中断，可调用 job(action=resume) 从检查点继续",
	); err != nil {
		log.Printf("tool job recovery: %v", err)
	} else if affected > 0 {
		log.Printf("tool job recovery: 已标记 %d 个中断 Job", affected)
	}
	if affected, err := db.ResetRunningProjectHypotheses(
		context.Background(),
		database.ProjectHypothesisServiceRestartPrefix+": 服务重启导致 Worker 中断，已释放为待重试",
	); err != nil {
		log.Printf("project hypothesis recovery: %v", err)
	} else if affected > 0 {
		log.Printf("project hypothesis recovery: 已释放 %d 条遗留 running 假设", affected)
	}
	if affected, err := db.PauseRunningAgentSessionsOnStartup(
		context.Background(),
		"服务重启导致 Agent 会话中断",
	); err != nil {
		log.Printf("agent session recovery: %v", err)
	} else if affected > 0 {
		log.Printf("agent session recovery: 已暂停 %d 条遗留运行会话", affected)
	}
	if affected, err := db.RecoverProcessingAgentTriggers(context.Background()); err != nil {
		log.Printf("agent trigger recovery: %v", err)
	} else if affected > 0 {
		log.Printf("agent trigger recovery: 已重新排队 %d 条未消费 Trigger", affected)
	}
	if affected, err := db.RecoverVulnerabilityReportDraftsOnStartup(context.Background()); err != nil {
		log.Printf("vulnerability draft recovery: %v", err)
	} else if affected > 0 {
		log.Printf("vulnerability draft recovery: 已重新排队 %d 条中断草稿", affected)
	}

	authService := auth.NewService(
		db,
		time.Duration(cfg.SessionDurationHours)*time.Hour,
		cfg.CookieSecure,
		cfg.BootstrapAdminUsername,
		cfg.BootstrapAdminPassword,
	)
	bootstrapPassword, err := authService.Bootstrap(context.Background())
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("bootstrap administrator: %w", err)
	}
	if bootstrapPassword != "" {
		passwordFile := filepath.Join(cfg.DataDir, "bootstrap_admin_password.txt")
		if err := os.WriteFile(passwordFile, []byte(bootstrapPassword+"\n"), 0o600); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("write bootstrap password file: %w", err)
		}
		log.Printf(
			"bootstrap administrator created: username=%s 初始密码已写入 %s（首次登录后请修改密码并删除该文件）",
			cfg.BootstrapAdminUsername,
			passwordFile,
		)
	}

	rbacService := rbacpkg.NewService(db)
	if err := rbacService.Seed(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("seed rbac roles: %w", err)
	}
	if err := agentrolepkg.SyncFromDir(context.Background(), db, cfg.RolesDir); err != nil {
		log.Printf("agent role sync: %v", err)
	}

	mcpManager := mcpclient.NewManager(
		db,
		time.Duration(cfg.MCPConnectTimeout)*time.Second,
		time.Duration(cfg.MCPCallTimeout)*time.Second,
		cfg.MCPMaxConcurrentPerServer,
		cfg.MCPMaxConcurrentTotal,
	)
	mcpManager.SetExecutionRecorder(db)
	mcpManager.SetProxyEnv(cfg.Proxy.Environment())
	if workspaceRoot := toolWorkspaceRoot(cfg); workspaceRoot != "" {
		mcpManager.SetRuntimeRoot(filepath.Join(workspaceRoot, "mcp-runtime"))
	}
	mcpTools, err := startMCPServers(context.Background(), db, mcpManager, cfg)
	if err != nil {
		_ = mcpManager.Close()
		_ = db.Close()
		return nil, err
	}
	embedder, err := knowledgepkg.NewEmbedder(cfg)
	if err != nil {
		_ = mcpManager.Close()
		_ = db.Close()
		return nil, fmt.Errorf("create embedding client: %w", err)
	}
	knowledgeService := knowledgepkg.NewService(db, embedder)
	agentService, err := agentpkg.NewService(db, cfg, mcpTools, knowledgeService)
	if err != nil {
		_ = mcpManager.Close()
		_ = db.Close()
		return nil, err
	}
	agentRoleRegistry := agentrolepkg.NewRegistry(cfg.RolesDir, db)
	if err := agentRoleRegistry.Initialize(context.Background()); err != nil {
		log.Printf("agent role registry: %v", err)
	}
	agentService.SetAgentRoleRegistry(agentRoleRegistry)
	fingerprintService, err := fingerprintpkg.New(filepath.Join(cfg.DataDir, "fingerprints"))
	if err != nil {
		_ = mcpManager.Close()
		_ = db.Close()
		return nil, fmt.Errorf("create fingerprint service: %w", err)
	}
	seededFingerprints, err := fingerprintService.SeedBundledDefaults()
	if err != nil {
		_ = mcpManager.Close()
		_ = db.Close()
		return nil, fmt.Errorf("seed fingerprint defaults: %w", err)
	}
	if seededFingerprints {
		log.Printf("fingerprint defaults: 已写入内置初始指纹库")
	}
	agentService.SetFingerprintService(fingerprintService)
	catalogClient, err := cfg.Proxy.HTTPClient(5 * time.Minute)
	if err != nil {
		return nil, fmt.Errorf("create Tool Catalog HTTP client: %w", err)
	}
	toolCatalog := toolcatalog.New(
		filepath.Join(toolsDirectory(cfg), "catalog"),
		thirdToolsDirectory(cfg),
		toolsDirectory(cfg),
		catalogClient,
	)
	toolCatalog.SetProxyEnvironment(cfg.Proxy.Environment())
	agentService.SetToolCatalog(toolCatalog)
	// 运行事件流：默认写 <data_dir>/observability/events.jsonl，只记录元数据。
	events, err := observability.New(observability.Config{
		Enabled:    cfg.Observability.Enabled,
		JSONLPath:  cfg.Observability.JSONLPath,
		MaxFileMB:  cfg.Observability.MaxFileMB,
		SampleRate: cfg.Observability.SampleRate,
	})
	if err != nil {
		log.Printf("observability: 事件流未启用: %v", err)
		events = nil
	}
	agentService.SetObservability(events)
	orchestrationRecoveryCtx, orchestrationRecoveryCancel := context.WithTimeout(
		context.Background(),
		15*time.Second,
	)
	recoveredOrchestrations, orchestrationRecoveryErr :=
		agentService.RecoverBackgroundOrchestrations(orchestrationRecoveryCtx)
	orchestrationRecoveryCancel()
	if recoveredOrchestrations > 0 {
		log.Printf("agent orchestration recovery: 已恢复 %d 个后台编排", recoveredOrchestrations)
	}
	if orchestrationRecoveryErr != nil {
		log.Printf("agent orchestration recovery: %v", orchestrationRecoveryErr)
	}
	requalifyCtx, requalifyCancel := context.WithTimeout(context.Background(), 30*time.Second)
	requalified, requalifyErr := agentService.RequalifyLegacyUploadCleanHypotheses(requalifyCtx)
	requalifyCancel()
	if requalifyErr != nil {
		log.Printf("upload evidence requalification: %v", requalifyErr)
	} else if requalified > 0 {
		log.Printf("upload evidence requalification: 已将 %d 条证据不足的上传 tested_clean 降级为 suspicious", requalified)
	}
	go func() {
		recoveryCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		projectIDs, err := db.ListActiveProjectIDs(recoveryCtx)
		if err != nil {
			log.Printf("reconcile project intent statuses: %v", err)
			return
		}
		reconciled := 0
		for _, projectID := range projectIDs {
			changed, err := db.ReconcileProjectIntentStatuses(recoveryCtx, projectID)
			if err != nil {
				log.Printf("reconcile project intent statuses project=%s: %v", projectID, err)
				continue
			}
			reconciled += changed
		}
		if reconciled > 0 {
			log.Printf("reconcile project intent statuses: 已修复 %d 条意图状态", reconciled)
		}
	}()
	taskManager := task.NewManagerWithLimit(cfg.AgentMaxConcurrentSessions)
	storageService := storagepkg.NewService(db, cfg.Storage, cfg.DataDir)
	var artifactManager *artifactspkg.Manager
	if cfg.ArtifactIngestEnabled {
		artifactManager = artifactspkg.NewManager(db, artifactspkg.Options{
			Root: storageService.ArtifactRoot(),
		})
	}
	agentService.SetArtifactManager(artifactManager)
	agentService.SetAssetScreenshotStorage(storageService)
	chatUploadsDir := filepath.Join(storageService.ArtifactRoot(), "chat_uploads")

	health := handler.NewHealthHandler(cfg.Version)
	authHandler := handler.NewAuthHandler(authService, db)
	chatHandler := handler.NewChatHandler(
		db,
		agentService,
		taskManager,
		chatUploadsDir,
		storageService,
	)
	chatHandler.SetAgentRoleRegistry(agentRoleRegistry)
	governanceHandler := handler.NewGovernanceHandler(db)
	businessHandler := handler.NewBusinessHandler(
		db,
		cfg.SkillsDir,
		knowledgeService,
		taskManager,
		storageService,
		agentService,
		agentService,
		chatHandler,
	)
	fingerprintHandler := handler.NewFingerprintHandler(db, fingerprintService, agentService)
	settingsHandler := handler.NewSettingsHandler(cfg, db, knowledgeService, agentService, taskManager)
	intelCollectionHandler := handler.NewIntelCollectionHandler(db, agentService)
	interceptHandler := handler.NewInterceptHandler(db)
	rbacHandler := handler.NewRBACHandler(rbacService)
	dashboardHandler := handler.NewDashboardHandler(db)
	contextHandler := handler.NewContextHandler(db)
	vulnerabilityHandler := handler.NewVulnerabilityHandler(
		db,
		chatHandler,
		storageService.ArtifactRoot(),
	)
	agentRoleHandler := handler.NewAgentRoleHandler(db, cfg.SkillsDir)
	agentRoleHandler.SetAgentRoleRegistry(agentRoleRegistry)
	mcpHandler := handler.NewMCPHandler(db, mcpManager, toolsDirectory(cfg), agentService, toolCatalog)
	projectHandler := handler.NewProjectHandler(db, taskManager, storageService, agentService, agentService)
	storageHandler := handler.NewStorageHandler(storageService, cfg.ConfigPath)
	workspaceHandler := handler.NewWorkspaceHandler(storageService)
	observabilityHandler := handler.NewObservabilityHandler(events)
	attachmentHandler := handler.NewAttachmentHandler(
		db,
		chatUploadsDir,
	)
	attachmentHandler.SetArtifactManager(artifactManager)
	artifactHandler := handler.NewArtifactHandler(
		db,
		artifactManager,
		storageService.ArtifactRoot(),
	)
	zhiziHandler := handler.NewZhiziHandler(db, zhizipkg.NewExecutor(db))

	router.GET("/livez", health.Live)
	router.GET("/readyz", health.Ready)

	api := router.Group("/api")
	api.GET("/health", health.Health)
	api.GET("/version", health.Version)
	api.POST("/auth/login", authHandler.Login)

	protected := api.Group("")
	protected.Use(authmiddleware.RequireAuth(authService))
	protected.Use(authmiddleware.LimitJSONBody(2 << 20))
	protected.Use(authmiddleware.AuditMutations(db))
	// 所有写方法统一强制 CSRF（GET/HEAD/OPTIONS 自动放行），避免逐路由遗漏。
	protected.Use(authmiddleware.RequireCSRF(authService))
	protected.Use(authmiddleware.RequireRoutePermission(rbacService))
	protected.GET("/auth/me", authHandler.Me)
	protected.PUT("/auth/profile", authHandler.UpdateProfile)
	protected.POST("/auth/logout", authHandler.Logout)
	protected.POST("/auth/password", authHandler.ChangePassword)

	protected.GET("/rbac/me", rbacHandler.Me)
	protected.GET("/dashboard/summary", dashboardHandler.Summary)
	protected.GET("/dashboard/tokens", dashboardHandler.Tokens)
	protected.GET("/context/metrics", contextHandler.Metrics)
	protected.GET("/context/compactions", contextHandler.Compactions)
	protected.GET("/observability/metrics", observabilityHandler.Metrics)
	protected.GET("/observability/events", observabilityHandler.Events)
	protected.GET("/agent-roles", agentRoleHandler.List)
	protected.POST("/agent-roles", agentRoleHandler.Create)
	protected.PUT("/agent-roles/:id", agentRoleHandler.Update)
	protected.DELETE("/agent-roles/:id", agentRoleHandler.Delete)
	protected.GET("/zhizi/nodes", zhiziHandler.List)
	protected.POST("/zhizi/nodes", zhiziHandler.Create)
	protected.POST("/zhizi/nodes/probe", zhiziHandler.Probe)
	protected.POST("/zhizi/nodes/test", zhiziHandler.TestBatch)
	protected.POST("/zhizi/nodes/init", zhiziHandler.InitializeBatch)
	protected.POST("/zhizi/nodes/delete", zhiziHandler.DeleteBatch)
	protected.PUT("/zhizi/nodes/:id", zhiziHandler.Update)
	protected.DELETE("/zhizi/nodes/:id", zhiziHandler.Disable)
	protected.POST("/zhizi/nodes/:id/test", zhiziHandler.Test)
	protected.GET("/zhizi/availability", zhiziHandler.Availability)
	protected.GET("/zhizi/conversations/:id", zhiziHandler.GetConversationState)
	protected.PUT("/zhizi/conversations/:id", zhiziHandler.SetConversationState)
	protected.GET("/rbac/metadata", rbacHandler.Metadata)
	protected.GET("/rbac/roles", rbacHandler.ListRoles)
	protected.POST("/rbac/roles", rbacHandler.CreateRole)
	protected.PUT("/rbac/roles/:name", rbacHandler.UpdateRole)
	protected.DELETE("/rbac/roles/:name", rbacHandler.DeleteRole)
	protected.GET("/rbac/users", rbacHandler.ListUsers)
	protected.POST("/rbac/users", rbacHandler.CreateUser)
	protected.PUT("/rbac/users/:id", rbacHandler.UpdateUser)
	protected.DELETE("/rbac/users/:id", rbacHandler.DeleteUser)

	protected.POST("/conversations", chatHandler.CreateConversation)
	protected.POST("/projects/:id/agent-conversations", chatHandler.EnsureAgentConversations)
	protected.PUT("/conversations/:id/project", chatHandler.UpdateConversationProject)
	protected.POST("/conversation-batches/:id/start", chatHandler.StartCampaign)
	protected.POST("/conversation-batches/:id/pause", chatHandler.PauseCampaign)
	protected.POST("/conversation-batches/:id/resume", chatHandler.ResumeCampaign)
	protected.POST("/conversation-batches/:id/stop", chatHandler.StopCampaign)
	protected.GET("/conversation-batches/:id/status", chatHandler.GetCampaignStatus)
	protected.GET("/conversation-batches/:id/groups", chatHandler.ListCampaignGroups)
	protected.GET("/conversation-batches/:id/tasks", chatHandler.ListCampaignTasks)
	protected.GET("/conversation-batches/:id/endpoints", chatHandler.ListCampaignEndpoints)
	protected.GET("/conversation-batches/:id/frontier", chatHandler.ListCampaignFrontier)
	protected.GET("/conversation-batches/:id/verifications", chatHandler.ListCampaignVerifications)
	protected.GET("/conversation-batches/:id/links", chatHandler.ListCampaignLinks)
	protected.POST("/conversation-batches/:id/priority/recompute", chatHandler.RecomputeCampaignPriorities)
	protected.PUT("/conversation-batches/:id/groups/:groupId/priority", chatHandler.SetCampaignGroupPriority)
	protected.GET("/conversation-batches/:id/chains", chatHandler.ListCampaignChains)
	protected.GET("/conversation-batches/:id/memory", chatHandler.QueryCampaignMemory)
	protected.GET("/conversations", chatHandler.ListConversations)
	protected.POST("/conversations/batch-delete", chatHandler.BatchDeleteConversations)
	protected.GET("/conversations/:id", chatHandler.GetConversation)
	protected.GET("/conversations/:id/agent-settings", chatHandler.GetConversationAgentSettings)
	protected.PUT("/conversations/:id/agent-settings", chatHandler.SetConversationAgentSettings)
	protected.POST("/conversations/:id/stop", chatHandler.StopConversation)
	protected.GET("/conversations/:id/children", chatHandler.ListConversationChildren)
	protected.GET("/conversations/:id/resumable-run", chatHandler.GetResumableRun)
	protected.POST("/conversations/:id/resume", chatHandler.Resume)
	protected.POST("/conversations/:id/orchestration/resume", chatHandler.ResumeOrchestration)
	protected.DELETE("/conversations/:id", chatHandler.DeleteConversation)
	protected.GET("/conversations/:id/messages", chatHandler.ListMessages)
	protected.GET("/conversations/:id/process-details", chatHandler.ListProcessDetails)
	protected.GET("/conversations/:id/agent-sessions", chatHandler.ListAgentSessions)
	protected.GET("/conversations/:id/agent-session-details", chatHandler.ListAgentSessionDetails)
	protected.GET("/conversations/:id/agent-events", chatHandler.StreamAgentEvents)
	protected.GET("/conversations/:id/hitl", chatHandler.GetConversationHITL)
	protected.PUT("/conversations/:id/hitl", chatHandler.UpdateConversationHITL)
	protected.POST("/conversations/:id/regenerate", chatHandler.Regenerate)
	protected.POST("/conversations/:id/attachments", attachmentHandler.Upload)
	protected.GET("/conversations/:id/attachments", attachmentHandler.List)
	protected.GET("/attachments/:id/content", attachmentHandler.Download)
	protected.DELETE("/attachments/:id", attachmentHandler.Delete)
	protected.POST("/chat/stream", chatHandler.Stream)
	protected.GET("/tasks/:taskId", chatHandler.GetTask)
	protected.POST("/tasks/:taskId/cancel", chatHandler.CancelTask)

	protected.GET("/audit/logs", governanceHandler.ListAuditLogs)
	protected.GET("/monitor/executions", governanceHandler.ListToolExecutions)
	protected.GET("/hitl/pending", governanceHandler.ListPendingHITL)
	protected.POST("/hitl/:id/decision", governanceHandler.DecideHITL)
	protected.GET("/workspace/categories", workspaceHandler.Categories)
	protected.GET("/workspace/list", workspaceHandler.List)
	protected.GET("/workspace/content", workspaceHandler.Content)
	protected.PUT("/workspace/content", workspaceHandler.SaveContent)
	protected.GET("/workspace/download", workspaceHandler.Download)
	protected.DELETE("/workspace/delete", workspaceHandler.Delete)
	protected.POST("/workspace/batch-delete", workspaceHandler.BatchDelete)

	protected.POST("/projects", businessHandler.CreateProject)
	protected.POST("/projects/batch", businessHandler.CreateProjectsBatch)
	protected.POST("/projects/batch-start", chatHandler.StartProjectsBatch)
	protected.GET("/projects", businessHandler.ListProjects)
	protected.POST("/projects/batch-delete", projectHandler.BatchDeleteProjects)
	protected.GET("/projects/:id", businessHandler.GetProject)
	protected.PUT("/projects/:id", businessHandler.UpdateProject)
	protected.DELETE("/projects/:id", businessHandler.DeleteProject)
	protected.POST("/projects/:id/facts", businessHandler.UpsertProjectFact)
	protected.GET("/projects/:id/facts", businessHandler.ListProjectFacts)
	protected.PUT("/projects/:id/facts/:factId", businessHandler.UpdateProjectFact)
	protected.DELETE("/projects/:id/facts/:factId", businessHandler.DeleteProjectFact)
	protected.GET("/projects/:id/summary", projectHandler.Summary)
	protected.GET("/projects/:id/coverage", projectHandler.Coverage)
	protected.GET("/projects/:id/mission", projectHandler.GetMission)
	protected.GET("/projects/:id/mission/events", projectHandler.ListMissionEvents)
	protected.GET("/projects/:id/task-memory", projectHandler.ListTaskMemory)
	protected.GET("/projects/:id/task-memory/:taskKey", projectHandler.GetTaskMemory)
	protected.GET("/projects/:id/task-memory/:taskKey/history", projectHandler.ListTaskMemoryHistory)
	protected.GET("/projects/:id/asset-overview", projectHandler.ListAssetOverview)
	protected.GET("/projects/:id/evidence-gaps", projectHandler.ListEvidenceGaps)
	protected.GET("/projects/:id/asset-work", projectHandler.ListAssetWork)
	protected.GET("/projects/:id/asset-http-profiles", projectHandler.ListAssetHTTPProfiles)
	protected.GET("/projects/:id/assets/:assetId/closeout", projectHandler.AssetCloseout)
	protected.POST("/projects/:id/assets/:assetId/stop", projectHandler.StopAssetWork)
	protected.POST("/projects/:id/assets/:assetId/reopen", projectHandler.ReopenAssetWork)
	protected.GET("/projects/:id/export", projectHandler.Export)
	protected.GET("/projects/:id/report", projectHandler.ReportPreview)
	protected.POST("/projects/:id/report/export", projectHandler.ExportReport)
	protected.GET("/projects/:id/assets", projectHandler.ListAssets)
	protected.GET("/projects/:id/conversations", projectHandler.ListConversations)
	protected.GET("/projects/:id/vulnerabilities", projectHandler.ListVulnerabilities)
	protected.POST("/projects/:id/vulnerabilities/:vulnId/review-retry", businessHandler.RetryVulnerabilityReview)
	protected.GET("/projects/:id/vulnerability-drafts", projectHandler.ListVulnerabilityDrafts)
	protected.POST("/projects/:id/vulnerability-drafts/:draftId/retry", projectHandler.RetryVulnerabilityDraft)
	protected.POST("/projects/:id/vulnerability-drafts/:draftId/confirm", projectHandler.ConfirmVulnerabilityDraft)
	protected.DELETE("/projects/:id/vulnerability-drafts/:draftId", projectHandler.DeleteVulnerabilityDraft)
	protected.GET("/projects/:id/intents", projectHandler.ListIntents)
	protected.GET("/projects/:id/attack-steps", projectHandler.ListAttackSteps)
	protected.POST("/projects/:id/attack-steps", projectHandler.CreateAttackStep)
	protected.POST("/projects/:id/attack-steps/reorder", projectHandler.ReorderAttackSteps)
	protected.PUT("/projects/:id/attack-steps/:stepId", projectHandler.UpdateAttackStep)
	protected.DELETE("/projects/:id/attack-steps/:stepId", projectHandler.DeleteAttackStep)
	protected.POST("/projects/:id/attack-steps/import", projectHandler.ImportAttackSteps)
	protected.GET("/projects/:id/graph", projectHandler.ListGraph)
	protected.POST("/projects/:id/graph/sync", projectHandler.SyncGraph)
	protected.POST("/projects/:id/graph/nodes", projectHandler.CreateGraphNode)
	protected.PUT("/projects/:id/graph/nodes/:nodeId", projectHandler.UpdateGraphNode)
	protected.DELETE("/projects/:id/graph/nodes/:nodeId", projectHandler.DeleteGraphNode)
	protected.POST("/projects/:id/graph/edges", projectHandler.CreateGraphEdge)
	protected.DELETE("/projects/:id/graph/edges/:edgeId", projectHandler.DeleteGraphEdge)
	protected.PUT("/projects/:id/graph/layout", projectHandler.UpdateGraphLayout)

	protected.POST("/assets", businessHandler.CreateAsset)
	protected.GET("/assets", businessHandler.ListAssets)
	protected.GET("/assets/fingerprint-options", businessHandler.ListAssetFingerprintOptions)
	protected.GET("/assets/:id/screenshot", businessHandler.AssetScreenshot)
	protected.GET("/fingerprints", fingerprintHandler.List)
	protected.POST("/fingerprints", fingerprintHandler.Create)
	protected.PUT("/fingerprints/:name", fingerprintHandler.Update)
	protected.DELETE("/fingerprints/:name", fingerprintHandler.Delete)
	protected.POST("/fingerprints/import", fingerprintHandler.Import)
	protected.GET("/fingerprints/export", fingerprintHandler.Export)
	protected.POST("/fingerprints/test", fingerprintHandler.Test)
	protected.POST("/fingerprints/rematch", fingerprintHandler.StartRematch)
	protected.GET("/fingerprints/rematch", fingerprintHandler.RematchStatus)
	protected.GET("/assets/:id/delete-impact", businessHandler.AssetDeleteImpact)
	protected.PUT("/assets/:id", businessHandler.UpdateAsset)
	protected.DELETE("/assets/:id", businessHandler.DeleteAsset)
	protected.POST("/projects/:id/artifacts/upload", artifactHandler.Upload)
	protected.POST("/projects/:id/artifacts/from-url", artifactHandler.FromURL)
	protected.POST("/projects/:id/artifacts/from-path", artifactHandler.FromPath)
	protected.POST("/projects/:id/artifacts/register-discovered", artifactHandler.RegisterDiscovered)
	protected.GET("/projects/:id/artifacts", artifactHandler.List)
	protected.GET("/artifacts/:id", artifactHandler.Get)
	protected.POST("/artifacts/:id/retry", artifactHandler.Retry)
	protected.DELETE("/artifacts/:id", artifactHandler.Delete)

	protected.POST("/vulnerabilities", businessHandler.CreateVulnerability)
	protected.GET("/vulnerabilities", businessHandler.ListVulnerabilities)
	protected.GET("/vulnerabilities/stats", businessHandler.VulnerabilityStats)
	protected.GET("/vulnerabilities/export", vulnerabilityHandler.Export)
	protected.GET("/vulnerabilities/:id/related-conversations", vulnerabilityHandler.ListRelatedConversations)
	protected.GET("/vulnerabilities/:id/retests", vulnerabilityHandler.ListRetests)
	protected.POST("/vulnerabilities/:id/retest/stream", vulnerabilityHandler.StartRetestStream)
	protected.POST("/vulnerabilities/:id/retest", vulnerabilityHandler.Retest)
	protected.POST("/vulnerabilities/batch-status", vulnerabilityHandler.BatchUpdateStatus)
	protected.POST("/vulnerabilities/batch-delete", vulnerabilityHandler.BatchDelete)
	protected.POST("/vulnerabilities/:id/reproduction-images", vulnerabilityHandler.UploadReproductionImage)
	protected.GET("/vulnerabilities/:id/reproduction-images/:image_id", vulnerabilityHandler.GetReproductionImage)
	protected.GET("/vulnerabilities/:id", vulnerabilityHandler.Get)
	protected.PUT("/vulnerabilities/:id", businessHandler.UpdateVulnerability)
	protected.DELETE("/vulnerabilities/:id", businessHandler.DeleteVulnerability)

	protected.POST("/knowledge/items", businessHandler.CreateKnowledgeItem)
	protected.GET("/knowledge/items", businessHandler.ListKnowledgeItems)
	protected.PUT("/knowledge/items/:id", businessHandler.UpdateKnowledgeItem)
	protected.DELETE("/knowledge/items/:id", businessHandler.DeleteKnowledgeItem)
	protected.POST("/knowledge/search", businessHandler.SearchKnowledge)

	protected.POST("/webshell/connections", businessHandler.CreateWebShellConnection)
	protected.GET("/webshell/connections", businessHandler.ListWebShellConnections)
	protected.DELETE("/webshell/connections/:id", businessHandler.DeleteWebShellConnection)

	protected.GET("/skills", businessHandler.ListSkills)
	protected.POST("/skills", businessHandler.CreateSkill)
	protected.GET("/skills/:name", businessHandler.GetSkill)
	protected.PUT("/skills/:name", businessHandler.SaveSkill)
	protected.DELETE("/skills/:name", businessHandler.DeleteSkill)
	protected.GET("/mcp/servers", mcpHandler.List)
	protected.POST("/mcp/servers", mcpHandler.Create)
	protected.PUT("/mcp/servers/:id", mcpHandler.Update)
	protected.DELETE("/mcp/servers/:id", mcpHandler.Delete)
	protected.POST("/mcp/servers/:id/test", mcpHandler.Test)
	protected.GET("/mcp/tools", mcpHandler.Tools)
	protected.GET("/mcp/agent-tools", mcpHandler.AgentTools)
	protected.PUT("/mcp/tools", mcpHandler.UpdateTools)
	protected.POST("/mcp/tools/doctor", mcpHandler.Doctor)
	protected.GET("/mcp/tool-catalog", mcpHandler.CatalogStatus)
	protected.POST("/mcp/tool-catalog/install", mcpHandler.CatalogInstall)
	protected.POST("/mcp/tool-catalog/verify", mcpHandler.CatalogVerify)
	protected.GET("/mcp/tool-registry", mcpHandler.ToolRegistry)
	protected.DELETE("/mcp/tool-registry/:id", mcpHandler.DeleteToolRegistry)
	protected.GET("/settings/ai", settingsHandler.AIStatus)
	protected.GET("/settings/intel", settingsHandler.IntelSettings)
	protected.PUT("/settings/intel", settingsHandler.UpdateIntelSettings)
	protected.POST("/settings/intel/test", settingsHandler.TestIntelSettings)
	protected.GET("/intel/capabilities", intelCollectionHandler.Capabilities)
	protected.GET("/intel/searches", intelCollectionHandler.List)
	protected.POST("/intel/searches", intelCollectionHandler.Create)
	protected.GET("/intel/searches/:id", intelCollectionHandler.Get)
	protected.DELETE("/intel/searches/:id", intelCollectionHandler.Delete)
	protected.POST("/intel/searches/:id/import", intelCollectionHandler.Import)
	protected.GET("/settings/llm/keys", settingsHandler.ListLLMKeys)
	protected.POST("/settings/llm/keys", settingsHandler.AddLLMKeys)
	protected.DELETE("/settings/llm/keys/:id", settingsHandler.DeleteLLMKey)
	protected.POST("/settings/llm/keys/test", settingsHandler.TestLLMKeys)
	protected.GET("/system/stats", health.System)
	protected.POST("/settings/llm/models", settingsHandler.ListModels)
	protected.PUT("/settings/ai", settingsHandler.Update)
	protected.GET("/settings/storage", storageHandler.Status)
	protected.PUT("/settings/storage", storageHandler.Update)
	protected.POST("/settings/storage/cleanup", storageHandler.Cleanup)
	protected.GET("/intercept/rules", interceptHandler.List)
	protected.POST("/intercept/rules/test", interceptHandler.Test)

	interceptAdmin := protected.Group("/intercept/rules")
	interceptAdmin.Use(authmiddleware.RequireRole("admin"))
	interceptAdmin.POST("", interceptHandler.Create)
	interceptAdmin.PUT("/:id", interceptHandler.Update)
	interceptAdmin.DELETE("/:id", interceptHandler.Delete)
	interceptAdmin.PUT("/:id/toggle", interceptHandler.Toggle)

	admin := protected.Group("/admin")
	admin.Use(authmiddleware.RequireRole("admin"))
	admin.GET("/ping", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status": "ok",
			"scope":  "admin",
		})
	})

	if resumed, err := chatHandler.ResumeAutoCampaigns(context.Background()); err != nil {
		log.Printf("campaign auto resume: %v", err)
	} else if resumed > 0 {
		log.Printf("campaign auto resume: 已恢复 %d 个连续任务", resumed)
	}

	return &App{
		config:    cfg,
		router:    router,
		db:        db,
		mcp:       mcpManager,
		storage:   storageService,
		tasks:     taskManager,
		events:    events,
		agent:     agentService,
		artifacts: artifactManager,
	}, nil
}

const builtinMCPServerName = "sophon-mcp-tools"
const toolRunnerServerName = "sophon-tool-runner"

func startMCPServers(
	ctx context.Context,
	db *database.DB,
	manager *mcpclient.Manager,
	cfg config.Config,
) ([]tool.BaseTool, error) {
	now := time.Now().UTC()
	builtin := database.MCPServer{
		ID:        "builtin-" + builtinMCPServerName,
		Name:      builtinMCPServerName,
		Transport: "stdio",
		Command:   cfg.MCPCommand,
		Enabled:   true,
		Builtin:   true,
		Status:    "unknown",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := db.UpsertMCPServer(ctx, builtin); err != nil {
		return nil, fmt.Errorf("register builtin MCP server: %w", err)
	}
	if stored, err := db.GetMCPServerByName(ctx, builtin.Name); err == nil {
		builtin = *stored
		builtin.Command = cfg.MCPCommand
		builtin.Enabled = true
		builtin.Builtin = true
	}

	// CS AI 工具目录：首次启动时注册为受管理的 stdio MCP 服务，默认启用。
	if _, err := db.GetMCPServerByName(ctx, toolRunnerServerName); database.NoRows(err) {
		runner := database.MCPServer{
			ID:        "mcp-" + toolRunnerServerName,
			Name:      toolRunnerServerName,
			Transport: "stdio",
			Command:   toolRunnerCommand(cfg),
			Args:      []string{"--tools-dir", toolsDirectory(cfg)},
			Env: map[string]string{
				"SOPHON_WORKSPACE_ROOT": toolWorkspaceRoot(cfg),
			},
			Description: "CS AI tools/ 工具目录（YAML 定义的外部命令）",
			Enabled:     true,
			Status:      "unknown",
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := db.CreateMCPServer(ctx, runner); err != nil {
			log.Printf("seed tool runner MCP server: %v", err)
		}
	}
	if stored, err := db.GetMCPServerByName(ctx, toolRunnerServerName); err == nil {
		stored.Command = toolRunnerCommand(cfg)
		stored.Args = []string{"--tools-dir", toolsDirectory(cfg)}
		if stored.Env == nil {
			stored.Env = map[string]string{}
		}
		stored.Env["SOPHON_WORKSPACE_ROOT"] = toolWorkspaceRoot(cfg)
		stored.Enabled = true
		stored.UpdatedAt = time.Now().UTC()
		if err := db.UpdateMCPServer(ctx, *stored); err != nil {
			log.Printf("update tool runner MCP server: %v", err)
		}
	}

	storedServers, err := db.ListMCPServers(ctx)
	if err != nil {
		return nil, err
	}
	external := make([]database.MCPServer, 0, len(storedServers))
	for _, item := range storedServers {
		if item.Builtin || item.Name == builtin.Name {
			continue
		}
		external = append(external, item)
	}
	return manager.Start(ctx, builtin, external)
}

func toolRunnerCommand(cfg config.Config) string {
	command := strings.TrimSpace(cfg.MCPCommand)
	if command == "" {
		return "/opt/sophon/backend/sophon-tool-runner"
	}
	return filepath.Join(filepath.Dir(command), "sophon-tool-runner")
}

func toolsDirectory(cfg config.Config) string {
	if configPath := strings.TrimSpace(cfg.ConfigPath); configPath != "" {
		return filepath.Join(filepath.Dir(configPath), "tools")
	}
	return "/opt/sophon/tools"
}

func thirdToolsDirectory(cfg config.Config) string {
	return filepath.Join(filepath.Dir(toolsDirectory(cfg)), "thirdTools")
}

func toolWorkspaceRoot(cfg config.Config) string {
	root := strings.TrimSpace(cfg.Storage.ArtifactRoot)
	if root == "" {
		return ""
	}
	relative := "tmp/workspace"
	if category, ok := cfg.Storage.Categories["workspace"]; ok &&
		strings.TrimSpace(category.Path) != "" {
		relative = strings.TrimSpace(category.Path)
	}
	return filepath.Join(root, filepath.FromSlash(relative))
}

func (a *App) Run(ctx context.Context) error {
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	defer func() {
		if a.artifacts != nil {
			a.artifacts.Wait()
		}
		if a.mcp != nil {
			_ = a.mcp.Close()
		}
		if a.events != nil {
			_ = a.events.Close()
		}
		_ = a.db.Close()
	}()
	cleanupDone := make(chan struct{})
	defer func() { <-cleanupDone }()
	go func() {
		defer close(cleanupDone)
		a.cleanupExpiredSessions(runCtx)
	}()
	if a.storage != nil {
		a.storage.Start(runCtx)
	}
	if a.agent != nil {
		if a.artifacts != nil {
			a.artifacts.Start(runCtx)
		}
		a.agent.StartOrchestrationSupervisor(runCtx)
		a.agent.StartVulnerabilityDraftWorker(runCtx)
		a.agent.StartBackgroundUpdateWorker(runCtx)
		a.agent.StartAssetHTTPTriageWorker(runCtx)
		a.agent.StartAssetScreenshotWorker(runCtx)
	}

	server := &http.Server{
		Addr:              fmt.Sprintf("%s:%d", a.config.Host, a.config.Port),
		Handler:           a.router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	shutdownDone := make(chan struct{})
	go func() {
		<-runCtx.Done()
		defer close(shutdownDone)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
		if a.tasks != nil {
			drainCtx, drainCancel := context.WithTimeout(context.Background(), 30*time.Second)
			drainErr := a.tasks.WaitForIdle(drainCtx)
			drainCancel()
			if drainErr != nil {
				cancelled := a.tasks.CancelAll()
				log.Printf("shutdown: Agent 任务等待超时，已取消 %d 个任务", cancelled)
				cancelWaitCtx, cancelWait := context.WithTimeout(context.Background(), 5*time.Second)
				_ = a.tasks.WaitForIdle(cancelWaitCtx)
				cancelWait()
			}
		}
	}()

	serveErr := server.ListenAndServe()
	stop()
	<-shutdownDone
	if a.agent != nil {
		waitCtx, cancelWait := context.WithTimeout(context.Background(), 10*time.Second)
		if err := a.agent.WaitForVulnerabilityDraftWorker(waitCtx); err != nil {
			log.Printf("shutdown: 漏洞草稿 Worker 等待超时: %v", err)
		}
		if err := a.agent.WaitForBackgroundUpdateWorker(waitCtx); err != nil {
			log.Printf("shutdown: 后台进展 Worker 等待超时: %v", err)
		}
		if err := a.agent.WaitForAssetHTTPTriageWorker(waitCtx); err != nil {
			log.Printf("shutdown: 资产 HTTP Triage Worker 等待超时: %v", err)
		}
		if err := a.agent.WaitForAssetScreenshotWorker(waitCtx); err != nil {
			log.Printf("shutdown: 资产截图 Worker 等待超时: %v", err)
		}
		cancelWait()
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return nil
}

func (a *App) cleanupExpiredSessions(ctx context.Context) {
	if a == nil || a.db == nil {
		return
	}
	cleanup := func() {
		cleanupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		deleted, err := a.db.DeleteExpiredSessions(cleanupCtx, time.Now().UTC())
		cancel()
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("session cleanup: %v", err)
			}
			return
		}
		if deleted > 0 {
			log.Printf("session cleanup: 已清理 %d 个过期会话", deleted)
		}
		pruneCtx, pruneCancel := context.WithTimeout(ctx, 10*time.Second)
		pruned, pruneErr := a.db.PruneProcessedMissionEvents(
			pruneCtx,
			time.Now().UTC().Add(-30*24*time.Hour),
			5000,
		)
		pruneCancel()
		if pruneErr != nil {
			if ctx.Err() == nil {
				log.Printf("mission event cleanup: %v", pruneErr)
			}
		} else if pruned > 0 {
			log.Printf("mission event cleanup: 已清理 %d 条过期事件", pruned)
		}
	}
	cleanup()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cleanup()
		}
	}
}
