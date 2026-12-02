package artifacts

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"sophon/internal/database"
)

const (
	defaultMaxFileBytes     = int64(2 * 1024 * 1024 * 1024)
	defaultMaxDownloadBytes = int64(512 * 1024 * 1024)
	maxDirectoryEntries     = 5000
	maxArchiveEntries       = 10000
	maxArchiveExpandedBytes = int64(4 * 1024 * 1024 * 1024)
)

type Options struct {
	Root               string
	MaxFileBytes       int64
	MaxDownloadBytes   int64
	WorkerPollInterval time.Duration
}

type Manager struct {
	db       *database.DB
	root     string
	maxFile  int64
	maxURL   int64
	wake     chan struct{}
	once     sync.Once
	client   *http.Client
	workerWG sync.WaitGroup
}

type RegisterRequest struct {
	ProjectID      string
	OwnerUserID    string
	ConversationID string
	MessageID      string
	OriginKind     string
	OriginRef      string
	Locator        string
	OriginalURL    string
	OriginalName   string
	DeclaredKind   string
}

func NewManager(db *database.DB, options Options) *Manager {
	root := strings.TrimSpace(options.Root)
	if root == "" {
		return nil
	}
	maxFile := options.MaxFileBytes
	if maxFile <= 0 {
		maxFile = defaultMaxFileBytes
	}
	maxURL := options.MaxDownloadBytes
	if maxURL <= 0 {
		maxURL = defaultMaxDownloadBytes
	}
	manager := &Manager{
		db:      db,
		root:    filepath.Clean(root),
		maxFile: maxFile,
		maxURL:  maxURL,
		wake:    make(chan struct{}, 1),
	}
	manager.client = manager.safeHTTPClient()
	return manager
}

func (m *Manager) Start(ctx context.Context) {
	if m == nil || m.db == nil || ctx == nil {
		return
	}
	m.once.Do(func() {
		m.workerWG.Add(1)
		go func() {
			defer m.workerWG.Done()
			poll := 30 * time.Second
			ticker := time.NewTicker(poll)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-m.wake:
				case <-ticker.C:
				}
				m.processPending(ctx)
			}
		}()
	})
}

func (m *Manager) Wait() {
	if m != nil {
		m.workerWG.Wait()
	}
}

func (m *Manager) signal() {
	if m == nil {
		return
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *Manager) RegisterPath(
	ctx context.Context,
	request RegisterRequest,
) (*database.Artifact, error) {
	if m == nil || m.db == nil {
		return nil, fmt.Errorf("制品接入服务不可用")
	}
	path, err := m.authorizedPath(request.Locator)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(request.OriginalName)
	if name == "" {
		name = filepath.Base(path)
	}
	item, err := m.db.CreateArtifact(ctx, database.Artifact{
		ID:             randomID(),
		ProjectID:      strings.TrimSpace(request.ProjectID),
		OwnerUserID:    strings.TrimSpace(request.OwnerUserID),
		ConversationID: strings.TrimSpace(request.ConversationID),
		MessageID:      strings.TrimSpace(request.MessageID),
		OriginKind:     normalizeOrigin(request.OriginKind, database.ArtifactOriginLocalPath),
		OriginRef:      strings.TrimSpace(request.OriginRef),
		OriginalName:   safeName(name),
		StoragePath:    path,
		InspectState:   database.ArtifactInspectPending,
		TrustState:     database.ArtifactTrustQuarantined,
	})
	if err != nil {
		return nil, err
	}
	m.signal()
	return &item, nil
}

func (m *Manager) RegisterURL(
	ctx context.Context,
	request RegisterRequest,
) (*database.Artifact, error) {
	if m == nil || m.db == nil {
		return nil, fmt.Errorf("制品接入服务不可用")
	}
	normalized, err := validateDownloadURL(strings.TrimSpace(request.Locator))
	if err != nil {
		return nil, err
	}
	name := safeName(strings.TrimSpace(request.OriginalName))
	if name == "" {
		name = safeName(filepath.Base(normalized.Path))
	}
	if name == "" || name == "." {
		name = "download.bin"
	}
	item, err := m.db.CreateArtifact(ctx, database.Artifact{
		ID:             randomID(),
		ProjectID:      strings.TrimSpace(request.ProjectID),
		OwnerUserID:    strings.TrimSpace(request.OwnerUserID),
		ConversationID: strings.TrimSpace(request.ConversationID),
		MessageID:      strings.TrimSpace(request.MessageID),
		OriginKind:     normalizeOrigin(request.OriginKind, database.ArtifactOriginURLDownload),
		OriginRef:      strings.TrimSpace(request.OriginRef),
		OriginalURL:    normalized.String(),
		OriginalName:   name,
		InspectState:   database.ArtifactInspectPending,
		TrustState:     database.ArtifactTrustQuarantined,
	})
	if err != nil {
		return nil, err
	}
	m.signal()
	return &item, nil
}

func (m *Manager) Retry(ctx context.Context, id string, ownerUserID string) (*database.Artifact, error) {
	item, err := m.db.GetArtifact(ctx, id)
	if err != nil || item.OwnerUserID != strings.TrimSpace(ownerUserID) {
		return nil, err
	}
	if item.InspectState == database.ArtifactInspectReady {
		return item, nil
	}
	item.InspectState = database.ArtifactInspectPending
	item.TrustState = database.ArtifactTrustQuarantined
	item.InspectError = ""
	if err := m.db.UpdateArtifact(ctx, *item); err != nil {
		return nil, err
	}
	m.signal()
	return item, nil
}

func (m *Manager) Delete(ctx context.Context, id string, ownerUserID string) (bool, error) {
	if m == nil || m.db == nil {
		return false, fmt.Errorf("制品接入服务不可用")
	}
	item, err := m.db.GetArtifact(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if item.OwnerUserID != strings.TrimSpace(ownerUserID) {
		return false, nil
	}
	deleted, err := m.db.DeleteArtifact(ctx, id, ownerUserID)
	if err != nil || !deleted {
		return deleted, err
	}
	if item.OriginKind == database.ArtifactOriginURLDownload && item.StoragePath != "" {
		if path, pathErr := m.authorizedPath(item.StoragePath); pathErr == nil {
			_ = os.Remove(path)
			_ = os.Remove(filepath.Dir(path))
		}
	}
	return true, nil
}

func (m *Manager) processPending(ctx context.Context) {
	items, err := m.db.ListPendingArtifacts(ctx, 20)
	if err != nil {
		log.Printf("artifact ingest: 读取待处理制品失败: %v", err)
		return
	}
	for _, item := range items {
		if ctx.Err() != nil {
			return
		}
		if err := m.processOne(ctx, item); err != nil {
			log.Printf("artifact ingest: 处理失败 artifact=%s: %v", item.ID, err)
		}
	}
}

func (m *Manager) processOne(ctx context.Context, item database.Artifact) error {
	item.InspectState = database.ArtifactInspectInspecting
	item.InspectError = ""
	if err := m.db.UpdateArtifact(ctx, item); err != nil {
		return err
	}
	path := item.StoragePath
	var err error
	if strings.TrimSpace(item.OriginalURL) != "" {
		path, err = m.download(ctx, item)
		if err != nil {
			return m.fail(ctx, item, err)
		}
		item.StoragePath = path
	}
	info, err := m.inspectPath(path)
	if err != nil {
		return m.fail(ctx, item, err)
	}
	item.SHA256 = info.sha256
	item.ManifestHash = info.manifestHash
	item.SizeBytes = info.size
	item.MimeType = info.mimeType
	item.DetectedKind = info.detectedKind
	item.ArtifactGroup = info.group

	if item.SHA256 != "" {
		duplicate, findErr := m.db.FindReadyArtifactByHash(ctx, item.ProjectID, item.SHA256, item.ID)
		if findErr != nil {
			return m.fail(ctx, item, findErr)
		}
		if duplicate != nil {
			item.DuplicateOf = duplicate.ID
			item.AssetID = duplicate.AssetID
			item.TrustState = database.ArtifactTrustReady
			item.InspectState = database.ArtifactInspectReady
			return m.db.UpdateArtifact(ctx, item)
		}
	}
	assetID, err := m.ensureAsset(ctx, item, info)
	if err != nil {
		return m.fail(ctx, item, err)
	}
	item.AssetID = assetID
	item.TrustState = database.ArtifactTrustReady
	item.InspectState = database.ArtifactInspectReady
	if err := m.db.UpdateArtifact(ctx, item); err != nil {
		return err
	}
	_ = m.db.SyncProjectAssetWork(ctx, item.ProjectID, item.OwnerUserID)
	return nil
}

func (m *Manager) inspectPath(path string) (artifactInfo, error) {
	info, err := os.Stat(path)
	if err != nil {
		return artifactInfo{}, err
	}
	if info.IsDir() {
		hash, size, err := manifestHash(path, m.maxFile)
		if err != nil {
			return artifactInfo{}, err
		}
		return artifactInfo{
			manifestHash: hash,
			size:         size,
			mimeType:     "inode/directory",
			detectedKind: "source-directory",
			group:        "source",
		}, nil
	}
	if info.Size() > m.maxFile {
		return artifactInfo{}, fmt.Errorf("制品超过单文件大小上限")
	}
	hash, size, err := hashFile(path)
	if err != nil {
		return artifactInfo{}, err
	}
	if info.Size() == 0 {
		return artifactInfo{}, fmt.Errorf("制品内容为空")
	}
	result := detectInfo(path)
	result.sha256 = hash
	result.size = size
	if result.detectedKind == "zip" {
		sourceFiles, expanded, err := inspectZip(path)
		if err != nil {
			return artifactInfo{}, err
		}
		if expanded > maxArchiveExpandedBytes {
			return artifactInfo{}, fmt.Errorf("归档展开后超过大小上限")
		}
		if sourceFiles > 0 {
			result.group = "source"
			result.detectedKind = "source-archive"
		}
	}
	return result, nil
}

func inspectZip(path string) (int, int64, error) {
	reader, err := zip.OpenReader(path)
	if err != nil {
		return 0, 0, err
	}
	defer reader.Close()
	if len(reader.File) > maxArchiveEntries {
		return 0, 0, fmt.Errorf("归档文件数超过上限 %d", maxArchiveEntries)
	}
	var expanded int64
	sourceFiles := 0
	for _, item := range reader.File {
		name := filepath.ToSlash(item.Name)
		if strings.HasPrefix(name, "/") ||
			name == ".." ||
			strings.HasPrefix(name, "../") ||
			strings.Contains(name, "/../") {
			return 0, 0, fmt.Errorf("归档包含不安全路径")
		}
		if item.Mode()&os.ModeSymlink != 0 {
			return 0, 0, fmt.Errorf("归档包含符号链接")
		}
		expanded += int64(item.UncompressedSize64)
		if expanded > maxArchiveExpandedBytes {
			return 0, expanded, fmt.Errorf("归档展开后超过大小上限")
		}
		if isSourceExtension(strings.ToLower(filepath.Ext(name))) {
			sourceFiles++
		}
	}
	return sourceFiles, expanded, nil
}

func (m *Manager) fail(ctx context.Context, item database.Artifact, cause error) error {
	item.InspectState = database.ArtifactInspectFailed
	item.TrustState = database.ArtifactTrustQuarantined
	item.InspectError = truncate(cause.Error(), 2000)
	_ = m.db.UpdateArtifact(ctx, item)
	return cause
}

func (m *Manager) ensureAsset(
	ctx context.Context,
	item database.Artifact,
	info artifactInfo,
) (string, error) {
	name := strings.TrimSpace(item.OriginalName)
	if name == "" {
		name = info.detectedKind
	}
	if name == "" {
		name = "artifact"
	}
	source := database.AssetSourceManual
	if item.OriginKind == database.ArtifactOriginAgentDiscovered {
		source = database.AssetSourceAgent
	}
	asset := database.Asset{
		ID:          "asset-" + item.ID,
		ProjectID:   item.ProjectID,
		OwnerUserID: item.OwnerUserID,
		Name:        truncate(name, 120),
		Kind:        "source",
		Value:       item.StoragePath,
		Status:      "active",
		Source:      source,
		Criticality: "medium",
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}
	if err := m.db.CreateAsset(ctx, asset); err == nil {
		return asset.ID, nil
	} else if !errors.Is(err, database.ErrAssetDuplicate) {
		return "", err
	}
	assets, err := m.db.ListProjectAssets(ctx, item.ProjectID, item.OwnerUserID)
	if err != nil {
		return "", err
	}
	normalized := strings.TrimSpace(asset.Value)
	for _, current := range assets {
		if strings.EqualFold(strings.TrimSpace(current.Value), normalized) ||
			strings.EqualFold(strings.TrimSpace(current.NormalizedValue), normalized) {
			return current.ID, nil
		}
	}
	return "", fmt.Errorf("制品资产已存在但无法定位")
}

func (m *Manager) authorizedPath(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "\r\n\t") {
		return "", fmt.Errorf("制品路径不能为空")
	}
	if !filepath.IsAbs(value) {
		value = filepath.Join(m.root, value)
	}
	root, err := filepath.EvalSymlinks(m.root)
	if err != nil {
		return "", fmt.Errorf("制品根目录不可用: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(value)
	if err != nil {
		return "", fmt.Errorf("制品不存在或不可访问: %w", err)
	}
	allowedRoots := []string{
		filepath.Join(root, "chat_uploads"),
		filepath.Join(root, "tmp", "workspace"),
		filepath.Join(root, "data", "artifacts"),
	}
	for _, allowedRoot := range allowedRoots {
		allowedResolved, resolveErr := filepath.EvalSymlinks(allowedRoot)
		if resolveErr != nil {
			continue
		}
		relative, relErr := filepath.Rel(allowedResolved, resolved)
		if relErr == nil && relative != "." &&
			relative != ".." &&
			!strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("制品路径不在授权上传、工作区或制品目录内")
}

type artifactInfo struct {
	sha256       string
	manifestHash string
	size         int64
	mimeType     string
	detectedKind string
	group        string
}

func hashFile(path string) (string, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hash.Sum(nil)), size, nil
}

func manifestHash(path string, maxBytes int64) (string, int64, error) {
	entries := make([]string, 0)
	var total int64
	err := filepath.WalkDir(path, func(current string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if len(entries) >= maxDirectoryEntries {
			return fmt.Errorf("目录文件数超过上限 %d", maxDirectoryEntries)
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		relative, err := filepath.Rel(path, current)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			entries = append(entries, fmt.Sprintf("%s:dir", filepath.ToSlash(relative)))
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if maxBytes > 0 && total+info.Size() > maxBytes {
			return fmt.Errorf("源码目录总大小超过上限")
		}
		fileHash, size, hashErr := hashFile(current)
		if hashErr != nil {
			return hashErr
		}
		total += size
		entries = append(entries, fmt.Sprintf("%s:%d:%s", filepath.ToSlash(relative), size, fileHash))
		return nil
	})
	if err != nil {
		return "", 0, err
	}
	sort.Strings(entries)
	sum := sha256.Sum256([]byte(strings.Join(entries, "\n")))
	return hex.EncodeToString(sum[:]), total, nil
}

func detectInfo(path string) artifactInfo {
	info := artifactInfo{group: "unknown", detectedKind: "unknown"}
	file, err := os.Open(path)
	if err != nil {
		return info
	}
	defer file.Close()
	header := make([]byte, 512)
	n, _ := io.ReadFull(file, header)
	header = header[:n]
	info.mimeType = http.DetectContentType(header)
	extension := strings.ToLower(filepath.Ext(path))
	switch {
	case len(header) >= 4 && string(header[:4]) == "\x7fELF":
		info.group, info.detectedKind = "binary", "elf"
	case len(header) >= 2 && header[0] == 'M' && header[1] == 'Z':
		info.group, info.detectedKind = "binary", "pe"
	case len(header) >= 4 && string(header[:4]) == "dex\n":
		info.group, info.detectedKind = "binary", "dex"
	case len(header) >= 4 && header[0] == 0xca && header[1] == 0xfe && header[2] == 0xba && header[3] == 0xbe:
		info.group, info.detectedKind = "binary", "class"
	case len(header) >= 4 && header[0] == 'P' && header[1] == 'K' && header[2] == 3 && header[3] == 4:
		switch extension {
		case ".apk":
			info.group, info.detectedKind = "binary", "apk"
		case ".jar", ".war":
			info.group, info.detectedKind = "binary", "jar"
		default:
			info.group, info.detectedKind = "archive", "zip"
		}
	default:
		if isSourceExtension(extension) || strings.HasPrefix(strings.ToLower(info.mimeType), "text/") {
			info.group, info.detectedKind = "source", strings.TrimPrefix(extension, ".")
		}
	}
	if info.detectedKind == "." || info.detectedKind == "" {
		info.detectedKind = "unknown"
	}
	if mediaType, _, err := mime.ParseMediaType(info.mimeType); err == nil {
		info.mimeType = mediaType
	}
	return info
}

func isSourceExtension(extension string) bool {
	switch extension {
	case ".go", ".java", ".kt", ".js", ".ts", ".jsx", ".tsx", ".py", ".rb",
		".php", ".cs", ".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".swift",
		".scala", ".sql", ".html", ".css", ".vue", ".xml", ".json", ".yaml",
		".yml", ".toml", ".md", ".sh", ".ps1":
		return true
	default:
		return false
	}
}

func normalizeOrigin(value string, fallback string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return fallback
	}
	return value
}

func safeName(value string) string {
	value = filepath.Base(strings.TrimSpace(value))
	value = strings.Map(func(r rune) rune {
		if r < 32 || r == '/' || r == '\\' {
			return -1
		}
		return r
	}, value)
	if len([]rune(value)) > 120 {
		value = string([]rune(value)[:120])
	}
	return value
}

func truncate(value string, limit int) string {
	runes := []rune(strings.TrimSpace(value))
	if len(runes) <= limit {
		return string(runes)
	}
	return string(runes[:limit])
}

func randomID() string {
	now := time.Now().UnixNano()
	return fmt.Sprintf("%x", now)
}
