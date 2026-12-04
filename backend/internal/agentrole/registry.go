package agentrole

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"sophon/internal/database"
	"sophon/internal/skillname"

	"gopkg.in/yaml.v3"
)

const (
	KindSystemAgent = "system_agent"
	KindTaskProfile = "task_profile"

	maxRoleFileBytes  = 64 << 10
	maxRolePrompt     = 32 << 10
	maxRoleSkills     = 50
	maxRoleHistory    = 20
	maxRuntimePrompts = 32
	registryScanTTL   = 2 * time.Second
)

var roleIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$`)
var roleRuntimePromptKeyPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,79}$`)

type registryFileRole struct {
	SchemaVersion  int               `yaml:"schema_version,omitempty"`
	ID             string            `yaml:"id,omitempty"`
	Kind           string            `yaml:"kind,omitempty"`
	Name           string            `yaml:"name"`
	Description    string            `yaml:"description,omitempty"`
	Prompt         string            `yaml:"prompt,omitempty"`
	UserPrompt     string            `yaml:"user_prompt,omitempty"`
	Icon           string            `yaml:"icon,omitempty"`
	DefaultMode    string            `yaml:"default_mode,omitempty"`
	Skills         []string          `yaml:"skills,omitempty"`
	RuntimePrompts map[string]string `yaml:"runtime_prompts,omitempty"`
	Enabled        *bool             `yaml:"enabled,omitempty"`
	Mandatory      *bool             `yaml:"mandatory,omitempty"`
	Editable       *bool             `yaml:"editable,omitempty"`
	Disableable    *bool             `yaml:"disableable,omitempty"`
}

type loadedRole struct {
	Role       database.AgentRole
	Path       string
	ExplicitID bool
}

type Registry struct {
	root string
	db   *database.DB

	mutationMu sync.Mutex
	mu         sync.RWMutex
	roles      map[string]database.AgentRole
	paths      map[string]string
	byName     map[string]string
	lastScan   time.Time
	loadErr    error
}

func NewRegistry(root string, db *database.DB) *Registry {
	return &Registry{
		root:   filepath.Clean(strings.TrimSpace(root)),
		db:     db,
		roles:  map[string]database.AgentRole{},
		paths:  map[string]string{},
		byName: map[string]string{},
	}
}

func (r *Registry) Initialize(ctx context.Context) error {
	if r == nil || strings.TrimSpace(r.root) == "" {
		return fmt.Errorf("Agent 角色目录不能为空")
	}
	if err := r.ensureDirectories(); err != nil {
		return err
	}
	if err := r.MigrateFromDB(ctx); err != nil {
		log.Printf("agent role migration: %v", err)
	}
	if err := r.Reload(ctx); err != nil {
		log.Printf("agent role YAML load: %v", err)
		if r.db == nil {
			return err
		}
	}
	return nil
}

func (r *Registry) MigrateFromDB(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.mutationMu.Lock()
	defer r.mutationMu.Unlock()
	if r.db == nil {
		return nil
	}
	if err := r.ensureDirectories(); err != nil {
		return err
	}
	databaseRoles, err := r.db.ListAgentRoles(ctx, false)
	if err != nil {
		return err
	}
	if len(databaseRoles) == 0 {
		return nil
	}
	loaded, loadErrors := r.scanFiles()
	disabledIDs := r.disabledRoleIDs()
	byID := make(map[string]loadedRole, len(loaded))
	byName := make(map[string]loadedRole, len(loaded))
	for _, item := range loaded {
		byID[item.Role.ID] = item
		byName[strings.ToLower(item.Role.Name)] = item
	}
	migrated := 0
	for _, role := range databaseRoles {
		if disabledIDs[strings.TrimSpace(role.ID)] {
			continue
		}
		kind := KindTaskProfile
		if strings.HasPrefix(role.ID, "system-") {
			kind = KindSystemAgent
		}
		loadedRole, existsByID := byID[role.ID]
		if !existsByID {
			loadedRole, existsByID = byName[strings.ToLower(role.Name)]
		}
		if existsByID {
			if loadedRole.ExplicitID ||
				loadedRole.Role.Kind == KindSystemAgent ||
				strings.TrimSpace(loadedRole.Role.ID) == strings.TrimSpace(role.ID) {
				continue
			}
			role.Kind = loadedRole.Role.Kind
			applyRoleDefaults(&role, registryFileRole{})
			if err := r.writeRoleFile(loadedRole.Path, role); err != nil {
				loadErrors = append(loadErrors, err)
			} else {
				migrated++
			}
			continue
		}
		role.Kind = kind
		applyRoleDefaults(&role, registryFileRole{})
		path := r.defaultRolePath(role)
		if err := r.writeRoleFile(path, role); err != nil {
			loadErrors = append(loadErrors, err)
		} else {
			migrated++
		}
	}
	if migrated > 0 {
		log.Printf("agent role migration: 已将 %d 个数据库角色导出到 YAML", migrated)
	}
	return errors.Join(loadErrors...)
}

func (r *Registry) disabledRoleIDs() map[string]bool {
	result := map[string]bool{}
	entries, err := os.ReadDir(filepath.Join(r.root, "_disabled"))
	if err != nil {
		return result
	}
	for _, entry := range entries {
		if entry.IsDir() || !isYAML(entry.Name()) {
			continue
		}
		item, err := r.loadRoleFile(
			filepath.Join(r.root, "_disabled", entry.Name()),
			KindTaskProfile,
		)
		if err == nil {
			result[item.Role.ID] = true
		}
	}
	return result
}

func (r *Registry) Reload(_ context.Context) error {
	if r == nil {
		return fmt.Errorf("Agent 角色注册中心不可用")
	}
	loaded, loadErrors := r.scanFiles()
	databaseIDs := map[string]bool{}
	if r.db != nil {
		databaseRoles, err := r.db.ListAgentRoles(context.Background(), false)
		if err != nil {
			loadErrors = append(loadErrors, err)
		} else {
			for _, role := range databaseRoles {
				databaseIDs[role.ID] = true
			}
		}
	}
	roles := make(map[string]database.AgentRole, len(loaded))
	paths := make(map[string]string, len(loaded))
	byName := make(map[string]string, len(loaded))
	for _, item := range loaded {
		id := item.Role.ID
		nameKey := strings.ToLower(item.Role.Name)
		if existing, exists := roles[id]; exists {
			if !strings.EqualFold(existing.Name, item.Role.Name) {
				loadErrors = append(loadErrors, fmt.Errorf(
					"重复角色 ID %s 但名称不同: %s 与 %s",
					id,
					paths[id],
					item.Path,
				))
				continue
			}
			if preferLoadedRole(item, existing, paths[id]) {
				roles[id] = item.Role
				paths[id] = item.Path
			}
			continue
		}
		if existingID, exists := byName[nameKey]; exists {
			existingDatabase := databaseIDs[existingID]
			candidateDatabase := databaseIDs[id]
			switch {
			case candidateDatabase && !existingDatabase:
				delete(roles, existingID)
				delete(paths, existingID)
				roles[id] = item.Role
				paths[id] = item.Path
				byName[nameKey] = id
			case existingDatabase && !candidateDatabase:
				// 当前 YAML 对应数据库中的稳定角色 ID，忽略另一份迁移残留。
			default:
				loadErrors = append(loadErrors, fmt.Errorf(
					"重复角色名称 %s: %s 与 %s",
					item.Role.Name,
					paths[existingID],
					item.Path,
				))
			}
			continue
		}
		roles[id] = item.Role
		paths[id] = item.Path
		byName[nameKey] = id
	}
	r.mu.Lock()
	r.roles = roles
	r.paths = paths
	r.byName = byName
	r.lastScan = time.Now()
	r.loadErr = errors.Join(loadErrors...)
	r.mu.Unlock()
	return r.loadErr
}

func (r *Registry) List(ctx context.Context, onlyEnabled bool) ([]database.AgentRole, error) {
	r.refreshIfStale(ctx)
	r.mu.RLock()
	items := make([]database.AgentRole, 0, len(r.roles))
	for _, role := range r.roles {
		if onlyEnabled && !role.Enabled {
			continue
		}
		items = append(items, role)
	}
	r.mu.RUnlock()
	if r.db != nil {
		databaseRoles, err := r.db.ListAgentRoles(ctx, onlyEnabled)
		if err == nil {
			seen := make(map[string]bool, len(items))
			for _, role := range items {
				seen[strings.ToLower(role.Name)] = true
				seen[role.ID] = true
			}
			for index := range databaseRoles {
				role := databaseRoles[index]
				if seen[role.ID] || seen[strings.ToLower(role.Name)] {
					continue
				}
				r.decorateDatabaseRole(&role)
				items = append(items, role)
			}
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if (items[i].Kind == KindSystemAgent) != (items[j].Kind == KindSystemAgent) {
			return items[i].Kind == KindSystemAgent
		}
		return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
	})
	return items, nil
}

func (r *Registry) Get(ctx context.Context, id string) (*database.AgentRole, error) {
	r.refreshIfStale(ctx)
	id = strings.TrimSpace(id)
	r.mu.RLock()
	role, ok := r.roles[id]
	r.mu.RUnlock()
	if ok {
		return &role, nil
	}
	if r.db != nil {
		role, err := r.db.GetAgentRole(ctx, id)
		if err == nil {
			r.decorateDatabaseRole(role)
			return role, nil
		}
	}
	return nil, sql.ErrNoRows
}

func (r *Registry) GetByName(ctx context.Context, name string) (*database.AgentRole, error) {
	r.refreshIfStale(ctx)
	nameKey := strings.ToLower(strings.TrimSpace(name))
	r.mu.RLock()
	id := r.byName[nameKey]
	role, ok := r.roles[id]
	r.mu.RUnlock()
	if ok {
		return &role, nil
	}
	if r.db != nil {
		role, err := r.db.GetAgentRoleByName(ctx, name)
		if err == nil {
			r.decorateDatabaseRole(role)
			return role, nil
		}
	}
	return nil, sql.ErrNoRows
}

func (r *Registry) Create(ctx context.Context, role database.AgentRole) (*database.AgentRole, error) {
	r.mutationMu.Lock()
	defer r.mutationMu.Unlock()
	if err := r.ensureDirectories(); err != nil {
		return nil, err
	}
	role.ID = strings.TrimSpace(role.ID)
	if role.ID == "" {
		role.ID = randomFileID("role")
	}
	role.Kind = normalizeKind(role.Kind)
	if role.Kind == "" {
		role.Kind = KindTaskProfile
	}
	role.Builtin = role.Kind == KindSystemAgent
	role.Deleted = false
	role.CreatedAt = time.Now().UTC()
	role.UpdatedAt = role.CreatedAt
	applyRoleDefaults(&role, registryFileRole{})
	normalizeRoleSkills(&role)
	if err := r.validateCandidate(role, ""); err != nil {
		return nil, err
	}
	path := r.defaultRolePath(role)
	if err := r.writeRoleFile(path, role); err != nil {
		return nil, err
	}
	if err := r.Reload(ctx); err != nil {
		_ = os.Rename(path, path+".invalid")
		return nil, err
	}
	return r.Get(ctx, role.ID)
}

func (r *Registry) Update(ctx context.Context, role database.AgentRole) error {
	r.mutationMu.Lock()
	defer r.mutationMu.Unlock()
	current, err := r.Get(ctx, role.ID)
	if err != nil {
		return err
	}
	if current.Mandatory && !role.Enabled {
		return fmt.Errorf("该 Agent 为系统必需组件，不能禁用")
	}
	if !current.Editable {
		return fmt.Errorf("该 Agent 不允许修改")
	}
	role.ID = current.ID
	role.Kind = current.Kind
	role.Builtin = current.Builtin
	role.Mandatory = current.Mandatory
	role.Editable = current.Editable
	role.Disableable = current.Disableable
	role.CreatedAt = current.CreatedAt
	role.UpdatedAt = time.Now().UTC()
	normalizeRoleSkills(&role)
	if err := r.validateCandidate(role, current.ID); err != nil {
		return err
	}
	path := r.pathForID(current.ID)
	if path == "" {
		path = r.defaultRolePath(role)
	}
	if err := r.writeRoleFile(path, role); err != nil {
		return err
	}
	if err := r.Reload(ctx); err != nil {
		return err
	}
	return nil
}

func (r *Registry) Disable(ctx context.Context, id string) error {
	r.mutationMu.Lock()
	defer r.mutationMu.Unlock()
	current, err := r.Get(ctx, id)
	if err != nil {
		return err
	}
	if current.Mandatory || !current.Disableable {
		return fmt.Errorf("该 Agent 为系统必需组件，不能删除")
	}
	path := r.pathForID(current.ID)
	if path == "" {
		return fmt.Errorf("未找到 Agent YAML 文件")
	}
	disabledDir := filepath.Join(r.root, "_disabled")
	if err := os.MkdirAll(disabledDir, 0o700); err != nil {
		return err
	}
	target := filepath.Join(disabledDir, time.Now().UTC().Format("20060102-150405")+"-"+filepath.Base(path))
	if err := os.Rename(path, target); err != nil {
		return err
	}
	return r.Reload(ctx)
}

func (r *Registry) SourcePath(id string) string {
	return r.pathForID(strings.TrimSpace(id))
}

func (r *Registry) LastError() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.loadErr
}

func (r *Registry) refreshIfStale(ctx context.Context) {
	r.mu.RLock()
	stale := time.Since(r.lastScan) > registryScanTTL
	r.mu.RUnlock()
	if stale {
		_ = r.Reload(ctx)
	}
}

func (r *Registry) pathForID(id string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.paths[strings.TrimSpace(id)]
}

func (r *Registry) ensureDirectories() error {
	paths := []string{
		r.root,
		filepath.Join(r.root, "system"),
		filepath.Join(r.root, "profiles"),
		filepath.Join(r.root, "custom"),
		filepath.Join(r.root, "_disabled"),
		filepath.Join(r.root, ".history"),
	}
	for index, path := range paths {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return fmt.Errorf("创建 Agent 角色目录失败 %s: %w", path, err)
		}
		if index == 0 {
			continue
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("Agent 角色目录不能是符号链接或普通文件: %s", path)
		}
	}
	return nil
}

func (r *Registry) scanFiles() ([]loadedRole, []error) {
	var items []loadedRole
	var errs []error
	entries, err := os.ReadDir(r.root)
	if err != nil {
		return nil, []error{err}
	}
	for _, entry := range entries {
		if entry.IsDir() || !isYAML(entry.Name()) {
			continue
		}
		item, err := r.loadRoleFile(filepath.Join(r.root, entry.Name()), KindTaskProfile)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		items = append(items, item)
	}
	for _, directory := range []struct {
		name string
		kind string
	}{
		{"system", KindSystemAgent},
		{"profiles", KindTaskProfile},
		{"custom", KindTaskProfile},
	} {
		directoryPath := filepath.Join(r.root, directory.name)
		info, statErr := os.Lstat(directoryPath)
		if statErr != nil {
			if !os.IsNotExist(statErr) {
				errs = append(errs, statErr)
			}
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			errs = append(errs, fmt.Errorf("Agent 角色目录不能是符号链接: %s", directoryPath))
			continue
		}
		entries, err := os.ReadDir(directoryPath)
		if err != nil {
			if !os.IsNotExist(err) {
				errs = append(errs, err)
			}
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !isYAML(entry.Name()) {
				continue
			}
			item, err := r.loadRoleFile(
				filepath.Join(r.root, directory.name, entry.Name()),
				directory.kind,
			)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			items = append(items, item)
		}
	}
	return items, errs
}

func (r *Registry) loadRoleFile(path string, kindHint string) (loadedRole, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return loadedRole{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return loadedRole{}, fmt.Errorf("Agent YAML 不允许符号链接: %s", path)
	}
	if info.Size() > maxRoleFileBytes {
		return loadedRole{}, fmt.Errorf("Agent YAML 超过 64 KiB: %s", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return loadedRole{}, err
	}
	defer file.Close()
	var parsed registryFileRole
	decoder := yaml.NewDecoder(io.LimitReader(file, maxRoleFileBytes+1))
	decoder.KnownFields(true)
	if err := decoder.Decode(&parsed); err != nil {
		return loadedRole{}, fmt.Errorf("解析 Agent YAML 失败 %s: %w", path, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return loadedRole{}, fmt.Errorf("Agent YAML 只能包含一个文档: %s", path)
	}
	rel, _ := filepath.Rel(r.root, path)
	role := database.AgentRole{
		ID:             strings.TrimSpace(parsed.ID),
		Kind:           normalizeKind(firstNonEmpty(parsed.Kind, kindHint)),
		Name:           strings.TrimSpace(parsed.Name),
		Description:    strings.TrimSpace(parsed.Description),
		Prompt:         strings.TrimSpace(firstNonEmpty(parsed.Prompt, parsed.UserPrompt)),
		Icon:           strings.TrimSpace(parsed.Icon),
		DefaultMode:    database.NormalizeAgentRoleDefaultMode(parsed.DefaultMode),
		Skills:         append([]string(nil), parsed.Skills...),
		RuntimePrompts: cloneStringMap(parsed.RuntimePrompts),
		Enabled:        boolValue(parsed.Enabled, true),
		SourcePath:     path,
		CreatedAt:      info.ModTime().UTC(),
		UpdatedAt:      info.ModTime().UTC(),
		Builtin:        kindHint == KindSystemAgent || parsed.Kind == KindSystemAgent,
	}
	normalizeRoleSkills(&role)
	if role.Name == "" {
		role.Name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}
	explicitID := role.ID != ""
	if !explicitID {
		role.ID = stableFileRoleID(rel)
	}
	applyRoleDefaults(&role, parsed)
	if err := validateRole(role); err != nil {
		return loadedRole{}, fmt.Errorf("%s: %w", path, err)
	}
	return loadedRole{Role: role, Path: path, ExplicitID: explicitID}, nil
}

func applyRoleDefaults(role *database.AgentRole, parsed registryFileRole) {
	if role == nil {
		return
	}
	role.Editable = boolValue(parsed.Editable, true)
	switch role.Kind {
	case KindSystemAgent:
		role.Builtin = true
		defaultDisableable := role.ID == "system-vulnerability-reviewer"
		role.Disableable = boolValue(parsed.Disableable, defaultDisableable)
		role.Mandatory = boolValue(parsed.Mandatory, !defaultDisableable)
	default:
		role.Builtin = false
		role.Editable = boolValue(parsed.Editable, true)
		role.Mandatory = false
		role.Disableable = boolValue(parsed.Disableable, true)
	}
}

func (r *Registry) validateCandidate(role database.AgentRole, currentID string) error {
	if err := validateRole(role); err != nil {
		return err
	}
	r.refreshIfStale(context.Background())
	r.mu.RLock()
	defer r.mu.RUnlock()
	for id, existing := range r.roles {
		if id == strings.TrimSpace(currentID) {
			continue
		}
		if id == role.ID {
			return fmt.Errorf("Agent ID 已存在: %s", role.ID)
		}
		if strings.EqualFold(existing.Name, role.Name) {
			return fmt.Errorf("Agent 名称已存在: %s", role.Name)
		}
	}
	return nil
}

func validateRole(role database.AgentRole) error {
	role.ID = strings.TrimSpace(role.ID)
	role.Name = strings.TrimSpace(role.Name)
	role.Prompt = strings.TrimSpace(role.Prompt)
	if !roleIDPattern.MatchString(role.ID) {
		return fmt.Errorf("Agent ID 不合法")
	}
	if role.Name == "" || len([]rune(role.Name)) > 60 {
		return fmt.Errorf("Agent 名称不能为空且不能超过 60 字符")
	}
	if len([]rune(role.Description)) > 200 {
		return fmt.Errorf("Agent 描述不能超过 200 字符")
	}
	if role.Prompt == "" && normalizeKind(role.Kind) == KindSystemAgent {
		return fmt.Errorf("系统 Agent Prompt 不能为空")
	}
	if len([]rune(role.Prompt)) > maxRolePrompt {
		return fmt.Errorf("Agent Prompt 不能超过 %d 字符", maxRolePrompt)
	}
	if len([]rune(role.Icon)) > 8 {
		return fmt.Errorf("Agent Icon 不能超过 8 字符")
	}
	if len(role.Skills) > maxRoleSkills {
		return fmt.Errorf("单个 Agent 最多绑定 %d 个技能", maxRoleSkills)
	}
	if len(role.RuntimePrompts) > maxRuntimePrompts {
		return fmt.Errorf("运行时 Prompt 条目不能超过 %d 个", maxRuntimePrompts)
	}
	for key, value := range role.RuntimePrompts {
		key = strings.TrimSpace(key)
		if !roleRuntimePromptKeyPattern.MatchString(key) {
			return fmt.Errorf("运行时 Prompt 键不合法: %s", key)
		}
		if len([]rune(strings.TrimSpace(value))) > maxRolePrompt {
			return fmt.Errorf("运行时 Prompt %s 不能超过 %d 字符", key, maxRolePrompt)
		}
	}
	seen := map[string]bool{}
	for _, skill := range role.Skills {
		skill = strings.TrimSpace(skill)
		if !skillname.Valid(skill) {
			return fmt.Errorf("技能名称不合法: %s", skill)
		}
		if seen[skill] {
			return fmt.Errorf("技能重复: %s", skill)
		}
		seen[skill] = true
	}
	return nil
}

func preferLoadedRole(candidate loadedRole, current database.AgentRole, currentPath string) bool {
	candidateSystem := candidate.Role.Kind == KindSystemAgent
	currentSystem := current.Kind == KindSystemAgent
	if candidateSystem != currentSystem {
		return candidateSystem
	}
	return rolePathPriority(candidate.Path) < rolePathPriority(currentPath)
}

func rolePathPriority(path string) int {
	clean := filepath.ToSlash(path)
	switch {
	case strings.Contains(clean, "/system/"):
		return 0
	case strings.Contains(clean, "/custom/"):
		return 1
	case strings.Contains(clean, "/profiles/"):
		return 2
	default:
		return 3
	}
}

func (r *Registry) defaultRolePath(role database.AgentRole) string {
	kind := normalizeKind(role.Kind)
	if kind == KindSystemAgent {
		return filepath.Join(r.root, "system", safeRoleFilename(role.ID)+".yaml")
	}
	if role.ID != "" && !strings.HasPrefix(role.ID, roleIDFromName(role.Name)) {
		return filepath.Join(r.root, "custom", safeRoleFilename(role.Name)+"-"+shortID(role.ID)+".yaml")
	}
	return filepath.Join(r.root, "profiles", safeRoleFilename(role.Name)+".yaml")
}

func (r *Registry) writeRoleFile(path string, role database.AgentRole) error {
	if !pathWithin(r.root, path) {
		return fmt.Errorf("Agent YAML 路径越界")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	realRoot, rootErr := filepath.EvalSymlinks(r.root)
	realDir, dirErr := filepath.EvalSymlinks(filepath.Dir(path))
	if rootErr != nil || dirErr != nil ||
		!pathWithin(realRoot, filepath.Join(realDir, filepath.Base(path))) {
		return fmt.Errorf("Agent YAML 路径包含越界符号链接")
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("Agent YAML 不允许覆盖符号链接")
	}
	if existing, err := os.ReadFile(path); err == nil {
		if err := r.writeHistory(role.ID, path, existing); err != nil {
			log.Printf("agent role history: %v", err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	payload, err := yaml.Marshal(roleFileFromAgent(role))
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".agent-role-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	cleanup := true
	defer func() {
		_ = temp.Close()
		if cleanup {
			_ = os.Remove(tempPath)
		}
	}()
	if err := temp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := temp.Write(payload); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	cleanup = false
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return os.Chmod(path, 0o600)
}

func (r *Registry) writeHistory(id string, path string, payload []byte) error {
	historyDir := filepath.Join(r.root, ".history", safeRoleFilename(id))
	if err := os.MkdirAll(historyDir, 0o700); err != nil {
		return err
	}
	name := time.Now().UTC().Format("20060102-150405.000000000") + "-" + filepath.Base(path)
	if err := os.WriteFile(filepath.Join(historyDir, name), payload, 0o600); err != nil {
		return err
	}
	entries, err := os.ReadDir(historyDir)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	sort.Slice(names, func(i, j int) bool { return names[i] > names[j] })
	for _, oldName := range names[min(len(names), maxRoleHistory):] {
		if err := os.Remove(filepath.Join(historyDir, oldName)); err != nil {
			return err
		}
	}
	return nil
}

func roleFileFromAgent(role database.AgentRole) registryFileRole {
	enabled := role.Enabled
	mandatory := role.Mandatory
	editable := role.Editable
	disableable := role.Disableable
	result := registryFileRole{
		SchemaVersion:  1,
		ID:             role.ID,
		Kind:           normalizeKind(role.Kind),
		Name:           role.Name,
		Description:    role.Description,
		Icon:           role.Icon,
		DefaultMode:    database.NormalizeAgentRoleDefaultMode(role.DefaultMode),
		Skills:         append([]string(nil), role.Skills...),
		RuntimePrompts: cloneStringMap(role.RuntimePrompts),
		Enabled:        &enabled,
		Mandatory:      &mandatory,
		Editable:       &editable,
		Disableable:    &disableable,
	}
	if result.Kind == KindSystemAgent {
		result.Prompt = role.Prompt
	} else {
		result.UserPrompt = role.Prompt
	}
	return result
}

func (r *Registry) decorateDatabaseRole(role *database.AgentRole) {
	if role == nil {
		return
	}
	if strings.HasPrefix(role.ID, "system-") {
		role.Kind = KindSystemAgent
		role.Builtin = true
		role.Mandatory = role.ID != "system-vulnerability-reviewer"
		role.Editable = true
		role.Disableable = role.ID == "system-vulnerability-reviewer"
	} else if role.Kind == "" {
		role.Kind = KindTaskProfile
		role.Editable = true
		role.Disableable = true
	}
	normalizeRoleSkills(role)
}

func normalizeRoleSkills(role *database.AgentRole) {
	if role != nil && role.Skills == nil {
		role.Skills = []string{}
	}
}

func cloneStringMap(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	result := make(map[string]string, len(values))
	for key, value := range values {
		result[key] = value
	}
	return result
}

func (r *Registry) RuntimePrompt(ctx context.Context, id string, key string) (string, error) {
	role, err := r.Get(ctx, id)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(role.RuntimePrompts[strings.TrimSpace(key)])
	if value == "" {
		return "", fmt.Errorf("系统 Agent %s 缺少运行时 Prompt %s", id, key)
	}
	return value, nil
}

func normalizeKind(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case KindSystemAgent:
		return KindSystemAgent
	case KindTaskProfile:
		return KindTaskProfile
	default:
		return ""
	}
}

func boolValue(value *bool, fallback bool) bool {
	if value == nil {
		return fallback
	}
	return *value
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func stableFileRoleID(relativePath string) string {
	sum := sha256.Sum256([]byte(filepath.ToSlash(relativePath)))
	return "role-" + hex.EncodeToString(sum[:8])
}

func roleIDFromName(name string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(name))))
	return "role-" + hex.EncodeToString(sum[:4])
}

func randomFileID(prefix string) string {
	buffer := make([]byte, 12)
	if _, err := rand.Read(buffer); err != nil {
		return prefix + "-" + fmt.Sprint(time.Now().UnixNano())
	}
	return prefix + "-" + hex.EncodeToString(buffer)
}

func shortID(value string) string {
	value = strings.TrimSpace(value)
	if len(value) <= 8 {
		return value
	}
	return value[len(value)-8:]
}

func safeRoleFilename(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "agent-role"
	}
	var builder strings.Builder
	for _, runeValue := range value {
		switch {
		case unicode.IsLetter(runeValue) || unicode.IsNumber(runeValue),
			runeValue == '-', runeValue == '_', runeValue == '.':
			builder.WriteRune(runeValue)
		default:
			builder.WriteByte('-')
		}
	}
	result := strings.Trim(builder.String(), ".-_")
	if result == "" {
		return "agent-role"
	}
	return result
}

func pathWithin(root string, target string) bool {
	root = filepath.Clean(root)
	target = filepath.Clean(target)
	rel, err := filepath.Rel(root, target)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
