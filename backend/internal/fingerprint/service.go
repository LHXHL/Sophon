package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

type Definition struct {
	Name      string    `json:"name"`
	Rules     []string  `json:"rules"`
	Enabled   bool      `json:"enabled"`
	Priority  int       `json:"priority"`
	Category  string    `json:"category"`
	Version   string    `json:"version"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type Meta struct {
	Enabled   *bool  `yaml:"enabled,omitempty"`
	Priority  int    `yaml:"priority,omitempty"`
	Category  string `yaml:"category,omitempty"`
	UpdatedAt string `yaml:"updated_at,omitempty"`
}

type Observation struct {
	Type         string
	Title        string
	Header       string
	Body         string
	Server       string
	StatusCode   int
	ContentType  string
	Protocol     string
	Path         string
	Port         int
	BodyHash     string
	IconHash     string
	Cert         string
	Banner       string
	Technologies []string
}

type Match struct {
	Name          string
	Category      string
	Priority      int
	Version       string
	MatchedFields []string
}

type ListOptions struct {
	Page     int
	PageSize int
	Query    string
	Enabled  string
	Category string
}

type ImportResult struct {
	Fingerprints int `json:"fingerprints"`
	SkippedRules int `json:"skippedRules"`
}

type Service struct {
	mu       sync.RWMutex
	dir      string
	filePath string
	metaPath string
	lockPath string
	rules    []Definition
}

func New(dir string) (*Service, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, fmt.Errorf("指纹目录不能为空")
	}
	service := &Service{
		dir:      dir,
		filePath: filepath.Join(dir, "finger.yaml"),
		metaPath: filepath.Join(dir, "fingerprint-meta.yaml"),
		lockPath: filepath.Join(dir, ".fingerprint.lock"),
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("创建指纹目录失败: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("收紧指纹目录权限失败: %w", err)
	}
	if _, err := os.Stat(service.filePath); os.IsNotExist(err) {
		if err := os.WriteFile(service.filePath, []byte("{}\n"), 0o600); err != nil {
			return nil, fmt.Errorf("创建 finger.yaml 失败: %w", err)
		}
	}
	if err := os.Chmod(service.filePath, 0o600); err != nil {
		return nil, fmt.Errorf("收紧 finger.yaml 权限失败: %w", err)
	}
	if _, err := os.Stat(service.metaPath); err == nil {
		if err := os.Chmod(service.metaPath, 0o600); err != nil {
			return nil, fmt.Errorf("收紧 fingerprint-meta.yaml 权限失败: %w", err)
		}
	}
	if err := service.Reload(); err != nil {
		return nil, err
	}
	return service, nil
}

func (s *Service) SeedBundledDefaults() (bool, error) {
	if s == nil || len(embeddedFingerYAML) == 0 {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sum := sha256.Sum256(embeddedFingerYAML)
	version := hex.EncodeToString(sum[:])
	markerPath := filepath.Join(s.dir, "fingerprint-defaults.sha256")
	if marker, err := os.ReadFile(markerPath); err == nil &&
		strings.TrimSpace(string(marker)) == version {
		return false, nil
	}
	current, err := os.ReadFile(s.filePath)
	seed := os.IsNotExist(err)
	if err != nil && !os.IsNotExist(err) {
		return false, fmt.Errorf("读取现有指纹失败: %w", err)
	}
	currentText := strings.TrimSpace(string(current))
	if !seed && (currentText == "" || currentText == "{}") {
		seed = true
	}
	if seed {
		if err := atomicWrite(s.filePath, embeddedFingerYAML); err != nil {
			return false, fmt.Errorf("写入初始指纹失败: %w", err)
		}
	}
	if err := atomicWrite(markerPath, []byte(version+"\n")); err != nil {
		return false, fmt.Errorf("写入初始指纹版本失败: %w", err)
	}
	if !seed {
		return false, nil
	}
	if err := s.reloadLocked(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Service) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reloadLocked()
}

func (s *Service) reloadLocked() error {
	raw, err := os.ReadFile(s.filePath)
	if err != nil {
		return fmt.Errorf("读取 finger.yaml 失败: %w", err)
	}
	var data map[string][]string
	if err := yaml.Unmarshal(raw, &data); err != nil {
		return fmt.Errorf("解析 finger.yaml 失败: %w", err)
	}
	meta := map[string]Meta{}
	if rawMeta, err := os.ReadFile(s.metaPath); err == nil {
		_ = yaml.Unmarshal(rawMeta, &meta)
	}
	rules := make([]Definition, 0, len(data))
	for name, expressions := range data {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		normalized := normalizeRules(expressions)
		if len(normalized) == 0 {
			continue
		}
		validRules := make([]string, 0, len(normalized))
		for _, expression := range normalized {
			if err := validateRuleExpression(name, expression); err != nil {
				log.Printf("fingerprint: 跳过无效规则 %s: %v", name, err)
				continue
			}
			validRules = append(validRules, expression)
		}
		if len(validRules) == 0 {
			continue
		}
		normalized = validRules
		itemMeta := meta[name]
		enabled := true
		if itemMeta.Enabled != nil {
			enabled = *itemMeta.Enabled
		}
		priority := itemMeta.Priority
		if priority <= 0 {
			priority = 50
		}
		updatedAt := time.Time{}
		if itemMeta.UpdatedAt != "" {
			updatedAt, _ = time.Parse(time.RFC3339, itemMeta.UpdatedAt)
		}
		definition := Definition{
			Name: name, Rules: normalized, Enabled: enabled,
			Priority: priority, Category: strings.TrimSpace(itemMeta.Category),
			UpdatedAt: updatedAt,
		}
		definition.Version = fingerprintDefinitionVersion(definition)
		rules = append(rules, definition)
	}
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].Priority != rules[j].Priority {
			return rules[i].Priority > rules[j].Priority
		}
		return rules[i].Name < rules[j].Name
	})
	s.rules = rules
	return nil
}

func normalizeRules(values []string) []string {
	result := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	return result
}

func (s *Service) List(options ListOptions) ([]Definition, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	query := strings.ToLower(strings.TrimSpace(options.Query))
	enabledFilter := strings.ToLower(strings.TrimSpace(options.Enabled))
	category := strings.ToLower(strings.TrimSpace(options.Category))
	filtered := make([]Definition, 0, len(s.rules))
	for _, item := range s.rules {
		if query != "" && !strings.Contains(strings.ToLower(item.Name+" "+strings.Join(item.Rules, " ")), query) {
			continue
		}
		if category != "" && !strings.EqualFold(item.Category, category) {
			continue
		}
		if enabledFilter == "true" && !item.Enabled || enabledFilter == "false" && item.Enabled {
			continue
		}
		filtered = append(filtered, item)
	}
	total := len(filtered)
	pageSize := options.PageSize
	if pageSize <= 0 || pageSize > 200 {
		pageSize = 20
	}
	page := options.Page
	if page <= 0 {
		page = 1
	}
	start := (page - 1) * pageSize
	if start >= total {
		return []Definition{}, total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	return append([]Definition(nil), filtered[start:end]...), total
}

func (s *Service) Categories() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := map[string]bool{}
	result := make([]string, 0)
	for _, item := range s.rules {
		category := strings.TrimSpace(item.Category)
		if category == "" || seen[strings.ToLower(category)] {
			continue
		}
		seen[strings.ToLower(category)] = true
		result = append(result, category)
	}
	sort.Slice(result, func(i, j int) bool {
		return strings.ToLower(result[i]) < strings.ToLower(result[j])
	})
	return result
}

func (s *Service) Get(name string) (Definition, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, item := range s.rules {
		if strings.EqualFold(item.Name, strings.TrimSpace(name)) {
			return item, true
		}
	}
	return Definition{}, false
}

func (s *Service) Upsert(item Definition) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	normalizeDefinition(&item)
	item.UpdatedAt = time.Now().UTC()
	if err := validateDefinition(item); err != nil {
		return err
	}
	item.Version = fingerprintDefinitionVersion(item)
	candidate := cloneDefinitions(s.rules)
	found := false
	for index := range candidate {
		if strings.EqualFold(candidate[index].Name, item.Name) {
			candidate[index] = item
			found = true
			break
		}
	}
	if !found {
		candidate = append(candidate, item)
	}
	sort.Slice(candidate, func(i, j int) bool {
		if candidate[i].Priority != candidate[j].Priority {
			return candidate[i].Priority > candidate[j].Priority
		}
		return candidate[i].Name < candidate[j].Name
	})
	if err := s.persistRulesLocked(candidate); err != nil {
		return err
	}
	s.rules = candidate
	return nil
}

func (s *Service) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	name = strings.TrimSpace(name)
	result := cloneDefinitions(s.rules)
	result = result[:0]
	found := false
	for _, item := range s.rules {
		if strings.EqualFold(item.Name, name) {
			found = true
			continue
		}
		result = append(result, item)
	}
	if !found {
		return fmt.Errorf("指纹不存在")
	}
	if err := s.persistRulesLocked(result); err != nil {
		return err
	}
	s.rules = result
	return nil
}

func (s *Service) ExportYAML() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	data := make(map[string][]string, len(s.rules))
	for _, item := range s.rules {
		data[item.Name] = append([]string(nil), item.Rules...)
	}
	return yaml.Marshal(data)
}

func (s *Service) ImportYAML(raw []byte, replace bool) (ImportResult, error) {
	result := ImportResult{}
	if len(raw) == 0 || len(raw) > 16<<20 {
		return result, fmt.Errorf("YAML 大小必须在 1 字节到 16 MB 之间")
	}
	var imported map[string][]string
	if err := yaml.Unmarshal(raw, &imported); err != nil {
		return result, fmt.Errorf("解析指纹 YAML 失败: %w", err)
	}
	if len(imported) > 50000 {
		return result, fmt.Errorf("单次最多导入 50000 条指纹")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	candidate := cloneDefinitions(s.rules)
	if replace {
		candidate = candidate[:0]
	}
	existing := make(map[string]int, len(candidate))
	for i := range candidate {
		existing[strings.ToLower(strings.TrimSpace(candidate[i].Name))] = i
	}
	for name, rules := range imported {
		normalized := normalizeRules(rules)
		validRules := make([]string, 0, len(normalized))
		for _, expression := range normalized {
			if err := validateRuleExpression(name, expression); err != nil {
				result.SkippedRules++
				continue
			}
			validRules = append(validRules, expression)
		}
		if len(validRules) == 0 {
			continue
		}
		item := Definition{
			Name: name, Rules: validRules, Enabled: true, Priority: 50,
			UpdatedAt: time.Now().UTC(),
		}
		normalizeDefinition(&item)
		if err := validateDefinition(item); err != nil {
			result.SkippedRules += len(validRules)
			continue
		}
		key := strings.ToLower(item.Name)
		if index, ok := existing[key]; ok {
			item.Enabled = candidate[index].Enabled
			item.Priority = candidate[index].Priority
			item.Category = candidate[index].Category
			candidate[index] = item
		} else {
			existing[key] = len(candidate)
			candidate = append(candidate, item)
		}
		candidate[existing[key]].Version = fingerprintDefinitionVersion(candidate[existing[key]])
		result.Fingerprints++
	}
	if result.Fingerprints == 0 {
		return result, fmt.Errorf("没有可导入的有效指纹")
	}
	sortDefinitions(candidate)
	if err := s.persistRulesLocked(candidate); err != nil {
		return ImportResult{}, err
	}
	s.rules = candidate
	return result, nil
}

func (s *Service) persistRulesLocked(rules []Definition) error {
	if s == nil {
		return fmt.Errorf("指纹服务不可用")
	}
	lock, err := os.OpenFile(s.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("打开指纹文件锁失败: %w", err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("获取指纹文件锁失败: %w", err)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	data := make(map[string][]string, len(rules))
	meta := make(map[string]Meta, len(rules))
	for _, item := range rules {
		data[item.Name] = append([]string(nil), item.Rules...)
		enabled := item.Enabled
		meta[item.Name] = Meta{
			Enabled: &enabled, Priority: item.Priority, Category: item.Category,
			UpdatedAt: item.UpdatedAt.Format(time.RFC3339),
		}
	}
	fingerRaw, err := yaml.Marshal(data)
	if err != nil {
		return err
	}
	metaRaw, err := yaml.Marshal(meta)
	if err != nil {
		return err
	}
	if err := atomicWrite(s.filePath, fingerRaw); err != nil {
		return err
	}
	return atomicWrite(s.metaPath, metaRaw)
}

func atomicWrite(path string, data []byte) error {
	if info, err := os.Stat(path); err == nil && info.Size() > 0 {
		backup := path + ".bak." + time.Now().UTC().Format("20060102-150405.000000000")
		raw, readErr := os.ReadFile(path)
		if readErr == nil {
			_ = os.WriteFile(backup, raw, 0o600)
		}
	}
	temp := path + ".tmp"
	file, err := os.OpenFile(temp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (s *Service) Match(observation Observation) []Match {
	s.mu.RLock()
	defer s.mu.RUnlock()
	matches := make([]Match, 0)
	for _, rule := range s.rules {
		if !rule.Enabled {
			continue
		}
		fields := map[string]bool{}
		matched := false
		for _, expression := range rule.Rules {
			ok, matchedFields, err := evaluateExpression(expression, observation)
			if err != nil || !ok {
				continue
			}
			matched = true
			for _, field := range matchedFields {
				fields[field] = true
			}
		}
		if !matched {
			continue
		}
		fieldList := make([]string, 0, len(fields))
		for field := range fields {
			fieldList = append(fieldList, field)
		}
		sort.Strings(fieldList)
		matches = append(matches, Match{
			Name: rule.Name, Category: rule.Category,
			Priority: rule.Priority, Version: rule.Version, MatchedFields: fieldList,
		})
	}
	return matches
}

func (s *Service) TestRules(
	definition Definition,
	observation Observation,
) (Match, bool, error) {
	normalizeDefinition(&definition)
	definition.Enabled = true
	if err := validateDefinition(definition); err != nil {
		return Match{}, false, err
	}
	fields := map[string]bool{}
	matched := false
	for _, expression := range definition.Rules {
		ok, matchedFields, err := evaluateExpression(expression, observation)
		if err != nil {
			return Match{}, false, err
		}
		if !ok {
			continue
		}
		matched = true
		for _, field := range matchedFields {
			fields[field] = true
		}
	}
	fieldList := make([]string, 0, len(fields))
	for field := range fields {
		fieldList = append(fieldList, field)
	}
	sort.Strings(fieldList)
	definition.Version = fingerprintDefinitionVersion(definition)
	return Match{
		Name:          definition.Name,
		Category:      definition.Category,
		Priority:      definition.Priority,
		Version:       definition.Version,
		MatchedFields: fieldList,
	}, matched, nil
}

func normalizeDefinition(item *Definition) {
	if item == nil {
		return
	}
	item.Name = strings.TrimSpace(item.Name)
	item.Rules = normalizeRules(item.Rules)
	item.Category = strings.TrimSpace(item.Category)
	if item.Priority <= 0 {
		item.Priority = 50
	}
}

func validateDefinition(item Definition) error {
	if item.Name == "" || len(item.Rules) == 0 {
		return fmt.Errorf("指纹名称和规则不能为空")
	}
	if len([]rune(item.Name)) > 200 {
		return fmt.Errorf("指纹名称不能超过 200 个字符")
	}
	if len(item.Rules) > 20 {
		return fmt.Errorf("单个指纹最多包含 20 条规则")
	}
	if len([]rune(item.Category)) > 120 {
		return fmt.Errorf("指纹分类不能超过 120 个字符")
	}
	for _, expression := range item.Rules {
		if err := validateRuleExpression(item.Name, expression); err != nil {
			return err
		}
	}
	return nil
}

func validateRuleExpression(name, expression string) error {
	if expression == "" || len(expression) > 8192 {
		return fmt.Errorf("指纹 %s 包含空规则或超过 8192 字节的规则", name)
	}
	if _, _, err := evaluateExpression(expression, Observation{}); err != nil &&
		!strings.Contains(err.Error(), "未命中") {
		return fmt.Errorf("指纹 %s 规则不合法: %w", name, err)
	}
	return nil
}

func fingerprintDefinitionVersion(item Definition) string {
	value := strings.Join([]string{
		item.Name,
		strings.Join(item.Rules, "\x00"),
		item.Category,
		strconv.Itoa(item.Priority),
		strconv.FormatBool(item.Enabled),
	}, "\x01")
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func cloneDefinitions(items []Definition) []Definition {
	result := make([]Definition, len(items))
	for i := range items {
		result[i] = items[i]
		result[i].Rules = append([]string(nil), items[i].Rules...)
	}
	return result
}

func sortDefinitions(items []Definition) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Priority != items[j].Priority {
			return items[i].Priority > items[j].Priority
		}
		return items[i].Name < items[j].Name
	})
}

func observationValue(observation Observation, field string) (string, int, bool) {
	switch strings.ToLower(strings.TrimSpace(field)) {
	case "type":
		return observation.Type, 0, true
	case "title":
		return observation.Title, 0, true
	case "header":
		return observation.Header, 0, true
	case "body":
		return observation.Body, 0, true
	case "server":
		return observation.Server, 0, true
	case "status":
		return strconv.Itoa(observation.StatusCode), observation.StatusCode, true
	case "content_type":
		return observation.ContentType, 0, true
	case "protocol":
		return observation.Protocol, 0, true
	case "path":
		return observation.Path, 0, true
	case "port":
		return strconv.Itoa(observation.Port), observation.Port, true
	case "body_hash":
		return observation.BodyHash, 0, true
	case "icon_hash":
		return observation.IconHash, atoi(observation.IconHash), true
	case "cert":
		return observation.Cert, 0, true
	case "banner":
		return observation.Banner, 0, true
	case "tech":
		return strings.Join(observation.Technologies, " "), 0, true
	default:
		return "", 0, false
	}
}

func atoi(value string) int {
	number, _ := strconv.Atoi(strings.TrimSpace(value))
	return number
}
