package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"log"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"sophon/internal/database"
	"sophon/internal/procwrap"
	storagepkg "sophon/internal/storage"
)

const (
	assetScreenshotIdleInterval   = 15 * time.Second
	assetScreenshotActiveInterval = 3 * time.Second
	assetScreenshotTimeout        = 20 * time.Second
	assetScreenshotMaxBytes       = 5 * 1024 * 1024
	assetScreenshotMaxAttempts    = 3
	assetScreenshotQueueBatch     = 30
)

type assetScreenshotSkipError struct {
	reason string
}

func (e *assetScreenshotSkipError) Error() string {
	return e.reason
}

func (s *Service) SetAssetScreenshotStorage(storage *storagepkg.Service) {
	if s == nil {
		return
	}
	s.assetScreenshotMu.Lock()
	s.assetScreenshot = storage
	s.assetScreenshotMu.Unlock()
}

func (s *Service) screenshotStorage() *storagepkg.Service {
	if s == nil {
		return nil
	}
	s.assetScreenshotMu.Lock()
	defer s.assetScreenshotMu.Unlock()
	return s.assetScreenshot
}

func (s *Service) StartAssetScreenshotWorker(ctx context.Context) {
	if s == nil || s.db == nil || s.screenshotStorage() == nil {
		return
	}
	s.screenshotOnce.Do(func() {
		s.screenshotWG.Add(1)
		go func() {
			defer s.screenshotWG.Done()
			s.runAssetScreenshotWorker(ctx)
		}()
	})
}

func (s *Service) WaitForAssetScreenshotWorker(ctx context.Context) error {
	if s == nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		s.screenshotWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) runAssetScreenshotWorker(ctx context.Context) {
	for {
		processed := s.runAssetScreenshotPass(ctx)
		delay := assetScreenshotIdleInterval
		if processed {
			delay = assetScreenshotActiveInterval
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (s *Service) runAssetScreenshotPass(ctx context.Context) bool {
	targets, err := s.db.ListAssetScreenshotTargets(ctx, assetScreenshotQueueBatch)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("asset screenshot queue failed: %v", err)
		}
		return false
	}
	for _, target := range targets {
		if ctx.Err() != nil {
			return false
		}
		if err := validateAssetScreenshotTarget(target); err != nil {
			_ = s.db.FailAssetScreenshot(
				ctx,
				target.ProjectID,
				target.Asset.ID,
				err.Error(),
				time.Time{},
			)
			continue
		}
		attempt, err := s.db.BeginAssetScreenshotAttempt(ctx, target.ProjectID, target.Asset.ID)
		if err != nil {
			log.Printf("asset screenshot claim failed: asset=%s err=%v", target.Asset.ID, err)
			continue
		}
		if attempt == 0 {
			continue
		}
		relativePath, size, err := s.captureAssetScreenshot(ctx, target)
		if err == nil {
			if completeErr := s.db.CompleteAssetScreenshot(
				ctx,
				target.ProjectID,
				target.Asset.ID,
				relativePath,
				size,
			); completeErr != nil {
				log.Printf("asset screenshot state update failed: asset=%s err=%v", target.Asset.ID, completeErr)
			}
			return true
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) && ctx.Err() != nil {
			return false
		}
		var skip *assetScreenshotSkipError
		permanent := errors.As(err, &skip)
		retryAt := time.Time{}
		if !permanent && attempt < assetScreenshotMaxAttempts {
			delay := time.Duration(attempt) * time.Minute
			if delay > 5*time.Minute {
				delay = 5 * time.Minute
			}
			retryAt = time.Now().UTC().Add(delay)
		}
		if failErr := s.db.FailAssetScreenshot(
			ctx,
			target.ProjectID,
			target.Asset.ID,
			err.Error(),
			retryAt,
		); failErr != nil {
			log.Printf("asset screenshot failure state update failed: asset=%s err=%v", target.Asset.ID, failErr)
		}
		log.Printf("asset screenshot failed: asset=%s attempt=%d err=%v", target.Asset.ID, attempt, err)
		return true
	}
	return false
}

func validateAssetScreenshotTarget(target database.AssetScreenshotTarget) error {
	if !database.AssetHTTPTriageEligible(target.ProjectScope, target.Asset) {
		return &assetScreenshotSkipError{reason: "资产不在当前项目授权范围或已失效"}
	}
	if !((target.StatusCode >= 200 && target.StatusCode <= 399) ||
		target.StatusCode == 401 || target.StatusCode == 403) {
		return &assetScreenshotSkipError{reason: fmt.Sprintf("HTTP 状态码 %d 不需要截图", target.StatusCode)}
	}
	contentType := strings.ToLower(strings.TrimSpace(target.ContentType))
	if contentType != "" &&
		!strings.Contains(contentType, "text/html") &&
		!strings.Contains(contentType, "application/xhtml") {
		return &assetScreenshotSkipError{reason: "响应不是 HTML 页面"}
	}
	parsed, err := url.Parse(strings.TrimSpace(target.URL))
	if err != nil || parsed.Hostname() == "" ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.User != nil {
		return &assetScreenshotSkipError{reason: "截图 URL 不合法"}
	}
	return nil
}

func (s *Service) captureAssetScreenshot(
	ctx context.Context,
	target database.AssetScreenshotTarget,
) (string, int64, error) {
	storage := s.screenshotStorage()
	if storage == nil {
		return "", 0, fmt.Errorf("资产截图存储不可用")
	}
	root, err := storage.AssetScreenshotDir()
	if err != nil {
		return "", 0, err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", 0, fmt.Errorf("创建截图目录失败: %w", err)
	}
	workDir, err := os.MkdirTemp(root, ".capture-*")
	if err != nil {
		return "", 0, fmt.Errorf("创建截图临时目录失败: %w", err)
	}
	defer os.RemoveAll(workDir)
	homeDir := filepath.Join(workDir, "home")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return "", 0, fmt.Errorf("创建截图浏览器目录失败: %w", err)
	}

	binary, err := s.resolveScreenshotHTTPX(ctx)
	if err != nil {
		return "", 0, err
	}
	parsed, _ := url.Parse(strings.TrimSpace(target.URL))
	hostRule := "MAP * ~NOTFOUND, EXCLUDE " + parsed.Hostname()
	runCtx, cancel := context.WithTimeout(ctx, assetScreenshotTimeout)
	defer cancel()
	args := []string{
		"-silent",
		"-no-color",
		"-disable-update-check",
		"-u", target.URL,
		"-t", "1",
		"-rl", "1",
		"-json",
		"-ss",
		"-system-chrome",
		"-esb",
		"-ehb",
		"-no-screenshot-full-page",
		"-st", "10",
		"-sid", "1",
		"-ho", "--host-resolver-rules=" + hostRule,
		"-ho", "--disable-background-networking",
		"-ho", "--disable-component-update",
		"-ho", "--disable-sync",
	}
	cmd := procwrap.CommandContext(runCtx, binary, args...)
	cmd.Dir = workDir
	cmd.Env = s.screenshotEnvironment(homeDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, runErr := cmd.Output()
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return "", 0, fmt.Errorf("截图超时（%s）", assetScreenshotTimeout)
	}
	if runErr != nil {
		return "", 0, fmt.Errorf("截图命令失败: %w", runErr)
	}
	source, err := screenshotPathFromHTTPXOutput(output, workDir)
	if err != nil {
		return "", 0, err
	}
	if source == "" {
		searchRoot := filepath.Join(workDir, "output", "screenshot")
		if info, statErr := os.Stat(searchRoot); statErr != nil || !info.IsDir() {
			searchRoot = workDir
		}
		source, err = findScreenshotPNG(searchRoot)
	}
	if err != nil {
		return "", 0, err
	}
	info, err := os.Stat(source)
	if err != nil {
		return "", 0, fmt.Errorf("读取截图文件失败: %w", err)
	}
	if info.Size() <= 0 {
		return "", 0, &assetScreenshotSkipError{reason: "empty_screenshot"}
	}
	if info.Size() > assetScreenshotMaxBytes {
		return "", 0, &assetScreenshotSkipError{reason: "截图超过 5 MB 限制"}
	}
	file, err := os.Open(source)
	if err != nil {
		return "", 0, fmt.Errorf("打开截图失败: %w", err)
	}
	imageConfig, decodeErr := png.DecodeConfig(file)
	_ = file.Close()
	if decodeErr != nil {
		return "", 0, fmt.Errorf("截图不是有效 PNG: %w", decodeErr)
	}
	if imageConfig.Width <= 0 || imageConfig.Height <= 0 ||
		imageConfig.Width > 8192 || imageConfig.Height > 8192 ||
		int64(imageConfig.Width)*int64(imageConfig.Height) > 24_000_000 {
		return "", 0, &assetScreenshotSkipError{reason: "截图尺寸超过安全限制"}
	}
	relativePath, err := storage.AssetScreenshotRelativePath(target.Asset.OwnerUserID, target.Asset.ID)
	if err != nil {
		return "", 0, &assetScreenshotSkipError{reason: err.Error()}
	}
	absolutePath, err := storage.ResolveAssetScreenshot(relativePath)
	if err != nil {
		return "", 0, err
	}
	if err := os.MkdirAll(filepath.Dir(absolutePath), 0o700); err != nil {
		return "", 0, fmt.Errorf("创建资产截图目录失败: %w", err)
	}
	if err := os.Chmod(source, 0o600); err != nil {
		return "", 0, fmt.Errorf("设置截图权限失败: %w", err)
	}
	if err := os.Rename(source, absolutePath); err != nil {
		return "", 0, fmt.Errorf("保存截图失败: %w", err)
	}
	return relativePath, info.Size(), nil
}

func findScreenshotPNG(root string) (string, error) {
	var matches []string
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry == nil || entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if strings.EqualFold(filepath.Ext(entry.Name()), ".png") {
			matches = append(matches, path)
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("扫描截图输出失败: %w", err)
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("httpx 未生成截图文件")
	}
	if len(matches) > 1 {
		return "", &assetScreenshotSkipError{reason: "httpx 生成了多个截图文件"}
	}
	return matches[0], nil
}

func screenshotPathFromHTTPXOutput(output []byte, workDir string) (string, error) {
	scanner := bufio.NewScanner(bytes.NewReader(output))
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for scanner.Scan() {
		var record struct {
			ScreenshotPath string `json:"screenshot_path"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			continue
		}
		value := strings.TrimSpace(record.ScreenshotPath)
		if value == "" {
			continue
		}
		realRoot, rootErr := filepath.EvalSymlinks(workDir)
		realValue, valueErr := filepath.EvalSymlinks(value)
		if rootErr != nil || valueErr != nil {
			return "", fmt.Errorf("读取 httpx 截图路径失败")
		}
		relative, err := filepath.Rel(realRoot, realValue)
		if err != nil || relative == ".." ||
			strings.HasPrefix(relative, ".."+string(filepath.Separator)) ||
			filepath.IsAbs(relative) {
			return "", fmt.Errorf("httpx 返回了越界截图路径")
		}
		return realValue, nil
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("解析 httpx JSON 输出失败: %w", err)
	}
	return "", nil
}

func (s *Service) resolveScreenshotHTTPX(ctx context.Context) (string, error) {
	s.assetScreenshotMu.Lock()
	if s.screenshotHTTPX != "" {
		cached := s.screenshotHTTPX
		s.assetScreenshotMu.Unlock()
		return cached, nil
	}
	s.assetScreenshotMu.Unlock()

	candidates := make([]string, 0, 4)
	if configured := strings.TrimSpace(os.Getenv("SOPHON_HTTPX_PATH")); configured != "" {
		candidates = append(candidates, configured)
	}
	if configPath := strings.TrimSpace(s.cfg.ConfigPath); configPath != "" {
		candidates = append(candidates, filepath.Join(filepath.Dir(configPath), "thirdTools", "httpx"))
	}
	candidates = append(candidates, "/opt/sophon/thirdTools/httpx")
	if path, err := exec.LookPath("httpx"); err == nil {
		candidates = append(candidates, path)
	}
	for _, candidate := range candidates {
		info, err := os.Stat(candidate)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		verifyCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		command := exec.CommandContext(verifyCtx, candidate, "-version")
		output, err := command.CombinedOutput()
		cancel()
		if err != nil {
			continue
		}
		lower := strings.ToLower(string(output))
		if !strings.Contains(lower, "httpx") &&
			!strings.Contains(lower, "projectdiscovery") {
			continue
		}
		s.assetScreenshotMu.Lock()
		s.screenshotHTTPX = candidate
		s.assetScreenshotMu.Unlock()
		return candidate, nil
	}
	return "", fmt.Errorf("未找到可用的 ProjectDiscovery httpx")
}

func (s *Service) screenshotEnvironment(workDir string) []string {
	path := strings.TrimSpace(os.Getenv("PATH"))
	if path == "" {
		path = "/usr/local/bin:/usr/bin:/bin"
	}
	env := []string{
		"PATH=" + path,
		"HOME=" + workDir,
		"TMPDIR=" + workDir,
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
	}
	if value := strings.TrimSpace(os.Getenv("SSL_CERT_FILE")); value != "" {
		env = append(env, "SSL_CERT_FILE="+value)
	}
	if value := strings.TrimSpace(os.Getenv("SSL_CERT_DIR")); value != "" {
		env = append(env, "SSL_CERT_DIR="+value)
	}
	env = append(env, s.cfg.Proxy.Environment()...)
	return env
}
