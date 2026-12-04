package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sophon/internal/database"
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
	runCtx, cancel := context.WithTimeout(ctx, assetScreenshotTimeout)
	defer cancel()
	screenshotBytes, err := s.captureScreenshotBytes(runCtx, target.URL)
	if err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return "", 0, fmt.Errorf("截图超时（%s）", assetScreenshotTimeout)
		}
		return "", 0, err
	}
	if len(screenshotBytes) == 0 {
		return "", 0, &assetScreenshotSkipError{reason: "empty_screenshot"}
	}
	return s.storeAssetScreenshotBytes(target, screenshotBytes)
}

func (s *Service) captureScreenshotBytes(ctx context.Context, targetURL string) ([]byte, error) {
	if s != nil {
		s.assetScreenshotMu.Lock()
		capture := s.screenshotCapture
		s.assetScreenshotMu.Unlock()
		if capture != nil {
			return capture(ctx, targetURL)
		}
	}
	results, err := s.runEmbeddedHTTPX(ctx, []string{targetURL}, true)
	if err != nil {
		return nil, fmt.Errorf("启动内置截图引擎失败: %w", err)
	}
	for _, result := range results {
		if len(result.ScreenshotBytes) > 0 {
			return append([]byte(nil), result.ScreenshotBytes...), nil
		}
		if result.Err != nil {
			return nil, fmt.Errorf("截图失败: %w", result.Err)
		}
		if strings.TrimSpace(result.Error) != "" {
			return nil, fmt.Errorf("截图失败: %s", strings.TrimSpace(result.Error))
		}
	}
	return nil, nil
}

func (s *Service) storeAssetScreenshotBytes(
	target database.AssetScreenshotTarget,
	screenshotBytes []byte,
) (string, int64, error) {
	storage := s.screenshotStorage()
	if storage == nil {
		return "", 0, fmt.Errorf("资产截图存储不可用")
	}
	if len(screenshotBytes) == 0 {
		return "", 0, &assetScreenshotSkipError{reason: "empty_screenshot"}
	}
	if len(screenshotBytes) > assetScreenshotMaxBytes {
		return "", 0, &assetScreenshotSkipError{reason: "截图超过 5 MB 限制"}
	}
	imageConfig, decodeErr := png.DecodeConfig(bytes.NewReader(screenshotBytes))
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
	if err := os.WriteFile(absolutePath, screenshotBytes, 0o600); err != nil {
		return "", 0, fmt.Errorf("保存截图失败: %w", err)
	}
	return relativePath, int64(len(screenshotBytes)), nil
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
