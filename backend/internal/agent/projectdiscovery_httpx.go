package agent

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/httpx/runner"
)

func (s *Service) runEmbeddedHTTPX(
	ctx context.Context,
	targets []string,
	includeScreenshot bool,
) ([]runner.Result, error) {
	if s == nil {
		return nil, fmt.Errorf("HTTP 探测服务不可用")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	targets = normalizeUniqueStrings(targets)
	if len(targets) == 0 {
		return nil, nil
	}
	workDir, err := os.MkdirTemp("", "sophon-httpx-runner-*")
	if err != nil {
		return nil, fmt.Errorf("创建 HTTP 探测目录失败: %w", err)
	}
	defer os.RemoveAll(workDir)

	proxyURL, err := s.cfg.Proxy.URL()
	if err != nil {
		return nil, fmt.Errorf("读取 HTTP 代理配置失败: %w", err)
	}
	proxy := ""
	if proxyURL != nil {
		proxy = proxyURL.String()
	}
	var (
		resultsMu sync.Mutex
		results   = make([]runner.Result, 0, len(targets))
	)
	options := &runner.Options{
		InputTargetHost:           goflags.StringSlice(targets),
		Methods:                   "GET",
		Threads:                   10,
		RateLimit:                 50,
		Timeout:                   10,
		Retries:                   0,
		Delay:                     0,
		FollowRedirects:           true,
		FollowHostRedirects:       true,
		MaxRedirects:              10,
		ExtractTitle:              true,
		StatusCode:                true,
		ContentLength:             true,
		OutputContentType:         true,
		OutputServerHeader:        true,
		Location:                  true,
		TechDetect:                true,
		TLSProbe:                  true,
		TLSGrab:                   true,
		Favicon:                   true,
		Hashes:                    "mmh3,sha256",
		StoreChain:                true,
		ChainInStdout:             true,
		ResponseHeadersInStdout:   true,
		ResponseInStdout:          true,
		MaxResponseBodySizeToRead: 1024 * 1024,
		MaxResponseBodySizeToSave: 1024 * 1024,
		ResponseBodyPreviewSize:   256 * 1024,
		StoreResponse:             true,
		StoreResponseDir:          workDir,
		Screenshot:                includeScreenshot,
		UseInstalledChrome:        includeScreenshot,
		NoScreenshotBytes:         false,
		NoHeadlessBody:            true,
		NoScreenshotFullPage:      true,
		ScreenshotTimeout:         20 * time.Second,
		ScreenshotIdle:            time.Second,
		Proxy:                     proxy,
		Silent:                    true,
		NoColor:                   true,
		DisableUpdateCheck:        true,
		DisableStdin:              true,
		DisableStdout:             true,
		HostMaxErrors:             100,
		OnResult: func(result runner.Result) {
			resultsMu.Lock()
			results = append(results, result)
			resultsMu.Unlock()
		},
	}
	engine, err := runner.New(options)
	if err != nil {
		return nil, fmt.Errorf("初始化 HTTP 探测引擎失败: %w", err)
	}
	defer engine.Close()
	engine.RunEnumeration()
	resultsMu.Lock()
	copied := append([]runner.Result(nil), results...)
	resultsMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return copied, nil
}

func embeddedHTTPXError(result runner.Result) string {
	if result.Err != nil {
		return strings.TrimSpace(result.Err.Error())
	}
	return strings.TrimSpace(result.Error)
}

func httpRequestOutputFromRunnerResult(result runner.Result) httpRequestOutput {
	body := result.ResponseBody
	if body == "" {
		body = result.BodyPreview
	}
	hashes := make(map[string]string, len(result.Hashes))
	for key, value := range result.Hashes {
		hashes[key] = strings.TrimSpace(fmt.Sprint(value))
	}
	chain := make([]httpRequestHop, 0, len(result.Chain))
	for _, item := range result.Chain {
		chain = append(chain, httpRequestHop{
			RequestURL: item.RequestURL,
			StatusCode: item.StatusCode,
			Location:   item.Location,
		})
	}
	output := httpRequestOutput{
		Input:           result.Input,
		URL:             result.URL,
		FinalURL:        result.FinalURL,
		Scheme:          result.Scheme,
		Host:            result.Host,
		Path:            result.Path,
		Port:            result.Port,
		Title:           result.Title,
		WebServer:       result.WebServer,
		ContentType:     result.ContentType,
		Location:        result.Location,
		StatusCode:      result.StatusCode,
		ContentLength:   result.ContentLength,
		Body:            body,
		RawHeader:       result.RawHeaders,
		Header:          result.ResponseHeaders,
		Tech:            append([]string(nil), result.Technologies...),
		IconHash:        result.FavIconMMH3,
		IconMD5:         result.FavIconMD5,
		FaviconURL:      result.FaviconURL,
		Hash:            hashes,
		Chain:           chain,
		Failed:          result.Failed || result.Err != nil,
		Error:           embeddedHTTPXError(result),
		ScreenshotBytes: append([]byte(nil), result.ScreenshotBytes...),
	}
	if result.TLSData != nil {
		output.TLS.TLSSVersion = result.TLSData.Version
		output.TLS.Cipher = result.TLSData.Cipher
	}
	if result.TLSData != nil && result.TLSData.CertificateResponse != nil {
		cert := result.TLSData.CertificateResponse
		output.TLS.SubjectDN = cert.SubjectDN
		output.TLS.SubjectCN = cert.SubjectCN
		output.TLS.SubjectAN = append([]string(nil), cert.SubjectAN...)
		output.TLS.IssuerDN = cert.IssuerDN
		output.TLS.IssuerCN = cert.IssuerCN
		if !cert.NotBefore.IsZero() {
			output.TLS.NotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
		}
		if !cert.NotAfter.IsZero() {
			output.TLS.NotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
		}
	}
	return output
}
