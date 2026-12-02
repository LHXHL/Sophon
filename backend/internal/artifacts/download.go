package artifacts

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sophon/internal/database"
)

func validateDownloadURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("下载链接不合法: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("下载链接只允许 http/https")
	}
	if parsed.Host == "" || parsed.User != nil {
		return nil, fmt.Errorf("下载链接主机不合法或包含凭据")
	}
	if _, err := resolvePublicHost(parsed.Hostname()); err != nil {
		return nil, err
	}
	return parsed, nil
}

func (m *Manager) safeHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ip, err := resolvePublicHost(host)
			if err != nil {
				return nil, err
			}
			return (&net.Dialer{Timeout: 20 * time.Second}).DialContext(
				ctx,
				network,
				net.JoinHostPort(ip, port),
			)
		},
		TLSHandshakeTimeout:   20 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   5 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("下载重定向次数过多")
			}
			_, err := validateDownloadURL(req.URL.String())
			return err
		},
	}
}

func resolvePublicHost(host string) (string, error) {
	host = strings.TrimSpace(host)
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if !isPublicIP(ip) {
			return "", fmt.Errorf("禁止下载内网、回环或链路本地地址")
		}
		return ip.String(), nil
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(context.Background(), host)
	if err != nil || len(addresses) == 0 {
		return "", fmt.Errorf("下载主机无法解析")
	}
	for _, address := range addresses {
		if isPublicIP(address.IP) {
			return address.IP.String(), nil
		}
	}
	return "", fmt.Errorf("下载目标解析到非公网地址")
}

func isPublicIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 169 && ip4[1] == 254 {
			return false
		}
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return false
		}
	}
	return true
}

func (m *Manager) download(ctx context.Context, item database.Artifact) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, item.OriginalURL, nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("User-Agent", "Sophon-Artifact-Ingest/1.0")
	response, err := m.client.Do(request)
	if err != nil {
		return "", fmt.Errorf("下载制品失败: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", fmt.Errorf("下载返回 HTTP %d", response.StatusCode)
	}
	if response.ContentLength > m.maxURL {
		return "", fmt.Errorf("下载文件超过上限")
	}
	dir := filepath.Join(
		m.root,
		"data",
		"artifacts",
		safeName(item.ProjectID),
		item.ID,
	)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	finalURL := response.Request.URL
	name := safeName(filepath.Base(finalURL.Path))
	if name == "" || name == "." || name == "/" {
		name = safeName(item.OriginalName)
	}
	if name == "" {
		name = "download.bin"
	}
	path := filepath.Join(dir, name)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	written, copyErr := io.Copy(file, io.LimitReader(response.Body, m.maxURL+1))
	closeErr := file.Close()
	if copyErr != nil {
		_ = os.Remove(path)
		return "", copyErr
	}
	if closeErr != nil {
		_ = os.Remove(path)
		return "", closeErr
	}
	if written > m.maxURL {
		_ = os.Remove(path)
		return "", fmt.Errorf("下载文件超过上限")
	}
	if written == 0 {
		_ = os.Remove(path)
		return "", errors.New("下载文件为空")
	}
	item.OriginalURL = finalURL.String()
	return path, nil
}
