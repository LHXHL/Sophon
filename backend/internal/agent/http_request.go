package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"sophon/internal/database"
	fingerprintpkg "sophon/internal/fingerprint"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

const (
	httpRequestToolName  = "http_request"
	httpRequestMaxAssets = 200
	httpRequestTimeout   = 10 * time.Minute
)

type httpRequestToolResult struct {
	AssetID          string                          `json:"asset_id"`
	InputURL         string                          `json:"input_url"`
	FinalURL         string                          `json:"final_url"`
	Title            string                          `json:"title"`
	StatusCode       int                             `json:"status_code"`
	BodyLength       int64                           `json:"body_length"`
	ContentType      string                          `json:"content_type"`
	Server           string                          `json:"server"`
	Technologies     []string                        `json:"technologies,omitempty"`
	IconHash         string                          `json:"icon_hash,omitempty"`
	RedirectLocation string                          `json:"redirect_location,omitempty"`
	RedirectChain    []database.HTTPRedirectHop      `json:"redirect_chain,omitempty"`
	RedirectBlocked  bool                            `json:"redirect_blocked,omitempty"`
	ProbeState       string                          `json:"probe_state"`
	ScreenshotState  string                          `json:"screenshot_state,omitempty"`
	ScreenshotURL    string                          `json:"screenshot_url,omitempty"`
	Fingerprints     []httpRequestFingerprintSummary `json:"fingerprints,omitempty"`
	FingerprintCount int                             `json:"fingerprint_count,omitempty"`
	Error            string                          `json:"error,omitempty"`
}

type httpRequestFingerprintSummary struct {
	Name          string   `json:"name"`
	Category      string   `json:"category,omitempty"`
	Priority      int      `json:"priority,omitempty"`
	RuleVersion   string   `json:"rule_version,omitempty"`
	MatchedFields []string `json:"matched_fields,omitempty"`
}

type httpRequestBatchResult struct {
	Results []httpRequestToolResult `json:"results"`
	Summary map[string]int          `json:"summary"`
}

type httpRequestOutput struct {
	Input           string            `json:"input"`
	URL             string            `json:"url"`
	FinalURL        string            `json:"final_url"`
	Scheme          string            `json:"scheme"`
	Host            string            `json:"host"`
	Path            string            `json:"path"`
	Port            string            `json:"port"`
	Title           string            `json:"title"`
	WebServer       string            `json:"webserver"`
	ContentType     string            `json:"content_type"`
	Location        string            `json:"location"`
	StatusCode      int               `json:"status_code"`
	ContentLength   int               `json:"content_length"`
	Body            string            `json:"body"`
	RawHeader       string            `json:"raw_header"`
	Header          map[string]any    `json:"header"`
	Tech            []string          `json:"tech"`
	IconHash        string            `json:"favicon"`
	IconMD5         string            `json:"favicon_md5"`
	FaviconURL      string            `json:"favicon_url"`
	Hash            map[string]string `json:"hash"`
	TLS             httpRequestTLS    `json:"tls"`
	Chain           []httpRequestHop  `json:"chain"`
	Failed          bool              `json:"failed"`
	Error           string            `json:"error"`
	ScreenshotBytes []byte            `json:"-"`
}

type httpRequestTLS struct {
	SubjectDN   string   `json:"subject_dn"`
	SubjectCN   string   `json:"subject_cn"`
	SubjectAN   []string `json:"subject_an"`
	IssuerDN    string   `json:"issuer_dn"`
	IssuerCN    string   `json:"issuer_cn"`
	NotBefore   string   `json:"not_before"`
	NotAfter    string   `json:"not_after"`
	TLSSVersion string   `json:"tls_version"`
	Cipher      string   `json:"cipher"`
}

type httpRequestHop struct {
	RequestURL string `json:"request-url"`
	StatusCode int    `json:"status_code"`
	Location   string `json:"location"`
}

func (s *Service) httpRequestTool() tool.BaseTool {
	return &jsonTool{
		name: httpRequestToolName,
		desc: "对当前项目资产执行内置 HTTP 探测，返回标题、状态码、Body Length、技术栈、Icon Hash、截图状态和精简错误；不返回 Header、Body 或原始探测细节。",
		params: map[string]*schema.ParameterInfo{
			"asset_ids": stringArrayParam("当前项目中的资产 ID 数组"),
			"include_screenshot": {
				Type:     schema.Boolean,
				Desc:     "是否尝试同步生成截图，默认 true",
				Required: false,
			},
			"match_fingerprints": {
				Type:     schema.Boolean,
				Desc:     "是否在平台内部执行指纹匹配，默认 true",
				Required: false,
			},
		},
		run: func(ctx context.Context, raw string) (string, error) {
			var request struct {
				AssetIDs          []string `json:"asset_ids"`
				IncludeScreenshot *bool    `json:"include_screenshot"`
				MatchFingerprints *bool    `json:"match_fingerprints"`
			}
			if err := decodeToolArgs(raw, &request); err != nil {
				return "", err
			}
			if len(request.AssetIDs) == 0 {
				return "", fmt.Errorf("asset_ids 不能为空")
			}
			if len(request.AssetIDs) > httpRequestMaxAssets {
				return "", fmt.Errorf("单次最多处理 %d 个资产", httpRequestMaxAssets)
			}
			_, userID, projectID, err := s.currentProject(ctx)
			if err != nil {
				return "", err
			}
			assets := make([]database.Asset, 0, len(request.AssetIDs))
			for _, assetID := range normalizeUniqueStrings(request.AssetIDs) {
				asset, err := s.db.GetAsset(ctx, assetID, userID)
				if err != nil || asset == nil || asset.ProjectID != projectID {
					continue
				}
				assets = append(assets, *asset)
			}
			if len(assets) == 0 {
				return "", fmt.Errorf("没有可探测的当前项目资产")
			}
			includeScreenshot := true
			if request.IncludeScreenshot != nil {
				includeScreenshot = *request.IncludeScreenshot
			}
			matchFingerprints := true
			if request.MatchFingerprints != nil {
				matchFingerprints = *request.MatchFingerprints
			}
			results, err := s.probeHTTPAssets(
				ctx,
				projectID,
				userID,
				assets,
				includeScreenshot,
				matchFingerprints,
			)
			if err != nil {
				return "", err
			}
			summary := map[string]int{"total": len(results)}
			for _, result := range results {
				if result.ProbeState == database.AssetHTTPProbeReady {
					summary["ready"]++
				} else {
					summary["failed"]++
				}
				if result.ScreenshotState == database.AssetScreenshotReady {
					summary["screenshots"]++
				}
				summary["fingerprints"] += result.FingerprintCount
			}
			data, err := json.Marshal(httpRequestBatchResult{Results: results, Summary: summary})
			if err != nil {
				return "", err
			}
			return string(data), nil
		},
	}
}

func (s *Service) probeHTTPAssets(
	ctx context.Context,
	projectID string,
	userID string,
	assets []database.Asset,
	includeScreenshot bool,
	matchFingerprints bool,
) ([]httpRequestToolResult, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("HTTP 探测服务不可用")
	}
	if len(assets) == 0 {
		return nil, nil
	}
	project, err := s.db.GetActiveProject(ctx, projectID, userID)
	if err != nil {
		return nil, err
	}
	eligible := make([]database.Asset, 0, len(assets))
	for _, asset := range assets {
		if database.AssetHTTPTriageEligible(project.Scope, asset) {
			eligible = append(eligible, asset)
		}
	}
	if len(eligible) == 0 {
		return nil, fmt.Errorf("没有通过项目授权范围校验的 HTTP 资产")
	}
	assetByInput := make(map[string]database.Asset, len(eligible))
	targets := make([]string, 0, len(eligible))
	for _, asset := range eligible {
		target := strings.TrimSpace(asset.Value)
		if target == "" {
			continue
		}
		assetByInput[strings.ToLower(target)] = asset
		targets = append(targets, target)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("没有可探测的当前项目 HTTP 资产")
	}
	runCtx, cancel := context.WithTimeout(ctx, httpRequestTimeout)
	defer cancel()
	rawResults, err := s.runEmbeddedHTTPX(runCtx, targets, includeScreenshot)
	if err != nil {
		return nil, fmt.Errorf("HTTP 探测失败: %w", err)
	}
	resultsByAsset := make(map[string]httpRequestToolResult, len(eligible))
	profilesByAsset := make(map[string]database.AssetHTTPProfile, len(eligible))
	screenshotBytesByAsset := make(map[string][]byte, len(eligible))
	for _, rawResult := range rawResults {
		output := httpRequestOutputFromRunnerResult(rawResult)
		asset, ok := matchHTTPRequestAsset(output, assetByInput, eligible, resultsByAsset)
		if !ok {
			continue
		}
		result, profile, persistErr := s.persistHTTPRequestOutput(
			ctx,
			projectID,
			userID,
			asset,
			output,
			matchFingerprints,
		)
		if persistErr != nil {
			result.Error = persistErr.Error()
		}
		resultsByAsset[asset.ID] = result
		profilesByAsset[asset.ID] = profile
		if len(output.ScreenshotBytes) > 0 {
			screenshotBytesByAsset[asset.ID] = append([]byte(nil), output.ScreenshotBytes...)
		}
	}
	results := make([]httpRequestToolResult, 0, len(eligible))
	processed := make([]string, 0, len(eligible))
	ready := 0
	failed := 0
	for _, asset := range eligible {
		result, ok := resultsByAsset[asset.ID]
		if !ok {
			output := httpRequestOutput{Error: "HTTP 探测未返回该资产"}
			result, _, _ = s.persistHTTPRequestOutput(
				ctx,
				projectID,
				userID,
				asset,
				output,
				false,
			)
		}
		profile := profilesByAsset[asset.ID]
		processed = append(processed, asset.ID)
		if result.ProbeState == database.AssetHTTPProbeReady {
			ready++
			if includeScreenshot {
				result.ScreenshotState, result.ScreenshotURL = s.captureHTTPRequestScreenshotBytes(
					ctx,
					*project,
					asset,
					profile,
					screenshotBytesByAsset[asset.ID],
				)
			} else {
				result.ScreenshotState = database.AssetScreenshotPending
			}
		} else {
			failed++
		}
		results = append(results, result)
	}
	if err := s.db.SyncProjectAssetWork(ctx, projectID, userID); err != nil {
		return results, fmt.Errorf("同步资产工作队列失败: %w", err)
	}
	username := userID
	if user, err := s.db.GetUserByID(ctx, userID); err == nil && user != nil {
		username = user.Username
	}
	_ = s.db.AddAuditLog(ctx, database.AuditLog{
		UserID: userID, Username: username,
		Action: "asset.http_request", ResourceType: "project", ResourceID: projectID,
		Result: "success",
		Detail: fmt.Sprintf("assets=%d ready=%d failed=%d", len(processed), ready, failed),
	})
	s.WakeProjectOrchestrations(projectID)
	return results, nil
}

func (s *Service) captureHTTPRequestScreenshotBytes(
	ctx context.Context,
	project database.Project,
	asset database.Asset,
	profile database.AssetHTTPProfile,
	screenshotBytes []byte,
) (string, string) {
	target := database.AssetScreenshotTarget{
		ProjectID: project.ID, ProjectScope: project.Scope, Asset: asset,
		URL: profile.FinalURL, StatusCode: profile.StatusCode, ContentType: profile.ContentType,
	}
	if err := validateAssetScreenshotTarget(target); err != nil {
		_ = s.db.FailAssetScreenshot(ctx, project.ID, asset.ID, err.Error(), time.Time{})
		return database.AssetScreenshotFailed, ""
	}
	attempt, err := s.db.BeginAssetScreenshotAttempt(ctx, project.ID, asset.ID)
	if err != nil || attempt == 0 {
		return database.AssetScreenshotPending, ""
	}
	if len(screenshotBytes) == 0 {
		message := "内置 HTTP Runner 未生成截图"
		_ = s.db.FailAssetScreenshot(ctx, project.ID, asset.ID, message, time.Time{})
		return database.AssetScreenshotFailed, ""
	}
	relativePath, size, err := s.storeAssetScreenshotBytes(target, screenshotBytes)
	if err != nil {
		_ = s.db.FailAssetScreenshot(ctx, project.ID, asset.ID, err.Error(), time.Time{})
		return database.AssetScreenshotFailed, ""
	}
	if err := s.db.CompleteAssetScreenshot(ctx, project.ID, asset.ID, relativePath, size); err != nil {
		return database.AssetScreenshotFailed, ""
	}
	return database.AssetScreenshotReady, "/api/assets/" + url.PathEscape(asset.ID) + "/screenshot"
}

func (s *Service) persistHTTPRequestOutput(
	ctx context.Context,
	projectID string,
	userID string,
	asset database.Asset,
	output httpRequestOutput,
	matchFingerprints bool,
) (httpRequestToolResult, database.AssetHTTPProfile, error) {
	result := httpRequestToolResult{
		AssetID: asset.ID, InputURL: asset.Value, ProbeState: database.AssetHTTPProbeFailed,
	}
	if output.Failed && strings.TrimSpace(output.Error) == "" {
		output.Error = "HTTP 探测失败"
	}
	profile := database.AssetHTTPProfile{
		ProjectID: projectID, AssetID: asset.ID, OwnerUserID: userID,
		InputURL: asset.Value, FinalURL: asset.Value,
		ProbeState: database.AssetHTTPProbeFailed, ProbeError: output.Error,
	}
	result.Error = output.Error
	if output.StatusCode > 0 {
		finalURL := sanitizeHTTPURLForOutput(firstNonEmpty(output.FinalURL, output.URL, asset.Value))
		bodyLength := int64(output.ContentLength)
		if bodyLength <= 0 && output.Body != "" {
			bodyLength = int64(len([]byte(output.Body)))
		}
		bodyHash := strings.TrimSpace(output.Hash["body_sha256"])
		if bodyHash == "" {
			sum := sha256.Sum256([]byte(output.Body))
			bodyHash = hex.EncodeToString(sum[:])
		}
		profile.FinalURL = finalURL
		profile.StatusCode = output.StatusCode
		profile.Title = output.Title
		profile.BodyLength = bodyLength
		profile.BodyHash = bodyHash
		profile.Server = output.WebServer
		profile.ContentType = output.ContentType
		profile.RedirectLocation = output.Location
		profile.ProbeError = output.Error
		if strings.TrimSpace(output.Error) == "" {
			profile.ProbeState = database.AssetHTTPProbeReady
		}
		result.FinalURL = sanitizeHTTPURLForOutput(finalURL)
		result.Title = output.Title
		result.StatusCode = output.StatusCode
		result.BodyLength = bodyLength
		result.ContentType = output.ContentType
		result.Server = output.WebServer
		result.Technologies = append([]string(nil), output.Tech...)
		result.IconHash = output.IconHash
		result.RedirectLocation = sanitizeHTTPURLForOutput(output.Location)
		result.RedirectChain = sanitizeHTTPRedirectChain(httpRequestRedirectChain(output, finalURL))
		result.ProbeState = profile.ProbeState
		result.Error = output.Error
	}
	saved, saveErr := s.db.UpsertAssetHTTPProfile(ctx, profile)
	if saveErr != nil {
		result.ProbeState = database.AssetHTTPProbeFailed
		result.Error = saveErr.Error()
		return result, profile, nil
	}
	if saved != nil {
		result.ProbeState = saved.ProbeState
		profile = *saved
	}
	if profile.ProbeState == database.AssetHTTPProbeReady {
		fingerprints, fingerprintCount, observationErr := s.persistHTTPObservation(
			ctx,
			asset,
			profile,
			output,
			matchFingerprints,
		)
		if observationErr != nil {
			log.Printf("http observation persist failed: asset=%s err=%v", asset.ID, observationErr)
		} else {
			result.Fingerprints = fingerprints
			result.FingerprintCount = fingerprintCount
		}
	}
	return result, profile, nil
}

func matchHTTPRequestAsset(
	output httpRequestOutput,
	assetByInput map[string]database.Asset,
	eligible []database.Asset,
	processed map[string]httpRequestToolResult,
) (database.Asset, bool) {
	for _, value := range []string{output.Input, output.URL, output.FinalURL} {
		key := strings.ToLower(strings.TrimSpace(value))
		if key == "" {
			continue
		}
		if asset, ok := assetByInput[key]; ok {
			if _, exists := processed[asset.ID]; !exists {
				return asset, true
			}
		}
	}
	outputHost := strings.ToLower(strings.TrimSpace(output.Host))
	if parsed, err := url.Parse(strings.TrimSpace(firstNonEmpty(output.FinalURL, output.URL))); err == nil {
		if host := strings.ToLower(strings.TrimSpace(parsed.Hostname())); host != "" {
			outputHost = host
		}
	}
	if outputHost == "" {
		return database.Asset{}, false
	}
	for _, asset := range eligible {
		if _, exists := processed[asset.ID]; exists {
			continue
		}
		expectedHost := strings.TrimSpace(firstNonEmpty(asset.NormalizedValue, asset.Value))
		if strings.EqualFold(strings.TrimSpace(asset.Kind), "url") {
			if parsed, err := url.Parse(expectedHost); err == nil {
				expectedHost = parsed.Hostname()
			}
		}
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(expectedHost), "."), outputHost) {
			return asset, true
		}
	}
	return database.Asset{}, false
}

func (s *Service) persistHTTPObservation(
	ctx context.Context,
	asset database.Asset,
	profile database.AssetHTTPProfile,
	output httpRequestOutput,
	matchFingerprints bool,
) ([]httpRequestFingerprintSummary, int, error) {
	sanitizedHeader := sanitizeHTTPHeader(output.RawHeader, output.Header)
	headerHash := sha256.Sum256([]byte(sanitizedHeader))
	bodyHash := sha256.Sum256([]byte(output.Body))
	bodyPreview := output.Body
	bodyPreviewTruncated := len(bodyPreview) > 256<<10
	if bodyPreviewTruncated {
		bodyPreview = strings.ToValidUTF8(bodyPreview[:256<<10], "")
	}
	certSANs := append([]string(nil), output.TLS.SubjectAN...)
	certText := strings.Join([]string{
		output.TLS.SubjectDN,
		output.TLS.IssuerDN,
		strings.Join(certSANs, ","),
		output.TLS.NotBefore,
		output.TLS.NotAfter,
	}, " ")
	parsedFinal, _ := url.Parse(profile.FinalURL)
	port := profile.Port
	path := ""
	if parsedFinal != nil {
		path = parsedFinal.EscapedPath()
		if path == "" {
			path = "/"
		}
	}
	observation := database.HTTPObservation{
		ProjectID:            profile.ProjectID,
		AssetID:              asset.ID,
		OwnerUserID:          profile.OwnerUserID,
		ProbeRuleVersion:     database.AssetHTTPProbeRuleVersion,
		InputURL:             asset.Value,
		FinalURL:             profile.FinalURL,
		StatusCode:           profile.StatusCode,
		Title:                profile.Title,
		ContentType:          profile.ContentType,
		Server:               profile.Server,
		Technologies:         append([]string(nil), output.Tech...),
		HeaderSanitized:      sanitizedHeader,
		HeaderSHA256:         hex.EncodeToString(headerHash[:]),
		BodyPreview:          bodyPreview,
		BodyPreviewTruncated: bodyPreviewTruncated,
		BodySHA256:           hex.EncodeToString(bodyHash[:]),
		BodyMMH3:             strings.TrimSpace(firstNonEmpty(output.Hash["body_mmh3"], output.Hash["body_hash"])),
		FaviconMMH3:          strings.TrimSpace(output.IconHash),
		FaviconMD5:           strings.TrimSpace(output.IconMD5),
		FaviconURL:           sanitizeHTTPURLForOutput(output.FaviconURL),
		CertSubject:          strings.TrimSpace(firstNonEmpty(output.TLS.SubjectDN, output.TLS.SubjectCN)),
		CertIssuer:           strings.TrimSpace(firstNonEmpty(output.TLS.IssuerDN, output.TLS.IssuerCN)),
		CertSANs:             certSANs,
		CertText:             certText,
		RedirectChain:        sanitizeHTTPRedirectChain(httpRequestRedirectChain(output, profile.FinalURL)),
		ResponseBytes:        profile.BodyLength,
	}
	saved, err := s.db.SaveHTTPObservation(ctx, observation)
	if err != nil {
		return nil, 0, err
	}
	if !matchFingerprints {
		return []httpRequestFingerprintSummary{}, 0, nil
	}
	service := s.fingerprintService()
	if service == nil {
		return []httpRequestFingerprintSummary{}, 0, nil
	}
	matches := service.Match(fingerprintpkg.Observation{
		Type:         "service",
		Title:        profile.Title,
		Header:       rawHTTPHeaderForFingerprinting(output),
		Body:         output.Body,
		Server:       profile.Server,
		StatusCode:   profile.StatusCode,
		ContentType:  profile.ContentType,
		Protocol:     profile.Scheme,
		Path:         path,
		Port:         port,
		BodyHash:     observation.BodyMMH3,
		IconHash:     observation.FaviconMMH3,
		Cert:         certText,
		Technologies: output.Tech,
	})
	if len(matches) == 0 {
		return []httpRequestFingerprintSummary{}, 0, nil
	}
	dbMatches := make([]database.AssetFingerprintMatch, 0, len(matches))
	summaries := make([]httpRequestFingerprintSummary, 0, len(matches))
	for _, match := range matches {
		dbMatches = append(dbMatches, database.AssetFingerprintMatch{
			Name:          match.Name,
			Category:      match.Category,
			Priority:      match.Priority,
			RuleVersion:   match.Version,
			MatchedFields: match.MatchedFields,
			Evidence:      "字段命中: " + strings.Join(match.MatchedFields, ", "),
		})
		summaries = append(summaries, httpRequestFingerprintSummary{
			Name:          match.Name,
			Category:      match.Category,
			Priority:      match.Priority,
			RuleVersion:   match.Version,
			MatchedFields: match.MatchedFields,
		})
	}
	if err := s.db.UpsertAssetFingerprints(ctx, *saved, dbMatches); err != nil {
		return nil, 0, err
	}
	if len(summaries) > 20 {
		summaries = summaries[:20]
	}
	return summaries, len(matches), nil
}

func (s *Service) fingerprintService() *fingerprintpkg.Service {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.fingerprints
}

func httpRequestRedirectChain(output httpRequestOutput, finalURL string) []database.HTTPRedirectHop {
	result := make([]database.HTTPRedirectHop, 0, len(output.Chain))
	for _, hop := range output.Chain {
		location := strings.TrimSpace(hop.Location)
		if location != "" {
			if resolved := resolveHTTPRequestLocation(hop.RequestURL, location); resolved != "" {
				location = resolved
			}
		}
		result = append(result, database.HTTPRedirectHop{
			URL:        strings.TrimSpace(hop.RequestURL),
			StatusCode: hop.StatusCode,
			Location:   location,
		})
	}
	if len(result) == 0 && strings.TrimSpace(finalURL) != "" {
		result = append(result, database.HTTPRedirectHop{
			URL:        strings.TrimSpace(finalURL),
			StatusCode: output.StatusCode,
		})
	}
	return result
}

func resolveHTTPRequestLocation(baseURL, location string) string {
	base, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return ""
	}
	target, err := url.Parse(strings.TrimSpace(location))
	if err != nil {
		return ""
	}
	return base.ResolveReference(target).String()
}

func sanitizeHTTPHeader(raw string, header map[string]any) string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if len(lines) > 0 {
		sanitized := make([]string, 0, len(lines))
		for _, line := range lines {
			line = strings.TrimRight(line, "\r")
			if strings.TrimSpace(line) == "" {
				sanitized = append(sanitized, "")
				continue
			}
			name, value, ok := strings.Cut(line, ":")
			if !ok {
				sanitized = append(sanitized, line)
				continue
			}
			sanitized = append(
				sanitized,
				http.CanonicalHeaderKey(strings.TrimSpace(name))+": "+sanitizeHTTPHeaderValue(name, value),
			)
		}
		if strings.TrimSpace(strings.Join(sanitized, "")) != "" {
			return strings.TrimSpace(strings.Join(sanitized, "\r\n")) + "\r\n"
		}
	}
	keys := make([]string, 0, len(header))
	for key := range header {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	lines = lines[:0]
	for _, key := range keys {
		lines = append(
			lines,
			http.CanonicalHeaderKey(key)+": "+sanitizeHTTPHeaderValue(key, fmt.Sprint(header[key])),
		)
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

func rawHTTPHeaderForFingerprinting(output httpRequestOutput) string {
	if raw := strings.TrimSpace(output.RawHeader); raw != "" {
		return raw
	}
	keys := make([]string, 0, len(output.Header))
	for key := range output.Header {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, key := range keys {
		lines = append(lines, http.CanonicalHeaderKey(key)+": "+fmt.Sprint(output.Header[key]))
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

func sanitizeHTTPHeaderValue(name, value string) string {
	value = strings.TrimSpace(value)
	normalized := strings.ToLower(strings.TrimSpace(name))
	if normalized == "location" || normalized == "content-location" {
		return sanitizeHTTPURLForOutput(value)
	}
	if normalized == "set-cookie" || normalized == "set-cookie2" {
		parts := strings.Split(value, ";")
		if len(parts) == 0 {
			return "***"
		}
		cookieName := strings.TrimSpace(strings.SplitN(parts[0], "=", 2)[0])
		if cookieName == "" {
			return "***"
		}
		parts[0] = cookieName + "=***"
		return strings.Join(parts, ";")
	}
	switch normalized {
	case "cookie",
		"authorization",
		"proxy-authorization",
		"x-api-key",
		"x-auth-token",
		"x-csrf-token",
		"x-xsrf-token",
		"x-amz-security-token":
		return "***"
	}
	for _, marker := range []string{
		"authorization", "authentication", "api-key", "apikey", "access-key",
		"auth-token", "session-token", "session-id", "csrf-token", "xsrf-token",
		"credential", "private-key", "secret",
	} {
		if strings.Contains(normalized, marker) {
			return "***"
		}
	}
	return value
}

func sanitizeHTTPRedirectChain(chain []database.HTTPRedirectHop) []database.HTTPRedirectHop {
	result := append([]database.HTTPRedirectHop(nil), chain...)
	for i := range result {
		result[i].URL = sanitizeHTTPURLForOutput(result[i].URL)
		result[i].Location = sanitizeHTTPURLForOutput(result[i].Location)
	}
	return result
}

func sanitizeHTTPURLForOutput(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "***"
	}
	parsed.User = nil
	parsed.Fragment = ""
	if parsed.RawQuery != "" {
		query := parsed.Query()
		for key := range query {
			normalized := strings.ToLower(key)
			for _, marker := range []string{
				"token", "secret", "password", "passwd", "apikey", "api_key",
				"access_key", "signature", "sig", "auth", "session", "cookie", "key",
			} {
				if strings.Contains(normalized, marker) {
					query.Set(key, "***")
					break
				}
			}
		}
		parsed.RawQuery = query.Encode()
	}
	return parsed.String()
}

func httpRequestOutputKey(output httpRequestOutput) string {
	for _, value := range []string{output.Input, output.URL, output.FinalURL} {
		value = strings.ToLower(strings.TrimSpace(value))
		if value != "" {
			return value
		}
	}
	return ""
}
