package handler

import (
	"archive/zip"
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"sophon/internal/database"
)

func TestBuildProjectReportDocxUsesPdfReportStructure(t *testing.T) {
	project := &database.Project{
		ID:     "project-report-word-parity",
		Name:   "同源 Word 报告",
		Scope:  "https://example.com",
		Goals:  "验证 Word 与 PDF 内容一致",
		Status: "active",
	}
	findings := []database.Vulnerability{{
		ID:                "vuln-1",
		Title:             "https://example.com/api-未授权访问-vuln001",
		Severity:          "high",
		Status:            "confirmed",
		VulnerabilityType: "未授权访问",
		Target:            "https://example.com/api",
		VerificationState: "verified",
		Description:       "接口缺少认证。",
		ReproductionSteps: "GET /api HTTP/1.1\nHost: example.com\n\n![复现截图](" +
			reportSophonLogoDataURL() + ")",
		Evidence:       "返回业务数据。",
		Impact:         "可读取业务数据。",
		Recommendation: "增加认证。",
		RetestNotes:    "漏洞未修复",
	}}
	generatedAt := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	markdown := buildProjectReportMarkdown(project, nil, findings, &database.ProjectCoverage{
		AssetsTotal:       1,
		AssetsTested:      1,
		TestsTotal:        1,
		TestsCovered:      1,
		TestCoverageRatio: 1,
		FindingsTotal:     1,
		FindingsConfirmed: 1,
	}, generatedAt)
	data, err := buildProjectReportDocx(project, findings, markdown, generatedAt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("PK")) {
		t.Fatal("Word 导出不是有效 OOXML 包")
	}
	if output := strings.TrimSpace(os.Getenv("SOPHON_REPORT_WORD_SMOKE_OUTPUT")); output != "" {
		if err := os.WriteFile(output, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	document := readNamedZipPart(t, reader, "word/document.xml")
	contentTypes := readNamedZipPart(t, reader, "[Content_Types].xml")
	relationships := readNamedZipPart(t, reader, "word/_rels/document.xml.rels")
	for _, want := range []string{
		"同源 Word 报告",
		"风险评估报告",
		"授权与免责声明",
		"1. 决策摘要",
		"2. 报告信息与评估范围",
		"3. 漏洞统计",
		"4. 漏洞详情",
		"漏洞严重程度分布",
		"风险总数",
		"漏洞地址",
		"未授权访问",
		"复现截图",
		"<w:drawing>",
		`w:fill="202027"`,
		`w:color w:val="F1F4F7"`,
		`w:fill="FFF4ED"`,
		`w:color w:val="E4660B"`,
	} {
		if !strings.Contains(document, want) {
			t.Fatalf("Word 报告缺少 %q", want)
		}
	}
	if strings.Contains(document, "1 引言") || strings.Contains(document, "附录B 复现与IL证据") {
		t.Fatal("Word 报告不应继续使用旧版独立模板")
	}
	if !strings.Contains(contentTypes, `Extension="png"`) ||
		!strings.Contains(relationships, `Target="media/image2.png"`) {
		t.Fatalf("Word 报告未正确登记复现图片")
	}
	foundImage := false
	for _, file := range reader.File {
		if file.Name == "word/media/image2.png" {
			foundImage = true
			break
		}
	}
	if !foundImage {
		t.Fatal("Word 报告缺少内嵌复现图片")
	}
}

func TestBuildProjectReportDocxEscapesUntrustedMarkup(t *testing.T) {
	project := &database.Project{ID: "project-word-escape", Name: "<测试>&项目"}
	markdown := "# <测试>&项目风险评估报告\n\n## 1. 决策摘要\n\n<script>alert(1)</script>\n"
	data, err := buildProjectReportDocx(project, nil, markdown, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	document := readNamedZipPart(t, reader, "word/document.xml")
	if strings.Contains(document, "<script>") ||
		!strings.Contains(document, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("Word 报告未转义不可信 HTML: %s", document)
	}
}
