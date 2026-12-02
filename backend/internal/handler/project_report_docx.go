package handler

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"strconv"
	"strings"
	"time"
	"unicode"

	"sophon/internal/database"

	xhtml "golang.org/x/net/html"
)

const (
	reportDocxBodySize       = 22
	reportDocxTableSize      = 19
	reportDocxMonoFont       = "Consolas"
	reportDocxBodyFont       = "Droid Sans Fallback"
	reportDocxPageWidthTwips = 8788
)

type reportDocxRenderer struct {
	project       *database.Project
	findings      []database.Vulnerability
	generatedAt   time.Time
	body          strings.Builder
	media         []docxMediaPart
	nextDrawingID int
	skippedTitle  bool
	currentH2     string
	currentH3     string
}

type reportDocxImage struct {
	relationshipID string
	widthPixels    int
	heightPixels   int
	description    string
}

type reportDocxInline struct {
	text  string
	bold  bool
	code  bool
	image *reportDocxImage
}

type reportDocxParagraphOptions struct {
	bold              bool
	code              bool
	color             string
	shading           string
	sizeHalfPoints    int
	alignment         string
	before            int
	after             int
	line              int
	indent            int
	pageBreakBefore   bool
	keepNext          bool
	noFirstLine       bool
	borderLeft        int
	borderLeftColor   string
	borderBottom      int
	borderBottomColor string
}

func buildProjectReportDocx(
	project *database.Project,
	findings []database.Vulnerability,
	markdown string,
	generatedAt time.Time,
) ([]byte, error) {
	if project == nil {
		return nil, fmt.Errorf("项目不能为空")
	}
	renderer := &reportDocxRenderer{
		project:     project,
		findings:    findings,
		generatedAt: generatedAt,
	}
	logo, err := renderer.addImage("image/png", reportSophonLogo, "Sophon logo")
	if err != nil {
		return nil, err
	}
	renderer.renderCover(logo)
	document, err := xhtml.Parse(strings.NewReader(renderReportMarkdownHTML(markdown)))
	if err != nil {
		return nil, fmt.Errorf("解析 Word 报告内容失败: %w", err)
	}
	bodyNode := findReportDocxElement(document, "body")
	if bodyNode == nil {
		return nil, fmt.Errorf("Word 报告内容为空")
	}
	renderer.renderChildren(bodyNode)

	documentXML := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" ` +
		`xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" ` +
		`xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" ` +
		`xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" ` +
		`xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><w:body>` +
		renderer.body.String() +
		`<w:sectPr>` +
		`<w:headerReference w:type="default" r:id="rId3"/>` +
		`<w:footerReference w:type="default" r:id="rId4"/>` +
		`<w:pgSz w:w="11906" w:h="16838"/>` +
		`<w:pgMar w:top="1134" w:right="1417" w:bottom="1134" w:left="1701" w:header="567" w:footer="567" w:gutter="0"/>` +
		`</w:sectPr>` +
		`</w:body></w:document>`
	return writeDocxPackageWithMedia(
		documentXML,
		project.Name+" 风险评估报告",
		generatedAt,
		renderer.media,
	)
}

func findReportDocxElement(node *xhtml.Node, name string) *xhtml.Node {
	if node.Type == xhtml.ElementNode && strings.EqualFold(node.Data, name) {
		return node
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findReportDocxElement(child, name); found != nil {
			return found
		}
	}
	return nil
}

func (r *reportDocxRenderer) renderCover(logo *reportDocxImage) {
	r.body.WriteString(reportDocxParagraphXML("DOSSIER / RISK ASSESSMENT", reportDocxParagraphOptions{
		color:          "7B8794",
		sizeHalfPoints: 14,
		alignment:      "right",
		after:          100,
		noFirstLine:    true,
	}))
	r.body.WriteString(r.imageParagraph(logo, 0.52, 0.52))
	r.body.WriteString(reportDocxParagraphXML("Sophon", reportDocxParagraphOptions{
		bold:           true,
		color:          "202027",
		sizeHalfPoints: 34,
		alignment:      "center",
		before:         40,
		after:          20,
		noFirstLine:    true,
	}))
	r.body.WriteString(reportDocxParagraphXML(
		"智能安全助手 / INTELLIGENT SECURITY ASSISTANT",
		reportDocxParagraphOptions{
			color:          "7B8794",
			sizeHalfPoints: 14,
			alignment:      "center",
			after:          720,
			noFirstLine:    true,
		},
	))
	r.body.WriteString(reportDocxParagraphXML(docxValue(r.project.Name, "未命名项目"), reportDocxParagraphOptions{
		bold:           true,
		color:          "202027",
		sizeHalfPoints: 58,
		alignment:      "center",
		before:         380,
		after:          160,
		line:           300,
		noFirstLine:    true,
	}))
	r.body.WriteString(reportDocxParagraphXML("风险评估报告", reportDocxParagraphOptions{
		bold:           true,
		color:          "40505E",
		sizeHalfPoints: 36,
		alignment:      "center",
		after:          130,
		noFirstLine:    true,
	}))
	r.body.WriteString(reportDocxParagraphXML(
		"基于授权测试记录、运行证据与漏洞数据生成",
		reportDocxParagraphOptions{
			color:          "7B8794",
			sizeHalfPoints: 19,
			alignment:      "center",
			after:          360,
			noFirstLine:    true,
		},
	))
	r.body.WriteString(reportDocxFactsTable([][2]string{
		{"报告编号", projectReportNumber(r.project.ID, r.generatedAt)},
		{"生成日期", projectReportTime(r.generatedAt)},
		{"报告密级", "内部 / V1.0"},
	}))
	r.body.WriteString(reportDocxCallout(
		"授权与免责声明",
		reportAuthorizationNotice,
		"FFFAF1",
		"F0A43A",
		"A35A16",
	))
	r.body.WriteString(docxPageBreak())
}

func reportDocxFactsTable(rows [][2]string) string {
	widths := []int{2100, 6688}
	var body strings.Builder
	body.WriteString(reportDocxTableStart(widths, "DCE3E9"))
	for _, row := range rows {
		body.WriteString(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
		body.WriteString(reportDocxTableCell(
			row[0],
			widths[0],
			"F7F9FB",
			"7B8794",
			false,
			18,
			"left",
			"",
		))
		body.WriteString(reportDocxTableCell(
			row[1],
			widths[1],
			"FFFFFF",
			"202027",
			true,
			20,
			"left",
			"",
		))
		body.WriteString(`</w:tr>`)
	}
	body.WriteString(`</w:tbl>`)
	return body.String()
}

func reportDocxCallout(title, text, fill, borderColor, titleColor string) string {
	const width = reportDocxPageWidthTwips
	var body strings.Builder
	body.WriteString(`<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblLayout w:type="fixed"/><w:tblBorders>` +
		fmt.Sprintf(`<w:top w:val="single" w:sz="4" w:color="%s"/>`, docxEscape(borderColor)) +
		fmt.Sprintf(`<w:left w:val="single" w:sz="18" w:color="%s"/>`, docxEscape(borderColor)) +
		fmt.Sprintf(`<w:bottom w:val="single" w:sz="4" w:color="%s"/>`, docxEscape(borderColor)) +
		fmt.Sprintf(`<w:right w:val="single" w:sz="4" w:color="%s"/>`, docxEscape(borderColor)) +
		`</w:tblBorders><w:tblCellMar><w:top w:w="120" w:type="dxa"/><w:left w:w="180" w:type="dxa"/>` +
		`<w:bottom w:w="120" w:type="dxa"/><w:right w:w="180" w:type="dxa"/></w:tblCellMar></w:tblPr>` +
		fmt.Sprintf(`<w:tblGrid><w:gridCol w:w="%d"/></w:tblGrid>`, width) +
		`<w:tr><w:trPr><w:cantSplit/></w:trPr><w:tc><w:tcPr>` +
		fmt.Sprintf(`<w:tcW w:w="%d" w:type="dxa"/>`, width) +
		fmt.Sprintf(`<w:shd w:val="clear" w:color="auto" w:fill="%s"/>`, docxEscape(fill)) +
		`<w:vAlign w:val="center"/></w:tcPr>`)
	body.WriteString(reportDocxParagraphXML(title, reportDocxParagraphOptions{
		bold:           true,
		color:          titleColor,
		sizeHalfPoints: 19,
		before:         40,
		after:          50,
		noFirstLine:    true,
	}))
	body.WriteString(reportDocxParagraphXML(text, reportDocxParagraphOptions{
		color:          "5F4528",
		sizeHalfPoints: 18,
		line:           300,
		before:         0,
		after:          40,
		noFirstLine:    true,
	}))
	body.WriteString(`</w:tc></w:tr></w:tbl>`)
	return body.String()
}

func (r *reportDocxRenderer) renderChildren(node *xhtml.Node) {
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		r.renderNode(child)
	}
}

func (r *reportDocxRenderer) renderNode(node *xhtml.Node) {
	if node.Type == xhtml.TextNode {
		text := strings.TrimSpace(node.Data)
		if text == "" {
			return
		}
		r.body.WriteString(reportDocxParagraphXML(text, reportDocxParagraphOptions{
			sizeHalfPoints: reportDocxBodySize,
			line:           330,
			before:         70,
			after:          70,
			noFirstLine:    true,
		}))
		return
	}
	if node.Type != xhtml.ElementNode {
		return
	}
	switch strings.ToLower(node.Data) {
	case "html", "body", "main", "article", "section", "div":
		r.renderChildren(node)
	case "h1":
		if !r.skippedTitle {
			r.skippedTitle = true
			return
		}
		r.renderHeading(node, 1)
	case "h2":
		text := normalizedReportDocxText(node)
		r.currentH2 = text
		r.currentH3 = ""
		if strings.Contains(text, "4. 漏洞详情") {
			r.body.WriteString(r.renderSeverityChart())
		}
		r.renderHeading(node, 2)
	case "h3":
		r.renderHeading(node, 3)
	case "h4", "h5", "h6":
		r.renderHeading(node, 4)
	case "p":
		r.renderParagraph(node)
	case "ul":
		r.renderList(node, false)
	case "ol":
		r.renderList(node, true)
	case "table":
		r.renderTable(node)
	case "pre":
		r.body.WriteString(reportDocxCodeBlock(textContent(node)))
	case "blockquote":
		r.body.WriteString(reportDocxCallout(
			"说明",
			normalizedReportDocxText(node),
			"F2F8FA",
			"55C7E8",
			"0B6378",
		))
	case "hr":
		r.body.WriteString(reportDocxParagraphXML("", reportDocxParagraphOptions{
			before:            120,
			after:             120,
			borderBottom:      6,
			borderBottomColor: "D7DEE6",
			noFirstLine:       true,
		}))
	case "img":
		if image := r.inlineImage(node); image != nil {
			r.body.WriteString(r.imageParagraph(image, 6.0, 8.2))
		}
	default:
		r.renderChildren(node)
	}
}

func (r *reportDocxRenderer) renderHeading(node *xhtml.Node, level int) {
	text := normalizedReportDocxText(node)
	if text == "" {
		return
	}
	options := reportDocxParagraphOptions{
		bold:           true,
		color:          "202027",
		sizeHalfPoints: 35,
		before:         260,
		after:          150,
		line:           280,
		keepNext:       true,
		noFirstLine:    true,
	}
	switch level {
	case 1:
		options.borderBottom = 12
		options.borderBottomColor = "03C3EC"
	case 2:
		options.color = "F1F4F7"
		options.shading = "202027"
		options.borderLeft = 24
		options.borderLeftColor = "03C3EC"
		options.pageBreakBefore = text == "目录" || strings.Contains(text, "4. 漏洞详情")
	case 3:
		options.sizeHalfPoints = 27
		options.color = "202027"
		options.shading = "F2F5F8"
		options.borderLeft = 18
		options.borderLeftColor = "F0A43A"
		options.before = 300
		if strings.Contains(r.currentH2, "4. 漏洞详情") {
			options.before = 760
		}
		if strings.HasPrefix(text, "1.2 ") {
			options.sizeHalfPoints = 30
			options.color = "9F1D16"
			options.shading = "FFF1F0"
			options.borderLeftColor = "D92D20"
			options.before = 300
		}
		r.currentH3 = text
	default:
		options.sizeHalfPoints = 23
		options.color = "344454"
		options.shading = ""
		options.borderLeft = 0
		options.borderBottom = 4
		options.borderBottomColor = "E2E8EE"
		options.before = 160
		options.after = 80
	}
	r.body.WriteString(reportDocxParagraphXML(text, options))
}

func (r *reportDocxRenderer) renderParagraph(node *xhtml.Node) {
	inline := r.collectInline(node, false, false)
	inline = trimReportDocxInline(inline)
	if len(inline) == 0 {
		return
	}
	onlyImage := len(inline) == 1 && inline[0].image != nil
	options := reportDocxParagraphOptions{
		sizeHalfPoints: reportDocxBodySize,
		color:          "202027",
		line:           330,
		before:         70,
		after:          80,
		noFirstLine:    true,
	}
	if onlyImage {
		options.alignment = "center"
		options.before = 120
		options.after = 120
	}
	r.body.WriteString(r.paragraphRunsXML(inline, options, 6.0, 8.2))
}

func (r *reportDocxRenderer) collectInline(
	node *xhtml.Node,
	bold bool,
	code bool,
) []reportDocxInline {
	result := make([]reportDocxInline, 0, 4)
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		switch child.Type {
		case xhtml.TextNode:
			text := strings.ReplaceAll(child.Data, "\u00a0", " ")
			if text != "" {
				result = append(result, reportDocxInline{text: text, bold: bold, code: code})
			}
		case xhtml.ElementNode:
			tag := strings.ToLower(child.Data)
			switch tag {
			case "strong", "b":
				result = append(result, r.collectInline(child, true, code)...)
			case "code":
				result = append(result, r.collectInline(child, bold, true)...)
			case "a":
				result = append(result, r.collectInline(child, bold, code)...)
			case "br":
				result = append(result, reportDocxInline{text: "\n", bold: bold, code: code})
			case "img":
				if image := r.inlineImage(child); image != nil {
					result = append(result, reportDocxInline{image: image})
				} else {
					result = append(result, reportDocxInline{
						text: "[图片不可用]",
						bold: bold,
						code: code,
					})
				}
			default:
				result = append(result, r.collectInline(child, bold, code)...)
			}
		}
	}
	return result
}

func trimReportDocxInline(items []reportDocxInline) []reportDocxInline {
	for len(items) > 0 && items[0].image == nil && strings.TrimSpace(items[0].text) == "" {
		items = items[1:]
	}
	for len(items) > 0 && items[len(items)-1].image == nil &&
		strings.TrimSpace(items[len(items)-1].text) == "" {
		items = items[:len(items)-1]
	}
	if len(items) == 0 {
		return nil
	}
	if items[0].image == nil {
		items[0].text = strings.TrimLeftFunc(items[0].text, unicode.IsSpace)
	}
	if items[len(items)-1].image == nil {
		items[len(items)-1].text = strings.TrimRightFunc(items[len(items)-1].text, unicode.IsSpace)
	}
	return items
}

func (r *reportDocxRenderer) renderList(node *xhtml.Node, ordered bool) {
	items := make([]string, 0, 8)
	number := 1
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type != xhtml.ElementNode || !strings.EqualFold(child.Data, "li") {
			continue
		}
		prefix := "• "
		if ordered {
			prefix = strconv.Itoa(number) + ". "
			number++
		}
		inline := r.collectInline(child, false, false)
		inline = trimReportDocxInline(inline)
		if len(inline) == 0 {
			continue
		}
		if r.currentH2 == "目录" && !ordered {
			items = append(items, reportDocxInlineText(inline))
			continue
		}
		if strings.HasPrefix(r.currentH3, "1.2 ") && ordered {
			items = append(items, prefix+reportDocxInlineText(inline))
			continue
		}
		inline = append([]reportDocxInline{{text: prefix, bold: true}}, inline...)
		r.body.WriteString(r.paragraphRunsXML(inline, reportDocxParagraphOptions{
			sizeHalfPoints: reportDocxBodySize,
			color:          "202027",
			line:           320,
			indent:         340,
			before:         40,
			after:          35,
			noFirstLine:    true,
		}, 5.7, 8.0))
	}
	switch {
	case r.currentH2 == "目录" && len(items) > 0:
		r.body.WriteString(reportDocxListTable(items, "F7F9FB", "55C7E8", "202027"))
	case strings.HasPrefix(r.currentH3, "1.2 ") && len(items) > 0:
		r.body.WriteString(reportDocxListTable(items, "FFF8F7", "D92D20", "522A27"))
	}
}

func reportDocxInlineText(items []reportDocxInline) string {
	var builder strings.Builder
	for _, item := range items {
		if item.image == nil {
			builder.WriteString(item.text)
		}
	}
	return strings.TrimSpace(builder.String())
}

func reportDocxListTable(items []string, fill, borderColor, color string) string {
	const width = reportDocxPageWidthTwips
	var body strings.Builder
	body.WriteString(`<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblLayout w:type="fixed"/><w:tblBorders>` +
		`<w:top w:val="single" w:sz="4" w:color="DFE5EB"/>` +
		fmt.Sprintf(`<w:left w:val="single" w:sz="18" w:color="%s"/>`, docxEscape(borderColor)) +
		`<w:bottom w:val="single" w:sz="4" w:color="DFE5EB"/>` +
		`<w:right w:val="single" w:sz="4" w:color="DFE5EB"/>` +
		`<w:insideH w:val="single" w:sz="4" w:color="E6EDF2"/>` +
		`<w:insideV w:val="nil"/></w:tblBorders><w:tblCellMar>` +
		`<w:top w:w="70" w:type="dxa"/><w:left w:w="130" w:type="dxa"/>` +
		`<w:bottom w:w="70" w:type="dxa"/><w:right w:w="130" w:type="dxa"/>` +
		`</w:tblCellMar></w:tblPr>` +
		fmt.Sprintf(`<w:tblGrid><w:gridCol w:w="%d"/></w:tblGrid>`, width))
	for _, item := range items {
		body.WriteString(`<w:tr><w:trPr><w:cantSplit/></w:trPr><w:tc><w:tcPr>`)
		body.WriteString(fmt.Sprintf(`<w:tcW w:w="%d" w:type="dxa"/>`, width))
		body.WriteString(fmt.Sprintf(`<w:shd w:val="clear" w:color="auto" w:fill="%s"/>`, docxEscape(fill)))
		body.WriteString(`<w:vAlign w:val="center"/></w:tcPr>`)
		body.WriteString(reportDocxParagraphXML(item, reportDocxParagraphOptions{
			color:          color,
			sizeHalfPoints: 20,
			line:           300,
			before:         55,
			after:          55,
			noFirstLine:    true,
		}))
		body.WriteString(`</w:tc></w:tr>`)
	}
	body.WriteString(`</w:tbl>`)
	return body.String()
}

func (r *reportDocxRenderer) renderTable(node *xhtml.Node) {
	var headers []string
	var rows [][]string
	var headerNode, bodyNode *xhtml.Node
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type != xhtml.ElementNode {
			continue
		}
		switch strings.ToLower(child.Data) {
		case "thead":
			headerNode = child
		case "tbody":
			bodyNode = child
		}
	}
	if headerNode != nil {
		if row := findReportDocxElement(headerNode, "tr"); row != nil {
			headers = reportDocxTableRowValues(row)
		}
	}
	if len(headers) == 0 {
		if row := findReportDocxElement(node, "tr"); row != nil {
			headers = reportDocxTableRowValues(row)
		}
	}
	if bodyNode == nil {
		bodyNode = node
	}
	for child := bodyNode.FirstChild; child != nil; child = child.NextSibling {
		if child.Type != xhtml.ElementNode || !strings.EqualFold(child.Data, "tr") {
			continue
		}
		values := reportDocxTableRowValues(child)
		if len(values) == 0 {
			continue
		}
		if headerNode == nil && len(rows) == 0 && stringSlicesEqual(values, headers) {
			continue
		}
		rows = append(rows, values)
	}
	if len(headers) == 0 && len(rows) > 0 {
		headers = rows[0]
		rows = rows[1:]
	}
	if len(headers) == 0 || len(rows) == 0 {
		return
	}
	columnCount := len(headers)
	for _, row := range rows {
		if len(row) > columnCount {
			columnCount = len(row)
		}
	}
	headers = padReportDocxRow(headers, columnCount)
	for index := range rows {
		rows[index] = padReportDocxRow(rows[index], columnCount)
	}
	severityColumn := reportSeverityTableColumn(headers)
	widths := reportDocxTableWidths(headers, columnCount)
	r.body.WriteString(reportDocxTable(headers, rows, widths, severityColumn))
}

func reportDocxTableRowValues(node *xhtml.Node) []string {
	values := make([]string, 0, 4)
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type != xhtml.ElementNode {
			continue
		}
		tag := strings.ToLower(child.Data)
		if tag != "th" && tag != "td" {
			continue
		}
		values = append(values, normalizedReportDocxText(child))
	}
	return values
}

func padReportDocxRow(row []string, count int) []string {
	if len(row) >= count {
		return row
	}
	return append(row, make([]string, count-len(row))...)
}

func stringSlicesEqual(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func reportDocxTableWidths(headers []string, columns int) []int {
	if isVulnerabilityMetaTable(headers) && columns == 2 {
		return []int{1928, reportDocxPageWidthTwips - 1928}
	}
	if isVulnerabilityListTable(headers) && columns == 3 {
		first := reportDocxPageWidthTwips * 62 / 100
		second := reportDocxPageWidthTwips * 21 / 100
		return []int{first, second, reportDocxPageWidthTwips - first - second}
	}
	widths := make([]int, columns)
	base := reportDocxPageWidthTwips / columns
	for index := range widths {
		widths[index] = base
	}
	widths[len(widths)-1] = reportDocxPageWidthTwips - base*(columns-1)
	return widths
}

func reportDocxTable(
	headers []string,
	rows [][]string,
	widths []int,
	severityColumn int,
) string {
	var body strings.Builder
	body.WriteString(reportDocxTableStart(widths, "D7DEE6"))
	body.WriteString(`<w:tr><w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>`)
	for index, header := range headers {
		body.WriteString(reportDocxTableCell(
			header,
			widths[index],
			"202027",
			"EDF2F6",
			true,
			18,
			"left",
			"",
		))
	}
	body.WriteString(`</w:tr>`)
	for rowIndex, row := range rows {
		severity := ""
		if severityColumn >= 0 && severityColumn < len(row) {
			severity = normalizeReportSeverityCell(row[severityColumn])
		}
		rowFill := ""
		tone := ""
		if severity != "" {
			rowFill, tone, _ = reportDocxSeverityColors(severity)
		} else if rowIndex%2 == 1 {
			rowFill = "F7F9FB"
		}
		body.WriteString(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
		for index, value := range row {
			fill := rowFill
			color := "202027"
			bold := false
			leftBorder := ""
			alignment := "left"
			if index == severityColumn {
				fill = "FFFFFF"
				color = tone
				bold = true
				alignment = "center"
				value = docxSeverityLabel(severity)
			}
			if severity != "" && index == 0 {
				leftBorder = tone
			}
			body.WriteString(reportDocxTableCell(
				value,
				widths[index],
				fill,
				color,
				bold,
				reportDocxTableSize,
				alignment,
				leftBorder,
			))
		}
		body.WriteString(`</w:tr>`)
	}
	body.WriteString(`</w:tbl>`)
	return body.String()
}

func reportDocxTableStart(widths []int, borderColor string) string {
	var body strings.Builder
	body.WriteString(`<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblLayout w:type="fixed"/><w:tblBorders>` +
		fmt.Sprintf(`<w:top w:val="single" w:sz="4" w:color="%s"/>`, docxEscape(borderColor)) +
		fmt.Sprintf(`<w:left w:val="single" w:sz="4" w:color="%s"/>`, docxEscape(borderColor)) +
		fmt.Sprintf(`<w:bottom w:val="single" w:sz="4" w:color="%s"/>`, docxEscape(borderColor)) +
		fmt.Sprintf(`<w:right w:val="single" w:sz="4" w:color="%s"/>`, docxEscape(borderColor)) +
		fmt.Sprintf(`<w:insideH w:val="single" w:sz="4" w:color="%s"/>`, docxEscape(borderColor)) +
		fmt.Sprintf(`<w:insideV w:val="single" w:sz="4" w:color="%s"/>`, docxEscape(borderColor)) +
		`</w:tblBorders><w:tblCellMar><w:top w:w="90" w:type="dxa"/><w:left w:w="100" w:type="dxa"/>` +
		`<w:bottom w:w="90" w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>`)
	for _, width := range widths {
		body.WriteString(fmt.Sprintf(`<w:gridCol w:w="%d"/>`, width))
	}
	body.WriteString(`</w:tblGrid>`)
	return body.String()
}

func reportDocxTableCell(
	text string,
	width int,
	fill string,
	color string,
	bold bool,
	sizeHalfPoints int,
	alignment string,
	leftBorderColor string,
) string {
	var body strings.Builder
	body.WriteString(`<w:tc><w:tcPr>`)
	body.WriteString(fmt.Sprintf(`<w:tcW w:w="%d" w:type="dxa"/>`, width))
	if fill != "" {
		body.WriteString(fmt.Sprintf(`<w:shd w:val="clear" w:color="auto" w:fill="%s"/>`, docxEscape(fill)))
	}
	if leftBorderColor != "" {
		body.WriteString(fmt.Sprintf(
			`<w:tcBorders><w:left w:val="single" w:sz="18" w:color="%s"/></w:tcBorders>`,
			docxEscape(leftBorderColor),
		))
	}
	body.WriteString(`<w:vAlign w:val="top"/></w:tcPr>`)
	body.WriteString(reportDocxParagraphXML(text, reportDocxParagraphOptions{
		bold:           bold,
		color:          color,
		sizeHalfPoints: sizeHalfPoints,
		alignment:      alignment,
		line:           290,
		before:         35,
		after:          35,
		noFirstLine:    true,
	}))
	body.WriteString(`</w:tc>`)
	return body.String()
}

func reportDocxSeverityColors(severity string) (string, string, string) {
	switch normalizeDocxSeverity(severity) {
	case "critical":
		return "FFF1F0", "D92D20", "█"
	case "high":
		return "FFF4ED", "E4660B", "█"
	case "medium":
		return "FFFAEB", "D99A00", "█"
	case "low":
		return "ECFDFF", "039BB5", "█"
	case "info":
		return "F2F4F7", "667085", "█"
	default:
		return "F7F8FA", "98A2B3", "░"
	}
}

func (r *reportDocxRenderer) renderSeverityChart() string {
	counts := reportSeverityCounts(r.findings)
	total := len(r.findings)
	var body strings.Builder
	body.WriteString(reportDocxParagraphXML("漏洞严重程度分布", reportDocxParagraphOptions{
		bold:           true,
		sizeHalfPoints: 26,
		color:          "202027",
		before:         220,
		after:          80,
		noFirstLine:    true,
	}))
	body.WriteString(reportDocxParagraphXML(
		fmt.Sprintf("风险总数 %d    严重 + 高危 %d", total, counts["critical"]+counts["high"]),
		reportDocxParagraphOptions{
			color:          "40505E",
			sizeHalfPoints: 19,
			before:         0,
			after:          110,
			noFirstLine:    true,
		},
	))
	headers := []string{"等级", "分布", "数量", "比例"}
	rows := make([][]string, 0, len(docxSeverityOrder))
	for _, severity := range docxSeverityOrder {
		count := counts[severity]
		if severity == "unknown" && count == 0 {
			continue
		}
		percent := "0%"
		if total > 0 {
			percent = fmt.Sprintf("%.0f%%", float64(count)*100/float64(total))
		}
		rows = append(rows, []string{
			docxSeverityLabel(severity),
			docxPercentBar(count, total),
			strconv.Itoa(count),
			percent,
		})
	}
	widths := []int{1500, 4700, 1000, reportDocxPageWidthTwips - 7200}
	body.WriteString(reportDocxSeverityChartTable(headers, rows, widths))
	body.WriteString(reportDocxParagraphXML("", reportDocxParagraphOptions{
		before:            80,
		after:             80,
		borderBottom:      6,
		borderBottomColor: "DCE3E9",
		noFirstLine:       true,
	}))
	return body.String()
}

func reportDocxSeverityChartTable(headers []string, rows [][]string, widths []int) string {
	var body strings.Builder
	body.WriteString(reportDocxTableStart(widths, "DCE3E9"))
	body.WriteString(`<w:tr><w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>`)
	for index, header := range headers {
		body.WriteString(reportDocxTableCell(
			header,
			widths[index],
			"F8FAFB",
			"40505E",
			true,
			17,
			"left",
			"",
		))
	}
	body.WriteString(`</w:tr>`)
	for index, row := range rows {
		severity := docxSeverityOrder[index]
		fill, tone, _ := reportDocxSeverityColors(severity)
		body.WriteString(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
		for column, value := range row {
			color := "40505E"
			bold := false
			alignment := "left"
			if column == 0 {
				color = tone
				bold = true
			}
			if column == 1 {
				color = tone
			}
			if column >= 2 {
				alignment = "right"
			}
			body.WriteString(reportDocxTableCell(
				value,
				widths[column],
				fill,
				color,
				bold,
				18,
				alignment,
				"",
			))
		}
		body.WriteString(`</w:tr>`)
	}
	body.WriteString(`</w:tbl>`)
	return body.String()
}

func reportDocxCodeBlock(text string) string {
	text = strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
	if text == "" {
		return ""
	}
	var runs strings.Builder
	for index, line := range strings.Split(text, "\n") {
		if index > 0 {
			runs.WriteString(`<w:r><w:br/></w:r>`)
		}
		if line == "" {
			continue
		}
		runs.WriteString(`<w:r><w:rPr>` +
			`<w:rFonts w:ascii="Consolas" w:eastAsia="Droid Sans Fallback" w:hAnsi="Consolas" w:hint="eastAsia"/>` +
			`<w:color w:val="E6EDF3"/><w:sz w:val="17"/><w:szCs w:val="17"/></w:rPr>` +
			`<w:t xml:space="preserve">` + docxEscape(line) + `</w:t></w:r>`)
	}
	return `<w:p><w:pPr><w:jc w:val="left"/>` +
		`<w:pBdr><w:top w:val="single" w:sz="4" w:space="4" w:color="34343D"/>` +
		`<w:left w:val="single" w:sz="18" w:space="4" w:color="03C3EC"/>` +
		`<w:bottom w:val="single" w:sz="4" w:space="4" w:color="34343D"/>` +
		`<w:right w:val="single" w:sz="4" w:space="4" w:color="34343D"/></w:pBdr>` +
		`<w:shd w:val="clear" w:color="auto" w:fill="202027"/>` +
		`<w:spacing w:before="90" w:after="100" w:line="280" w:lineRule="auto"/>` +
		`<w:ind w:left="100" w:right="100" w:firstLine="0"/></w:pPr>` +
		runs.String() + `</w:p>`
}

func reportDocxParagraphXML(text string, options reportDocxParagraphOptions) string {
	return reportDocxParagraphRunsXML(
		[]reportDocxInline{{text: text}},
		options,
		0,
		0,
		nil,
	)
}

func (r *reportDocxRenderer) paragraphRunsXML(
	items []reportDocxInline,
	options reportDocxParagraphOptions,
	maxWidthInches float64,
	maxHeightInches float64,
) string {
	return reportDocxParagraphRunsXML(items, options, maxWidthInches, maxHeightInches, r)
}

func reportDocxParagraphRunsXML(
	items []reportDocxInline,
	options reportDocxParagraphOptions,
	maxWidthInches float64,
	maxHeightInches float64,
	renderer *reportDocxRenderer,
) string {
	size := options.sizeHalfPoints
	if size <= 0 {
		size = reportDocxBodySize
	}
	line := options.line
	if line <= 0 {
		line = 320
	}
	var paragraph strings.Builder
	paragraph.WriteString(`<w:p><w:pPr>`)
	if options.pageBreakBefore {
		paragraph.WriteString(`<w:pageBreakBefore/>`)
	}
	if options.keepNext {
		paragraph.WriteString(`<w:keepNext/>`)
	}
	if options.alignment != "" {
		paragraph.WriteString(fmt.Sprintf(`<w:jc w:val="%s"/>`, docxEscape(options.alignment)))
	} else {
		paragraph.WriteString(`<w:jc w:val="left"/>`)
	}
	paragraph.WriteString(fmt.Sprintf(
		`<w:spacing w:before="%d" w:after="%d" w:line="%d" w:lineRule="auto"/>`,
		options.before,
		options.after,
		line,
	))
	paragraph.WriteString(`<w:ind`)
	if options.indent > 0 {
		paragraph.WriteString(fmt.Sprintf(` w:left="%d"`, options.indent))
	}
	paragraph.WriteString(` w:firstLine="0"/>`)
	if options.shading != "" {
		paragraph.WriteString(fmt.Sprintf(
			`<w:shd w:val="clear" w:color="auto" w:fill="%s"/>`,
			docxEscape(options.shading),
		))
	}
	if options.borderLeft > 0 || options.borderBottom > 0 {
		paragraph.WriteString(`<w:pBdr>`)
		if options.borderLeft > 0 {
			paragraph.WriteString(fmt.Sprintf(
				`<w:left w:val="single" w:sz="%d" w:space="6" w:color="%s"/>`,
				options.borderLeft,
				docxEscape(docxValue(options.borderLeftColor, "D0D5DD")),
			))
		}
		if options.borderBottom > 0 {
			paragraph.WriteString(fmt.Sprintf(
				`<w:bottom w:val="single" w:sz="%d" w:space="4" w:color="%s"/>`,
				options.borderBottom,
				docxEscape(docxValue(options.borderBottomColor, "D0D5DD")),
			))
		}
		paragraph.WriteString(`</w:pBdr>`)
	}
	paragraph.WriteString(`</w:pPr>`)

	wroteContent := false
	for _, item := range items {
		if item.image != nil {
			if renderer == nil {
				continue
			}
			paragraph.WriteString(renderer.imageRunXML(item.image, maxWidthInches, maxHeightInches))
			wroteContent = true
			continue
		}
		if item.text == "" {
			continue
		}
		for index, lineText := range strings.Split(item.text, "\n") {
			if index > 0 {
				paragraph.WriteString(`<w:r><w:br/></w:r>`)
			}
			if lineText == "" {
				continue
			}
			paragraph.WriteString(reportDocxTextRunXML(
				lineText,
				options.bold || item.bold,
				options.code || item.code,
				docxValue(options.color, "202027"),
				size,
			))
			wroteContent = true
		}
	}
	if !wroteContent {
		paragraph.WriteString(reportDocxTextRunXML("", options.bold, options.code, docxValue(options.color, "202027"), size))
	}
	paragraph.WriteString(`</w:p>`)
	return paragraph.String()
}

func reportDocxTextRunXML(
	text string,
	bold bool,
	code bool,
	color string,
	sizeHalfPoints int,
) string {
	fontASCII := "DejaVu Sans"
	fontEastAsia := reportDocxBodyFont
	if code {
		fontASCII = reportDocxMonoFont
		fontEastAsia = reportDocxBodyFont
	}
	var properties strings.Builder
	properties.WriteString(`<w:rPr>`)
	properties.WriteString(fmt.Sprintf(
		`<w:rFonts w:ascii="%s" w:eastAsia="%s" w:hAnsi="%s" w:hint="eastAsia"/>`,
		fontASCII,
		fontEastAsia,
		fontASCII,
	))
	if bold {
		properties.WriteString(`<w:b/>`)
	}
	properties.WriteString(fmt.Sprintf(
		`<w:color w:val="%s"/><w:sz w:val="%d"/><w:szCs w:val="%d"/>`,
		docxEscape(color),
		sizeHalfPoints,
		sizeHalfPoints,
	))
	if code {
		properties.WriteString(`<w:shd w:val="clear" w:color="auto" w:fill="EEF7FA"/>`)
	}
	properties.WriteString(`</w:rPr>`)
	return `<w:r>` + properties.String() +
		`<w:t xml:space="preserve">` + docxEscape(text) + `</w:t></w:r>`
}

func (r *reportDocxRenderer) imageParagraph(
	image *reportDocxImage,
	maxWidthInches float64,
	maxHeightInches float64,
) string {
	if image == nil {
		return ""
	}
	return `<w:p><w:pPr><w:jc w:val="center"/><w:spacing w:before="80" w:after="80"/>` +
		`<w:ind w:firstLine="0"/></w:pPr>` +
		r.imageRunXML(image, maxWidthInches, maxHeightInches) +
		`</w:p>`
}

func (r *reportDocxRenderer) imageRunXML(
	image *reportDocxImage,
	maxWidthInches float64,
	maxHeightInches float64,
) string {
	if image == nil || image.relationshipID == "" {
		return reportDocxTextRunXML("[图片不可用]", false, false, "A35A16", 18)
	}
	if maxWidthInches <= 0 {
		maxWidthInches = 6.0
	}
	if maxHeightInches <= 0 {
		maxHeightInches = 8.2
	}
	widthPixels := image.widthPixels
	heightPixels := image.heightPixels
	if widthPixels <= 0 || heightPixels <= 0 {
		widthPixels = 960
		heightPixels = 540
	}
	widthInches := float64(widthPixels) / 96
	heightInches := float64(heightPixels) / 96
	if widthInches > maxWidthInches {
		heightInches = heightInches * maxWidthInches / widthInches
		widthInches = maxWidthInches
	}
	if heightInches > maxHeightInches {
		widthInches = widthInches * maxHeightInches / heightInches
		heightInches = maxHeightInches
	}
	widthEMU := int64(widthInches * 914400)
	heightEMU := int64(heightInches * 914400)
	r.nextDrawingID++
	drawingID := r.nextDrawingID
	name := docxValue(image.description, "报告图片")
	return `<w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0">` +
		fmt.Sprintf(`<wp:extent cx="%d" cy="%d"/>`, widthEMU, heightEMU) +
		fmt.Sprintf(`<wp:docPr id="%d" name="%s"/>`, drawingID, docxEscape(name)) +
		`<wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect="1"/></wp:cNvGraphicFramePr>` +
		`<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">` +
		`<pic:pic><pic:nvPicPr>` +
		fmt.Sprintf(`<pic:cNvPr id="%d" name="%s"/>`, drawingID, docxEscape(name)) +
		`<pic:cNvPicPr/></pic:nvPicPr>` +
		`<pic:blipFill><a:blip r:embed="` + docxEscape(image.relationshipID) + `"/>` +
		`<a:stretch><a:fillRect/></a:stretch></pic:blipFill>` +
		`<pic:spPr><a:xfrm><a:off x="0" y="0"/>` +
		fmt.Sprintf(`<a:ext cx="%d" cy="%d"/>`, widthEMU, heightEMU) +
		`</a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>` +
		`</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r>`
}

func (r *reportDocxRenderer) inlineImage(node *xhtml.Node) *reportDocxImage {
	src := htmlAttribute(node, "src")
	alt := htmlAttribute(node, "alt")
	mimeType, data, ok := decodeReportDocxDataURL(src)
	if !ok {
		return nil
	}
	image, err := r.addImage(mimeType, data, docxValue(alt, "复现截图"))
	if err != nil {
		return nil
	}
	return image
}

func (r *reportDocxRenderer) addImage(
	mimeType string,
	data []byte,
	description string,
) (*reportDocxImage, error) {
	extension := ""
	contentType := ""
	switch strings.ToLower(strings.TrimSpace(mimeType)) {
	case "image/png":
		extension = "png"
		contentType = "image/png"
	case "image/jpeg", "image/jpg":
		extension = "jpg"
		contentType = "image/jpeg"
	case "image/webp":
		extension = "webp"
		contentType = "image/webp"
	default:
		return nil, fmt.Errorf("不支持的 Word 报告图片类型: %s", mimeType)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("Word 报告图片为空")
	}
	index := len(r.media) + 1
	relationshipID := fmt.Sprintf("rId%d", index+4)
	target := fmt.Sprintf("media/image%d.%s", index, extension)
	r.media = append(r.media, docxMediaPart{
		RelationshipID: relationshipID,
		Target:         target,
		ContentType:    contentType,
		Data:           data,
	})
	width, height := reportDocxImageDimensions(data, contentType)
	return &reportDocxImage{
		relationshipID: relationshipID,
		widthPixels:    width,
		heightPixels:   height,
		description:    description,
	}, nil
}

func decodeReportDocxDataURL(value string) (string, []byte, bool) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "data:image/") {
		return "", nil, false
	}
	header, payload, found := strings.Cut(value, ",")
	if !found || !strings.Contains(strings.ToLower(header), ";base64") {
		return "", nil, false
	}
	mimeType := strings.TrimPrefix(strings.Split(header, ";")[0], "data:")
	data, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || len(data) == 0 {
		return "", nil, false
	}
	return mimeType, data, true
}

func reportDocxImageDimensions(data []byte, mimeType string) (int, int) {
	config, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err == nil && config.Width > 0 && config.Height > 0 {
		return config.Width, config.Height
	}
	if mimeType == "image/webp" {
		if width, height := reportDocxWebPDimensions(data); width > 0 && height > 0 {
			return width, height
		}
	}
	return 960, 540
}

func reportDocxWebPDimensions(data []byte) (int, int) {
	if len(data) < 30 || string(data[:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
		return 0, 0
	}
	chunk := string(data[12:16])
	switch chunk {
	case "VP8X":
		width := 1 + int(data[24]) + int(data[25])<<8 + int(data[26])<<16
		height := 1 + int(data[27]) + int(data[28])<<8 + int(data[29])<<16
		return width, height
	case "VP8L":
		if len(data) < 25 || data[20] != 0x2f {
			return 0, 0
		}
		width := 1 + int(data[21]) + int(data[22]&0x3f)<<8
		height := 1 + int(data[22]>>6) + int(data[23])<<2 + int(data[24]&0x0f)<<10
		return width, height
	case "VP8 ":
		if len(data) < 30 || data[23] != 0x9d || data[24] != 0x01 || data[25] != 0x2a {
			return 0, 0
		}
		width := int(data[26]) | int(data[27])<<8
		height := int(data[28]) | int(data[29])<<8
		return width & 0x3fff, height & 0x3fff
	default:
		return 0, 0
	}
}

func htmlAttribute(node *xhtml.Node, name string) string {
	for _, attribute := range node.Attr {
		if strings.EqualFold(attribute.Key, name) {
			return attribute.Val
		}
	}
	return ""
}

func normalizedReportDocxText(node *xhtml.Node) string {
	text := textContent(node)
	text = strings.ReplaceAll(text, "\u00a0", " ")
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	cleaned := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.Join(strings.Fields(line), " ")
		if line != "" {
			cleaned = append(cleaned, line)
		}
	}
	return strings.Join(cleaned, "\n")
}

func textContent(node *xhtml.Node) string {
	if node == nil {
		return ""
	}
	if node.Type == xhtml.TextNode {
		return node.Data
	}
	var builder strings.Builder
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == xhtml.ElementNode && strings.EqualFold(child.Data, "br") {
			builder.WriteByte('\n')
			continue
		}
		builder.WriteString(textContent(child))
	}
	return builder.String()
}
