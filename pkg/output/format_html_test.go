package output

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/public"
)

// httpRecordEnvelope marshals an http_record envelope the way queryExportData
// emits one (a []byte body field is base64-encoded, matching
// HTTPRecord.MarshalJSON).
func httpRecordEnvelope(t *testing.T, data map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"type": "http_record", "data": data})
	require.NoError(t, err)
	return b
}

// decodeEnvelopeData unwraps the trimmed envelope back to its data map.
func decodeEnvelopeData(t *testing.T, raw []byte) map[string]json.RawMessage {
	t.Helper()
	var env map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &env))
	var data map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(env["data"], &data))
	return data
}

func decodeBodyField(t *testing.T, data map[string]json.RawMessage, key string) []byte {
	t.Helper()
	var body []byte
	require.NoError(t, json.Unmarshal(data[key], &body))
	return body
}

func TestTrimReportItemDropsRawDuplicates(t *testing.T) {
	budget := int64(htmlReportBodyBudgetBytes)
	raw := httpRecordEnvelope(t, map[string]any{
		"url":                   "https://x/a",
		"status_code":           200,
		"response_content_type": "text/html",
		"raw_request":           []byte("GET /a HTTP/1.1\r\nHost: x\r\n\r\n"),
		"raw_response":          []byte("HTTP/1.1 200 OK\r\n\r\n<html>hi</html>"),
		"response_body":         []byte("<html>hi</html>"),
	})

	data := decodeEnvelopeData(t, trimReportItemJSON(raw, &budget, &reportTrimStats{}))

	_, hasRawReq := data["raw_request"]
	_, hasRawResp := data["raw_response"]
	assert.False(t, hasRawReq, "raw_request should be dropped")
	assert.False(t, hasRawResp, "raw_response should be dropped")
	// Small textual body is kept verbatim with no trim flag.
	assert.Equal(t, "<html>hi</html>", string(decodeBodyField(t, data, "response_body")))
	_, trimmedFlag := data["response_body_trimmed"]
	assert.False(t, trimmedFlag)
}

func TestTrimReportItemBinaryBodyLabeled(t *testing.T) {
	budget := int64(htmlReportBodyBudgetBytes)
	raw := httpRecordEnvelope(t, map[string]any{
		"response_content_type": "application/pdf",
		"response_body":         append([]byte("%PDF-1.7\x00\x01"), []byte("binarymarker")...),
	})

	data := decodeEnvelopeData(t, trimReportItemJSON(raw, &budget, &reportTrimStats{}))

	assert.Empty(t, decodeBodyField(t, data, "response_body"), "binary body should be dropped")
	var trimmed bool
	require.NoError(t, json.Unmarshal(data["response_body_trimmed"], &trimmed))
	assert.True(t, trimmed)
	var note string
	require.NoError(t, json.Unmarshal(data["response_body_note"], &note))
	assert.Contains(t, note, "binary")
	assert.Contains(t, note, "pdf")
	assert.Contains(t, note, "JSONL")
}

func TestTrimReportItemSniffsBinaryWithoutContentType(t *testing.T) {
	budget := int64(htmlReportBodyBudgetBytes)
	raw := httpRecordEnvelope(t, map[string]any{
		"response_body": []byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0x02, 0x03}, // PNG-ish, NUL byte
	})

	data := decodeEnvelopeData(t, trimReportItemJSON(raw, &budget, &reportTrimStats{}))
	assert.Empty(t, decodeBodyField(t, data, "response_body"))
	var trimmed bool
	require.NoError(t, json.Unmarshal(data["response_body_trimmed"], &trimmed))
	assert.True(t, trimmed)
}

func TestTrimReportItemTruncatesLargeText(t *testing.T) {
	budget := int64(htmlReportBodyBudgetBytes)
	big := strings.Repeat("A", 100*1024)
	raw := httpRecordEnvelope(t, map[string]any{
		"response_content_type": "text/html",
		"response_body":         []byte(big),
	})

	data := decodeEnvelopeData(t, trimReportItemJSON(raw, &budget, &reportTrimStats{}))
	assert.Len(t, decodeBodyField(t, data, "response_body"), htmlReportMaxBodyBytes)
	var note string
	require.NoError(t, json.Unmarshal(data["response_body_note"], &note))
	assert.Contains(t, note, "truncated")
}

func TestTrimReportItemBudgetExhaustion(t *testing.T) {
	budget := int64(8) // smaller than the body below
	raw := httpRecordEnvelope(t, map[string]any{
		"response_content_type": "text/plain",
		"response_body":         []byte("this body is well over eight bytes"),
	})

	data := decodeEnvelopeData(t, trimReportItemJSON(raw, &budget, &reportTrimStats{}))
	assert.Empty(t, decodeBodyField(t, data, "response_body"))
	var note string
	require.NoError(t, json.Unmarshal(data["response_body_note"], &note))
	assert.Contains(t, note, "manageable")
}

func TestTrimReportItemNonHTTPRecordUnchanged(t *testing.T) {
	budget := int64(htmlReportBodyBudgetBytes)
	raw, err := json.Marshal(map[string]any{
		"type": "finding",
		"data": map[string]any{"id": 1, "severity": "high", "description": "keep me whole"},
	})
	require.NoError(t, err)

	out := trimReportItemJSON(raw, &budget, &reportTrimStats{})
	assert.JSONEq(t, string(raw), string(out))
}

// TestTrimReportItemFindingBudgeted is the Claim-D regression: a finding's inline
// response and additional-evidence text are capped against the shared body budget
// (previously they bypassed it entirely), while a small inline request is kept.
func TestTrimReportItemFindingBudgeted(t *testing.T) {
	budget := int64(htmlReportBodyBudgetBytes)
	big := strings.Repeat("A", 100*1024)
	raw, err := json.Marshal(map[string]any{
		"type": "finding",
		"data": map[string]any{
			"id":                  1,
			"severity":            "high",
			"request":             "GET /a HTTP/1.1\r\nHost: x\r\n\r\n",
			"response":            "HTTP/1.1 200 OK\r\n\r\n" + big,
			"additional_evidence": []string{"# [baseline]\n" + big},
		},
	})
	require.NoError(t, err)

	before := budget
	data := decodeEnvelopeData(t, trimReportItemJSON(raw, &budget, &reportTrimStats{}))

	var resp string
	require.NoError(t, json.Unmarshal(data["response"], &resp))
	assert.True(t, strings.HasPrefix(resp, "HTTP/1.1 200 OK"), "kept the head of the response")
	assert.Contains(t, resp, "truncated", "oversized finding response must be truncated with a marker")
	assert.Less(t, budget, before, "finding response must consume the shared body budget")

	// Small inline request fits and is preserved verbatim.
	var req string
	require.NoError(t, json.Unmarshal(data["request"], &req))
	assert.Equal(t, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n", req)

	var ev []string
	require.NoError(t, json.Unmarshal(data["additional_evidence"], &ev))
	assert.Contains(t, ev[0], "truncated", "oversized evidence entry must be truncated")
}

func TestTrimReportItemStatsAccounting(t *testing.T) {
	budget := int64(htmlReportBodyBudgetBytes)
	stats := &reportTrimStats{}

	// Binary body → dropped.
	trimReportItemJSON(httpRecordEnvelope(t, map[string]any{
		"response_content_type": "application/pdf",
		"response_body":         append([]byte("%PDF\x00"), make([]byte, 100)...),
	}), &budget, stats)
	// Large text body → truncated.
	trimReportItemJSON(httpRecordEnvelope(t, map[string]any{
		"response_content_type": "text/html",
		"response_body":         []byte(strings.Repeat("A", 100*1024)),
	}), &budget, stats)

	assert.Equal(t, 1, stats.bodiesDropped)
	assert.Equal(t, 1, stats.bodiesTruncated)
	assert.Greater(t, stats.bytesOmitted, int64(0))
}

// TestGenerateHTMLReportTrimsBinaryBodies exercises the full generator: a
// multi-byte binary body must not survive into the rendered HTML (neither as
// raw bytes nor as its base64 encoding).
func TestGenerateHTMLReportTrimsBinaryBodies(t *testing.T) {
	bodyBytes := append([]byte("%PDF\x00"), []byte("SHOULD_NOT_APPEAR_IN_REPORT")...)
	items := []any{
		map[string]any{"type": "http_record", "data": map[string]any{
			"uuid":                  "u1",
			"url":                   "https://x/a.pdf",
			"status_code":           200,
			"response_content_type": "application/pdf",
			"response_body":         bodyBytes,
			"raw_response":          append([]byte("HTTP/1.1 200 OK\r\n\r\n"), bodyBytes...),
		}},
	}

	out := filepath.Join(t.TempDir(), "report.html")
	require.NoError(t, GenerateHTMLReport(items, out, HTMLReportMeta{}))

	content, err := os.ReadFile(out)
	require.NoError(t, err)
	encoded := base64.StdEncoding.EncodeToString(bodyBytes)
	assert.NotContains(t, string(content), encoded, "binary body base64 must be trimmed out")
	assert.NotContains(t, string(content), "SHOULD_NOT_APPEAR_IN_REPORT")
}

// TestGenerateHTMLReportLogsTrim confirms the operator-facing note fires when
// bodies are trimmed (no silent caps).
func TestGenerateHTMLReportLogsTrim(t *testing.T) {
	items := []any{
		map[string]any{"type": "http_record", "data": map[string]any{
			"uuid":                  "u1",
			"response_content_type": "application/pdf",
			"response_body":         append([]byte("%PDF\x00"), make([]byte, 4096)...),
		}},
	}

	old := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w
	err := GenerateHTMLReport(items, filepath.Join(t.TempDir(), "report.html"), HTMLReportMeta{})
	_ = w.Close()
	os.Stderr = old
	captured, _ := io.ReadAll(r)

	require.NoError(t, err)
	assert.Contains(t, string(captured), "HTML report trimmed", "operator note must be emitted when bodies are trimmed")
}

// TestGenerateHTMLReportSetsDataExpectedSentinel verifies the generator wires up
// the data-expected sentinel so the viewer can distinguish a failed-to-load
// report from the standalone demo template.
func TestGenerateHTMLReportSetsDataExpectedSentinel(t *testing.T) {
	items := []any{
		map[string]any{"type": "finding", "data": map[string]any{"id": 1, "severity": "high"}},
	}
	out := filepath.Join(t.TempDir(), "report.html")
	require.NoError(t, GenerateHTMLReport(items, out, HTMLReportMeta{}))

	content, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.NotContains(t, string(content), "{{.DataExpected}}", "placeholder must be substituted")
	assert.Contains(t, string(content), `"true" === "true"`, "sentinel must resolve to true")
}

// htmlReportEscapeMeta carries a title that would end a JavaScript string
// literal and a scan target that would end the <script> element if either were
// substituted into the template raw.
func htmlReportEscapeMeta() HTMLReportMeta {
	return HTMLReportMeta{
		Title:        `a"b\c`,
		ScanTarget:   "https://t.test/</script><script>alert(1)</script>",
		Version:      "1.0",
		ScanDuration: "1s",
	}
}

// assertHTMLReportMetadataEscaped checks a report rendered with
// htmlReportEscapeMeta: every metadata value is string content only.
func assertHTMLReportMetadataEscaped(t *testing.T, content string) {
	t.Helper()
	assert.NotContains(t, content, "</script><script>alert(1)", "scan target must not close the script element")
	assert.Contains(t, content, `\u003c/script\u003e`, "scan target must be embedded with '<' and '>' encoded")
	assert.Contains(t, content, `title: "a\"b\\c"`, "quote and backslash in the title must be escaped")
}

// TestGenerateHTMLReportEscapesMetadata is the regression for metadata pasted
// raw into the template's <script> block: a quote in the title broke the
// script, and a script-closing sequence in the scan target ran as markup.
func TestGenerateHTMLReportEscapesMetadata(t *testing.T) {
	items := []any{
		map[string]any{"type": "finding", "data": map[string]any{"id": 1, "severity": "high"}},
	}
	out := filepath.Join(t.TempDir(), "report.html")
	require.NoError(t, GenerateHTMLReport(items, out, htmlReportEscapeMeta()))

	content, err := os.ReadFile(out)
	require.NoError(t, err)
	assertHTMLReportMetadataEscaped(t, string(content))
}

// TestGenerateHTMLReportStreamingEscapesMetadata covers the same substitution
// in the streaming generator.
func TestGenerateHTMLReportStreamingEscapesMetadata(t *testing.T) {
	item := map[string]any{"type": "finding", "data": map[string]any{"id": 1, "severity": "high"}}
	out := filepath.Join(t.TempDir(), "report.html")
	produce := func(emit func(any) error) error { return emit(item) }
	require.NoError(t, GenerateHTMLReportStreaming(produce, out, htmlReportEscapeMeta()))

	content, err := os.ReadFile(out)
	require.NoError(t, err)
	assertHTMLReportMetadataEscaped(t, string(content))
}

// TestFillReportHeadSinglePass verifies a placeholder inside a metadata value
// is not expanded a second time.
func TestFillReportHeadSinglePass(t *testing.T) {
	got := fillReportHead("{{.Title}}|{{.ScanTarget}}", "{{.ScanTarget}}", "", HTMLReportMeta{ScanTarget: "T"})
	assert.Equal(t, "{{.ScanTarget}}|T", got)
}

func TestTrimReportItemTruncatesOnRuneBoundary(t *testing.T) {
	budget := int64(htmlReportBodyBudgetBytes)
	big := "a" + strings.Repeat("é", htmlReportMaxBodyBytes) // 2 bytes per rune, offset by one
	raw := httpRecordEnvelope(t, map[string]any{
		"response_content_type": "text/plain; charset=utf-8",
		"response_body":         []byte(big),
	})

	data := decodeEnvelopeData(t, trimReportItemJSON(raw, &budget, &reportTrimStats{}))
	body := decodeBodyField(t, data, "response_body")
	assert.True(t, utf8.Valid(body), "truncated body split a rune")
	assert.LessOrEqual(t, len(body), htmlReportMaxBodyBytes)
	assert.GreaterOrEqual(t, len(body), htmlReportMaxBodyBytes-1)
}

// TestGenerateHTMLReportPatchesHead verifies both generators put the "Full
// Report" patch, once, at the end of the real <head> of the bundled template
// and change nothing else in it.
func TestGenerateHTMLReportPatchesHead(t *testing.T) {
	item := map[string]any{"type": "finding", "data": map[string]any{"id": 1, "severity": "high"}}
	dir := t.TempDir()
	meta := HTMLReportMeta{GeneratedAt: "2026-01-01T00:00:00.000Z"}
	slice, stream := filepath.Join(dir, "slice.html"), filepath.Join(dir, "stream.html")
	require.NoError(t, GenerateHTMLReport([]any{item}, slice, meta))
	require.NoError(t, GenerateHTMLReportStreaming(func(emit func(any) error) error { return emit(item) }, stream, meta))

	tmpl, err := public.StaticFS.ReadFile("static-reports/template.html")
	require.NoError(t, err)
	_, tail, ok := strings.Cut(string(tmpl), "{{.ResultsJSON}}")
	require.True(t, ok)

	for _, path := range []string{slice, stream} {
		b, err := os.ReadFile(path)
		require.NoError(t, err)
		content := string(b)
		require.Equal(t, 1, strings.Count(content, reportScreenPatch), path)
		head, after, _ := strings.Cut(content, reportScreenPatch)
		assert.Regexp(t, `^</head>\s*<body`, after)
		assert.True(t, strings.HasSuffix(head+after, tail), "the rest of the template must be unchanged")
	}

	// The patch selects by these names; if a new template renames them it
	// silently stops working.
	for _, name := range []string{"className:`report-view`", "className:`finding`", ".finding{"} {
		assert.Contains(t, tail, name, "reportScreenPatch no longer matches the template")
	}
}

// TestPatchReportTailUnknownTemplate verifies a template whose head end cannot
// be identified is left alone, in particular a "</head>" inside bundled JS.
func TestPatchReportTailUnknownTemplate(t *testing.T) {
	for name, tail := range map[string]string{
		"no head":        "<body></body></html>",
		"only JS string": "<script>e=`<html><head></head><body>`</script><body>",
		"ambiguous":      "</style></head><body></style></head><body>",
		"empty":          "",
	} {
		assert.Equal(t, tail, patchReportTail(tail), name)
	}
	assert.Equal(t, "e=`<head></head><body>`</script>\n"+reportScreenPatch+"</head>\n<body>",
		patchReportTail("e=`<head></head><body>`</script>\n</head>\n<body>"))
}
