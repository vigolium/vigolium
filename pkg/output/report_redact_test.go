package output

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/internal/redact"
)

// SARIF (and every report built on buildReportData) carries
// <redacted> instead of credentials by default; NoRedact keeps them.
func TestSARIFRedactsEvidence(t *testing.T) {
	items := []any{findingEnvelope(map[string]any{
		"id": 1, "module_id": "sqli", "module_name": "SQLi", "severity": "high",
		"url":      "https://app.test/x?token=URLSECRET",
		"request":  "GET /x?token=URLSECRET HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer AUTHSECRET\r\nX-Op-Header: OPSECRET\r\nCookie: sid=COOKIESECRET\r\n\r\n",
		"response": "HTTP/1.1 200 OK\r\nSet-Cookie: sid=SETSECRET; Path=/\r\n\r\nbody",
	})}
	meta := HTMLReportMeta{RedactHeaders: map[string]struct{}{"x-op-header": {}}}
	raw, err := json.Marshal(buildSARIFLog(items, meta))
	require.NoError(t, err)
	out := string(raw)
	for _, secret := range []string{"URLSECRET", "AUTHSECRET", "OPSECRET", "COOKIESECRET", "SETSECRET"} {
		if strings.Contains(out, secret) {
			t.Errorf("SARIF leaks %s", secret)
		}
	}
	if !strings.Contains(out, "redacted") {
		t.Error("SARIF must carry the redaction placeholder")
	}

	raw, err = json.Marshal(buildSARIFLog(items, HTMLReportMeta{NoRedact: true}))
	require.NoError(t, err)
	if !strings.Contains(string(raw), "AUTHSECRET") {
		t.Error("NoRedact must keep the raw evidence")
	}
}

// htmlReportSecretItems is one finding and one http_record envelope that carry
// a distinct marker in every field the html report scrubs.
func htmlReportSecretItems() []any {
	return []any{
		findingEnvelope(map[string]any{
			"id": 1, "module_id": "sqli", "module_name": "SQLi", "severity": "high",
			"url":                 "https://app.test/x?token=URLSECRET",
			"request":             "GET /x?token=URLSECRET HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer AUTHSECRET\r\nX-Op-Header: OPSECRET\r\nCookie: sid=COOKIESECRET\r\n\r\n",
			"response":            "HTTP/1.1 200 OK\r\nSet-Cookie: sid=SETSECRET; Path=/\r\n\r\nbody",
			"matched_at":          []string{"https://app.test/x?token=MATCHSECRET"},
			"additional_evidence": []string{"GET /y HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer EVIDSECRET\r\n\r\n"},
		}),
		map[string]any{"type": "http_record", "data": map[string]any{
			"uuid": "u1", "url": "https://app.test/r?api_key=RECURLSECRET",
			"response_location":     "https://app.test/cb?access_token=LOCSECRET",
			"request_authorization": "Bearer RECAUTHSECRET",
			"request_headers": map[string][]string{
				"Authorization": {"Bearer HDRSECRET"}, "X-Op-Header": {"OPHDRSECRET"},
				"Cookie": {"sid=CKSECRET"}, "Accept": {"text/html"}},
			"response_headers": map[string][]string{"Set-Cookie": {"sid=SCSECRET; Path=/"}},
		}},
	}
}

// htmlReportSecrets are the markers htmlReportSecretItems plants.
var htmlReportSecrets = []string{
	"URLSECRET", "AUTHSECRET", "OPSECRET", "COOKIESECRET", "SETSECRET",
	"MATCHSECRET", "EVIDSECRET", "RECURLSECRET", "LOCSECRET", "RECAUTHSECRET",
	"HDRSECRET", "OPHDRSECRET", "CKSECRET", "SCSECRET",
}

// The html report embeds findings and http_records; both carry <redacted>
// instead of credentials by default, and NoRedact keeps them.
func TestHTMLReportRedactsEvidence(t *testing.T) {
	items := htmlReportSecretItems()
	dir := t.TempDir()

	redactedPath := filepath.Join(dir, "report.html")
	meta := HTMLReportMeta{RedactHeaders: map[string]struct{}{"x-op-header": {}}}
	require.NoError(t, GenerateHTMLReport(items, redactedPath, meta))
	raw, err := os.ReadFile(redactedPath)
	require.NoError(t, err)
	html := string(raw)
	for _, secret := range htmlReportSecrets {
		if strings.Contains(html, secret) {
			t.Errorf("HTML report leaks %s", secret)
		}
	}
	if !strings.Contains(html, "text/html") {
		t.Error("a non-credential header must survive redaction")
	}
	// The viewer template itself mentions text/html, so also pin the embedded
	// header and the placeholder to the record they belong to.
	if !strings.Contains(html, `"Accept":["text/html"]`) {
		t.Error("the record's Accept header must be embedded unchanged")
	}
	if !strings.Contains(html, "redacted") {
		t.Error("HTML report must carry the redaction placeholder")
	}
	placeholder, err := json.Marshal(redact.Placeholder)
	require.NoError(t, err)
	if !strings.Contains(html, `"request_authorization":`+string(placeholder)) {
		t.Error("request_authorization must be replaced by the placeholder")
	}

	rawPath := filepath.Join(dir, "report-raw.html")
	require.NoError(t, GenerateHTMLReport(items, rawPath, HTMLReportMeta{NoRedact: true}))
	raw, err = os.ReadFile(rawPath)
	require.NoError(t, err)
	for _, secret := range []string{"AUTHSECRET", "HDRSECRET"} {
		if !strings.Contains(string(raw), secret) {
			t.Errorf("NoRedact must keep the raw evidence (%s missing)", secret)
		}
	}
}

// The streaming generator shares the array writer, so it redacts the same way.
func TestHTMLReportStreamingRedactsEvidence(t *testing.T) {
	items := htmlReportSecretItems()
	produce := func(emit func(any) error) error {
		for _, item := range items {
			if err := emit(item); err != nil {
				return err
			}
		}
		return nil
	}
	out := filepath.Join(t.TempDir(), "report.html")
	// X-Op-Header is an operator header, redacted only when named: without it
	// OPHDRSECRET stays, and HDRSECRET is a substring of that marker.
	meta := HTMLReportMeta{RedactHeaders: map[string]struct{}{"x-op-header": {}}}
	require.NoError(t, GenerateHTMLReportStreaming(produce, out, meta))
	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	for _, secret := range htmlReportSecrets {
		if strings.Contains(string(raw), secret) {
			t.Errorf("streamed HTML report leaks %s", secret)
		}
	}
}

// Anything the redactor cannot parse, or has no rule for, is embedded as is.
func TestRedactReportItemJSONPassThrough(t *testing.T) {
	cases := map[string]string{
		"invalid JSON":          `{"type":"finding","data":`,
		"unknown envelope type": `{"type":"scan","data":{"url":"https://app.test/x?token=SCANSECRET"}}`,
		"headers not an object": `{"type":"http_record","data":{"request_headers":"Authorization: Bearer RAWSECRET"}}`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, in, string(redactReportItemJSON([]byte(in), nil)))
		})
	}
}
