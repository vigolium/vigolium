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
		// The record keeps a copy of the request's credentials in several
		// derived fields beside its headers: the path (query included), the
		// parsed parameters, and the URL a Referer or Location header carries.
		map[string]any{"type": "http_record", "data": map[string]any{
			"uuid": "u1", "url": "https://app.test/r?api_key=RECURLSECRET",
			"path":                  "/keep-path/r?api_key=PATHSECRET&view=keep-path-view",
			"response_location":     "https://app.test/cb?access_token=LOCSECRET",
			"request_authorization": "Bearer RECAUTHSECRET",
			"request_headers": map[string][]string{
				"Authorization": {"Bearer HDRSECRET"}, "X-Op-Header": {"OPHDRSECRET"},
				"Cookie": {"sid=CKSECRET"}, "Accept": {"text/html"},
				"Referer": {"https://app.test/keep-referer/from?token=REFERERSECRET"}},
			"response_headers": map[string][]string{
				"Set-Cookie": {"sid=SCSECRET; Path=/"},
				"Location":   {"/keep-location/cb?access_token=REDIRSECRET&state=keep-location-state"}},
			"parameters": []map[string]any{
				{"name": "api_key", "value": "PARAMSECRET", "type": "url"},
				// A cookie is masked whatever its name.
				{"name": "theme", "value": "JARSECRET", "type": "cookie"},
				{"name": "page", "value": "2", "type": "url"},
			},
		}},
	}
}

// htmlReportSecrets are the markers htmlReportSecretItems plants.
var htmlReportSecrets = []string{
	"URLSECRET", "AUTHSECRET", "OPSECRET", "COOKIESECRET", "SETSECRET",
	"MATCHSECRET", "EVIDSECRET", "RECURLSECRET", "LOCSECRET", "RECAUTHSECRET",
	"HDRSECRET", "OPHDRSECRET", "CKSECRET", "SCSECRET",
	"PATHSECRET", "PARAMSECRET", "JARSECRET", "REFERERSECRET", "REDIRSECRET",
}

// jsonText is v as the html report embeds it: encoding/json, HTML-escaped.
func jsonText(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

// renderHTMLSecretReport renders htmlReportSecretItems through the buffered or
// the streaming generator and returns the report.
func renderHTMLSecretReport(t *testing.T, streaming bool, meta HTMLReportMeta) string {
	t.Helper()
	items := htmlReportSecretItems()
	out := filepath.Join(t.TempDir(), "report.html")
	if streaming {
		produce := func(emit func(any) error) error {
			for _, item := range items {
				if err := emit(item); err != nil {
					return err
				}
			}
			return nil
		}
		require.NoError(t, GenerateHTMLReportStreaming(produce, out, meta))
	} else {
		require.NoError(t, GenerateHTMLReport(items, out, meta))
	}
	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	return string(raw)
}

// assertHTMLSecretReportRedacted checks a default rendering of
// htmlReportSecretItems: no marker anywhere, and every redacted field still
// has its shape — names, paths and benign values survive.
func assertHTMLSecretReportRedacted(t *testing.T, html string) {
	t.Helper()
	for _, secret := range htmlReportSecrets {
		if strings.Contains(html, secret) {
			t.Errorf("HTML report leaks %s", secret)
		}
	}
	if !strings.Contains(html, "text/html") {
		t.Error("a non-credential header must survive redaction")
	}
	if !strings.Contains(html, "redacted") {
		t.Error("HTML report must carry the redaction placeholder")
	}
	// The viewer template itself mentions text/html, so the rest pins each
	// value to the field it belongs to, encoded the way the report embeds it.
	placeholder := jsonText(t, redact.Placeholder)
	for _, c := range []struct{ what, want string }{
		{"the Accept header", `"Accept":["text/html"]`},
		{"request_authorization", `"request_authorization":` + placeholder},
		{"path", `"path":` + jsonText(t, "/keep-path/r?api_key=%3Credacted%3E&view=keep-path-view")},
		{"the Referer header", `"Referer":[` + jsonText(t, "https://app.test/keep-referer/from?token=%3Credacted%3E") + `]`},
		{"the Location header", `"Location":[` + jsonText(t, "/keep-location/cb?access_token=%3Credacted%3E&state=keep-location-state") + `]`},
		{"the sensitive url parameter", `{"name":"api_key","type":"url","value":` + placeholder + `}`},
		{"the cookie parameter", `{"name":"theme","type":"cookie","value":` + placeholder + `}`},
		{"the benign parameter", `{"name":"page","type":"url","value":"2"}`},
	} {
		if !strings.Contains(html, c.want) {
			t.Errorf("%s: report lacks %s", c.what, c.want)
		}
	}
}

// assertHTMLSecretReportRaw checks a NoRedact rendering of
// htmlReportSecretItems: every marker is there, and both items are embedded
// exactly as they marshal.
func assertHTMLSecretReportRaw(t *testing.T, html string) {
	t.Helper()
	for _, secret := range htmlReportSecrets {
		if !strings.Contains(html, secret) {
			t.Errorf("NoRedact must keep the raw evidence (%s missing)", secret)
		}
	}
	for i, item := range htmlReportSecretItems() {
		if !strings.Contains(html, jsonText(t, item)) {
			t.Errorf("NoRedact must embed item %d untouched", i)
		}
	}
}

// htmlReportRedactMeta names X-Op-Header as an operator header. It is redacted
// only when named: without it OPHDRSECRET stays, and HDRSECRET is a substring
// of that marker.
func htmlReportRedactMeta() HTMLReportMeta {
	return HTMLReportMeta{RedactHeaders: map[string]struct{}{"x-op-header": {}}}
}

// The html report embeds findings and http_records; both carry <redacted>
// instead of credentials by default, and NoRedact keeps them.
func TestHTMLReportRedactsEvidence(t *testing.T) {
	assertHTMLSecretReportRedacted(t, renderHTMLSecretReport(t, false, htmlReportRedactMeta()))
	assertHTMLSecretReportRaw(t, renderHTMLSecretReport(t, false, HTMLReportMeta{NoRedact: true}))
}

// The streaming generator shares the array writer, so it redacts the same way.
func TestHTMLReportStreamingRedactsEvidence(t *testing.T) {
	assertHTMLSecretReportRedacted(t, renderHTMLSecretReport(t, true, htmlReportRedactMeta()))
	assertHTMLSecretReportRaw(t, renderHTMLSecretReport(t, true, HTMLReportMeta{NoRedact: true}))
}

// The record helpers behind path, parameters and the URL-valued headers: what
// each one masks, and that a field with nothing to mask keeps its bytes.
func TestRedactReportRecordFields(t *testing.T) {
	path := func(d map[string]json.RawMessage) bool { return redactReportStringField(d, "f", redact.URL) }
	params := func(d map[string]json.RawMessage) bool { return redactReportParamsField(d, "f") }
	location := func(d map[string]json.RawMessage) bool { return redactReportHeadersField(d, "f", nil, "location") }
	referer := func(d map[string]json.RawMessage) bool { return redactReportHeadersField(d, "f", nil, "referer") }

	cases := []struct {
		name string
		run  func(map[string]json.RawMessage) bool
		in   string
		want string // "" when the field must keep its original bytes
		// keeps, when set, must appear in the output byte for byte.
		keeps string
	}{
		{name: "path/sensitive query value", run: path,
			in: `"/r?api_key=S&page=2"`, want: `"/r?api_key=%3Credacted%3E&page=2"`},
		{name: "path/nothing sensitive", run: path, in: `"/r?page=2"`},
		{name: "path/no query", run: path, in: `"/r"`},
		{name: "path/not a string", run: path, in: `42`},

		{name: "parameters/sensitive name", run: params,
			in:   `[{"name":"api_key","value":"S","type":"url"}]`,
			want: `[{"name":"api_key","value":"<redacted>","type":"url"}]`},
		{name: "parameters/cookie with a plain name", run: params,
			in:   `[{"name":"theme","value":"S","type":"cookie"}]`,
			want: `[{"name":"theme","value":"<redacted>","type":"cookie"}]`},
		{name: "parameters/unknown keys survive", run: params,
			in:   `[{"name":"token","value":"S","type":"url","value_start":9,"zz_new":{"a":[1]}}]`,
			want: `[{"name":"token","value":"<redacted>","type":"url","value_start":9,"zz_new":{"a":[1]}}]`},
		{name: "parameters/untouched entry keeps its bytes", run: params,
			in:    `[{"name":"sid","value":"S","type":"cookie"},{"zz_new":1,"value":"2","name":"page","type":"url"}]`,
			want:  `[{"name":"sid","value":"<redacted>","type":"cookie"},{"zz_new":1,"value":"2","name":"page","type":"url"}]`,
			keeps: `{"zz_new":1,"value":"2","name":"page","type":"url"}`},
		{name: "parameters/benign", run: params, in: `[{"name":"page","value":"2","type":"url"}]`},
		{name: "parameters/no value", run: params, in: `[{"name":"token","type":"url"}]`},
		{name: "parameters/empty value", run: params, in: `[{"name":"token","value":"","type":"url"}]`},
		{name: "parameters/value not a string", run: params, in: `[{"name":"token","value":7,"type":"url"}]`},
		{name: "parameters/name not a string", run: params, in: `[{"name":null,"value":"S","type":"cookie"}]`},
		{name: "parameters/entry not an object", run: params, in: `["token=S"]`},
		{name: "parameters/not an array", run: params, in: `{"name":"token","value":"S"}`},

		{name: "headers/Location query", run: location,
			in:   `{"Location":["/cb?access_token=S&state=k"]}`,
			want: `{"Location":["/cb?access_token=%3Credacted%3E&state=k"]}`},
		{name: "headers/lowercase location", run: location,
			in:   `{"location":["https://a.test/cb?code=S"]}`,
			want: `{"location":["https://a.test/cb?code=%3Credacted%3E"]}`},
		{name: "headers/Location with nothing sensitive", run: location, in: `{"Location":["/next?page=2"]}`},
		{name: "headers/Referer query", run: referer,
			in:   `{"Referer":["https://a.test/p?token=S"],"Accept":["*/*"]}`,
			want: `{"Referer":["https://a.test/p?token=%3Credacted%3E"],"Accept":["*/*"]}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			data := map[string]json.RawMessage{"f": json.RawMessage(c.in)}
			changed := c.run(data)
			got := string(data["f"])
			if c.want == "" {
				assert.False(t, changed)
				assert.Equal(t, c.in, got, "a field with nothing to mask keeps its original bytes")
				return
			}
			assert.True(t, changed)
			assert.JSONEq(t, c.want, got)
			if c.keeps != "" {
				assert.Contains(t, got, c.keeps)
			}
		})
	}
}

// Anything the redactor cannot parse, or has no rule for, is embedded as is.
func TestRedactReportItemJSONPassThrough(t *testing.T) {
	cases := map[string]string{
		"invalid JSON":          `{"type":"finding","data":`,
		"unknown envelope type": `{"type":"scan","data":{"url":"https://app.test/x?token=SCANSECRET"}}`,
		"headers not an object": `{"type":"http_record","data":{"request_headers":"Authorization: Bearer RAWSECRET"}}`,
		// Keys deliberately out of order: a re-marshal would sort them.
		"record with nothing to redact": `{"type":"http_record","data":{"url":"https://app.test/a?page=2","path":"/a?page=2",` +
			`"parameters":[{"value":"2","name":"page","type":"url"}],"request_headers":{"Referer":["https://app.test/"]},` +
			`"response_headers":{"Location":["/b?page=3"]}}}`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, in, string(redactReportItemJSON([]byte(in), nil)))
		})
	}
}
