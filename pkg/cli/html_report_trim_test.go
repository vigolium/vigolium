package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/output"
)

// Both record payloads of an export hand their bodies to the report.
var (
	_ output.ReportRecord = (*database.HTTPRecord)(nil)
	_ output.ReportRecord = database.RecordWithHostFacts{}
)

// opaqueEnvelope marshals like the envelope it wraps but hides what is inside,
// so the report has to marshal, redact and trim it as JSON.
type opaqueEnvelope struct{ env exportEnvelope }

func (o opaqueEnvelope) MarshalJSON() ([]byte, error) { return json.Marshal(o.env) }

// reportTrimRecord is a record with every kind of field the report redacts.
func reportTrimRecord(contentType, reqBody, respBody string) *database.HTTPRecord {
	at := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	return &database.HTTPRecord{
		UUID: "rec", ProjectUUID: "p", Scheme: "https", Hostname: "app.test", Port: 443,
		Method: "POST", Path: "/x?token=SECRET1&q=<b>&z=1", URL: "https://app.test/x?token=SECRET1&q=<b>&z=1",
		HTTPVersion: "HTTP/1.1", RequestContentType: "application/json", RequestAuthorization: "Bearer SECRET2",
		StatusCode: 302, HasResponse: true, ResponseContentType: contentType,
		ResponseTitle: "caf\u00e9 \u2028 <title>", ResponseLocation: "/cb?access_token=SECRET3",
		Parameters: []database.EmbeddedParam{{Name: "token", Value: "SECRET1", Type: "url"}, {Name: "z", Value: "1", Type: "url"}},
		Technology: []string{"nginx"}, SentAt: at, CreatedAt: at,
		RawRequest: []byte("POST /x?token=SECRET1 HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer SECRET2\r\n" +
			"X-Op: SECRET4\r\nCookie: sid=SECRET5\r\nReferer: https://app.test/?token=SECRET6\r\n\r\n" + reqBody),
		RawResponse: []byte("HTTP/1.1 302 Found\r\nSet-Cookie: sid=SECRET7\r\nLocation: /cb?access_token=SECRET3\r\n\r\n" + respBody),
	}
}

// A record's bodies are trimmed before they are encoded. The report, and the
// tally of what was trimmed, must be what encoding the whole record first and
// trimming its JSON gives.
func TestHTMLReportTrimsBeforeEncodingIdentically(t *testing.T) {
	const bodyCap = 32 * 1024
	noResponse := reportTrimRecord("", "", "")
	noResponse.HasResponse = false
	noRaw := reportTrimRecord("text/html", "", "")
	noRaw.RawRequest, noRaw.RawResponse = nil, nil
	plain := reportTrimRecord("text/html", "a=1", "<html>&\u2028</html>")

	records := []any{
		plain,
		noResponse,
		noRaw,
		reportTrimRecord("text/html", "", ""),
		reportTrimRecord("text/html; charset=utf-8", "", strings.Repeat("a", bodyCap)),
		reportTrimRecord("text/html", "", strings.Repeat("a", bodyCap+1)),
		// A multibyte character straddles the cap.
		reportTrimRecord("text/html", strings.Repeat("b", 3*bodyCap), "a"+strings.Repeat("é", bodyCap)),
		reportTrimRecord("text/plain", "\xff\xfe\x00", "\xff\xfe"+strings.Repeat("\x80", bodyCap)),
		reportTrimRecord("image/png", "", "\x89PNG\x00\x01"),
		reportTrimRecord("", "", "\x89PNG\x00\x01"),
		reportTrimRecord("", "", "plain text"),
		// A content type that is not valid UTF-8 ends up in the trim note.
		reportTrimRecord("image/\xffx\xfe<&>", "", "bytes"),
		database.RecordWithHostFacts{
			Record: reportTrimRecord("text/html", "a=1", strings.Repeat("c", 2*bodyCap)),
			Facts:  database.HostFacts{A: []string{"192.0.2.1"}},
		},
	}
	// Enough text to use up the report's 32 MB body budget, then records that
	// find it exhausted, request bodies that still fit included.
	for range 1024 {
		records = append(records, reportTrimRecord("text/html", "", strings.Repeat("d", bodyCap-7)))
	}
	for range 3 {
		records = append(records, reportTrimRecord("text/html", "fits", strings.Repeat("e", 2*bodyCap)))
	}

	var fast, reference []any
	for i, r := range records {
		env := exportEnvelope{Type: "http_record", Data: r}
		finding := exportEnvelope{Type: "finding", Data: &database.Finding{
			ID: int64(i), URL: "https://app.test/?token=SECRET1", Request: "GET / HTTP/1.1\r\nCookie: a=SECRET5\r\n\r\n",
		}}
		fast = append(fast, env, finding)
		reference = append(reference, opaqueEnvelope{env}, finding)
	}

	for _, noRedact := range []bool{false, true} {
		var trims []output.ReportTrimInfo
		meta := output.HTMLReportMeta{
			GeneratedAt: "2026-06-15T00:00:00.000Z", NoRedact: noRedact,
			RedactHeaders: map[string]struct{}{"x-op": {}},
			OnTrim:        func(i output.ReportTrimInfo) { trims = append(trims, i) },
		}
		render := func(name string, items []any) []byte {
			path := filepath.Join(t.TempDir(), name)
			require.NoError(t, output.GenerateHTMLReport(items, path, meta))
			b, err := os.ReadFile(path)
			require.NoError(t, err)
			return b
		}
		got, want := render("fast.html", fast), render("reference.html", reference)
		// Not require.Equal: a failure would diff two 45 MB strings.
		require.True(t, bytes.Equal(want, got), "report differs (no-redact=%v)", noRedact)
		require.Equal(t, noRedact, bytes.Contains(got, []byte("SECRET")))
		require.Len(t, trims, 2)
		require.Equal(t, trims[1], trims[0])
		require.Greater(t, trims[0].BodiesTruncated, 3)
		require.Greater(t, trims[0].BodiesDropped, 5)
	}
}
