package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/internal/atomicfile"
	"github.com/vigolium/vigolium/pkg/cli/internal/clicommon"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/output"
)

// seedRecordWithBodies inserts one http_record carrying raw request/response
// bytes, so the omit-response and report-trim behavior can be asserted.
func seedRecordWithBodies(t *testing.T, db *database.DB, suffix string) {
	t.Helper()
	ctx := context.Background()
	_, err := db.NewInsert().Model(&database.HTTPRecord{
		UUID:                "rec-" + suffix,
		Scheme:              "http",
		Hostname:            suffix + ".example",
		Port:                80,
		Method:              "GET",
		Path:                "/" + suffix,
		URL:                 "http://" + suffix + ".example/" + suffix,
		HTTPVersion:         "HTTP/1.1",
		RequestHash:         "rhash-" + suffix,
		StatusCode:          200,
		ResponseContentType: "text/html",
		HasResponse:         true,
		RawRequest:          []byte("GET /" + suffix + " HTTP/1.1\r\nHost: " + suffix + ".example\r\n\r\n"),
		RawResponse:         []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>RAWBODYMARKER-" + suffix + "</html>"),
	}).Exec(ctx)
	require.NoError(t, err)
}

// streamJSONLExport must keep the raw request/response bytes when omitResponse is
// false (full JSONL fidelity) and drop them — while keeping the metadata — when
// omitResponse is true (the report path).
func TestStreamJSONLExportOmitResponse(t *testing.T) {
	ctx := context.Background()
	db := newExportTestDB(t)
	seedRecordWithBodies(t, db, "alpha")

	t.Run("full fidelity keeps raw bytes", func(t *testing.T) {
		var buf bytes.Buffer
		counts, err := streamJSONLExport(ctx, db, &buf, false, "")
		require.NoError(t, err)
		require.Positive(t, counts.total)
		out := buf.String()
		assert.Contains(t, out, "\"raw_request\"")
		assert.Contains(t, out, "\"raw_response\"")
		// The record metadata is always present.
		assert.Contains(t, out, "http://alpha.example/alpha")
	})

	t.Run("omit-response drops raw bytes but keeps metadata", func(t *testing.T) {
		var buf bytes.Buffer
		counts, err := streamJSONLExport(ctx, db, &buf, true, "")
		require.NoError(t, err)
		require.Positive(t, counts.total)
		out := buf.String()
		assert.NotContains(t, out, "\"raw_request\"")
		assert.NotContains(t, out, "\"raw_response\"")
		assert.NotContains(t, out, "RAWBODYMARKER")
		assert.Contains(t, out, "http://alpha.example/alpha")
	})
}

// The streaming HTML generator must produce a byte-identical report to the
// legacy materialized generator over the same data (fixed GeneratedAt removes
// the only nondeterministic field). The report keeps the derived response_body
// (base64) for the viewer; it only drops the redundant raw_request/raw_response
// concatenated copies. The marker lives inside the body, so it never appears as
// a literal in the report (base64 when kept, absent when the body is dropped) —
// the body-presence guard is TestGenerateReportFromDBHTMLKeepsResponseBody.
func TestGenerateHTMLReportStreamingParity(t *testing.T) {
	ctx := context.Background()
	db := newExportTestDB(t)
	seedRecordWithBodies(t, db, "alpha")
	seedRecordWithBodies(t, db, "bravo")
	seedFindingAndRecord(t, db, "", "charlie")

	meta := output.HTMLReportMeta{
		Title:       "Parity Report",
		Version:     "test",
		GeneratedAt: "2026-06-15T00:00:00.000Z", // fixed → deterministic output
	}

	for _, omit := range []bool{false, true} {
		omit := omit
		name := "keep-raw"
		if omit {
			name = "omit-raw"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()

			legacyItems, err := queryExportData(ctx, db, exportQuery{scope: topExportScope(), omitResponse: omit})
			require.NoError(t, err)
			legacyPath := filepath.Join(dir, "legacy.html")
			require.NoError(t, output.GenerateHTMLReport(legacyItems, legacyPath, meta))

			streamPath := filepath.Join(dir, "stream.html")
			produce := func(emit func(any) error) error {
				return streamExportData(ctx, db, exportQuery{scope: topExportScope(), omitResponse: omit}, emit)
			}
			require.NoError(t, output.GenerateHTMLReportStreaming(produce, streamPath, meta))

			legacy, err := os.ReadFile(legacyPath)
			require.NoError(t, err)
			stream, err := os.ReadFile(streamPath)
			require.NoError(t, err)

			assert.Equal(t, string(legacy), string(stream),
				"streaming HTML report must be byte-identical to the legacy materialized report")
			// The redundant raw_request/raw_response concatenated copies are
			// dropped; the body survives only as the base64 response_body field,
			// so the marker never appears as a literal regardless of omit.
			assert.NotContains(t, string(stream), "RAWBODYMARKER")
		})
	}
}

// reportEntryByFormat returns the reportFormats entry for the given format, so
// tests exercise the exact production wiring (generator + streaming + any
// omit-response coupling) instead of re-deriving it.
func reportEntryByFormat(t *testing.T, format string) reportFormatEntry {
	t.Helper()
	for _, rf := range reportFormats {
		if rf.format == format {
			return rf
		}
	}
	t.Fatalf("no reportFormats entry for %q", format)
	return reportFormatEntry{}
}

// generateReportFromDB for the html format must embed the derived response_body
// (base64) so the report's traffic detail pane is not blank. Regression: an
// earlier perf change (c65a022) marked the html entry forceOmitResponse, which
// excluded the raw_request/raw_response columns from the query. The report
// viewer renders the response body from the derived response_body field, which
// HTTPRecord.MarshalJSON parses out of those same raw bytes — so excluding the
// columns silently blanked every response in the report. A default
// `vigolium scan --format html` run passes omitResponse=false and must keep it.
func TestGenerateReportFromDBHTMLKeepsResponseBody(t *testing.T) {
	ctx := context.Background()
	db := newExportTestDB(t)
	seedRecordWithBodies(t, db, "alpha")

	htmlRF := reportEntryByFormat(t, "html")

	dir := t.TempDir()
	outPath := filepath.Join(dir, "report.html")
	require.NoError(t, generateReportFromDB(ctx, db, outPath, false, "", "", htmlRF, nil))

	data, err := os.ReadFile(outPath)
	require.NoError(t, err)

	wantBody := base64.StdEncoding.EncodeToString([]byte("<html>RAWBODYMARKER-alpha</html>"))
	assert.Contains(t, string(data), wantBody,
		"HTML report must embed the response body (base64) so the traffic detail is not blank")
}

// GenerateHTMLReportStreaming stages to a temp file and renames on success, so a
// successful run leaves exactly the report at the destination and no leftover
// temp siblings in the directory.
func TestGenerateHTMLReportStreamingAtomic(t *testing.T) {
	ctx := context.Background()
	db := newExportTestDB(t)
	seedRecordWithBodies(t, db, "alpha")

	dir := t.TempDir()
	outPath := filepath.Join(dir, "report.html")
	produce := func(emit func(any) error) error {
		return streamExportData(ctx, db, exportQuery{scope: topExportScope(), omitResponse: true}, emit)
	}
	require.NoError(t, output.GenerateHTMLReportStreaming(produce, outPath, output.HTMLReportMeta{
		GeneratedAt: "2026-06-15T00:00:00.000Z",
	}))

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	require.Equal(t, []string{"report.html"}, names,
		"only the final report should remain (no leftover temp file): got %v", names)
	for _, n := range names {
		assert.False(t, strings.HasSuffix(n, ".tmp"), "temp file leaked: %s", n)
	}
}

// --- WP4: strict reads and atomic publication -------------------------------

// A read failure anywhere in the stream must abort the export. The old code
// warned on stderr and returned nil, so a database it could not read produced a
// well-formed, successful, silently-incomplete artifact.
func TestStreamExportFailsOnClosedDB(t *testing.T) {
	ctx := context.Background()
	db := newExportTestDB(t)
	seedRecordWithBodies(t, db, "alpha")
	seedFindingAndRecord(t, db, "", "bravo")

	require.NoError(t, db.Close())

	var buf bytes.Buffer
	_, err := streamJSONLExport(ctx, db, &buf, false, "")
	require.Error(t, err, "a closed database must fail the export, not produce an empty one")
	assert.Contains(t, err.Error(), "export scans")
}

// The findings table specifically: an export whose findings cannot be read used
// to publish records-only output that reads exactly like a clean scan.
func TestStreamExportFailsOnUnreadableFindings(t *testing.T) {
	ctx := context.Background()
	db := newExportTestDB(t)
	seedFindingAndRecord(t, db, "", "alpha")

	_, err := db.NewRaw("DROP TABLE findings").Exec(ctx)
	require.NoError(t, err)

	var buf bytes.Buffer
	_, err = streamJSONLExport(ctx, db, &buf, false, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "findings")
}

// exportJSONL's -o path stages and renames, so a failed read leaves the previous
// export intact instead of a truncated file with a plausible name.
func TestExportJSONLKeepsPreviousFileOnFailure(t *testing.T) {
	ctx := context.Background()
	db := newExportTestDB(t)
	seedRecordWithBodies(t, db, "alpha")

	dir := t.TempDir()
	out := filepath.Join(dir, "export.jsonl")
	require.NoError(t, os.WriteFile(out, []byte("old\n"), 0o644))

	require.NoError(t, db.Close())

	r := &exportRun{db: db}
	_, err := r.exportJSONL(ctx, out)
	require.Error(t, err)

	data, rerr := os.ReadFile(out)
	require.NoError(t, rerr)
	assert.Equal(t, "old\n", string(data), "a failed export must not replace the previous file")

	entries, rerr := os.ReadDir(dir)
	require.NoError(t, rerr)
	for _, e := range entries {
		assert.False(t, strings.HasSuffix(e.Name(), ".tmp"), "staging file leaked: %s", e.Name())
	}
}

// A successful exportJSONL -o still publishes exactly one file with the content.
func TestExportJSONLPublishesOutput(t *testing.T) {
	ctx := context.Background()
	db := newExportTestDB(t)
	seedRecordWithBodies(t, db, "alpha")

	dir := t.TempDir()
	out := filepath.Join(dir, "export.jsonl")
	r := &exportRun{db: db}
	files, err := r.exportJSONL(ctx, out)
	require.NoError(t, err)
	require.Len(t, files, 1)

	counts := countEnvelopeTypes(t, mustReadFile(t, out))
	assert.Equal(t, 1, counts["http_record"])

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "only the published file should remain")
}

// db export -o is atomic too: writeDBExport is the whole iteration, so a query
// failure mid-run keeps the previous artifact.
func TestDBExportAtomic(t *testing.T) {
	origFormat, origOutput := exportFormat, exportOutput
	t.Cleanup(func() { exportFormat, exportOutput = origFormat, origOutput })

	ctx := context.Background()
	db := newExportTestDB(t)
	seedRecordWithBodies(t, db, "alpha")

	clicommon.ResetProjectResolutionForTest()
	t.Cleanup(clicommon.ResetProjectResolutionForTest)
	clicommon.PinProjectUUID("")

	dir := t.TempDir()
	out := filepath.Join(dir, "records.csv")
	require.NoError(t, os.WriteFile(out, []byte("old\n"), 0o644))
	exportFormat, exportOutput = "csv", out

	t.Run("a good run publishes", func(t *testing.T) {
		require.NoError(t, atomicfile.WriteFile(out, 0o666, func(w *bufio.Writer) error {
			return writeDBExport(ctx, db, nil, nil, w)
		}))
		data := string(mustReadFile(t, out))
		assert.Contains(t, data, "uuid,hostname")
		assert.Contains(t, data, "alpha.example")
	})

	t.Run("a failed run keeps the published file", func(t *testing.T) {
		before := mustReadFile(t, out)
		require.NoError(t, db.Close())
		err := atomicfile.WriteFile(out, 0o666, func(w *bufio.Writer) error {
			return writeDBExport(ctx, db, nil, nil, w)
		})
		require.Error(t, err)
		assert.Equal(t, string(before), string(mustReadFile(t, out)))
	})
}

// A bundle without its HTML report is not the deliverable. The render failure
// used to be a stderr warning next to a published archive and an exit code of 0.
func TestExportBundleRequiresHTML(t *testing.T) {
	ctx := context.Background()
	db := newExportTestDB(t)
	seedRecordWithBodies(t, db, "alpha")

	dir := t.TempDir()
	out := filepath.Join(dir, "bundle.tar.gz")
	require.NoError(t, os.WriteFile(out, []byte("previous-archive"), 0o644))

	orig := renderBundleHTML
	t.Cleanup(func() { renderBundleHTML = orig })
	renderBundleHTML = func(output.ReportItemProducer, string, output.HTMLReportMeta) error {
		return errors.New("template blew up")
	}

	r := &exportRun{db: db}
	_, err := r.exportBundle(ctx, out)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "report.html")

	assert.Equal(t, "previous-archive", string(mustReadFile(t, out)),
		"a bundle that could not be rendered must not replace the previous archive")
}

// The same guarantee for a failure that happens partway through the member
// stream: an unreadable session directory aborts the archive, and the previous
// bytes survive.
func TestExportBundleKeepsPreviousOnSessionFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the directory mode this test relies on")
	}
	origUUIDs := topExportScanUUIDs
	t.Cleanup(func() { topExportScanUUIDs = origUUIDs })

	ctx := context.Background()
	db := newExportTestDB(t)
	seedRecordWithBodies(t, db, "alpha")

	sessions := t.TempDir()
	blocked := filepath.Join(sessions, "sess-1")
	require.NoError(t, os.MkdirAll(blocked, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(blocked, "notes.txt"), []byte("x"), 0o600))
	require.NoError(t, os.Chmod(blocked, 0o000))
	t.Cleanup(func() { _ = os.Chmod(blocked, 0o700) })

	dir := t.TempDir()
	out := filepath.Join(dir, "bundle.tar.gz")
	require.NoError(t, os.WriteFile(out, []byte("previous-archive"), 0o644))

	topExportScanUUIDs = []string{"sess-1"}
	items, err := queryExportData(ctx, db, topExportQuery(""))
	require.NoError(t, err)

	_, err = writeBundleStream(io.Discard, "bundle", output.ReplayItems(items), output.HTMLReportMeta{
		GeneratedAt: "2026-06-15T00:00:00.000Z",
	}, sessions, "")
	require.Error(t, err, "an unreadable session directory must fail the bundle")

	// And through the published path, which is what protects the artifact.
	writeErr := atomicfile.WriteFile(out, 0o666, func(w *bufio.Writer) error {
		_, werr := writeBundleStream(w, "bundle", output.ReplayItems(items), output.HTMLReportMeta{
			GeneratedAt: "2026-06-15T00:00:00.000Z",
		}, sessions, "")
		return werr
	})
	require.Error(t, writeErr)
	assert.Equal(t, "previous-archive", string(mustReadFile(t, out)))
}

// --no-url-dedup emits every stored exchange; the default collapses same-URL
// exchanges to the first one.
func TestStreamHTTPRecordsNoURLDedup(t *testing.T) {
	orig := topExportNoURLDedup
	t.Cleanup(func() { topExportNoURLDedup = orig })

	ctx := context.Background()
	db := newExportTestDB(t)
	for _, suffix := range []string{"one", "two"} {
		_, err := db.NewInsert().Model(&database.HTTPRecord{
			UUID:        "rec-" + suffix,
			Scheme:      "http",
			Hostname:    "dup.example",
			Port:        80,
			Method:      "GET",
			Path:        "/same",
			URL:         "http://dup.example/same",
			HTTPVersion: "HTTP/1.1",
			RequestHash: "rhash-" + suffix,
		}).Exec(ctx)
		require.NoError(t, err)
	}

	count := func() int {
		n := 0
		require.NoError(t, streamHTTPRecords(ctx, db, topExportQuery(""), func(string, any) error {
			n++
			return nil
		}))
		return n
	}

	topExportNoURLDedup = false
	assert.Equal(t, 1, count(), "same-URL exchanges collapse by default")

	topExportNoURLDedup = true
	assert.Equal(t, 2, count(), "--no-url-dedup emits every stored exchange")
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return data
}
