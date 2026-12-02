package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/pkg/cli/internal/clicommon"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/output"
)

// dbExportTextFormats are the db export formats writeDBExport renders to one
// stream (fs and bundle write their own files).
var dbExportTextFormats = []string{"jsonl", "nuclei", "json", "raw", "csv", "markdown", "markdown-table"}

// seedDBExportPagingRecords stores n records with bodies under project, two of
// every three sharing a created_at second so the uuid tie-breaker decides the
// order, and links a finding to every other record.
func seedDBExportPagingRecords(t *testing.T, db *database.DB, project string, n int) {
	t.Helper()
	ctx := context.Background()
	base := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	for i := 0; i < n; i++ {
		suffix := fmt.Sprintf("%02d", i)
		_, err := db.NewInsert().Model(&database.HTTPRecord{
			UUID:                "rec-" + suffix,
			ProjectUUID:         project,
			Scheme:              "http",
			Hostname:            "host" + suffix + ".example",
			Port:                80,
			Method:              "GET",
			Path:                "/p" + suffix,
			URL:                 "http://host" + suffix + ".example/p" + suffix,
			HTTPVersion:         "HTTP/1.1",
			RequestHash:         "rhash-" + suffix,
			StatusCode:          200 + i,
			ResponseContentType: "text/html",
			HasResponse:         true,
			Source:              "seed",
			RawRequest:          []byte("GET /p" + suffix + " HTTP/1.1\r\nHost: host" + suffix + ".example\r\n\r\n"),
			RawResponse:         []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>BODY-" + suffix + "</html>"),
			CreatedAt:           base.Add(time.Duration(i/3) * time.Second),
			SentAt:              base,
		}).Exec(ctx)
		require.NoError(t, err)
		if i%2 == 0 {
			require.NoError(t, database.NewRepository(db).SaveFindingDirect(ctx, &database.Finding{
				ProjectUUID:     project,
				HTTPRecordUUIDs: []string{"rec-" + suffix},
				ModuleID:        "mod-" + suffix,
				ModuleName:      "Module " + suffix,
				Severity:        "high",
				Confidence:      "firm",
				FindingHash:     "hash-" + suffix,
				URL:             "http://host" + suffix + ".example/p" + suffix,
				Hostname:        "host" + suffix + ".example",
				FoundAt:         base.Add(time.Duration(i) * time.Minute),
			}))
		}
	}
}

// withDBExportGlobals pins the db export flag globals a writeDBExport call
// reads, restoring them afterwards.
func withDBExportGlobals(t *testing.T) {
	t.Helper()
	prevF, prevO, prevT, prevL, prevOff, prevU, prevS := exportFormat, exportOutput, globalTable, exportLimit, exportOffset, exportRecordUUID, dbSearch
	t.Cleanup(func() {
		exportFormat, exportOutput, globalTable, exportLimit, exportOffset, exportRecordUUID, dbSearch = prevF, prevO, prevT, prevL, prevOff, prevU, prevS
	})
	exportOutput, globalTable, exportLimit, exportOffset, exportRecordUUID, dbSearch = "", "", 0, 0, "", ""
	clicommon.ResetProjectResolutionForTest()
	t.Cleanup(clicommon.ResetProjectResolutionForTest)
	clicommon.PinProjectUUID("")
}

// dbExportSourceOf is the paged selection filters names, as writeDBExport
// builds it.
func dbExportSourceOf(db *database.DB, filters database.QueryFilters) *dbExportSource {
	return &dbExportSource{pager: database.NewQueryBuilder(db, filters).Pager(dbExportPageSize)}
}

var exportDateLine = regexp.MustCompile(`"export_date": "[^"]*"`)

// withDBExportPaging sets the page size and records every page read.
func withDBExportPaging(t *testing.T, size int) *[]int {
	t.Helper()
	prevSize, prevHook := dbExportPageSize, dbExportPageRead
	t.Cleanup(func() { dbExportPageSize, dbExportPageRead = prevSize, prevHook })
	var pages []int
	dbExportPageSize = size
	dbExportPageRead = func(n int) { pages = append(pages, n) }
	return &pages
}

// db export writes every format from pages of the selection, never from the
// whole of it: N records through a page size smaller than N produce the same
// bytes a single page does, and no page holds more than the page size.
func TestDBExportStreamsInPages(t *testing.T) {
	withDBExportGlobals(t)
	db := newExportTestDB(t)
	const n = 11
	seedDBExportPagingRecords(t, db, "", n)

	for _, format := range dbExportTextFormats {
		t.Run(format, func(t *testing.T) {
			withDBExportPaging(t, n+100)
			whole, count := renderDBExport(t, db, format)
			require.Equal(t, n, count)

			pages := withDBExportPaging(t, 3)
			paged, count := renderDBExport(t, db, format)
			require.Equal(t, n, count, "the receipt counts every record")
			require.Equal(t, whole, paged, "paging must not change a byte")
			require.Equal(t, []int{3, 3, 3, 2}, *pages, "11 records are read as pages of at most 3")
		})
	}
}

// The paged output is the right output, not merely a stable one: every record
// once, newest first with the uuid deciding ties, and every linked finding
// once after them.
func TestDBExportPagedJSONLContent(t *testing.T) {
	withDBExportGlobals(t)
	db := newExportTestDB(t)
	seedDBExportPagingRecords(t, db, "", 11)
	withDBExportPaging(t, 2)

	out, _ := renderDBExport(t, db, "jsonl")
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var env struct {
			Type string `json:"type"`
			Data struct {
				UUID     string `json:"uuid"`
				ModuleID string `json:"module_id"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal([]byte(line), &env))
		got = append(got, env.Type+":"+env.Data.UUID+env.Data.ModuleID)
	}
	require.Equal(t, []string{
		"http_record:rec-10", "http_record:rec-09", "http_record:rec-08", "http_record:rec-07",
		"http_record:rec-06", "http_record:rec-05", "http_record:rec-04", "http_record:rec-03",
		"http_record:rec-02", "http_record:rec-01", "http_record:rec-00",
		"finding:mod-10", "finding:mod-08", "finding:mod-06", "finding:mod-04", "finding:mod-02", "finding:mod-00",
	}, got)

	// --limit/--offset are a window over the same order, and the findings
	// follow the window.
	exportLimit, exportOffset = 4, 3
	out, count := renderDBExport(t, db, "jsonl")
	require.Equal(t, 4, count)
	require.Equal(t, map[string]int{"http_record": 4, "finding": 2}, countEnvelopeTypes(t, []byte(out)))
	require.Contains(t, out, `"uuid":"rec-07"`)
	require.Contains(t, out, `"uuid":"rec-04"`)
	require.NotContains(t, out, `"uuid":"rec-03"`)
	require.NotContains(t, out, `"uuid":"rec-08"`)

	// --offset alone: SQLite takes OFFSET only after a LIMIT, which a bare
	// --offset used to omit.
	exportLimit, exportOffset = 0, 9
	out, count = renderDBExport(t, db, "jsonl")
	require.Equal(t, 2, count)
	require.Equal(t, map[string]int{"http_record": 2, "finding": 1}, countEnvelopeTypes(t, []byte(out)))
	require.Contains(t, out, `"module_id":"mod-00"`)
}

// --uuid naming a record outside the other filters is still an error that
// writes nothing: the first page is read before the first byte.
func TestDBExportUUIDNotFoundWritesNothing(t *testing.T) {
	withDBExportGlobals(t)
	db := newExportTestDB(t)
	seedDBExportPagingRecords(t, db, "", 3)
	withDBExportPaging(t, 1)
	exportRecordUUID, exportOffset = "rec-01", 1
	for _, format := range []string{"json", "csv", "markdown-table"} {
		exportFormat = format
		var buf bytes.Buffer
		_, err := writeDBExportCounted(context.Background(), db, nil, nil, &buf)
		require.ErrorContains(t, err, "not found", format)
		require.Zero(t, buf.Len(), "%s wrote output for a missing record", format)
	}
}

// The bundle streams too: its records are read in pages, its data.jsonl and
// report.html are staged on disk rather than built in memory, and a report
// that cannot be rendered still keeps the previous archive.
func TestDBExportBundleStreamsInPages(t *testing.T) {
	withDBExportGlobals(t)
	db := newExportTestDB(t)
	seedDBExportPagingRecords(t, db, "", 11)
	pages := withDBExportPaging(t, 3)

	out := filepath.Join(t.TempDir(), "bundle.tar.gz")
	exportOutput = out
	stats, err := exportDBBundle(context.Background(), db, "")
	require.NoError(t, err)
	require.Equal(t, []int{3, 3, 3, 2}, *pages)
	require.Equal(t, 11, stats.counts["http_record"])
	require.Equal(t, 6, stats.counts["finding"])

	members := readTarGzMembers(t, out)
	require.Equal(t, map[string]int{"http_record": 11, "finding": 6}, countEnvelopeTypes(t, []byte(members["data.jsonl"])))
	require.Contains(t, members["report.html"], "rec-10")
	require.Contains(t, members, "metadata.json")

	prev := renderDBBundleHTML
	t.Cleanup(func() { renderDBBundleHTML = prev })
	renderDBBundleHTML = func(output.ReportItemProducer, string, output.HTMLReportMeta) error {
		return errors.New("template blew up")
	}
	before := mustReadFile(t, out)
	_, err = exportDBBundle(context.Background(), db, "")
	require.ErrorContains(t, err, "report.html")
	require.Equal(t, before, mustReadFile(t, out), "a bundle whose report failed must not replace the previous archive")
}

// readTarGzMembers returns the regular members of a .tar.gz by name.
func readTarGzMembers(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	require.NoError(t, err)
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		require.NoError(t, err)
		if h.Typeflag != tar.TypeReg {
			continue
		}
		b, err := io.ReadAll(tr)
		require.NoError(t, err)
		out[h.Name] = string(b)
	}
}

// renderDBExport runs one db export iteration in format and returns its
// output with the wall-clock export_date normalized.
func renderDBExport(t *testing.T, db *database.DB, format string) (string, int) {
	t.Helper()
	exportFormat = format
	var buf bytes.Buffer
	n, err := writeDBExportCounted(context.Background(), db, nil, nil, &buf)
	require.NoError(t, err, format)
	return exportDateLine.ReplaceAllString(buf.String(), `"export_date": "X"`), n
}
