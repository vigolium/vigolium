package cli

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/internal/scratch"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/dbimport"
	"github.com/vigolium/vigolium/pkg/output"
)

const bundleTestGeneratedAt = "2026-06-15T00:00:00Z"

// withBundleExportGlobals pins the flags the bundle tests depend on and
// restores them afterwards.
func withBundleExportGlobals(t *testing.T) {
	t.Helper()
	generatedAt, uuids := topExportGeneratedAt, topExportScanUUIDs
	t.Cleanup(func() { topExportGeneratedAt, topExportScanUUIDs = generatedAt, uuids })
	topExportGeneratedAt = bundleTestGeneratedAt
}

// requireNoLitter asserts dir holds only the named entries and that no staged
// bundle member is left in scratch.
func requireNoLitter(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	got := []string{}
	for _, e := range entries {
		got = append(got, e.Name())
	}
	require.ElementsMatch(t, want, got)

	probe, err := scratch.CreateTemp("probe-*")
	require.NoError(t, err)
	_ = probe.Close()
	defer func() { _ = os.Remove(probe.Name()) }()
	left, err := filepath.Glob(filepath.Join(filepath.Dir(probe.Name()), "vigolium-bundle-*"))
	require.NoError(t, err)
	require.Empty(t, left, "staged bundle members left in scratch")
}

// A bundle on its own is rendered from the database stream and never holds the
// item set; one that shares a run with other formats replays the loaded set.
// Both must write the same members, and the members must agree with the
// materialized renderers they replaced.
func TestExportBundleStreamsIdenticalMembers(t *testing.T) {
	withBundleExportGlobals(t)
	ctx := context.Background()
	db := newExportTestDB(t)
	seedDBExportPagingRecords(t, db, "", 11)
	_, err := db.NewInsert().Model(&database.Scan{UUID: "scan-1", Status: "completed"}).Exec(ctx)
	require.NoError(t, err)

	dir := t.TempDir()
	alone := &exportRun{db: db}
	streamed := filepath.Join(dir, "a", "bundle.tar.gz")
	require.NoError(t, os.Mkdir(filepath.Dir(streamed), 0o755))
	_, err = alone.exportBundle(ctx, streamed)
	require.NoError(t, err)
	require.False(t, alone.itemsSet, "a bundle on its own must not load the item set into memory")
	require.Nil(t, alone.items)

	shared := &exportRun{db: db, multi: true}
	replayed := filepath.Join(dir, "b", "bundle.tar.gz")
	require.NoError(t, os.Mkdir(filepath.Dir(replayed), 0o755))
	_, err = shared.exportBundle(ctx, replayed)
	require.NoError(t, err)
	require.True(t, shared.itemsSet, "formats that share a run share one read")

	got, want := readTarGzMembers(t, streamed), readTarGzMembers(t, replayed)
	require.Len(t, got, 3)
	for _, name := range []string{"export.jsonl", "report.html"} {
		require.Equal(t, want["bundle/"+name], got["bundle/"+name], name)
	}

	reference := filepath.Join(dir, "reference.html")
	require.NoError(t, output.GenerateHTMLReport(shared.items, reference, alone.resolveBundleReportMeta(ctx, db)))
	require.Equal(t, string(mustReadFile(t, reference)), got["bundle/report.html"])

	var manifest bundleManifest
	require.NoError(t, json.Unmarshal([]byte(got["bundle/manifest.json"]), &manifest))
	require.Equal(t, map[string]int{"http_record": 11, "finding": 6, "scan": 1}, manifest.ItemCounts)
	require.Equal(t, 18, manifest.TotalItems)
	require.Equal(t, manifest.ItemCounts, countEnvelopeTypes(t, []byte(got["bundle/export.jsonl"])))
	require.Equal(t, alone.counts, shared.counts)
	requireNoLitter(t, filepath.Dir(streamed), "bundle.tar.gz")
}

// Only one envelope is live between the database and the archive: the report
// renderer has taken each item before the next row is read.
func TestExportBundleReadsOneItemAtATime(t *testing.T) {
	withBundleExportGlobals(t)
	db := newExportTestDB(t)
	seedDBExportPagingRecords(t, db, "", 5)

	orig := renderBundleHTML
	t.Cleanup(func() { renderBundleHTML = orig })
	stop := errors.New("stop after two")
	taken := 0
	renderBundleHTML = func(produce output.ReportItemProducer, _ string, _ output.HTMLReportMeta) error {
		return produce(func(any) error {
			if taken++; taken == 2 {
				return stop
			}
			return nil
		})
	}
	dir := t.TempDir()
	run := &exportRun{db: db}
	_, err := run.exportBundle(context.Background(), filepath.Join(dir, "bundle.tar.gz"))
	require.ErrorIs(t, err, stop)
	require.ErrorContains(t, err, "report.html")
	require.Equal(t, 2, taken)
	require.False(t, run.itemsSet)
	requireNoLitter(t, dir)
}

// A scan may keep writing while the bundle is read. A finding stored after the
// records were read would cite an exchange the bundle does not have, so it is
// left for the next export.
func TestExportBundleWhileScanWrites(t *testing.T) {
	withBundleExportGlobals(t)
	db := newExportTestDB(t)
	seedDBExportPagingRecords(t, db, "", 4)

	orig := renderBundleHTML
	t.Cleanup(func() { renderBundleHTML = orig })
	wrote := false
	renderBundleHTML = func(produce output.ReportItemProducer, path string, meta output.HTMLReportMeta) error {
		return orig(func(emit func(any) error) error {
			return produce(func(item any) error {
				if !wrote && item.(exportEnvelope).Type == "http_record" {
					wrote = true
					seedFindingAndRecord(t, db, "", "late")
				}
				return emit(item)
			})
		}, path, meta)
	}
	out := filepath.Join(t.TempDir(), "bundle.tar.gz")
	_, err := (&exportRun{db: db}).exportBundle(context.Background(), out)
	require.NoError(t, err)
	require.True(t, wrote)

	jsonl := readTarGzMembers(t, out)["bundle/export.jsonl"]
	require.Equal(t, map[string]int{"http_record": 4, "finding": 2}, countEnvelopeTypes(t, []byte(jsonl)))
	require.NotContains(t, jsonl, "rec-late")
}

// An empty store still produces a whole bundle: an empty export.jsonl, a report
// over an empty array and a manifest that counts nothing.
func TestExportBundleEmptyDB(t *testing.T) {
	withBundleExportGlobals(t)
	out := filepath.Join(t.TempDir(), "empty.tgz")
	_, err := (&exportRun{db: newExportTestDB(t)}).exportBundle(context.Background(), out)
	require.NoError(t, err)

	members := readTarGzMembers(t, out)
	jsonl, ok := members["empty/export.jsonl"]
	require.True(t, ok)
	require.Empty(t, jsonl)
	require.NotEmpty(t, members["empty/report.html"])
	require.Contains(t, members["empty/manifest.json"], `"item_counts": {}`)
	require.Contains(t, members["empty/manifest.json"], `"total_items": 0`)
}

// A read that fails after rows were already staged reports the read, keeps the
// previous archive and leaves nothing behind.
func TestExportBundleReadFailureMidStream(t *testing.T) {
	withBundleExportGlobals(t)
	ctx := context.Background()
	db := newExportTestDB(t)
	seedDBExportPagingRecords(t, db, "", 4)
	_, err := db.NewRaw("DROP TABLE oast_interactions").Exec(ctx)
	require.NoError(t, err)

	dir := t.TempDir()
	out := filepath.Join(dir, "bundle.tar.gz")
	require.NoError(t, os.WriteFile(out, []byte("previous-archive"), 0o644))
	_, err = (&exportRun{db: db}).exportBundle(ctx, out)
	require.ErrorContains(t, err, "oast interactions")
	require.NotContains(t, err.Error(), "report.html", "a failed read is not a failed render")
	require.Equal(t, "previous-archive", string(mustReadFile(t, out)))
	requireNoLitter(t, dir, "bundle.tar.gz")
}

// The bundle imports back everything it exported.
func TestExportBundleImportRoundTrip(t *testing.T) {
	withBundleExportGlobals(t)
	ctx := context.Background()
	src := newExportTestDB(t)
	seedDBExportPagingRecords(t, src, database.DefaultProjectUUID, 7)

	out := filepath.Join(t.TempDir(), "bundle.tar.gz")
	_, err := (&exportRun{db: src}).exportBundle(ctx, out)
	require.NoError(t, err)

	jsonl := filepath.Join(t.TempDir(), "export.jsonl")
	require.NoError(t, os.WriteFile(jsonl, []byte(readTarGzMembers(t, out)["bundle/export.jsonl"]), 0o600))
	f, err := os.Open(jsonl)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	dst := newDBAtPath(t, filepath.Join(t.TempDir(), "dst.sqlite"))
	res, err := dbimport.ImportJSONL(ctx, database.NewRepository(dst), f, database.DefaultProjectUUID, dbimport.Options{})
	require.NoError(t, err)
	require.Equal(t, 7, res.ImportedByType["http_record"])
	require.Equal(t, 4, res.ImportedByType["finding"])

	for i := range 7 {
		uuid := fmt.Sprintf("rec-%02d", i)
		var want, got database.HTTPRecord
		require.NoError(t, src.NewSelect().Model(&want).Where("uuid = ?", uuid).Scan(ctx))
		require.NoError(t, dst.NewSelect().Model(&got).Where("url = ?", want.URL).Scan(ctx))
		require.Equal(t, want.RawRequest, got.RawRequest)
		require.Equal(t, want.RawResponse, got.RawResponse)
	}
}

// `export --format html` on its own streams too, with the bytes and the file
// mode the materialized renderer gave it.
func TestExportHTMLStreams(t *testing.T) {
	withBundleExportGlobals(t)
	ctx := context.Background()
	db := newExportTestDB(t)
	seedDBExportPagingRecords(t, db, "", 9)
	dir := t.TempDir()

	alone := &exportRun{db: db}
	streamed := filepath.Join(dir, "streamed.html")
	_, err := alone.exportReport(ctx, "html", streamed)
	require.NoError(t, err)
	require.False(t, alone.itemsSet, "html on its own must not load the item set into memory")
	require.Equal(t, 9, alone.counts.byType["http_record"])
	require.Equal(t, 5, alone.counts.byType["finding"])

	created := filepath.Join(dir, "created")
	f, err := os.Create(created)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	require.Equal(t, fileMode(t, created), fileMode(t, streamed))

	// An existing report keeps its own mode.
	kept := filepath.Join(dir, "kept.html")
	require.NoError(t, os.WriteFile(kept, []byte("old"), 0o600))
	_, err = alone.exportReport(ctx, "html", kept)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fileMode(t, kept))
	require.Equal(t, string(mustReadFile(t, streamed)), string(mustReadFile(t, kept)))

	// A symlink is written through, not replaced, by the materialized renderer.
	link := filepath.Join(dir, "link.html")
	require.NoError(t, os.Symlink(created, link))
	_, err = alone.exportReport(ctx, "html", link)
	require.NoError(t, err)
	info, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink)
	require.Equal(t, string(mustReadFile(t, streamed)), string(mustReadFile(t, created)))

	// A failed read keeps the previous report.
	require.NoError(t, db.Close())
	_, err = (&exportRun{db: db}).exportReport(ctx, "html", kept)
	require.Error(t, err)
	require.Equal(t, string(mustReadFile(t, streamed)), string(mustReadFile(t, kept)))
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	return info.Mode().Perm()
}

// export.jsonl waits in scratch compressed, and the archive gets it back whole.
func TestStageBundleItemsCompressesJSONL(t *testing.T) {
	dir := t.TempDir()
	staged := filepath.Join(dir, "export.jsonl.zst")
	require.NoError(t, os.WriteFile(staged, nil, 0o600))
	items := []any{}
	var want strings.Builder
	for i := range 500 {
		env := exportEnvelope{Type: "http_record", Data: map[string]any{"id": i, "body": strings.Repeat("<p>text</p>", 50)}}
		items = append(items, env)
		require.NoError(t, encodeJSONLine(&want, env))
	}
	counts, size, err := stageBundleItems(output.ReplayItems(items), staged, filepath.Join(dir, "report.html"), output.HTMLReportMeta{})
	require.NoError(t, err)
	require.Equal(t, 500, counts.total)
	require.EqualValues(t, want.Len(), size)
	info, err := os.Stat(staged)
	require.NoError(t, err)
	require.Less(t, info.Size(), size/10)

	archive := filepath.Join(dir, "a.tgz")
	pack := func(size int64) error {
		_, err := publishTarGz(archive, func(tw *tar.Writer) (struct{}, error) {
			return struct{}{}, writeTarZstdFile(tw, "export.jsonl", staged, size, time.Now())
		})
		return err
	}
	require.NoError(t, pack(size))
	require.Equal(t, want.String(), readTarGzMembers(t, archive)["export.jsonl"])
	require.Error(t, pack(size-1))
	require.Error(t, pack(size+1))

	// A damaged staged file fails the export instead of shortening the member.
	require.NoError(t, os.Truncate(staged, info.Size()/2))
	require.Error(t, pack(size))
}

func encodeJSONLine(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}
