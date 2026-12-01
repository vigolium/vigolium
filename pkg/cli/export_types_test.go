package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/pkg/cli/internal/clicommon"
	"github.com/vigolium/vigolium/pkg/database"
)

func withExportFlags(t *testing.T, only, exclude []string) {
	t.Helper()
	prevO, prevX := topExportOnly, topExportExclude
	topExportOnly, topExportExclude = only, exclude
	t.Cleanup(func() { topExportOnly, topExportExclude = prevO, prevX })
}

func envelopeTypes(out string) map[string]int {
	got := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if i := strings.Index(line, `"type":"`); i >= 0 {
			rest := line[i+len(`"type":"`):]
			got[rest[:strings.Index(rest, `"`)]]++
		}
	}
	return got
}

// The single-format jsonl path honours --only and --exclude, aliases resolve,
// and a user --exclude does not bring the module registry back.
func TestExportJSONLHonoursOnlyAndExclude(t *testing.T) {
	ctx := context.Background()
	db := newExportTestDB(t)
	seedRecordWithBodies(t, db, "alpha")

	run := func(only, exclude []string) map[string]int {
		withExportFlags(t, only, exclude)
		require.NoError(t, validateExportOnly())
		var buf bytes.Buffer
		_, err := streamJSONLExport(ctx, db, &buf, false, "")
		require.NoError(t, err)
		return envelopeTypes(buf.String())
	}

	got := run([]string{"findings"}, nil)
	require.Zero(t, got["http_record"], "--only findings exported records: %v", got)

	got = run(nil, []string{"http"})
	require.Zero(t, got["http_record"], "--exclude http excluded nothing: %v", got)
	require.Zero(t, got["module"], "--exclude replaced the implicit module exclusion: %v", got)

	got = run([]string{"http_records"}, nil)
	require.Positive(t, got["http_record"])

	got = run([]string{"modules"}, nil)
	require.Positive(t, got["module"])
}

func TestExportTypeValidation(t *testing.T) {
	for _, c := range []struct{ only, exclude []string }{
		{[]string{"bogus"}, nil},
		{nil, []string{"bogus"}},
		{[]string{"http"}, []string{"http_record"}},
	} {
		withExportFlags(t, c.only, c.exclude)
		var usage clicommon.UsageError
		require.True(t, errors.As(validateExportOnly(), &usage), "only=%v exclude=%v", c.only, c.exclude)
	}

	withExportFlags(t, []string{"http"}, nil)
	for _, f := range []string{"csv", "sarif"} {
		var usage clicommon.UsageError
		err := validateExportFormatsScope([]exportFormatSpec{{format: f, raw: f}})
		require.True(t, errors.As(err, &usage), "%s with --only http: %v", f, err)
	}
	require.NoError(t, validateExportFormatsScope([]exportFormatSpec{{format: "jsonl", raw: "jsonl"}}))
}

// Every format refuses a scope it renders nothing of, from the format-support
// column rather than a hard-coded findings-only list.
func TestExportFormatSupportColumn(t *testing.T) {
	require.Equal(t, []string{"findings"}, exportTypesForFormat("csv"))
	require.Contains(t, exportTypesForFormat("fs"), "http")
	require.NotContains(t, exportTypesForFormat("fs"), "scans")
	require.ElementsMatch(t, exportTypeNames(), exportTypesForFormat("jsonl"))

	for _, c := range []struct {
		only   []string
		format string
		ok     bool
	}{
		{[]string{"scans"}, "csv", false},
		{[]string{"oast"}, "markdown", false},
		{[]string{"scans"}, "fs", false},
		{[]string{"oast"}, "html", true},
		{[]string{"scans", "findings"}, "sarif", true},
	} {
		withExportFlags(t, c.only, nil)
		err := validateExportFormatsScope([]exportFormatSpec{{format: c.format, raw: c.format}})
		if c.ok {
			require.NoError(t, err, "%s --only %v", c.format, c.only)
			continue
		}
		var usage clicommon.UsageError
		require.True(t, errors.As(err, &usage), "%s --only %v: %v", c.format, c.only, err)
	}
}

// AlsoReadBy changes what a sarif run loads, not what sarif is said to render:
// scope validation still counts findings as the one type sarif renders, so a
// scope that leaves sarif modules but no findings is refused.
func TestSarifScopeValidationIgnoresAlsoReadBy(t *testing.T) {
	require.Equal(t, []string{"findings"}, exportTypesForFormat("sarif"))

	sarif := []exportFormatSpec{{format: "sarif", raw: "sarif"}}
	const refusal = "--format sarif renders findings, but --only/--exclude leave none of them"
	for _, c := range []struct{ only, exclude []string }{
		{[]string{"modules"}, nil},
		{nil, []string{"findings"}},
	} {
		withExportFlags(t, c.only, c.exclude)
		err := validateExportFormatsScope(sarif)
		var usage clicommon.UsageError
		require.True(t, errors.As(err, &usage), "only=%v exclude=%v: %v", c.only, c.exclude, err)
		require.Contains(t, err.Error(), refusal, "only=%v exclude=%v", c.only, c.exclude)
	}

	withExportFlags(t, []string{"findings", "modules"}, nil)
	require.NoError(t, validateExportFormatsScope(sarif))
}

// The export query is the only input of streamExportData: the export
// command's flag globals do not leak into a post-scan report's rows.
func TestExportQueryIgnoresCommandGlobals(t *testing.T) {
	ctx := context.Background()
	db := newExportTestDB(t)
	seedRecordWithBodies(t, db, "alpha")
	seedRecordWithBodies(t, db, "beta")

	prevSearch, prevLimit := topExportSearch, topExportLimit
	topExportSearch, topExportLimit = "alpha", 1
	t.Cleanup(func() { topExportSearch, topExportLimit = prevSearch, prevLimit })

	items, err := queryExportData(ctx, db, scanReportQuery(false, "", ""))
	require.NoError(t, err)
	require.Equal(t, 2, countExportItems(items).byType["http_record"])

	items, err = queryExportData(ctx, db, topExportQuery(""))
	require.NoError(t, err)
	require.Equal(t, 1, countExportItems(items).byType["http_record"])
}

// The shared item set is loaded for the union of what a run's formats render
// or also read; fs streams its own cursors and asks for nothing.
func TestSharedItemTypes(t *testing.T) {
	// sarif reads modules next to findings, for its rule descriptions, without
	// rendering them (AlsoReadBy). No findings-only format reads traffic, which
	// is what keeps the corpus out.
	for _, c := range []struct {
		formats []string
		want    []string
	}{
		{[]string{"csv"}, []string{"findings"}},
		{[]string{"junit"}, []string{"findings"}},
		{[]string{"github"}, []string{"findings"}},
		{[]string{"csv", "junit", "github"}, []string{"findings"}},
		{[]string{"sarif"}, []string{"findings", "modules"}},
		{[]string{"sarif", "csv"}, []string{"findings", "modules"}},
	} {
		got := sharedItemTypes(c.formats)
		require.Equal(t, c.want, got, "formats=%v", c.formats)
		require.NotContains(t, got, "http", "formats=%v", c.formats)
	}
	require.Empty(t, sharedItemTypes([]string{"fs"}))

	mixed := sharedItemTypes([]string{"sarif", "html"})
	require.Contains(t, mixed, "http")
	require.Contains(t, mixed, "findings")

	require.Contains(t, sharedItemTypes([]string{"report"}), "http")
}

// restrictTo only ever narrows a scope, and leaves it alone when the
// restriction is empty or would keep nothing.
func TestExportScopeRestrictTo(t *testing.T) {
	got := fullExportScope.restrictTo([]string{"findings"})
	require.True(t, got.includes("findings"))
	for _, typ := range []string{"http", "scans", "oast"} {
		require.False(t, got.includes(typ), "%s survived a findings-only restriction", typ)
	}

	// The empty-result guard: nothing of the restriction is in scope, so the
	// scope comes back as it was.
	httpOnly := newExportScope([]string{"http"})
	got = httpOnly.restrictTo([]string{"findings"})
	require.Equal(t, httpOnly, got)
	require.True(t, got.includes("http"))

	got = exportScope{exclude: []string{"findings"}}.restrictTo([]string{"findings", "scans"})
	for _, typ := range exportTypeNames() {
		require.Equal(t, typ == "scans", got.includes(typ), "type %s", typ)
	}

	// An implicitly excluded type the scope did not name is never widened in.
	require.False(t, fullExportScope.restrictTo([]string{"modules"}).includes("modules"))

	require.Equal(t, fullExportScope, fullExportScope.restrictTo(nil))
	require.Equal(t, httpOnly, httpOnly.restrictTo(nil))
}

// A run whose formats are all findings-only (csv, sarif, junit, github) loads
// the findings and never reads the traffic corpus. With no --only, sarif does
// not pull in the module registry either: modules stay implicitly excluded.
func TestFindingsOnlyExportDoesNotLoadRecords(t *testing.T) {
	ctx := context.Background()
	db := newExportTestDB(t)
	seedFindingAndRecord(t, db, database.DefaultProjectUUID, "a")
	withExportFlags(t, nil, nil)

	before, err := queryExportData(ctx, db, exportQuery{scope: fullExportScope, projectUUID: database.DefaultProjectUUID})
	require.NoError(t, err)
	require.Positive(t, countExportItems(before).byType["http_record"], "the unnarrowed query reads the record")

	run := &exportRun{sharedTypes: sharedItemTypes([]string{"sarif"}), projectUUID: database.DefaultProjectUUID}
	items, err := run.loadItems(ctx, db)
	require.NoError(t, err)

	counts := countExportItems(items)
	require.Zero(t, counts.byType["http_record"], "a findings-only run loaded records: %v", counts.byType)
	require.Zero(t, counts.byType["module"], "a default sarif run loaded the module registry: %v", counts.byType)
	require.Positive(t, counts.byType["finding"])
	require.Equal(t, counts.byType["finding"], counts.total, "a default sarif run loaded more than findings: %v", counts.byType)
	require.Less(t, len(items), len(before))
}

// sarif takes its rule descriptions from module envelopes, so naming modules
// in --only keeps them in a sarif run's shared set. The traffic stays out, and
// the other findings-only formats, which never read modules, do not load them.
func TestSarifExportKeepsModulesWhenOnlyNamesThem(t *testing.T) {
	ctx := context.Background()
	db := newExportTestDB(t)
	seedFindingAndRecord(t, db, database.DefaultProjectUUID, "a")
	withExportFlags(t, []string{"findings", "modules"}, nil)

	narrowed := topExportScope().restrictTo(sharedItemTypes([]string{"sarif"}))
	require.True(t, narrowed.includes("findings"))
	require.True(t, narrowed.includes("modules"), "the sarif narrowing dropped modules")
	require.False(t, narrowed.includes("http"))

	run := &exportRun{sharedTypes: sharedItemTypes([]string{"sarif"}), projectUUID: database.DefaultProjectUUID}
	items, err := run.loadItems(ctx, db)
	require.NoError(t, err)

	counts := countExportItems(items)
	require.Positive(t, counts.byType["module"], "a sarif run with --only findings,modules lost its modules: %v", counts.byType)
	require.Positive(t, counts.byType["finding"])
	require.Zero(t, counts.byType["http_record"])

	require.False(t, topExportScope().restrictTo(sharedItemTypes([]string{"csv"})).includes("modules"),
		"csv reads no modules")
}

// One format that renders records is enough to keep them in the shared set.
func TestMixedExportStillLoadsRecords(t *testing.T) {
	ctx := context.Background()
	db := newExportTestDB(t)
	seedFindingAndRecord(t, db, database.DefaultProjectUUID, "a")

	run := &exportRun{sharedTypes: sharedItemTypes([]string{"sarif", "html"}), projectUUID: database.DefaultProjectUUID}
	items, err := run.loadItems(ctx, db)
	require.NoError(t, err)

	counts := countExportItems(items)
	require.Positive(t, counts.byType["http_record"], "a mixed run lost its records: %v", counts.byType)
	require.Positive(t, counts.byType["finding"])
}
