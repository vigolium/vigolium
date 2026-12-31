package database

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

const pollOtherProject = "00000000-0000-0000-0000-0000000000aa"

// pollRow is one record of an ingest-poll fixture.
type pollRow struct {
	uuid, project, source, host string
	at                          time.Time
}

// insertPollRows stores rows with created_at in the text form the write paths
// use, which is also what the keyset compares against.
func insertPollRows(t testing.TB, db *DB, rows []pollRow) {
	t.Helper()
	ctx := context.Background()
	err := db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		for _, r := range rows {
			rec := &HTTPRecord{
				UUID: r.uuid, ProjectUUID: r.project, Source: r.source, Method: "GET",
				URL: "https://" + r.host + "/" + r.uuid, Scheme: "https", Hostname: r.host, Port: 443,
				Path: "/" + r.uuid, CreatedAt: r.at,
				RawRequest: []byte("GET /" + r.uuid + " HTTP/1.1\r\nHost: " + r.host + "\r\n\r\n"),
			}
			if _, err := tx.NewInsert().Model(rec).Exec(ctx); err != nil {
				return err
			}
			if _, err := tx.NewRaw("UPDATE http_records SET created_at = ? WHERE uuid = ?",
				dbTimestampString(db.Driver(), r.at), r.uuid).Exec(ctx); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("insert poll rows: %v", err)
	}
}

// pollSource builds the scan-on-receive source with its cursor at (at, id).
func pollSource(db *DB, project string, at time.Time, id string) *DBInputSource {
	s := NewDBInputSource(db, NewRepository(db), "scan-x", time.Millisecond).WithIncludeSources(IngestRecordSources)
	s.projectUUID, s.readCursorAt, s.readCursorUUID, s.readCursorInit = project, at, id, true
	return s
}

func pollUUIDs(t *testing.T, q *bun.SelectQuery, dest *[]*HTTPRecord) []string {
	t.Helper()
	if err := q.Scan(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, q)
	}
	out := make([]string, 0, len(*dest))
	for _, r := range *dest {
		out = append(out, r.UUID)
	}
	return out
}

// scenarioIngestPollMatchesPlainQuery compares the per-source page and lookback
// queries with the plain `source IN (…)` statements they stand for: same rows,
// same order, from any cursor.
func scenarioIngestPollMatchesPlainQuery(t *testing.T, db *DB) {
	ctx := context.Background()
	rng := rand.New(rand.NewSource(7))
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	sources := append([]string{RecordSourceScanner, RecordSourceFinding, RecordSourceIngestContext, "", "INGEST-SERVER"}, IngestRecordSources...)
	hosts := []string{"a.test", "b.test", "c.test"}

	var rows []pollRow
	for i := 0; i < 900; i++ {
		r := pollRow{
			uuid:    uuid.Must(uuid.NewRandomFromReader(rng)).String(),
			project: DefaultProjectUUID,
			source:  sources[rng.Intn(len(sources))],
			host:    hosts[rng.Intn(len(hosts))],
			// Few distinct seconds, so the uuid tie-break decides most pairs.
			at: base.Add(time.Duration(rng.Intn(12)) * time.Second),
		}
		if i%5 == 0 {
			r.project = pollOtherProject
		}
		rows = append(rows, r)
	}
	insertPollRows(t, db, rows)

	cursors := []pollRow{
		{}, // no cursor yet
		{at: base.Add(-time.Hour)},
		{at: base.Add(5 * time.Second)}, // a timestamp without a uuid
		{at: base.Add(time.Hour), uuid: "zzzz"},
	}
	for i := 0; i < 10; i++ {
		cursors = append(cursors, rows[rng.Intn(len(rows))])
	}
	scopes := [][]HostTarget{
		nil,
		{{Hostname: "a.test"}},
		{{Scheme: "https", Hostname: "b.test", Port: 443}, {Hostname: "c.test"}},
		{{Hostname: "absent.test"}},
	}

	check := func(t *testing.T) {
		nonEmpty := 0
		for _, project := range []string{DefaultProjectUUID, pollOtherProject, "no-such-project", ""} {
			for _, c := range cursors {
				for _, scope := range scopes {
					for _, size := range []int{1, 40, 2000} {
						s := pollSource(db, project, c.at, c.uuid).WithHostScopes(scope).WithPageSize(size)
						name := fmt.Sprintf("project %q cursor (%s, %s) scope %v size %d", project, c.at, c.uuid, scope, size)

						var got, want []*HTTPRecord
						gotIDs := pollUUIDs(t, s.pageQueryLocked(&got), &got)
						wantIDs := pollUUIDs(t, s.applyEligibility(db.NewSelect().Model(&want).Column(scanRecordColumns...)).
							OrderExpr("created_at ASC, uuid ASC").Limit(int64(size)), &want)
						if !slices.Equal(gotIDs, wantIDs) {
							t.Fatalf("page differs for %s\ngot  %v\nwant %v", name, gotIDs, wantIDs)
						}
						nonEmpty += len(gotIDs)
						if len(got) > 0 && (len(got[0].RawRequest) == 0 || !got[0].CreatedAt.Equal(want[0].CreatedAt)) {
							t.Fatalf("page record not hydrated for %s: %+v", name, got[0])
						}

						if c.at.IsZero() || size != 1 { // the lookback has its own limit
							continue
						}
						from := dbTimestampString(db.Driver(), c.at.Add(-pollLookback))
						at := dbTimestampString(db.Driver(), c.at)
						got, want = nil, nil
						gotIDs = pollUUIDs(t, s.lookbackQueryLocked(&got), &got)
						wantIDs = pollUUIDs(t, s.applyRecordFilters(db.NewSelect().Model(&want).Column("uuid", "created_at").
							Where("created_at >= ?", from).
							Where("(created_at < ? OR (created_at = ? AND uuid <= ?))", at, at, c.uuid)).
							OrderExpr("created_at ASC, uuid ASC").Limit(maxLookbackRows), &want)
						if !slices.Equal(gotIDs, wantIDs) {
							t.Fatalf("lookback differs for %s\ngot  %v\nwant %v", name, gotIDs, wantIDs)
						}
					}
				}
			}
		}
		if nonEmpty == 0 {
			t.Fatal("no page returned a record: the comparison proved nothing")
		}
	}
	t.Run("NoStatistics", check)
	if _, err := db.ExecContext(ctx, "ANALYZE"); err != nil {
		t.Fatal(err)
	}
	t.Run("Analyzed", check)
}

// scenarioIngestPollServesOnce feeds records in rounds, as a server does: a
// backlog, arrivals of every kind between polls, late rows in the cursor's
// second, then a new source resuming from the durable cursor. Each ingested
// record of the project is served once and nothing else is.
func scenarioIngestPollServesOnce(t *testing.T, db *DB) {
	ctx := context.Background()
	repo := NewRepository(db)
	scanUUID := createTestScan(t, repo)
	rng := rand.New(rand.NewSource(11))
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	want := map[string]bool{}
	served := map[string]int{}
	add := func(n int, at time.Time) {
		var rows []pollRow
		for i := 0; i < n; i++ {
			r := pollRow{uuid: uuid.Must(uuid.NewRandomFromReader(rng)).String(), project: DefaultProjectUUID, host: "a.test", at: at}
			switch i % 4 {
			case 0:
				r.source = RecordSourceScanner
			case 1:
				r.source, r.project = RecordSourceIngestServer, pollOtherProject
			default:
				r.source = IngestRecordSources[rng.Intn(len(IngestRecordSources))]
				want[r.uuid] = true
			}
			rows = append(rows, r)
		}
		insertPollRows(t, db, rows)
	}
	drain := func(src *DBInputSource) {
		t.Helper()
		for {
			item, err := src.Next(ctx)
			if err != nil { // io.EOF once idle
				return
			}
			served[item.RecordUUID]++
			item.Complete()
		}
	}
	open := func() *DBInputSource {
		return NewDBInputSource(db, repo, scanUUID, time.Millisecond).
			WithIncludeSources(IngestRecordSources).WithPageSize(16).WithIdleTimeout(20 * time.Millisecond)
	}

	add(400, base) // one second, many pages
	src := open()
	drain(src)
	for round := 1; round <= 5; round++ {
		at := base.Add(time.Duration(round) * time.Second)
		add(40, at)
		drain(src)
		add(12, at) // same second as the cursor, uuids on both sides of it
		drain(src)
	}

	// A resumed source re-serves the lookback behind its saved cursor. One
	// ingested record alone in that window keeps the re-serve to that record.
	add(3, base.Add(time.Minute))
	drain(src)
	scan, err := repo.GetScanByUUID(ctx, scanUUID)
	if err != nil {
		t.Fatal(err)
	}
	last := scan.CursorUUID
	if served[last] != 1 {
		t.Fatalf("saved cursor %q is not the last served record", last)
	}
	add(80, base.Add(2*time.Minute))
	drain(open())
	if served[last] != 2 {
		t.Errorf("resumed source served the record at its cursor %d times in all, want 2", served[last])
	}
	served[last] = 1

	for id := range want {
		if served[id] != 1 {
			t.Errorf("record %s served %d times, want 1", id, served[id])
		}
	}
	if len(served) != len(want) {
		t.Errorf("served %d distinct records, want %d", len(served), len(want))
	}
}

var ingestPollScenarios = []struct {
	name string
	run  func(t *testing.T, db *DB)
}{
	{"MatchesPlainQuery", scenarioIngestPollMatchesPlainQuery},
	{"ServesOnce", scenarioIngestPollServesOnce},
}

func TestIngestPoll(t *testing.T) {
	for _, sc := range ingestPollScenarios {
		t.Run(sc.name, func(t *testing.T) { sc.run(t, newTestDB(t)) })
	}
}

func TestPg_IngestPoll(t *testing.T) {
	if os.Getenv(pgTestDSNEnv) == "" {
		t.Skipf("%s not set; skipping Postgres test", pgTestDSNEnv)
	}
	for _, sc := range ingestPollScenarios {
		t.Run(sc.name, func(t *testing.T) { sc.run(t, openPGTestDB(t)) })
	}
}

// Every table access of an idle poll is a bounded range of the source index or
// a primary-key lookup, whatever the project holds besides ingested traffic.
// The plain query walked idx_records_project_created_uuid over all of it.
func TestIngestPollPlanIsBounded(t *testing.T) {
	db := newTestDB(t)
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	rows := []pollRow{{uuid: "ingested", project: DefaultProjectUUID, source: RecordSourceIngestServer, host: "a.test", at: base}}
	for i := 0; i < 500; i++ {
		rows = append(rows, pollRow{uuid: fmt.Sprintf("scanned-%d", i), project: DefaultProjectUUID, source: RecordSourceScanner,
			host: "a.test", at: base.Add(time.Duration(i) * time.Second)})
	}
	insertPollRows(t, db, rows)

	check := func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			at    time.Time
			bound string
		}{
			{"cursor", base, "AND (created_at,uuid)>(?,?)"},
			{"no cursor", time.Time{}, ""},
		} {
			s := pollSource(db, DefaultProjectUUID, tc.at, "ingested")
			var dest []*HTTPRecord
			assertIngestPollPlan(t, tc.name, db, s.pageQueryLocked(&dest), tc.bound)
			if !tc.at.IsZero() {
				assertIngestPollPlan(t, "lookback", db, s.lookbackQueryLocked(&dest), "AND created_at>? AND (created_at,uuid)<(?,?)")
			}
		}
	}
	t.Run("NoStatistics", check)
	if _, err := db.ExecContext(context.Background(), "ANALYZE"); err != nil {
		t.Fatal(err)
	}
	t.Run("Analyzed", check)
}

func assertIngestPollPlan(t *testing.T, name string, db *DB, q *bun.SelectQuery, bound string) {
	t.Helper()
	var plan []struct {
		ID, Parent, Notused int
		Detail              string
	}
	if err := db.NewRaw("EXPLAIN QUERY PLAN "+q.String()).Scan(context.Background(), &plan); err != nil {
		t.Fatalf("explain: %v\n%s", err, q)
	}
	arms := 0
	for _, step := range plan {
		if !strings.HasPrefix(step.Detail, "SEARCH ") && !strings.HasPrefix(step.Detail, "SCAN r") {
			continue
		}
		switch {
		case strings.Contains(step.Detail, "idx_records_project_source_created (project_uuid=? AND source=? "+bound),
			bound == "" && strings.Contains(step.Detail, "idx_records_project_source_created (project_uuid=? AND source=?)"):
			arms++
		case strings.Contains(step.Detail, "(uuid=?)"):
		default:
			t.Errorf("%s: unbounded step %q", name, step.Detail)
		}
	}
	if arms != len(IngestRecordSources) {
		t.Errorf("%s: %d bounded source ranges, want %d\n%+v", name, arms, len(IngestRecordSources), plan)
	}
}

// BenchmarkIngestPoll measures one poll of a 20k-record project: idle (nothing
// ingested after the cursor) and at the end of a 20k ingest backlog.
func BenchmarkIngestPoll(b *testing.B) {
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, bc := range []struct {
		name, source string
		cursor       int
	}{
		{"Idle", RecordSourceScanner, 0},
		{"BacklogStart", RecordSourceIngestServer, 0},
		{"BacklogEnd", RecordSourceIngestServer, 19_800},
	} {
		b.Run(bc.name, func(b *testing.B) {
			db := newTestDB(b)
			rows := make([]pollRow, 20_000)
			for i := range rows {
				rows[i] = pollRow{uuid: fmt.Sprintf("r-%06d", i), project: DefaultProjectUUID, source: bc.source,
					host: "a.test", at: base.Add(time.Duration(i/50) * time.Second)}
			}
			insertPollRows(b, db, rows)
			c := rows[bc.cursor]
			s := pollSource(db, DefaultProjectUUID, c.at, c.uuid)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				var page, keys []*HTTPRecord
				if err := s.pageQueryLocked(&page).Scan(context.Background()); err != nil {
					b.Fatal(err)
				}
				if err := s.lookbackQueryLocked(&keys).Scan(context.Background()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
