package database

import (
	"context"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// queryRecorder captures the SQL bun runs, so a test can inspect the statement a
// repository method really issued instead of a copy of it.
type queryRecorder struct{ queries []string }

func (q *queryRecorder) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context {
	return ctx
}

func (q *queryRecorder) AfterQuery(_ context.Context, ev *bun.QueryEvent) {
	q.queries = append(q.queries, ev.Query)
}

// recordQueries returns the SQL fn issued against db.
func recordQueries(db *DB, fn func(repo *Repository)) []string {
	rec := &queryRecorder{}
	fn(NewRepository(&DB{DB: db.WithQueryHook(rec), driver: db.driver}))
	return rec.queries
}

// dedupTestRecord builds a minimal row by its dedup identity alone.
func dedupTestRecord(project, method, host, path, url, source, requestHash, identity string, bodyLen int64) *HTTPRecord {
	return &HTTPRecord{
		UUID:                 uuid.NewString(),
		ProjectUUID:          project,
		Scheme:               "https",
		Hostname:             host,
		Port:                 443,
		Method:               method,
		Path:                 path,
		URL:                  url,
		HTTPVersion:          "HTTP/1.1",
		RawRequest:           []byte("x"),
		RequestHash:          requestHash,
		RequestIdentityHash:  identity,
		RequestContentLength: bodyLen,
		Source:               source,
	}
}

// graphqlRecords returns n records sharing one endpoint, each with its own body.
func graphqlRecords(n int) []*HTTPRecord {
	out := make([]*HTTPRecord, n)
	for i := range out {
		out[i] = dedupTestRecord(DefaultProjectUUID, "POST", "api.test", "/graphql",
			"https://api.test/graphql", "ingest-cli", fmt.Sprintf("hash-%04d", i), "", 10)
	}
	return out
}

func insertRecords(t testing.TB, db *DB, records []*HTTPRecord) {
	t.Helper()
	if _, err := db.NewInsert().Model(&records).Exec(context.Background()); err != nil {
		t.Fatalf("insert %d records: %v", len(records), err)
	}
}

// referenceDuplicates states the duplicate rule in its plainest form: load every
// row that shares (project, method, hostname, path, url), then compare in Go. It
// returns every acceptable match, in idx_records_dedup order. This is how
// findDuplicateRecordUUIDs worked before request_hash moved into its WHERE
// clause, kept as the oracle for the lookup that replaced it.
func referenceDuplicates(t *testing.T, db *DB, rec *HTTPRecord) []string {
	t.Helper()
	var rows []dedupCandidate
	err := db.NewSelect().Model((*HTTPRecord)(nil)).
		Column("request_hash", "uuid").
		ColumnExpr("COALESCE(request_identity_hash, '') AS identity_hash").
		Where("project_uuid = ?", rec.ProjectUUID).
		Where("method = ? AND hostname = ? AND path = ? AND url = ?", rec.Method, rec.Hostname, rec.Path, rec.URL).
		Order("request_hash", "uuid").
		Scan(context.Background(), &rows)
	if err != nil {
		t.Fatalf("reference lookup: %v", err)
	}
	var out []string
	for _, c := range rows {
		if rec.RequestContentLength == 0 && !recordSourceRequiresExactIdentity(rec.Source) {
			if c.IdentityHash == rec.RequestIdentityHash {
				out = append(out, c.UUID)
			}
		} else if c.RequestHash == rec.RequestHash {
			out = append(out, c.UUID)
		}
	}
	return out
}

// scenarioDuplicateLookupMatchesReference: over randomised stores and batches,
// the lookup finds a duplicate exactly when the reference rule does, and returns
// one of the rows that rule accepts. The value pools are small so collisions on
// every subset of the identity columns are common.
func scenarioDuplicateLookupMatchesReference(t *testing.T, db *DB) {
	ctx := context.Background()
	repo := NewRepository(db)
	rng := rand.New(rand.NewSource(20260101))
	pick := func(pool []string) string { return pool[rng.Intn(len(pool))] }

	random := func() *HTTPRecord {
		path := pick([]string{"/graphql", "/GraphQL", "/a'b", "/é?"})
		rec := dedupTestRecord(
			pick([]string{DefaultProjectUUID, "project-b"}),
			pick([]string{"GET", "POST"}),
			pick([]string{"a.test", "b.test"}),
			path,
			"https://x.test"+path+pick([]string{"", "?q=1"}),
			pick([]string{"", "scanner", "ingest-cli", RecordKindFinding, RecordSourceReplay, RecordSourceFuzz}),
			pick([]string{"h1", "h2", "h3", "H1"}),
			pick([]string{"", "alice", "bob"}),
			int64(rng.Intn(2)*7),
		)
		if rng.Intn(2) == 0 {
			rec.HasResponse, rec.StatusCode, rec.RawResponse = true, 200, []byte("y")
		}
		return rec
	}

	hashHits, principalHits, misses := 0, 0, 0
	for stored := 0; stored < 600; stored += 100 {
		// The first round looks up in an empty store.
		for range 40 {
			batch := make([]*HTTPRecord, 1+rng.Intn(30))
			for i := range batch {
				batch[i] = random()
			}
			got, err := repo.findDuplicateRecordUUIDs(ctx, batch)
			if err != nil {
				t.Fatalf("findDuplicateRecordUUIDs: %v", err)
			}
			if len(got) != len(batch) {
				t.Fatalf("got %d results for %d records", len(got), len(batch))
			}
			for i, rec := range batch {
				want := referenceDuplicates(t, db, rec)
				if len(want) == 0 {
					misses++
					if got[i] != "" {
						t.Fatalf("with %d rows: matched %s, reference finds no duplicate of %+v", stored, got[i], rec)
					}
					continue
				}
				if !slices.Contains(want, got[i]) {
					t.Fatalf("with %d rows: got %q, want one of %v for %+v", stored, got[i], want, rec)
				}
				// SQLite walks idx_records_dedup in order, so which of several
				// acceptable rows wins is stable too. Postgres promises no order.
				if db.Driver() == driverSQLite && got[i] != want[0] {
					t.Fatalf("with %d rows: got %q, want the first match %q for %+v", stored, got[i], want[0], rec)
				}
				if recordDedupsOnRequestHash(rec) {
					hashHits++
				} else {
					principalHits++
				}
			}
		}
		rows := make([]*HTTPRecord, 100)
		for i := range rows {
			rows[i] = random()
		}
		insertRecords(t, db, rows)
	}
	if hashHits < 100 || principalHits < 100 || misses < 100 {
		t.Fatalf("the generator stopped covering the rule: %d hash hits, %d principal hits, %d misses",
			hashHits, principalHits, misses)
	}
}

// scenarioDuplicateLookupReadsOnlyMatches: looking up a body on an endpoint that
// already holds many other bodies must not fetch them. Saving N GraphQL requests
// was quadratic when it did.
func scenarioDuplicateLookupReadsOnlyMatches(t *testing.T, db *DB) {
	ctx := context.Background()
	stored := graphqlRecords(200)
	insertRecords(t, db, stored)

	probe := []*HTTPRecord{stored[150], graphqlRecords(201)[200]} // one duplicate, one new body
	var got []string
	queries := recordQueries(db, func(repo *Repository) {
		var err error
		if got, err = repo.findDuplicateRecordUUIDs(ctx, probe); err != nil {
			t.Fatalf("findDuplicateRecordUUIDs: %v", err)
		}
	})
	if want := []string{stored[150].UUID, ""}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if len(queries) != 1 {
		t.Fatalf("lookup ran %d queries, want 1:\n%s", len(queries), strings.Join(queries, "\n"))
	}
	var fetched int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM ("+queries[0]+") AS q").Scan(&fetched); err != nil {
		t.Fatalf("count fetched rows: %v", err)
	}
	if fetched != 1 {
		t.Errorf("lookup fetched %d of %d stored rows, want only the duplicate:\n%s", fetched, len(stored), queries[0])
	}
}

// The request_hash lookup must resolve from idx_records_dedup alone, down to the
// request_hash column: selecting any column outside the index makes SQLite read
// each candidate's row, bodies and all.
func TestDuplicateLookupByRequestHashIsCovered(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	insertRecords(t, db, graphqlRecords(50))

	for _, batch := range []int{1, 50} {
		queries := recordQueries(db, func(repo *Repository) {
			if _, err := repo.findDuplicateRecordUUIDs(ctx, graphqlRecords(batch)); err != nil {
				t.Fatalf("findDuplicateRecordUUIDs: %v", err)
			}
		})
		if len(queries) != 1 {
			t.Fatalf("batch of %d ran %d queries, want 1", batch, len(queries))
		}
		plan := explainQueryPlan(t, db, queries[0])
		if !strings.Contains(plan, "COVERING INDEX idx_records_dedup") || !strings.Contains(plan, "request_hash=?") {
			t.Errorf("batch of %d is not resolved by idx_records_dedup through request_hash:\n%s", batch, plan)
		}
	}
}

func explainQueryPlan(t *testing.T, db *DB, query string) string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), "EXPLAIN QUERY PLAN "+query)
	if err != nil {
		t.Fatalf("explain: %v\n%s", err, query)
	}
	defer func() { _ = rows.Close() }()
	var plan []string
	for rows.Next() {
		var id, parent, notUsed int
		var detail string
		if err := rows.Scan(&id, &parent, &notUsed, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(plan, "\n")
}

// BenchmarkDuplicateLookupSameEndpoint looks up one new body against an endpoint
// holding n others; the cost must not grow with n.
func BenchmarkDuplicateLookupSameEndpoint(b *testing.B) {
	for _, n := range []int{100, 1000, 4000} {
		b.Run(fmt.Sprintf("stored=%d", n), func(b *testing.B) {
			db := newTestDB(b)
			records := graphqlRecords(n + 1)
			for chunk := range slices.Chunk(records[:n], 500) {
				insertRecords(b, db, chunk)
			}
			repo := NewRepository(db)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if _, err := repo.findDuplicateRecordUUIDs(context.Background(), records[n:]); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
