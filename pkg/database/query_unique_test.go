package database

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/modules/modkit"
)

// insertShaped stores one record per (uuid, shape, score) triple.
func insertShaped(t testing.TB, db *DB, project string, rows ...HTTPRecord) {
	t.Helper()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range rows {
		r := &rows[i]
		r.ProjectUUID, r.Scheme, r.Port, r.Method, r.HTTPVersion = project, "https", 443, "GET", "HTTP/1.1"
		if r.Hostname == "" {
			r.Hostname = r.UUID + ".test"
		}
		r.Path, r.URL, r.RequestHash = "/", "https://"+r.Hostname+"/", r.UUID
		r.CreatedAt, r.SentAt = base.Add(time.Duration(i)*time.Second), base
		r.RawResponse = []byte("HTTP/1.1 200 OK\r\n\r\n" + r.UUID)
	}
	if _, err := db.NewInsert().Model(&rows).Exec(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func uniqueCounts(rows []*HTTPRecord) []string {
	var out []string
	for _, r := range rows {
		out = append(out, fmt.Sprintf("%s x%d", r.UUID, r.SimilarCount))
	}
	return out
}

// scenarioUniquePages runs in the core suite, on every dialect.
func scenarioUniquePages(t *testing.T, db *DB) {
	ctx := context.Background()
	insertShaped(t, db, DefaultProjectUUID,
		HTTPRecord{UUID: "a1", ResponseShape: "A", SurfaceScore: 60},
		HTTPRecord{UUID: "a2", ResponseShape: "A", SurfaceScore: 65},
		HTTPRecord{UUID: "a3", ResponseShape: "A", SurfaceScore: 60, Source: "probe"},
		HTTPRecord{UUID: "b1", ResponseShape: "B", SurfaceScore: 20},
		HTTPRecord{UUID: "b2", ResponseShape: "B", SurfaceScore: 20, Source: "probe"},
		HTTPRecord{UUID: "n1", SurfaceScore: 5}, // no shape: never grouped
		HTTPRecord{UUID: "n2", SurfaceScore: 5},
	)
	insertShaped(t, db, "other-project", HTTPRecord{UUID: "x1", ResponseShape: "A", SurfaceScore: 99})

	filters := QueryFilters{ProjectUUID: DefaultProjectUUID, UniquePages: true, SortBy: "surface_score", Limit: 100}
	want := []string{"a2 x3", "b2 x2", "n2 x1", "n1 x1"}
	check := func(name string, f QueryFilters, omit bool, want []string, wantTotal int64) {
		t.Helper()
		qb := NewQueryBuilder(db, f)
		if omit {
			qb.OmitBodies()
		}
		rows, total, _, err := qb.ExecutePage(ctx, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := uniqueCounts(rows); !slices.Equal(got, want) || total != wantTotal {
			t.Errorf("%s = %v (total %d), want %v (total %d)", name, got, total, want, wantTotal)
		}
		for _, r := range rows {
			if (len(r.RawResponse) == 0) != omit {
				t.Errorf("%s: body presence is wrong for %s", name, r.UUID)
			}
		}
	}
	check("all", filters, false, want, 4)
	check("without bodies", filters, true, want, 4)

	page := filters
	page.Limit = 1
	check("first page counts every page", page, true, want[:1], 4)

	// The groups are of what the other filters select, not of the store.
	source := filters
	source.Source = "probe"
	check("filtered", source, true, []string{"a3 x1", "b2 x1"}, 2)
	host := filters
	host.HostPattern = "a1.test"
	check("one host", host, true, []string{"a1 x1"}, 1)

	// Execute, the pager and the count agree with the page.
	rows, err := NewQueryBuilder(db, filters).Execute(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := uniqueCounts(rows); !slices.Equal(got, want) {
		t.Errorf("Execute = %v, want %v", got, want)
	}
	all := filters
	all.Limit = 0
	var paged []*HTTPRecord
	for pager := NewQueryBuilder(db, all).Pager(1); ; {
		rows, err := pager.Next(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			break
		}
		paged = append(paged, rows...)
	}
	if got := uniqueCounts(paged); !slices.Equal(got, want) {
		t.Errorf("pager = %v, want %v", got, want)
	}

	// Without the filter every row is listed and none is annotated.
	off := filters
	off.UniquePages = false
	rows, err = NewQueryBuilder(db, off).Execute(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 7 || rows[0].SimilarCount != 0 {
		t.Errorf("plain listing has %d rows, first similar_count %d; want 7 and 0", len(rows), rows[0].SimilarCount)
	}
}

// scenarioUpdateSurface: the scan-end pass repeats what the writer
// stamped at ingest for most rows, and must not rewrite those.
func scenarioUpdateSurface(t *testing.T, db *DB) {
	ctx := context.Background()
	repo := NewRepository(db)
	insertShaped(t, db, DefaultProjectUUID,
		HTTPRecord{UUID: "same", SurfaceScore: 33, SurfaceReasons: []string{"login", "spa"}},
		HTTPRecord{UUID: "reasons-differ", SurfaceScore: 33, SurfaceReasons: []string{"login"}},
		HTTPRecord{UUID: "unscored"},
		HTTPRecord{UUID: "none", SurfaceScore: 0},
	)
	trigger := []string{
		`CREATE TEMP TABLE touched (uuid TEXT)`,
		`CREATE TEMP TRIGGER touch AFTER UPDATE ON http_records BEGIN INSERT INTO touched VALUES (NEW.uuid); END`,
	}
	if db.Driver() == driverPostgres {
		trigger = []string{
			`DROP TABLE IF EXISTS touched`, `CREATE TABLE touched (uuid TEXT)`,
			`CREATE OR REPLACE FUNCTION touch() RETURNS trigger AS $$ BEGIN INSERT INTO touched VALUES (NEW.uuid); RETURN NEW; END $$ LANGUAGE plpgsql`,
			`CREATE TRIGGER touch AFTER UPDATE ON http_records FOR EACH ROW EXECUTE FUNCTION touch()`,
		}
		t.Cleanup(func() { _, _ = db.ExecContext(ctx, "DROP TABLE IF EXISTS touched") })
	}
	for _, stmt := range trigger {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	err := repo.UpdateSurface(ctx, []modkit.SurfaceGroup{
		{Score: 33, Reasons: []string{"login", "spa"}, UUIDs: []string{"same", "reasons-differ", "unscored"}},
		{Score: 0, UUIDs: []string{"none"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var touched []string
	if err := db.NewSelect().TableExpr("touched").Column("uuid").OrderExpr("uuid").Scan(ctx, &touched); err != nil {
		t.Fatal(err)
	}
	if want := []string{"reasons-differ", "unscored"}; !slices.Equal(touched, want) {
		t.Errorf("updated %v, want %v", touched, want)
	}
	for _, uuid := range []string{"same", "reasons-differ", "unscored"} {
		rec, err := repo.GetRecordByUUID(ctx, uuid)
		if err != nil {
			t.Fatal(err)
		}
		if rec.SurfaceScore != 33 || !slices.Equal(rec.SurfaceReasons, []string{"login", "spa"}) {
			t.Errorf("%s = %d %v", uuid, rec.SurfaceScore, rec.SurfaceReasons)
		}
	}
}

// BenchmarkUpdateSurface is the database half of the scan-end scoring pass: 200k
// records that the writer already stamped, where one host in ten gained a
// detected stack. Run it with -benchtime 1x: a second pass finds nothing to do.
func BenchmarkUpdateSurface(b *testing.B) {
	ctx := context.Background()
	db := newTestDB(b)
	repo := NewRepository(db)
	const n, outcomes = 200_000, 40
	groups := make([]modkit.SurfaceGroup, 0, 2*outcomes)
	for g := range outcomes {
		groups = append(groups, modkit.SurfaceGroup{Score: g, Reasons: []string{"login", fmt.Sprint("r", g)}},
			modkit.SurfaceGroup{Score: g + 3, Reasons: []string{"login", fmt.Sprint("r", g), "known-stack"}})
	}
	batch := make([]HTTPRecord, 0, 2000)
	for i := range n {
		uuid := fmt.Sprintf("%08x-rec", uint32(i)*2654435761)
		g := i % outcomes
		batch = append(batch, HTTPRecord{UUID: uuid, SurfaceScore: g, SurfaceReasons: groups[2*g].Reasons})
		k := 2 * g
		if i%10 == 0 {
			k++
		}
		groups[k].UUIDs = append(groups[k].UUIDs, uuid)
		if len(batch) == cap(batch) {
			insertShaped(b, db, DefaultProjectUUID, batch...)
			batch = batch[:0]
		}
	}
	b.ResetTimer()
	for b.Loop() {
		if err := repo.UpdateSurface(ctx, groups); err != nil {
			b.Fatal(err)
		}
	}
}
