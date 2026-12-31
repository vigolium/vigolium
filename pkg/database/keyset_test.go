package database

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

func insertKeysetFinding(t *testing.T, db *DB, module, severity string, at time.Time) int64 {
	t.Helper()
	f := &Finding{
		ProjectUUID: DefaultProjectUUID, ModuleID: module, ModuleName: module, Severity: severity,
		Confidence: "firm", FindingHash: uuid.NewString(), HTTPRecordUUIDs: []string{},
		RecordKind: RecordKindFinding, FoundAt: at, CreatedAt: at,
	}
	if _, err := db.NewInsert().Model(f).Exec(context.Background()); err != nil {
		t.Fatalf("insert finding: %v", err)
	}
	return f.ID
}

// pageFindings follows ExecutePage + KeysetAt to the end and returns the ids
// in the order they arrived. between runs after the first page.
func pageFindings(t *testing.T, db *DB, filters QueryFilters, between func()) []int64 {
	t.Helper()
	ctx := context.Background()
	var got []int64
	var after *Keyset
	for page := 0; page < 50; page++ {
		fqb := NewFindingsQueryBuilder(db, filters)
		rows, _, more, err := fqb.ExecutePage(ctx, after)
		if err != nil {
			t.Fatalf("page %d: %v", page, err)
		}
		for _, f := range rows {
			got = append(got, f.ID)
		}
		if !more {
			return got
		}
		k, ok, err := fqb.KeysetAt(ctx, rows[len(rows)-1])
		if err != nil || !ok {
			t.Fatalf("KeysetAt: ok=%v err=%v", ok, err)
		}
		after = k
		if page == 0 && between != nil {
			between()
		}
	}
	t.Fatal("paging did not end")
	return nil
}

func findingIDs(t *testing.T, db *DB, filters QueryFilters) []int64 {
	t.Helper()
	filters.Limit = 0
	rows, _, err := NewFindingsQueryBuilder(db, filters).ExecuteWithCount(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]int64, len(rows))
	for i, f := range rows {
		ids[i] = f.ID
	}
	return ids
}

// Keyset pages, followed to the end, yield the same rows in the same order as
// one unpaged read, for every sort the list accepts and in both directions,
// including timestamps stored in two text layouts and tied sort values.
func TestFindingKeysetPagesMatchFullOrder(t *testing.T) {
	db := newTestDB(t)
	base := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	sevs := []string{"high", "info", "medium", "critical", "low", "medium", "info"}
	for i, sev := range sevs {
		at := base.Add(time.Duration(i/2) * time.Minute) // pairs share found_at
		insertKeysetFinding(t, db, fmt.Sprintf("mod-%d", i%3), sev, at)
	}
	// One row in SQLite's CURRENT_TIMESTAMP layout, as a default-filled insert
	// stores it.
	if _, err := db.NewRaw("UPDATE findings SET found_at = '2026-11-01 10:01:00' WHERE id = (SELECT MIN(id) FROM findings)").Exec(context.Background()); err != nil {
		t.Fatal(err)
	}

	for _, sort := range []string{"found_at", "created_at", "severity", "module", "module_id", "confidence"} {
		for _, asc := range []bool{false, true} {
			filters := QueryFilters{ProjectUUID: DefaultProjectUUID, SortBy: sort, SortAsc: asc, Limit: 2}
			want := findingIDs(t, db, filters)
			got := pageFindings(t, db, filters, nil)
			if !slices.Equal(got, want) {
				t.Errorf("sort %s asc=%v: pages %v, unpaged %v", sort, asc, got, want)
			}
		}
	}
}

// Rows written ahead of the cursor and rows removed behind it do not move the
// next page: every surviving original row arrives exactly once.
func TestFindingKeysetStableUnderConcurrentWrites(t *testing.T) {
	db := newTestDB(t)
	base := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	for i := range 9 {
		insertKeysetFinding(t, db, "m", "low", base.Add(time.Duration(i)*time.Second))
	}
	filters := QueryFilters{ProjectUUID: DefaultProjectUUID, Limit: 3}
	original := findingIDs(t, db, filters)

	removed := original[1] // already delivered on page one
	got := pageFindings(t, db, filters, func() {
		// A scan stores newer findings (they sort first, newest-first) and the
		// dedup pass merges one already delivered.
		insertKeysetFinding(t, db, "m", "low", base.Add(time.Hour))
		insertKeysetFinding(t, db, "m", "low", base.Add(2*time.Hour))
		if _, err := db.NewDelete().Model((*Finding)(nil)).Where("id = ?", removed).Exec(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
	if !slices.Equal(got, original) {
		t.Fatalf("pages under concurrent writes = %v, want every original row once %v", got, original)
	}

	// total counts the store as it is now: 9 + 2 written - 1 removed.
	_, total, more, err := NewFindingsQueryBuilder(db, filters).ExecutePage(context.Background(), nil)
	if err != nil || !more || total != 10 {
		t.Fatalf("first page: total=%d more=%v err=%v", total, more, err)
	}
}

// The last page reports no more rows; a limit of 0 reads everything.
func TestFindingExecutePageMoreAndTotal(t *testing.T) {
	db := newTestDB(t)
	for i := range 4 {
		insertKeysetFinding(t, db, "m", "low", time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC))
	}
	ctx := context.Background()
	rows, total, more, err := NewFindingsQueryBuilder(db, QueryFilters{Limit: 4}).ExecutePage(ctx, nil)
	if err != nil || len(rows) != 4 || total != 4 || more {
		t.Fatalf("exact page: rows=%d total=%d more=%v err=%v", len(rows), total, more, err)
	}
	rows, total, more, err = NewFindingsQueryBuilder(db, QueryFilters{Limit: 3, Offset: 2}).ExecutePage(ctx, nil)
	if err != nil || len(rows) != 2 || total != 4 || more {
		t.Fatalf("offset page: rows=%d total=%d more=%v err=%v", len(rows), total, more, err)
	}
	rows, _, more, err = NewFindingsQueryBuilder(db, QueryFilters{}).ExecutePage(ctx, nil)
	if err != nil || len(rows) != 4 || more {
		t.Fatalf("unlimited: rows=%d more=%v err=%v", len(rows), more, err)
	}
}

// countCounter counts the COUNT queries a listing sends.
type countCounter struct{ n int }

func (c *countCounter) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context {
	return ctx
}

func (c *countCounter) AfterQuery(_ context.Context, ev *bun.QueryEvent) {
	if strings.Contains(strings.ToLower(ev.Query), "count(*)") {
		c.n++
	}
}

// The total a page reports is the same whether it is counted or read off the
// page, and it is only counted when the page does not show it: the count of a
// filter no index serves scans the whole store a second time.
func TestPageTotalCountsOnlyWhenUnknown(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	for i := range 7 {
		if i < 5 {
			insertKeysetFinding(t, db, "m", "low", time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC))
		}
		insertRecordCorpus(t, NewRepository(db), fmt.Sprintf("/%d", i), "plain", []string{"needle", "other"}[i/5])
	}
	counter := &countCounter{}
	hooked := &DB{DB: db.WithQueryHook(counter), driver: db.driver}

	const matches = 5
	for _, tc := range []struct {
		limit, offset int
		pageCounts    bool // ExecutePage reads one row past the page
		listCounts    bool // CountForPage is told the page's length alone
	}{
		{limit: 0},
		{limit: 10},
		{limit: 6},
		{limit: matches, listCounts: true},
		{limit: 4, pageCounts: true, listCounts: true},
		{limit: 3, offset: 3},
		{limit: 2, offset: 3, listCounts: true},
		{limit: 1, offset: 3, pageCounts: true, listCounts: true},
		{limit: 3, offset: matches, pageCounts: true, listCounts: true},
		{limit: 3, offset: 50, pageCounts: true, listCounts: true},
		{limit: 10, offset: -1},
	} {
		filters := QueryFilters{ProjectUUID: DefaultProjectUUID, Limit: tc.limit, Offset: tc.offset}
		recordFilters := filters
		recordFilters.BodySearch = "needle"
		qb, fqb := NewQueryBuilder(hooked, recordFilters), NewFindingsQueryBuilder(hooked, filters)
		name := fmt.Sprintf("limit %d offset %d", tc.limit, tc.offset)

		check := func(kind string, counts bool, total func() (int64, error)) {
			t.Helper()
			counter.n = 0
			got, err := total()
			if err != nil || got != matches {
				t.Errorf("%s, %s: total %d err %v, want %d", name, kind, got, err, matches)
			}
			if (counter.n > 0) != counts {
				t.Errorf("%s, %s: %d count queries, want counted = %v", name, kind, counter.n, counts)
			}
		}
		check("record page", tc.pageCounts, func() (int64, error) {
			_, total, _, err := qb.ExecutePage(ctx, nil)
			return total, err
		})
		check("finding page", tc.pageCounts, func() (int64, error) {
			_, total, _, err := fqb.ExecutePage(ctx, nil)
			return total, err
		})
		check("record list", tc.listCounts, func() (int64, error) {
			rows, err := qb.Execute(ctx)
			if err != nil {
				return 0, err
			}
			return qb.CountForPage(ctx, len(rows))
		})
		if tc.limit > 0 { // the finding list takes an offset only beside a limit
			check("finding list", tc.listCounts, func() (int64, error) {
				rows, err := fqb.Execute(ctx)
				if err != nil {
					return 0, err
				}
				return fqb.CountForPage(ctx, len(rows))
			})
		}
	}

	// A page resumed from a cursor does not say how many rows precede it.
	qb := NewQueryBuilder(hooked, QueryFilters{ProjectUUID: DefaultProjectUUID, BodySearch: "needle", Limit: 3})
	rows, _, _, err := qb.ExecutePage(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	after, ok, err := qb.KeysetAt(ctx, rows[len(rows)-1])
	if err != nil || !ok {
		t.Fatalf("KeysetAt: ok=%v err=%v", ok, err)
	}
	if rows, total, more, err := qb.ExecutePage(ctx, after); err != nil || len(rows) != 2 || total != matches || more {
		t.Errorf("cursor page: rows=%d total=%d more=%v err=%v", len(rows), total, more, err)
	}
}

// Record pages follow the same contract, including the nullable source column
// (NULL and "" are one value) and numeric sorts.
func TestRecordKeysetPagesMatchFullOrder(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	base := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	sources := []string{"", "deparos", "", "spider", "deparos", "", "ingest-cli"}
	for i, src := range sources {
		id := uuid.NewString()
		at := base.Add(time.Duration(i/2) * time.Second)
		if _, err := db.NewInsert().Model(&HTTPRecord{
			UUID: id, ProjectUUID: DefaultProjectUUID, Scheme: "https", Hostname: "h.com", Port: 443,
			Method: "GET", Path: fmt.Sprintf("/p%d", i), URL: fmt.Sprintf("https://h.com/p%d", i), HTTPVersion: "HTTP/1.1",
			RequestHash: id, StatusCode: 200 + i%3, HasResponse: true, Source: src, SentAt: at, CreatedAt: at,
		}).Exec(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.NewRaw("UPDATE http_records SET source = '' WHERE path = '/p5'").Exec(ctx); err != nil {
		t.Fatal(err)
	}

	for _, sort := range []string{"created_at", "sent_at", "source", "status", "path", "uuid"} {
		for _, asc := range []bool{false, true} {
			filters := QueryFilters{ProjectUUID: DefaultProjectUUID, SortBy: sort, SortAsc: asc}
			all, _, more, err := NewQueryBuilder(db, filters).OmitBodies().ExecutePage(ctx, nil)
			if err != nil || more {
				t.Fatalf("unpaged %s: more=%v err=%v", sort, more, err)
			}
			var want []string
			for _, r := range all {
				want = append(want, r.UUID)
			}

			filters.Limit = 2
			var got []string
			var after *Keyset
			for {
				qb := NewQueryBuilder(db, filters).OmitBodies()
				rows, _, more, err := qb.ExecutePage(ctx, after)
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range rows {
					got = append(got, r.UUID)
				}
				if !more {
					break
				}
				k, ok, err := qb.KeysetAt(ctx, rows[len(rows)-1])
				if err != nil || !ok {
					t.Fatalf("KeysetAt: ok=%v err=%v", ok, err)
				}
				after = k
			}
			if !slices.Equal(got, want) {
				t.Errorf("sort %s asc=%v: pages %v, unpaged %v", sort, asc, got, want)
			}
		}
	}
}

// RecordPager reads the selection Execute returns, in Execute's order, with
// the filters' offset and limit applied across pages, and the uuid subquery
// selects the same rows.
func TestRecordPagerMatchesExecute(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	base := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 9; i++ {
		id := fmt.Sprintf("rec-%02d", i)
		at := base.Add(time.Duration(i/3) * time.Second) // ties broken by uuid
		if _, err := db.NewInsert().Model(&HTTPRecord{
			UUID: id, ProjectUUID: DefaultProjectUUID, Scheme: "https", Hostname: "h.com", Port: 443,
			Method: "GET", Path: fmt.Sprintf("/p%d", i), URL: fmt.Sprintf("https://h.com/p%d", i), HTTPVersion: "HTTP/1.1",
			RequestHash: id, StatusCode: 200, HasResponse: true, SentAt: at, CreatedAt: at,
		}).Exec(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for _, window := range []struct{ limit, offset int }{{0, 0}, {4, 0}, {0, 2}, {5, 3}, {20, 8}, {3, 9}} {
		filters := QueryFilters{ProjectUUID: DefaultProjectUUID, Limit: window.limit, Offset: window.offset}
		all, err := NewQueryBuilder(db, filters).Execute(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		for _, r := range all {
			want = append(want, r.UUID)
		}
		var inSub []string
		if err := db.NewSelect().Model((*HTTPRecord)(nil)).Column("uuid").
			Where("uuid IN (?)", NewQueryBuilder(db, filters).BuildRecordUUIDsQuery()).
			OrderExpr("created_at DESC, uuid DESC").Scan(ctx, &inSub); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(inSub, want) {
			t.Errorf("window %+v: subquery selects %v, Execute %v", window, inSub, want)
		}
		for _, size := range []int{1, 2, 4, 100} {
			pager := NewQueryBuilder(db, filters).Pager(size)
			var got []string
			for {
				page, err := pager.Next(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if len(page) == 0 {
					break
				}
				if len(page) > size {
					t.Fatalf("page of %d rows exceeds the page size %d", len(page), size)
				}
				for _, r := range page {
					got = append(got, r.UUID)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("window %+v size %d: pages %v, Execute %v", window, size, got, want)
			}
		}
	}
}

// KeysetAt reports a row that is no longer stored.
func TestKeysetAtMissingRow(t *testing.T) {
	db := newTestDB(t)
	_, ok, err := NewFindingsQueryBuilder(db, QueryFilters{}).KeysetAt(context.Background(), &Finding{ID: 4242})
	if err != nil || ok {
		t.Fatalf("missing row: ok=%v err=%v", ok, err)
	}
}
