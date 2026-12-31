package database

import (
	"context"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uptrace/bun"
)

// stmtLog records the SQL a handle runs.
type stmtLog struct{ list []string }

func (l *stmtLog) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context { return ctx }
func (l *stmtLog) AfterQuery(_ context.Context, ev *bun.QueryEvent) {
	l.list = append(l.list, ev.Query)
}

func withStmtLog(db *DB) (*DB, *stmtLog) {
	log := &stmtLog{}
	return &DB{DB: db.WithQueryHook(log), driver: db.driver}, log
}

// pagerRecord is a record whose uuid is unrelated to insertion order.
func pagerRecord(r *rand.Rand, project string, i int) *HTTPRecord {
	host := "big.test"
	if i%50 == 0 {
		host = "small.test"
	}
	path := fmt.Sprintf("/p/%d", i)
	at := time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC)
	rec := &HTTPRecord{
		UUID: fmt.Sprintf("%08x-%d", r.Uint32(), i), ProjectUUID: project, ScanUUID: fmt.Sprint("scan-", i%3),
		Scheme: "https", Hostname: host, Port: 443, Method: "GET", Path: path, URL: "https://" + host + path,
		HTTPVersion: "HTTP/1.1", RequestHash: path, RawRequest: []byte("GET " + path), SentAt: at, CreatedAt: at,
	}
	if i%7 != 0 { // the rest never got a response
		rec.HasResponse, rec.StatusCode, rec.RawResponse = true, 200, []byte("HTTP/1.1 200 OK\r\n\r\nbody "+path)
	}
	return rec
}

func insertPagerRecords(t testing.TB, db *DB, records []*HTTPRecord) {
	t.Helper()
	// A bulk insert on SQLite takes its columns from the first record, leaving
	// out has_response when that one is false, so the two kinds go apart.
	withResponse, without := []*HTTPRecord{}, []*HTTPRecord{}
	for _, rec := range records {
		if rec.HasResponse {
			withResponse = append(withResponse, rec)
		} else {
			without = append(without, rec)
		}
	}
	for _, kind := range [][]*HTTPRecord{withResponse, without} {
		for batch := range slices.Chunk(kind, 200) {
			if _, err := db.NewInsert().Model(&batch).Exec(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// seedPager stores n records in project "p" and n/4 in project "q".
func seedPager(t testing.TB, db *DB, n int) {
	t.Helper()
	r := rand.New(rand.NewSource(3))
	var records []*HTTPRecord
	for i := range n {
		records = append(records, pagerRecord(r, "p", i))
	}
	for i := range n / 4 {
		records = append(records, pagerRecord(r, "q", n+i))
	}
	insertPagerRecords(t, db, records)
}

func describeBodies(records []*HTTPRecord) (out []string) {
	for _, r := range records {
		out = append(out, fmt.Sprintf("%s %s %s %v %q", r.UUID, r.Hostname, r.URL, r.HasResponse, r.RawResponse))
	}
	return out
}

func describeCandidates(rows []ReSpiderCandidate) (out []string) {
	for _, r := range rows {
		out = append(out, fmt.Sprintf("%+v", r))
	}
	return out
}

// keepMost is a filter that also empties whole pages.
func keepMost(uuid string) bool { return uuid[0] != '4' && uuid[0] != '5' && uuid[1] != 'a' }

// The pager must return what the cursor queries return, in the same order. The
// Postgres half runs in TestPg_ResponseBodyPager.
func scenarioResponseBodyPager(t *testing.T, db *DB) {
	ctx := context.Background()
	repo := NewRepository(db)
	seedPager(t, db, 900)
	for name, tc := range map[string]struct {
		project string
		hosts   []HostTarget
		want    int
	}{
		"project":       {"p", nil, 771},
		"other project": {"q", nil, 193},
		"every project": {"", nil, 964},
		"small host":    {"p", []HostTarget{{Scheme: "https", Hostname: "small.test", Port: 443}}, 15},
		"no match":      {"p", []HostTarget{{Hostname: "absent.test"}}, 0},
	} {
		for _, limit := range []int{7, 193, 2000} { // 193: the last page is full
			for _, keep := range []func(string) bool{nil, keepMost} {
				var got, want []string
				for after := ""; ; {
					records, last, n, err := repo.GetRecordsWithResponseBodyPage(ctx, tc.project, after, limit, keep, tc.hosts...)
					if err != nil {
						t.Fatal(err)
					}
					want = append(want, describeBodies(records)...)
					if after = last; n < limit {
						break
					}
				}
				pages := repo.NewResponseBodyPager(tc.project, tc.hosts...)
				for {
					records, more, err := pages.SecretScanPage(ctx, limit, keep)
					if err != nil {
						t.Fatal(err)
					}
					if !more {
						break
					}
					got = append(got, describeBodies(records)...)
				}
				if !slices.Equal(got, want) || (keep == nil && len(got) != tc.want) {
					t.Errorf("%s limit=%d filtered=%v: %d records, want %d (%d)", name, limit, keep != nil, len(got), len(want), tc.want)
				}
			}
			want, err := repo.GetReSpiderCandidates(ctx, tc.project, "", 0, tc.hosts...)
			if err != nil {
				t.Fatal(err)
			}
			var got []ReSpiderCandidate
			pages := repo.NewResponseBodyPager(tc.project, tc.hosts...)
			for {
				rows, more, err := pages.ReSpiderPage(ctx, limit)
				if err != nil {
					t.Fatal(err)
				}
				if !more {
					break
				}
				got = append(got, rows...)
			}
			if !slices.Equal(describeCandidates(got), describeCandidates(want)) {
				t.Errorf("%s limit=%d: %d re-spider candidates, want %d", name, limit, len(got), len(want))
			}
		}
	}
}

func TestResponseBodyPager(t *testing.T)    { scenarioResponseBodyPager(t, newTestDB(t)) }
func TestPg_ResponseBodyPager(t *testing.T) { scenarioResponseBodyPager(t, openPGTestDB(t)) }

// Records stored during the walk are read at its end, whatever their uuid;
// records deleted during it are skipped; and a project that keeps growing does
// not keep the walk going.
func TestResponseBodyPagerSeesNewRecords(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	repo := NewRepository(db)
	seedPager(t, db, 300)
	all, _, _, err := repo.GetRecordsWithResponseBodyPage(ctx, "p", "", 1000, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewSource(9))
	var stored []string
	store := func(prefix string, i int) {
		rec := pagerRecord(r, "p", i)
		rec.UUID = prefix + rec.UUID
		insertPagerRecords(t, db, []*HTTPRecord{rec})
		stored = append(stored, rec.UUID)
	}

	pages := repo.NewResponseBodyPager("p")
	var got []string
	for n := 0; ; n++ {
		records, more, err := pages.SecretScanPage(ctx, 100, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !more {
			break
		}
		for _, rec := range records {
			got = append(got, rec.UUID)
		}
		switch n {
		case 0: // one on each side of the page just read, and one page row gone
			store("0000", 100001)
			store("zzzz", 100004)
			if err := repo.DeleteRecord(ctx, all[150].UUID); err != nil {
				t.Fatal(err)
			}
		case 3: // the late page itself: too late
			store("zzzz", 100003)
		}
	}
	var want []string
	for i, rec := range all {
		if i != 150 {
			want = append(want, rec.UUID)
		}
	}
	want = append(want, stored[:2]...)
	if !slices.Equal(got, want) {
		t.Errorf("read %d records, want %d; tail %v, want %v", len(got), len(want), got[max(0, len(got)-3):], want[len(want)-3:])
	}
}

func TestResponseBodyPagerCanceled(t *testing.T) {
	db := newTestDB(t)
	seedPager(t, db, 300)
	ctx, cancel := context.WithCancel(context.Background())
	pages := NewRepository(db).NewResponseBodyPager("p")
	if _, more, err := pages.SecretScanPage(ctx, 50, nil); err != nil || !more {
		t.Fatal(more, err)
	}
	cancel()
	if _, more, err := pages.SecretScanPage(ctx, 50, nil); err == nil || more {
		t.Fatalf("a canceled read must fail, not end the walk: more=%v err=%v", more, err)
	}
}

// Whatever the statistics, a walk sorts or scans the project a fixed number of
// times, not once a page: the pages are read by primary key.
func TestUUIDOrderedWalksSortOnce(t *testing.T) {
	ctx := context.Background()
	base := newTestDB(t)
	seedPager(t, base, 5000)
	walks := map[string]func(*DB) error{
		"secret scan": func(db *DB) error {
			pages := NewRepository(db).NewResponseBodyPager("p")
			for {
				if _, more, err := pages.SecretScanPage(ctx, 500, nil); err != nil || !more {
					return err
				}
			}
		},
		"re-spider": func(db *DB) error {
			pages := NewRepository(db).NewResponseBodyPager("p")
			for {
				if _, more, err := pages.ReSpiderPage(ctx, 500); err != nil || !more {
					return err
				}
			}
		},
		"inventory": func(db *DB) error {
			n, err := NewQueryBuilder(db, QueryFilters{ProjectUUID: "p"}).forEachInventoryRecord(ctx, func(*inventoryRecord) {})
			if err == nil && n != 5000 {
				err = fmt.Errorf("saw %d records", n)
			}
			return err
		},
	}
	check := func(t *testing.T) {
		for name, walk := range walks {
			db, log := withStmtLog(base)
			if err := walk(db); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			pages, lists := 0, 0
			for _, stmt := range log.list {
				var plan []string
				rows, err := base.DB.DB.Query("EXPLAIN QUERY PLAN " + stmt)
				if err != nil {
					t.Fatal(err)
				}
				for rows.Next() {
					var id, parent, unused int
					var detail string
					if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
						t.Fatal(err)
					}
					plan = append(plan, detail)
				}
				if err := rows.Err(); err != nil {
					t.Fatal(err)
				}
				_ = rows.Close()
				if len(plan) == 1 && strings.HasSuffix(plan[0], "USING INDEX sqlite_autoindex_http_records_1 (uuid=?)") {
					pages++
				} else {
					lists++
				}
			}
			if lists > 2 || pages < 3 {
				t.Errorf("%s: %d statements read by uuid and %d did not, want at most 2:\n%.2000s", name, pages, lists, strings.Join(log.list, "\n"))
			}
		}
	}
	t.Run("no statistics", check)
	for _, stmt := range []string{"PRAGMA analysis_limit = 100", "ANALYZE"} {
		if _, err := base.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("sampled statistics", check)
}

// Every filter must reach the uuid list: the inventory it yields is the one the
// cursor query yields.
func TestInventoryWalkMatchesCursorPages(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	seedPager(t, db, 2600)
	from := time.Date(2026, 1, 1, 0, 10, 0, 0, time.UTC)
	for name, f := range map[string]QueryFilters{
		"project":       {ProjectUUID: "p"},
		"every project": {},
		"host":          {ProjectUUID: "p", HostPattern: "small.test"},
		"path":          {ProjectUUID: "p", PathPattern: "/p/1"},
		"scan and date": {ProjectUUID: "p", ScanUUID: "scan-1", DateFrom: &from},
		"search":        {ProjectUUID: "p", SearchTerm: "body /p/2"},
		"status":        {ProjectUUID: "p", StatusCodes: []int{200}, Limit: 5, Offset: 3},
		"none":          {ProjectUUID: "absent"},
	} {
		var got, want []string
		for after := ""; ; {
			var page []inventoryRecord
			if err := NewQueryBuilder(db, f).inventoryPageQuery(after, 500).Scan(ctx, &page); err != nil {
				t.Fatal(err)
			}
			for _, r := range page {
				want = append(want, fmt.Sprintf("%+v", r))
			}
			if len(page) < 500 {
				break
			}
			after = page[len(page)-1].UUID
		}
		n, err := NewQueryBuilder(db, f).forEachInventoryRecord(ctx, func(r *inventoryRecord) {
			got = append(got, fmt.Sprintf("%+v", *r))
		})
		if err != nil {
			t.Fatal(err)
		}
		if int(n) != len(want) || !slices.Equal(got, want) || (len(want) == 0) != (name == "none") {
			t.Errorf("%s: %d records, want %d", name, n, len(want))
		}
	}
}

func BenchmarkResponseBodyPager(b *testing.B) {
	ctx := context.Background()
	for _, n := range []int{5000, 20000} {
		db := newTestDB(b)
		seedPager(b, db, n)
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			for b.Loop() {
				pages := NewRepository(db).NewResponseBodyPager("p")
				for {
					if _, more, err := pages.SecretScanPage(ctx, 500, nil); err != nil {
						b.Fatal(err)
					} else if !more {
						break
					}
				}
			}
		})
	}
}
