package database

import (
	"context"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uptrace/bun"
)

const selectiveOtherProject = "11111111-1111-4111-8111-111111111111"

// seedSelective stores n records in the default project and n/4 in another one.
// created_at has several records per second, and insertion order is not
// created_at order, so page order depends on both sort keys.
func seedSelective(t testing.TB, db *DB, n int) {
	t.Helper()
	ctx := context.Background()
	if err := db.SeedDefaults(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := NewRepository(db).CreateProject(ctx, &Project{
		UUID: selectiveOtherProject, Name: "other", OwnerUUID: DefaultUserUUID, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewSource(7))
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	records := make([]*HTTPRecord, 0, n+n/4)
	add := func(project string, i int) {
		host := fmt.Sprintf("app%d.test", r.Intn(4))
		switch {
		case i < n/5:
			host = "old.test" // the oldest fifth of the project
		case i%(n/7) == 1:
			host = "rare.test"
		case i%8 == 0:
			host = "medium.test"
		}
		method, status := "GET", 200
		switch {
		case i%(n/6) == 2:
			method = "OPTIONS"
		case i%5 == 0:
			method = "POST"
		}
		switch {
		case i%(n/5) == 3:
			status = 418
		case i%9 == 0:
			status = 404
		}
		path := fmt.Sprintf("/p/%d", i)
		at := base.Add(time.Duration(i/3) * time.Second)
		records = append(records, &HTTPRecord{
			UUID: fmt.Sprintf("%08x-%s-%d", r.Uint32(), project[:4], i), ProjectUUID: project,
			Scheme: "https", Hostname: host, Port: 443 + 8000*(i%2), Method: method, Path: path,
			URL: "https://" + host + path, HTTPVersion: "HTTP/1.1", RequestHash: path,
			RawRequest: []byte(method + " " + path), StatusCode: status,
			SentAt: at, CreatedAt: at,
		})
	}
	for i := range n {
		add(DefaultProjectUUID, i)
	}
	for i := range n / 4 {
		add(selectiveOtherProject, i)
	}
	r.Shuffle(len(records), func(i, j int) { records[i], records[j] = records[j], records[i] })
	for start := 0; start < len(records); start += 200 {
		batch := records[start:min(start+200, len(records))]
		if _, err := db.NewInsert().Model(&batch).Exec(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

// statementLog records the SQL a handle runs.
type statementLog struct {
	mu   sync.Mutex
	list []string
}

func (l *statementLog) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context {
	return ctx
}

func (l *statementLog) AfterQuery(_ context.Context, ev *bun.QueryEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.list = append(l.list, ev.Query)
}

func logStatements(db *DB) (*DB, *statementLog) {
	log := &statementLog{}
	return &DB{DB: db.WithQueryHook(log), driver: db.driver}, log
}

func describeRecords(records []*HTTPRecord) string {
	var b strings.Builder
	for _, r := range records {
		fmt.Fprintf(&b, "%s %s %s %d %s %q\n", r.UUID, r.Method, r.URL, r.StatusCode, r.CreatedAt, r.RawRequest)
	}
	return b.String()
}

// Every filtered page must be the page the plain query returns, whichever route
// produced it, with and without planner statistics.
func TestSelectivePageMatchesPlainQuery(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	seedSelective(t, db, 6000)

	filters := map[string]QueryFilters{
		"rare host":        {HostPattern: "rare.test"},
		"medium host":      {HostPattern: "medium.test"},
		"old host":         {HostPattern: "old.test"},
		"common host":      {HostPattern: "app1.test"},
		"absent host":      {HostPattern: "absent.test"},
		"host and port":    {HostPattern: "rare.test:8443"},
		"origin":           {HostPattern: "https://old.test"},
		"host glob":        {HostPattern: "rar*"},
		"rare method":      {Methods: []string{"OPTIONS"}},
		"two methods":      {Methods: []string{"OPTIONS", "POST"}},
		"common method":    {Methods: []string{"GET"}},
		"rare status":      {StatusCodes: []int{418}},
		"medium status":    {StatusCodes: []int{404}},
		"two statuses":     {StatusCodes: []int{418, 404}},
		"absent status":    {StatusCodes: []int{599}},
		"combined":         {HostPattern: "medium.test", Methods: []string{"POST"}, StatusCodes: []int{404}},
		"host and path":    {HostPattern: "old.test", PathPattern: "/p/17"},
		"host and exclude": {HostPattern: "old.test", ExcludeTerms: []string{"/p/1"}},
		"host and dates":   {HostPattern: "old.test", DateFrom: ptrTime(time.Date(2026, 1, 1, 0, 5, 0, 0, time.UTC))},
		"status and fuzzy": {StatusCodes: []int{418}, FuzzyTerm: "app"},
	}
	check := func(t *testing.T, windows ...[2]int) {
		for name, f := range filters {
			for _, project := range []string{DefaultProjectUUID, selectiveOtherProject} {
				for _, window := range windows {
					if project != DefaultProjectUUID && window != windows[0] {
						continue
					}
					for _, asc := range []bool{false, true} {
						f.ProjectUUID, f.Limit, f.Offset, f.SortAsc = project, window[0], window[1], asc
						want := make([]*HTTPRecord, 0)
						if err := NewQueryBuilder(db, f).BuildRecordsQuery().Scan(ctx, &want); err != nil {
							t.Fatal(err)
						}
						got, total, err := NewQueryBuilder(db, f).ExecuteWithCount(ctx)
						if err != nil {
							t.Fatalf("%s: %v", name, err)
						}
						if g, w := describeRecords(got), describeRecords(want); g != w {
							t.Fatalf("%s project=%s window=%v asc=%v:\ngot:\n%s\nwant:\n%s", name, project, window, asc, g, w)
						}
						checkSelectiveKeyset(t, db, f, want)
						if got == nil {
							t.Fatalf("%s: nil records", name)
						}
						if n, err := NewQueryBuilder(db, f).Count(ctx); err != nil || n != total {
							t.Fatalf("%s: total %d, want %d (%v)", name, total, n, err)
						}
					}
				}
			}
		}
	}
	t.Run("no statistics", func(t *testing.T) { check(t, [2]int{50, 0}, [2]int{7, 3}, [2]int{120, 700}) })
	if _, err := db.ExecContext(ctx, "ANALYZE"); err != nil {
		t.Fatal(err)
	}
	t.Run("analyzed", func(t *testing.T) { check(t, [2]int{50, 0}) })
}

// checkSelectiveKeyset pages with ExecutePage: the first page must be want, and
// the page after a row in the middle of it must be the rest of want.
func checkSelectiveKeyset(t *testing.T, db *DB, f QueryFilters, want []*HTTPRecord) {
	t.Helper()
	ctx := context.Background()
	qb := NewQueryBuilder(db, f)
	first, total, more, err := qb.ExecutePage(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if g, w := describeRecords(first), describeRecords(want); g != w {
		t.Fatalf("ExecutePage %+v:\ngot:\n%s\nwant:\n%s", f, g, w)
	}
	if wantMore := len(want) == f.Limit && total > int64(f.Offset+f.Limit); more != wantMore {
		t.Fatalf("ExecutePage %+v: more = %v, want %v", f, more, wantMore)
	}
	if len(want) < 2 {
		return
	}
	mid := len(want) / 2
	after, ok, err := qb.KeysetAt(ctx, want[mid-1])
	if err != nil || !ok {
		t.Fatalf("KeysetAt: %v %v", ok, err)
	}
	f.Limit = len(want) - mid
	rest, _, _, err := NewQueryBuilder(db, f).ExecutePage(ctx, after)
	if err != nil {
		t.Fatal(err)
	}
	if g, w := describeRecords(rest), describeRecords(want[mid:]); g != w {
		t.Fatalf("ExecutePage %+v after %+v:\ngot:\n%s\nwant:\n%s", f, after, g, w)
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

// A selective filter must not fall back to walking the project in created_at
// order: no statement may read that index without the window's bound, and the
// page itself must come from the filter's own index or a rowid list.
func TestSelectivePageDoesNotWalkProject(t *testing.T) {
	ctx := context.Background()
	base := newTestDB(t)
	seedSelective(t, base, 6000)

	check := func(t *testing.T) {
		for name, tc := range map[string]struct {
			filters QueryFilters
			lookup  string // how the plan of the page's own rows must start
			page    int
		}{
			"rare host":   {QueryFilters{HostPattern: "rare.test"}, "SEARCH r USING INTEGER PRIMARY KEY", 5},
			"rare method": {QueryFilters{Methods: []string{"OPTIONS"}}, "SEARCH r USING INTEGER PRIMARY KEY", 6},
			"rare status": {QueryFilters{StatusCodes: []int{418}}, "SEARCH r USING INTEGER PRIMARY KEY", 5},
			"combined": {
				QueryFilters{HostPattern: "app1.test", StatusCodes: []int{418}, Methods: []string{"GET", "POST"}},
				"SEARCH r USING INTEGER PRIMARY KEY", -1,
			},
			"old host": {QueryFilters{HostPattern: "old.test"}, "hostname=?", 50},
		} {
			tc.filters.ProjectUUID, tc.filters.Limit = DefaultProjectUUID, 50
			db, log := logStatements(base)
			records, err := NewQueryBuilder(db, tc.filters).Execute(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if tc.page >= 0 && len(records) != tc.page {
				t.Errorf("%s: %d records, want %d", name, len(records), tc.page)
			}
			looked := false
			for _, stmt := range log.list {
				if !strings.HasPrefix(stmt, "SELECT") {
					continue
				}
				plan := strings.Join(queryPlan(t, base, stmt), "\n")
				for line := range strings.SplitSeq(plan, "\n") {
					if strings.Contains(line, "USING INDEX idx_records_project_created_uuid") &&
						!strings.Contains(line, "created_at>?") {
						t.Errorf("%s walks the project:\n%s\n%s", name, stmt, plan)
					}
				}
				// A window reads in page order; it never sorts the matches.
				if !strings.Contains(stmt, "+r.created_at") && strings.Contains(plan, "TEMP B-TREE") {
					t.Errorf("%s sorts a window:\n%s\n%s", name, stmt, plan)
				}
				if strings.Contains(stmt, "+r.created_at") && strings.Contains(plan, tc.lookup) {
					looked = true
				}
			}
			if !looked {
				t.Errorf("%s: no lookup through %q in:\n%s", name, tc.lookup, strings.Join(log.list, "\n"))
			}
		}
	}
	t.Run("no statistics", check)
	if _, err := base.ExecContext(ctx, "ANALYZE"); err != nil {
		t.Fatal(err)
	}
	t.Run("analyzed", check)
}

func queryPlan(t *testing.T, db *DB, stmt string) []string {
	t.Helper()
	rows, err := db.DB.DB.Query("EXPLAIN QUERY PLAN " + stmt)
	if err != nil {
		t.Fatalf("explain %s: %v", stmt, err)
	}
	defer func() { _ = rows.Close() }()
	var plan []string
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
	return plan
}

// A common value fills its page from the first window: it never reads and sorts
// all of its matches, nor falls back to the plain query.
func TestSelectivePageCommonValueStopsAtWindow(t *testing.T) {
	base := newTestDB(t)
	seedSelective(t, base, 6000)
	for _, f := range []QueryFilters{
		{HostPattern: "app1.test"}, {Methods: []string{"GET"}}, {StatusCodes: []int{200}},
	} {
		f.ProjectUUID, f.Limit = DefaultProjectUUID, 50
		db, log := logStatements(base)
		if _, err := NewQueryBuilder(db, f).Execute(context.Background()); err != nil {
			t.Fatal(err)
		}
		windows := 0
		for _, stmt := range log.list {
			if strings.Contains(stmt, "+r.created_at") || strings.Contains(stmt, "count(*)") {
				t.Errorf("%+v read all its matches:\n%s", f, stmt)
			}
			if strings.Contains(stmt, "r.created_at >= (SELECT") {
				windows++
			}
		}
		if windows != 1 {
			t.Errorf("%+v ran %d windows, want 1:\n%s", f, windows, strings.Join(log.list, "\n"))
		}
	}
}

// Listing takes a read transaction, which must not wait for a writer.
func TestSelectivePageDoesNotWaitForWriter(t *testing.T) {
	ctx := context.Background()
	db, _ := newFileDB(t, "selective.sqlite")
	seedSelective(t, db, 2500)
	writer, err := db.BeginTx(ctx, nil) // BEGIN IMMEDIATE: holds the write lock
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback() }()
	if _, err := writer.Exec("UPDATE http_records SET method = 'GET' WHERE hostname = 'rare.test'"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	records, err := NewQueryBuilder(db, QueryFilters{
		ProjectUUID: DefaultProjectUUID, HostPattern: "rare.test", Limit: 50,
	}).Execute(ctx)
	if err != nil || len(records) == 0 {
		t.Fatalf("listing beside a writer: %d records, %v", len(records), err)
	}
}

// A cancelled listing returns the error and gives its connection back.
func TestSelectivePageCancelled(t *testing.T) {
	db := newTestDB(t) // one connection, so a leaked one would hang the last read
	seedSelective(t, db, 2500)
	f := QueryFilters{ProjectUUID: DefaultProjectUUID, HostPattern: "rare.test", Limit: 50}
	for i := range 20 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(i)*100*time.Microsecond)
		_, _ = NewQueryBuilder(db, f).Execute(ctx)
		cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewQueryBuilder(db, f).Execute(ctx); err == nil {
		t.Fatal("a cancelled listing returned no error")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if records, err := NewQueryBuilder(db, f).Execute(ctx); err != nil || len(records) == 0 {
		t.Fatalf("listing after cancellations: %d records, %v", len(records), err)
	}
}

func BenchmarkSelectivePage(b *testing.B) {
	db := newTestDB(b)
	seedSelective(b, db, 20000)
	for _, bc := range []struct {
		name string
		f    QueryFilters
	}{
		{"rare-host", QueryFilters{HostPattern: "rare.test"}},
		{"old-host", QueryFilters{HostPattern: "old.test"}},
		{"common-host", QueryFilters{HostPattern: "app1.test"}},
		{"rare-status", QueryFilters{StatusCodes: []int{418}}},
	} {
		bc.f.ProjectUUID, bc.f.Limit = DefaultProjectUUID, 50
		b.Run(bc.name, func(b *testing.B) {
			for b.Loop() {
				if _, err := NewQueryBuilder(db, bc.f).OmitBodies().Execute(context.Background()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
