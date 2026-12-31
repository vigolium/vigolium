package storage

import (
	"context"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

// nodeQueryRecorder keeps the SQL of every statement on nodes that filters by
// URL, as bun sent it.
type nodeQueryRecorder struct{ queries []string }

func (h *nodeQueryRecorder) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context {
	return ctx
}

func (h *nodeQueryRecorder) AfterQuery(_ context.Context, event *bun.QueryEvent) {
	if strings.Contains(event.Query, "nodes") && strings.Contains(event.Query, "url = ") {
		h.queries = append(h.queries, event.Query)
	}
}

// storeURL stores one result for raw and returns its parsed URL.
func storeURL(tb testing.TB, sm *SiteMap, method, raw string, body []byte) *url.URL {
	tb.Helper()
	u, err := url.Parse(raw)
	require.NoError(tb, err)
	require.NoError(tb, sm.Store(NewResultBuilder().
		WithURL(u).
		WithRequest(method, nil, nil).
		WithResponse(200, nil, body, int64(len(body)), "text/html", "", "", 0, 0).
		Build()))
	return u
}

// TestURLLookupsSeekOnIndex explains the statements the URL lookups really send.
// Discovery runs one lookup for each page that yields links or forms, so a scan
// here makes a crawl quadratic in its number of pages.
func TestURLLookupsSeekOnIndex(t *testing.T) {
	const raw = "https://example.com/a?id=1"

	callers := map[string]func(*SiteMap, *url.URL) error{
		"Get": func(sm *SiteMap, u *url.URL) error {
			_, err := sm.Get(u)
			return err
		},
		"UpdateNodeTagsByURL": func(sm *SiteMap, u *url.URL) error {
			return sm.UpdateNodeTagsByURL(u.String(), []string{"tag"})
		},
		"BatchUpdateSecretFindings": func(sm *SiteMap, u *url.URL) error {
			return sm.BatchUpdateSecretFindings(map[string]string{u.String(): "[]"})
		},
	}
	for name, call := range callers {
		t.Run(name, func(t *testing.T) {
			sm := newTestSiteMap(t)
			u := storeURL(t, sm, "GET", raw, nil)

			rec := &nodeQueryRecorder{}
			require.NoError(t, call(&SiteMap{
				repo:  NewRepository(sm.bunDB.WithQueryHook(rec)),
				bunDB: sm.bunDB,
			}, u))
			require.Len(t, rec.queries, 1)

			plan := explainQueryPlan(t, sm.bunDB, rec.queries[0])
			require.Contains(t, plan, "USING INDEX idx_nodes_url (url=?)", rec.queries[0])
			require.NotContains(t, plan, "SCAN")
		})
	}
}

func explainQueryPlan(t *testing.T, db *bun.DB, query string) string {
	t.Helper()
	rows, err := db.DB.Query("EXPLAIN QUERY PLAN " + query)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		require.NoError(t, rows.Scan(&id, &parent, &unused, &detail))
		plan = append(plan, detail)
	}
	require.NoError(t, rows.Err())
	return strings.Join(plan, "\n")
}

// TestGetReturnsFirstStoredNodeForURL pins which node a lookup returns when one
// URL has several (one per method, say): the first stored, both with the index
// and with the table scan that preceded it.
func TestGetReturnsFirstStoredNodeForURL(t *testing.T) {
	sm := newTestSiteMap(t)
	const raw = "https://example.com/form"
	storeURL(t, sm, "POST", raw, nil)
	storeURL(t, sm, "GET", "https://example.com/other", nil)
	u := storeURL(t, sm, "GET", raw, nil)

	indexed, err := sm.Get(u)
	require.NoError(t, err)
	require.Equal(t, "POST", indexed.Request().Method)

	_, err = sm.bunDB.ExecContext(context.Background(), "DROP INDEX IF EXISTS idx_nodes_url")
	require.NoError(t, err)
	scanned, err := sm.Get(u)
	require.NoError(t, err)
	require.Equal(t, scanned.ID(), indexed.ID())
}

// TestGetLongURLs stores URLs well past a database page, which share a prefix
// longer than a page and differ only in the last byte.
func TestGetLongURLs(t *testing.T) {
	sm := newTestSiteMap(t)
	prefix := "https://example.com/" + strings.Repeat("a", 64<<10)
	for _, suffix := range []string{"1", "2", "3"} {
		storeURL(t, sm, "GET", prefix+suffix, nil)
	}
	for _, suffix := range []string{"1", "2", "3"} {
		u, err := url.Parse(prefix + suffix)
		require.NoError(t, err)
		node, err := sm.Get(u)
		require.NoError(t, err)
		require.Equal(t, u.String(), node.URL().String())
	}
}

// TestExistingStoreGetsURLIndexOnOpen covers a store written before the index
// existed: reopening it must build the index and keep its nodes.
func TestExistingStoreGetsURLIndexOnOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sitemap.db")
	sm, err := NewSiteMap(SQLiteConfig(path))
	require.NoError(t, err)
	u := storeURL(t, sm, "GET", "https://example.com/a", nil)
	_, err = sm.bunDB.ExecContext(context.Background(), "DROP INDEX IF EXISTS idx_nodes_url")
	require.NoError(t, err)
	require.NoError(t, sm.Close())

	sm, err = OpenSiteMapDSN(path)
	require.NoError(t, err)
	defer func() { _ = sm.Close() }()

	var count int
	require.NoError(t, sm.bunDB.QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_nodes_url'").Scan(&count))
	require.Equal(t, 1, count)
	_, err = sm.Get(u)
	require.NoError(t, err)
}

// BenchmarkGetByURL looks up the newest node. Its time should not grow with the
// number of nodes.
func BenchmarkGetByURL(b *testing.B) {
	for _, n := range []int{500, 5000} {
		b.Run(fmt.Sprintf("nodes=%d", n), func(b *testing.B) {
			sm, err := NewSiteMap(SQLiteConfig(filepath.Join(b.TempDir(), "sitemap.db")))
			require.NoError(b, err)
			defer func() { _ = sm.Close() }()
			body := make([]byte, 4<<10)
			var last *url.URL
			for i := range n {
				last = storeURL(b, sm, "GET", fmt.Sprintf("https://example.com/p/%d", i), body)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := sm.Get(last); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
