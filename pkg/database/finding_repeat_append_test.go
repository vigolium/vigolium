package database

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/output"
)

// repeatTestStores returns the stores the repeat tests run against: SQLite, and
// PostgreSQL when VIGOLIUM_TEST_PG_PORT names a disposable local server that
// accepts user postgres without a password.
func repeatTestStores(t *testing.T) map[string]*DB {
	stores := map[string]*DB{"sqlite": newTestDB(t)}
	if port, _ := strconv.Atoi(os.Getenv("VIGOLIUM_TEST_PG_PORT")); port > 0 {
		cfg := config.DefaultSettings().Database
		cfg.Enabled = true
		cfg.Driver = "postgres"
		cfg.Postgres.Host, cfg.Postgres.Port = "127.0.0.1", port
		cfg.Postgres.User, cfg.Postgres.Database, cfg.Postgres.SSLMode = "postgres", "postgres", "disable"
		db, err := NewDB(&cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		require.NoError(t, db.CreateSchema(context.Background()))
		stores["postgres"] = db
	}
	return stores
}

// randomRepeats builds findings that repeat a few identities with varying
// severity, confidence, evidence, scan and record links, including the empty
// values a re-detection must not write.
func randomRepeats(rng *rand.Rand, projects []string, n int) []*Finding {
	pick := func(vs ...string) string { return vs[rng.Intn(len(vs))] }
	out := make([]*Finding, n)
	for i := range out {
		if rng.Intn(15) == 0 {
			continue // nil entries are tolerated
		}
		f := &Finding{
			ProjectUUID: pick(projects...),
			ModuleID:    "m", ModuleName: "m",
			FindingHash:     pick("a", "a", "a", "b", "c"),
			Severity:        pick("", "info", "low", "high"),
			ClaimedSeverity: pick("", "critical"),
			Confidence:      pick("", "tentative", "firm"),
			Description:     pick("", "d1", "d2"),
			VulnClass:       pick("", "xss", "sqli"),
			ScanUUID:        pick("", "s1", "s2", "s3"),
			Status:          pick(StatusTriaged, StatusFixed),
			FoundAt:         time.Unix(int64(i), 0).UTC(),
		}
		if rng.Intn(4) > 0 {
			f.Request = fmt.Sprintf("GET /%d HTTP/1.1\r\n\r\n", rng.Intn(40))
			f.Response = pick("", "HTTP/1.1 200 OK\r\n\r\n")
		}
		if rng.Intn(4) == 0 {
			f.Proof = &output.ProofRecipe{Request: output.ProofRequest{URL: pick("u1", "u2")}}
		}
		for range rng.Intn(4) {
			f.HTTPRecordUUIDs = append(f.HTTPRecordUUIDs, fmt.Sprintf("r%d", rng.Intn(60)))
		}
		out[i] = f
	}
	return out
}

// projectFindingState renders everything a save writes for the projects, minus
// row ids and wall-clock stamps, with projects named by position.
func projectFindingState(t *testing.T, db *DB, projects []string) string {
	ctx := context.Background()
	var b strings.Builder
	for pi, project := range projects {
		var rows []*Finding
		require.NoError(t, db.NewSelect().Model(&rows).Where("project_uuid = ?", project).Order("id").Scan(ctx))
		for _, f := range rows {
			var records, scans, events []string
			require.NoError(t, db.NewSelect().Table("finding_records").Column("record_uuid").Where("finding_id = ?", f.ID).Order("record_uuid").Scan(ctx, &records))
			require.NoError(t, db.NewSelect().Table("finding_observations").Column("scan_uuid").Where("finding_id = ?", f.ID).Order("scan_uuid").Scan(ctx, &scans))
			require.NoError(t, db.NewSelect().Table("finding_status_events").ColumnExpr("from_status || '>' || to_status || ' ' || project_uuid").Where("finding_id = ?", f.ID).Order("id").Scan(ctx, &events))
			require.NotNil(t, f.LastSeenAt)
			f.ID, f.ProjectUUID, f.LastSeenAt, f.CreatedAt = 0, "", nil, time.Time{}
			f.FoundAt = f.FoundAt.UTC()
			f.StatusUpdatedAt = nil
			row, err := json.Marshal(f)
			require.NoError(t, err)
			fmt.Fprintf(&b, "p%d %s\n  records=%v scans=%v events=%s\n", pi, row, records, scans,
				strings.ReplaceAll(fmt.Sprint(events), project, "P"))
		}
	}
	return b.String()
}

// A batch folds repeats of one finding into one append. What it stores and
// reports must be what saving the same findings one at a time does.
func TestSaveFindingsBatch_RepeatsMatchSequentialSaves(t *testing.T) {
	ctx := context.Background()
	for name, db := range repeatTestStores(t) {
		t.Run(name, func(t *testing.T) {
			repo := NewRepository(db)
			for seed := range int64(20) {
				newProjects := func(kind string) []string {
					p := fmt.Sprintf("%s-%d-%d", kind, seed, time.Now().UnixNano())
					return []string{p + "-x", p + "-y"}
				}
				seqProjects, batchProjects := newProjects("seq"), newProjects("batch")
				// Two rounds, so the second appends to rows that already exist.
				for round := range int64(2) {
					n := 5 + int(seed)*3
					seq := randomRepeats(rand.New(rand.NewSource(seed*2+round)), seqProjects, n)
					batch := randomRepeats(rand.New(rand.NewSource(seed*2+round)), batchProjects, n)

					want := make([]FindingSaveResult, n)
					for i, f := range seq {
						if f != nil {
							want[i].Inserted, want[i].Err = repo.SaveFindingReported(ctx, f)
							require.NoError(t, want[i].Err)
						}
					}
					got, err := repo.SaveFindingsDirectBatch(ctx, batch)
					require.NoError(t, err)
					require.Equal(t, want, got, "seed %d round %d", seed, round)
					require.Equal(t, projectFindingState(t, db, seqProjects), projectFindingState(t, db, batchProjects), "seed %d round %d", seed, round)
				}
			}
		})
	}
}

// queryHook calls before ahead of every query; the context it returns is the
// one the query runs under, so returning a cancelled one fails that query alone.
type queryHook struct {
	before func(ctx context.Context, query string) context.Context
}

func (h *queryHook) BeforeQuery(ctx context.Context, ev *bun.QueryEvent) context.Context {
	return h.before(ctx, ev.Query)
}

func (h *queryHook) AfterQuery(context.Context, *bun.QueryEvent) {}

func hookedRepo(db *DB, before func(ctx context.Context, query string) context.Context) *Repository {
	return NewRepository(&DB{DB: db.WithQueryHook(&queryHook{before}), driver: db.driver})
}

// faultCase is one batch saved over existing rows. Each use gets fresh projects.
type faultCase struct {
	t    *testing.T
	db   *DB
	runs int
}

func (c *faultCase) seeded() (projects []string, batch []*Finding) {
	c.runs++
	projects = []string{fmt.Sprintf("fault-%d-%d", time.Now().UnixNano(), c.runs)}
	_, err := NewRepository(c.db).SaveFindingsDirectBatch(context.Background(), randomRepeats(rand.New(rand.NewSource(1)), projects, 6))
	require.NoError(c.t, err)
	return projects, c.batch(projects)
}

func (c *faultCase) batch(projects []string) []*Finding {
	return randomRepeats(rand.New(rand.NewSource(2)), projects, 40)
}

// sequential returns what saving the batch one finding at a time reports and stores.
func (c *faultCase) sequential() ([]FindingSaveResult, string) {
	projects, batch := c.seeded()
	repo := NewRepository(c.db)
	want := make([]FindingSaveResult, len(batch))
	for i, f := range batch {
		if f != nil {
			want[i].Inserted, want[i].Err = repo.SaveFindingReported(context.Background(), f)
		}
	}
	return want, projectFindingState(c.t, c.db, projects)
}

// queries returns how many queries the batch takes when nothing fails.
func (c *faultCase) queries() int {
	_, batch := c.seeded()
	n := 0
	_, err := hookedRepo(c.db, func(ctx context.Context, _ string) context.Context { n++; return ctx }).
		SaveFindingsDirectBatch(context.Background(), batch)
	require.NoError(c.t, err)
	return n
}

// Whichever query of a batch fails, folded appends included, the findings are
// saved one by one instead and nothing is lost or stored twice.
func TestSaveFindingsBatch_FailedQueryFallsBackToSingleSaves(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, db := range repeatTestStores(t) {
		t.Run(name, func(t *testing.T) {
			c := &faultCase{t: t, db: db}
			want, wantState := c.sequential()
			updates := 0
			for fail := range c.queries() {
				projects, batch := c.seeded()
				n := 0
				repo := hookedRepo(db, func(ctx context.Context, q string) context.Context {
					n++
					if n-1 != fail || q == "COMMIT" {
						return ctx
					}
					if strings.HasPrefix(q, "UPDATE") {
						updates++
					}
					return cancelled
				})
				got, err := repo.SaveFindingsDirectBatch(context.Background(), batch)
				require.NoError(t, err, "query %d", fail)
				require.Equal(t, want, got, "query %d", fail)
				require.Equal(t, wantState, projectFindingState(t, db, projects), "query %d", fail)
			}
			require.Positive(t, updates, "no folded append was failed")
		})
	}
}

// An append that can never succeed costs only the findings that need it.
func TestSaveFindingsBatch_BrokenAppendIsolated(t *testing.T) {
	db := newTestDB(t)
	_, err := db.Exec(`CREATE TRIGGER broken BEFORE UPDATE ON findings WHEN OLD.finding_hash = 'b' BEGIN SELECT RAISE(ABORT, 'broken'); END`)
	require.NoError(t, err)
	build := func(projects []string) []*Finding {
		return randomRepeats(rand.New(rand.NewSource(3)), projects, 40)
	}
	seqProjects, batchProjects := []string{"broken-seq"}, []string{"broken-batch"}

	repo := NewRepository(db)
	seq := build(seqProjects)
	want := make([]FindingSaveResult, len(seq))
	failed := 0
	for i, f := range seq {
		if f != nil {
			want[i].Inserted, want[i].Err = repo.SaveFindingReported(context.Background(), f)
			if want[i].Err != nil {
				failed++
			}
		}
	}
	require.Positive(t, failed)

	got, err := repo.SaveFindingsDirectBatch(context.Background(), build(batchProjects))
	require.ErrorContains(t, err, "broken")
	for i := range want {
		require.Equal(t, want[i].Inserted, got[i].Inserted, "finding %d", i)
		require.Equal(t, want[i].Err == nil, got[i].Err == nil, "finding %d", i)
	}
	require.Equal(t, projectFindingState(t, db, seqProjects), projectFindingState(t, db, batchProjects))
}

// A batch cancelled at any query stores nothing, reports every finding as
// failed, and can be saved again.
func TestSaveFindingsBatch_CancelledStoresNothing(t *testing.T) {
	for name, db := range repeatTestStores(t) {
		t.Run(name, func(t *testing.T) {
			c := &faultCase{t: t, db: db}
			want, wantState := c.sequential()
			for stop := range c.queries() {
				projects, batch := c.seeded()
				before := projectFindingState(t, db, projects)
				ctx, cancel := context.WithCancel(context.Background())
				n := 0
				repo := hookedRepo(db, func(qctx context.Context, _ string) context.Context {
					if n++; n-1 == stop {
						cancel()
					}
					return qctx
				})
				repo.OnFindingSaved = func(*Finding) { t.Errorf("query %d: notified a rolled-back finding", stop) }
				got, err := repo.SaveFindingsDirectBatch(ctx, batch)
				cancel()
				require.ErrorIs(t, err, context.Canceled, "query %d", stop)
				for i, f := range batch {
					require.False(t, got[i].Inserted, "query %d finding %d", stop, i)
					require.Equal(t, f != nil, got[i].Err != nil, "query %d finding %d", stop, i)
				}
				require.Equal(t, before, projectFindingState(t, db, projects), "query %d", stop)

				got, err = NewRepository(db).SaveFindingsDirectBatch(context.Background(), c.batch(projects))
				require.NoError(t, err)
				require.Equal(t, want, got, "query %d", stop)
				require.Equal(t, wantState, projectFindingState(t, db, projects), "query %d", stop)
			}
		})
	}
}

// Rows inserted by a failed batch are rolled back, and their ids may be taken
// by the time the findings are retried.
func TestSaveFindingsBatch_RetryTakesFreshIDs(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	mk := func(hash string) *Finding {
		return &Finding{ModuleID: "m", ModuleName: "m", Severity: "info", Confidence: "firm", FindingHash: hash}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	failedOnce := false
	repo := hookedRepo(db, func(qctx context.Context, q string) context.Context {
		if !failedOnce && strings.HasPrefix(q, "UPDATE") {
			failedOnce = true
			return cancelled
		}
		return qctx
	})
	repo.OnFindingSaved = func(f *Finding) {
		if f.FindingHash == "a" {
			for i := range 5 {
				_, err := NewRepository(db).SaveFindingReported(ctx, mk(fmt.Sprintf("other%d", i)))
				require.NoError(t, err)
			}
		}
	}
	_, err := repo.SaveFindingsDirectBatch(ctx, []*Finding{mk("a"), mk("a"), mk("b")})
	require.NoError(t, err)
	require.True(t, failedOnce)
	n, err := db.NewSelect().Model((*Finding)(nil)).Count(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 7, n)
}

// Each append rewrites the finding's whole record list, so a batch may append
// to one finding only once however often the finding repeats in it.
func TestSaveFindingsBatch_RepeatsAppendOnce(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	updates := 0
	repo := hookedRepo(db, func(ctx context.Context, q string) context.Context {
		if strings.HasPrefix(q, `UPDATE "findings"`) {
			updates++
		}
		return ctx
	})

	const n = 1200 // spans several junction-insert chunks
	findings := make([]*Finding, n)
	for i := range findings {
		findings[i] = &Finding{
			ModuleID: "m", ModuleName: "m", Severity: "info", Confidence: "firm",
			FindingHash:     []string{"a", "b"}[i%2],
			HTTPRecordUUIDs: []string{fmt.Sprintf("r%d", i)},
		}
	}
	_, err := repo.SaveFindingsDirectBatch(ctx, findings)
	require.NoError(t, err)
	require.Equal(t, 2, updates, "one append per repeated finding")

	links, err := db.NewSelect().Table("finding_records").Count(ctx)
	require.NoError(t, err)
	require.EqualValues(t, n, links)
}

// One finding repeated on every record of a site, flushed 64 at a time.
func BenchmarkSaveFindingsBatch_Repeats(b *testing.B) {
	ctx := context.Background()
	for b.Loop() {
		b.StopTimer()
		cfg := config.DefaultSettings().Database
		cfg.Enabled = true
		cfg.SQLite.Path = b.TempDir() + "/bench.db"
		db, err := NewDB(&cfg)
		require.NoError(b, err)
		require.NoError(b, db.CreateSchema(ctx))
		repo := NewRepository(db)
		response := "HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("x", 3000)
		b.StartTimer()
		for i := 0; i < 4096; i += 64 {
			batch := make([]*Finding, 64)
			for j := range batch {
				batch[j] = &Finding{
					ModuleID: "m", ModuleName: "m", Severity: "info", Confidence: "firm", FindingHash: "a", ScanUUID: "s",
					Request: fmt.Sprintf("GET /%d HTTP/1.1\r\n\r\n", i+j), Response: response,
					HTTPRecordUUIDs: []string{fmt.Sprintf("00000000-0000-0000-0000-%012d", i+j)},
				}
			}
			_, err := repo.SaveFindingsDirectBatch(ctx, batch)
			require.NoError(b, err)
		}
		b.StopTimer()
		_ = db.Close()
		b.StartTimer()
	}
}
