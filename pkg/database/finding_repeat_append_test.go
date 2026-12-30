package database

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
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

type findingUpdateCounter struct{ n atomic.Int64 }

func (c *findingUpdateCounter) BeforeQuery(ctx context.Context, _ *bun.QueryEvent) context.Context {
	return ctx
}

func (c *findingUpdateCounter) AfterQuery(_ context.Context, ev *bun.QueryEvent) {
	if strings.HasPrefix(ev.Query, `UPDATE "findings"`) {
		c.n.Add(1)
	}
}

// Each append rewrites the finding's whole record list, so a batch may append
// to one finding only once however often the finding repeats in it.
func TestSaveFindingsBatch_RepeatsAppendOnce(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)
	counter := &findingUpdateCounter{}
	repo := NewRepository(&DB{DB: db.WithQueryHook(counter), driver: db.driver})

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
	require.EqualValues(t, 2, counter.n.Load(), "one append per repeated finding")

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
