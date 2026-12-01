package database

import (
	"net/url"
	"strings"
	"testing"

	"github.com/uptrace/bun/driver/pgdriver"
	"github.com/vigolium/vigolium/internal/config"
)

// The SQL that is spelled differently per driver, checked as text. The same
// paths run for real against both drivers in coreRepositoryScenarios
// (pg_suite_test.go); these tests need no server and pin the spellings.

// TestPostgresDSN_EscapesCredentials: every component survives the round trip
// through the URL, whatever characters it holds, and the driver accepts the
// result. The unescaped fmt.Sprintf form made pgdriver.WithDSN panic on these.
func TestPostgresDSN_EscapesCredentials(t *testing.T) {
	cases := []struct {
		name     string
		password string
		database string
	}{
		{"slash", "p/w", "vigolium"},
		{"question mark", "p?w", "vigolium"},
		{"hash", "p#w", "vigolium"},
		{"space", "p w", "vigolium"},
		{"percent", "p%w", "vigolium"},
		{"at and colon", "p@w:x", "vigolium"},
		{"database with a space", "plain", "my db"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.PostgresConfig{
				Host: "db.example", Port: 5433, User: "vig", Database: tc.database, SSLMode: "disable",
			}
			dsn, err := postgresDSN(cfg, tc.password)
			if err != nil {
				t.Fatalf("postgresDSN: %v", err)
			}
			u, err := url.Parse(dsn)
			if err != nil {
				t.Fatalf("the DSN does not parse: %v", err)
			}
			if got := u.User.Username(); got != "vig" {
				t.Errorf("user = %q, want %q", got, "vig")
			}
			if got, _ := u.User.Password(); got != tc.password {
				t.Errorf("password = %q, want %q", got, tc.password)
			}
			if u.Host != "db.example:5433" {
				t.Errorf("host:port = %q, want %q", u.Host, "db.example:5433")
			}
			if len(u.Path) < 1 || u.Path[1:] != tc.database {
				t.Errorf("database = %q, want %q", u.Path, "/"+tc.database)
			}
			if got := u.Query().Get("sslmode"); got != "disable" {
				t.Errorf("sslmode = %q, want %q", got, "disable")
			}

			// The consumer: WithDSN panics on a DSN it cannot parse, and must
			// read back the same credentials. NewConnector does not dial.
			conf := pgdriver.NewConnector(pgdriver.WithDSN(dsn)).Config()
			if conf.User != "vig" || conf.Password != tc.password || conf.Database != tc.database || conf.Addr != "db.example:5433" {
				t.Errorf("driver config = user %q database %q addr %q (password match: %v)",
					conf.User, conf.Database, conf.Addr, conf.Password == tc.password)
			}
		})
	}
}

// TestPostgresDSN_InvalidHostIsAnErrorNotAPanic: settings that cannot form a
// URL come back as an error that names no credential, and openPostgres returns
// that same error before it builds a connector or dials.
func TestPostgresDSN_InvalidHostIsAnErrorNotAPanic(t *testing.T) {
	const password = "s3cret-not-in-errors"
	cfg := &config.PostgresConfig{
		Host: "bad host", Port: 5432, User: "vig", Password: password, Database: "vigolium", SSLMode: "disable",
	}

	dsn, err := postgresDSN(cfg, password)
	if err == nil {
		t.Fatalf("postgresDSN accepted host %q", cfg.Host)
	}
	if dsn != "" {
		t.Error("postgresDSN returned a DSN alongside its error")
	}
	if strings.Contains(err.Error(), password) {
		t.Error("the postgresDSN error contains the password")
	}

	sqldb, openErr := openPostgres(cfg, false)
	if openErr == nil {
		_ = sqldb.Close()
		t.Fatal("openPostgres accepted an invalid host")
	}
	if strings.Contains(openErr.Error(), password) {
		t.Error("the openPostgres error contains the password")
	}
	// The DSN error itself, not a dial or ping failure.
	if openErr.Error() != err.Error() {
		t.Errorf("openPostgres error = %q, want the DSN error %q", openErr, err)
	}
}

func TestRawTextPerDriver(t *testing.T) {
	if got, want := rawText("sqlite", "r.raw_request"), "CAST(r.raw_request AS TEXT)"; got != want {
		t.Errorf("sqlite rawText = %q, want %q", got, want)
	}
	if got, want := rawText("postgres", "r.raw_request"), "encode(r.raw_request, 'escape')"; got != want {
		t.Errorf("postgres rawText = %q, want %q", got, want)
	}
}

// TestSearchPredicates_NoBlobCastOnPostgres: a BYTEA column cast to text is its
// hex form, so no predicate over the raw corpus may reach Postgres with the
// SQLite cast — and the SQLite spelling must not pick up encode(), which SQLite
// does not have. A new raw-corpus predicate belongs in this table.
func TestSearchPredicates_NoBlobCastOnPostgres(t *testing.T) {
	preds := map[string]func(driver string) string{
		"recordSearchPredicate":  recordSearchPredicate.For,
		"findingSearchPredicate": findingSearchPredicate.For,
		"fuzzyRecordPredicate":   fuzzyRecordPredicate.For,
		"fuzzyFindingPredicate":  fuzzyFindingPredicate.For,
		"headerSearchPredicate":  headerSearchPredicate,
		"bodySearchPredicate":    bodySearchPredicate,
	}
	for name, spell := range preds {
		t.Run(name, func(t *testing.T) {
			pg := spell("postgres")
			for _, want := range []string{"encode(r.raw_request, 'escape')", "encode(r.raw_response, 'escape')"} {
				if !strings.Contains(pg, want) {
					t.Errorf("postgres spelling lacks %s:\n%s", want, pg)
				}
			}
			if strings.Contains(pg, "CAST(r.raw_re") {
				t.Errorf("postgres spelling casts a raw column to text:\n%s", pg)
			}

			lite := spell("sqlite")
			for _, want := range []string{"CAST(r.raw_request AS TEXT)", "CAST(r.raw_response AS TEXT)"} {
				if !strings.Contains(lite, want) {
					t.Errorf("sqlite spelling lacks %s:\n%s", want, lite)
				}
			}
			if strings.Contains(lite, "encode(") {
				t.Errorf("sqlite spelling uses encode():\n%s", lite)
			}

			// Only the raw-column rendering may differ: same placeholders, same order.
			if got, want := strings.Count(pg, "?"), strings.Count(lite, "?"); got != want {
				t.Errorf("placeholder count differs: postgres %d, sqlite %d", got, want)
			}
		})
	}
}

func TestDedupExpressionsPerDriver(t *testing.T) {
	// The SQLite path prefix, as it was spelled inline before the per-driver
	// helper existed.
	const sqlitePathPrefix = "CASE\n" +
		"\t\tWHEN INSTR(SUBSTR(path, 2), '/') = 0 THEN path\n" +
		"\t\tWHEN INSTR(SUBSTR(path, INSTR(SUBSTR(path, 2), '/') + 2), '/') = 0 THEN path\n" +
		"\t\tELSE SUBSTR(path, 1, INSTR(SUBSTR(path, 2), '/') + INSTR(SUBSTR(path, INSTR(SUBSTR(path, 2), '/') + 2), '/'))\n" +
		"\tEND"
	if got := softDedupPathPrefixExpr("sqlite"); got != sqlitePathPrefix {
		t.Errorf("sqlite path prefix changed:\n got %q\nwant %q", got, sqlitePathPrefix)
	}

	pgPrefix := softDedupPathPrefixExpr("postgres")
	if !strings.Contains(pgPrefix, "strpos(") || strings.Contains(pgPrefix, "INSTR(") {
		t.Errorf("postgres path prefix must use strpos and no INSTR:\n%s", pgPrefix)
	}
	// Same expression, only the function name differs.
	if got := strings.ReplaceAll(pgPrefix, "strpos", "INSTR"); got != sqlitePathPrefix {
		t.Errorf("postgres path prefix differs from sqlite beyond the function name:\n%s", pgPrefix)
	}

	if got, want := findingMatchedURLExpr("sqlite"), "json_extract(matched_at, '$[0]')"; got != want {
		t.Errorf("sqlite matched-URL expression = %q, want %q", got, want)
	}
	pgURL := findingMatchedURLExpr("postgres")
	if !strings.Contains(pgURL, "::jsonb") || strings.Contains(pgURL, "json_extract") {
		t.Errorf("postgres matched-URL expression must cast to jsonb and not use json_extract: %s", pgURL)
	}
}
