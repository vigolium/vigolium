package cli

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uptrace/bun/driver/sqliteshim"
	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/cli/internal/clicommon"
)

func sqliteDBConfig(path string) *config.DatabaseConfig {
	cfg := config.DefaultDatabaseConfig()
	cfg.SQLite.Path = path
	return cfg
}

// TestInitServerDatabase_FreshPathSucceeds is the happy path: a brand-new SQLite
// file opens, its schema is created, and both the db handle and repository come
// back non-nil.
func TestInitServerDatabase_FreshPathSucceeds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fresh.sqlite")

	db, repo := initServerDatabase(sqliteDBConfig(path), true)
	if db == nil || repo == nil {
		t.Fatalf("fresh database should initialize; got db!=nil=%v repo!=nil=%v", db != nil, repo != nil)
	}
	t.Cleanup(func() { _ = db.Close() })
}

// TestInitServerDatabase_SchemaFailureDegradesToNoDB is the regression guard for
// the reported REST panic. When the connection opens but CreateSchema fails
// (here: a pre-existing findings table from an incompatible schema, so an index
// build errors), initServerDatabase must degrade to (nil, nil) — NOT return a
// live db with a nil repo, the pairing that made every repo-backed handler
// nil-pointer panic with HTTP 500.
func TestInitServerDatabase_SchemaFailureDegradesToNoDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.sqlite")

	// Seed a valid, writable DB whose findings table predates the current columns,
	// so NewDB (open + ping) succeeds but CreateSchema's index build fails.
	seed, err := sql.Open(sqliteshim.ShimName, path)
	if err != nil {
		t.Fatalf("open seed db: %v", err)
	}
	if _, err := seed.Exec(`CREATE TABLE findings (project_uuid TEXT, finding_hash TEXT)`); err != nil {
		t.Fatalf("seed legacy findings table: %v", err)
	}
	if err := seed.Close(); err != nil {
		t.Fatalf("close seed db: %v", err)
	}

	db, repo := initServerDatabase(sqliteDBConfig(path), true)
	if db != nil {
		_ = db.Close()
		t.Fatalf("schema failure must degrade to a nil db; got a live handle (repo-backed handlers would panic)")
	}
	if repo != nil {
		t.Fatalf("schema failure must degrade to a nil repo; got %v", repo)
	}
}

// TestInitServerDatabase_OpenFailureDegradesToNoDB confirms the older open-failure
// path (a corrupt file that fails NewDB's ping) also yields (nil, nil).
func TestInitServerDatabase_OpenFailureDegradesToNoDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "corrupt.sqlite")
	if err := os.WriteFile(path, []byte("this is not a sqlite database\n"), 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}

	db, repo := initServerDatabase(sqliteDBConfig(path), true)
	if db != nil {
		_ = db.Close()
		t.Fatalf("open failure must degrade to a nil db")
	}
	if repo != nil {
		t.Fatalf("open failure must degrade to a nil repo; got %v", repo)
	}
}

// TestServerDBPinOverridesPostgresDriver: a --db / $VIGOLIUM_DB pin moves the
// driver with the path. The server used to set only the path, so a config that
// names Postgres kept Postgres and ignored the pinned file.
func TestServerDBPinOverridesPostgresDriver(t *testing.T) {
	const pinned = "/tmp/pinned.sqlite"

	t.Run("a pin selects sqlite at the pinned path", func(t *testing.T) {
		settings := config.DefaultSettings()
		settings.Database.Driver = "postgres"

		clicommon.ApplyDBPathPin(&settings.Database, pinned)

		if got := settings.Database.Driver; got != "sqlite" {
			t.Errorf("driver = %q, want sqlite", got)
		}
		if got := settings.Database.SQLite.Path; got != pinned {
			t.Errorf("sqlite path = %q, want %q", got, pinned)
		}
		if got := serverReadyDBPath(&settings.Database); got != pinned {
			t.Errorf("serverReadyDBPath = %q, want %q", got, pinned)
		}
	})

	t.Run("no pin leaves the configured driver alone", func(t *testing.T) {
		settings := config.DefaultSettings()
		settings.Database.Driver = "postgres"
		wantPath := settings.Database.SQLite.Path

		clicommon.ApplyDBPathPin(&settings.Database, "")

		if got := settings.Database.Driver; got != "postgres" {
			t.Errorf("driver = %q, want postgres", got)
		}
		if got := settings.Database.SQLite.Path; got != wantPath {
			t.Errorf("sqlite path = %q, want it untouched (%q)", got, wantPath)
		}
		if got := serverReadyDBPath(&settings.Database); got != "" {
			t.Errorf("serverReadyDBPath = %q, want \"\" for a non-sqlite store", got)
		}
	})
}

// TestRunServerCmdUsesSharedDBPin is the structural guard: runServerCmd applies
// the pin through the shared rule, not a hand-written path-only override.
func TestRunServerCmdUsesSharedDBPin(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(cliRepoRoot(t), "pkg", "cli", "server.go"))
	if err != nil {
		t.Fatalf("read server.go: %v", err)
	}
	if !strings.Contains(string(src), "clicommon.ApplyDBPathPin(&settings.Database, globalDB)") {
		t.Errorf("runServerCmd must apply the database pin with clicommon.ApplyDBPathPin(&settings.Database, globalDB)")
	}
	if strings.Contains(string(src), "settings.Database.SQLite.Path = globalDB") {
		t.Errorf("server.go still sets only the SQLite path from --db; the driver must move with it")
	}
}
