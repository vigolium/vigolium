package storage

import (
	"strings"
	"testing"

	"github.com/uptrace/bun/driver/pgdriver"
)

// TestPostgresDriver_BuildDSN_EscapesCredentials: a user or password holding
// URL delimiters reaches the driver intact instead of breaking or rewriting
// the DSN.
func TestPostgresDriver_BuildDSN_EscapesCredentials(t *testing.T) {
	const (
		user     = "vig@ops:x"
		password = "p@ss/w:rd%40placeholder"
	)
	cfg := &DatabaseConfig{
		Driver: DriverPostgres, Host: "db.example", Port: 5433,
		User: user, Password: password, Database: "deparos",
	}

	dsn := (&PostgresDriver{}).BuildDSN(cfg)
	if dsn == "" {
		t.Fatal("BuildDSN returned no DSN for valid settings")
	}
	// NewConnector does not dial; WithDSN panics on a DSN it cannot parse.
	conf := pgdriver.NewConnector(pgdriver.WithDSN(dsn)).Config()
	if conf.User != user {
		t.Errorf("user = %q, want %q", conf.User, user)
	}
	if conf.Password != password {
		t.Error("the password did not survive the DSN round trip")
	}
	if conf.Addr != "db.example:5433" {
		t.Errorf("addr = %q, want %q", conf.Addr, "db.example:5433")
	}
	if conf.Database != "deparos" {
		t.Errorf("database = %q, want %q", conf.Database, "deparos")
	}
	if !strings.Contains(dsn, "sslmode=prefer") {
		t.Errorf("DSN must default sslmode to prefer, got a DSN without it")
	}
}

// TestPostgresDriver_InvalidSettingsAreAnError: settings that form no URL make
// Open return an error that names no credential, rather than panic.
func TestPostgresDriver_InvalidSettingsAreAnError(t *testing.T) {
	const password = "placeholder-not-in-errors"
	cfg := &DatabaseConfig{
		Driver: DriverPostgres, Host: "bad host", Port: 5432,
		User: "vig", Password: password, Database: "deparos",
	}
	d := &PostgresDriver{}
	dsn := d.BuildDSN(cfg)
	if dsn != "" {
		t.Fatalf("BuildDSN must give no DSN for host %q", cfg.Host)
	}
	db, err := d.Open(dsn)
	if err == nil {
		_ = db.Close()
		t.Fatal("Open accepted an empty DSN")
	}
	if strings.Contains(err.Error(), password) {
		t.Error("the Open error contains the password")
	}
}
