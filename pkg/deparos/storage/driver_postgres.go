package storage

import (
	"database/sql"
	"errors"
	"net/url"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/driver/pgdriver"
	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/database"
)

// PostgresDriver implements DatabaseDriver for PostgreSQL
type PostgresDriver struct{}

// Open creates a bun database connection for PostgreSQL. pgdriver.WithDSN
// panics on a DSN it cannot parse, so an empty or unparsable DSN (BuildDSN
// returns "" for settings that form no URL) is an error naming no credential.
func (d *PostgresDriver) Open(dsn string) (*bun.DB, error) {
	if _, err := url.Parse(dsn); dsn == "" || err != nil {
		return nil, errors.New("invalid PostgreSQL connection settings: host, port and database must form a valid connection URL")
	}
	sqldb := sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN(dsn)))
	return bun.NewDB(sqldb, database.NewPGDialect()), nil
}

// ConfigurePool sets PostgreSQL-specific connection pool settings
func (d *PostgresDriver) ConfigurePool(db *bun.DB, cfg *DatabaseConfig) error {
	sqlDB := db.DB

	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = DefaultMaxOpenConns
	}

	maxIdle := cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = DefaultMaxIdleConns
	}

	connMaxLife := cfg.ConnMaxLifetime
	if connMaxLife <= 0 {
		connMaxLife = DefaultConnMaxLifetime
	}

	sqlDB.SetMaxOpenConns(maxOpen)
	sqlDB.SetMaxIdleConns(maxIdle)
	sqlDB.SetConnMaxLifetime(connMaxLife)

	return nil
}

// BuildDSN constructs the PostgreSQL connection URL with every component
// escaped, so a user or password holding @, /, : or % stays intact. Settings
// that form no valid URL give "", which Open rejects.
func (d *PostgresDriver) BuildDSN(cfg *DatabaseConfig) string {
	port := cfg.Port
	if port <= 0 {
		port = 5432
	}

	sslMode := cfg.SSLMode
	if sslMode == "" {
		sslMode = "prefer"
	}

	dsn, err := database.PostgresDSN(&config.PostgresConfig{
		Host:     cfg.Host,
		Port:     port,
		User:     cfg.User,
		Database: cfg.Database,
		SSLMode:  sslMode,
	}, cfg.Password)
	if err != nil {
		return ""
	}
	return dsn
}

// GetDialectName returns "postgres"
func (d *PostgresDriver) GetDialectName() string {
	return "postgres"
}

// CleanupFiles is a no-op for PostgreSQL (no local files)
func (d *PostgresDriver) CleanupFiles(basePath string) error {
	return nil
}

// Ensure compile-time interface compliance
var _ DatabaseDriver = (*PostgresDriver)(nil)
var _ DatabaseDriver = (*SQLiteDriver)(nil)

// Default connection pool settings for PostgreSQL
// Optimized for 100+ concurrent deparos instances with PgBouncer
// Deparos serializes writes via mutex, so few connections are needed
const (
	DefaultMaxOpenConns    = 5                // Deparos serializes writes, doesn't need many
	DefaultMaxIdleConns    = 2                // Reduce idle resource usage
	DefaultConnMaxLifetime = 10 * time.Minute // Reduce reconnection overhead
)
