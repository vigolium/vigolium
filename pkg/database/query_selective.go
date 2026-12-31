package database

import (
	"context"

	"github.com/uptrace/bun"
)

// fewMatchesMax is the most matches a page is read from directly.
const fewMatchesMax = 500

// fewMatches reports whether so few records pass the host and method filters
// that reading all of them beats walking the project.
//
// SQLite answers `WHERE project AND hostname = ? ORDER BY created_at LIMIT n`
// from idx_records_project_created_uuid, betting that the page fills early. For
// a value that is rare or absent it never fills, and every record of the project
// is read to find a handful. The planner cannot tell: its statistics are
// averages per index, so it picks the same plan for rare and common values.
//
// The probe reads at most fewMatchesMax+1 entries of an index that starts with
// the filtered columns. The status filter is left out of it: no index leads with
// status_code, so few matches would cost a scan of everything else that passes.
//
// The answer only picks between two queries that return the same page, so a
// store that changes in between, or a probe that fails, cannot affect results.
func (qb *QueryBuilder) fewMatches(ctx context.Context) bool {
	f := &qb.filters
	if qb.db.Driver() == driverPostgres || // keeps statistics per value
		f.ProjectUUID == "" || f.Limit <= 0 ||
		(!qb.hasExactHost() && len(f.Methods) == 0) ||
		qb.keysetOrder().expr != "r.created_at" ||
		f.UniquePages || len(f.RecordUUIDs) > 0 || len(f.Severity) > 0 { // an index of their own, or a join
		return false
	}
	var n int64
	err := qb.db.NewSelect().ColumnExpr("count(*)").
		TableExpr("(?)", qb.matchingRowids().Limit(fewMatchesMax+1)).
		Scan(ctx, &n)
	return err == nil && n <= fewMatchesMax
}

func (qb *QueryBuilder) hasExactHost() bool {
	h := ParseHostFilter(qb.filters.HostPattern)
	return h.Host != "" && !h.Glob()
}

// matchingRowids selects the rowid of every record that passes the host and method
// filters, from an index that covers them. It can select more than the full
// filter set does, never less.
func (qb *QueryBuilder) matchingRowids() *bun.SelectQuery {
	q := qb.db.NewSelect().TableExpr("http_records AS r").ColumnExpr("r.rowid").
		Where("r.project_uuid = ?", qb.filters.ProjectUUID)
	if qb.hasExactHost() {
		q.Where("r.hostname = ?", ParseHostFilter(qb.filters.HostPattern).Host)
	}
	if len(qb.filters.Methods) > 0 {
		q.Where("r.method IN (?)", bun.List(qb.filters.Methods))
	}
	return q
}

// fewMatchesPage is the plain page query, restated so that SQLite reads the
// matches and sorts them. Every filter still applies.
func (qb *QueryBuilder) fewMatchesPage(after *Keyset, limit, offset int) *bun.SelectQuery {
	order := qb.keysetOrder()
	page := qb.db.NewSelect().TableExpr("http_records AS r").ColumnExpr("r.rowid").
		Where("r.rowid IN (?)", qb.matchingRowids())
	qb.applyFilters(page)
	order.after(page, after)
	// The unary + stops SQLite from serving the order from its index, which is
	// the walk this avoids.
	order.expr, order.tie = "+"+order.expr, "+"+order.tie
	order.apply(page)
	applyRecordWindow(page, limit, offset)

	// Only the page's own rows are loaded in full, so the sort holds no bodies.
	query := qb.db.NewSelect().Model((*HTTPRecord)(nil)).Where("r.rowid IN (?)", page)
	if qb.omitBodies {
		query = query.ExcludeColumn(recordBodyColumns...)
	}
	order.apply(query)
	return query
}
