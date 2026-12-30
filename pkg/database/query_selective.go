package database

import (
	"context"
	"database/sql"

	"github.com/uptrace/bun"
)

const (
	// selectiveWindow is how many of a project's records, in page order, are
	// tried for a page before every match is read.
	selectiveWindow = 2000
	// selectiveListMax is the most matches resolved to a rowid list.
	selectiveListMax = 500
	// selectiveScanMax is the most matches read and sorted for one page.
	selectiveScanMax = 20000
)

// selectivePage fetches one page of a listing filtered by host, method or status
// code without walking the whole project: up to limit records from the filters'
// offset, or from just after `after` when it is set. ok is false when the plain
// query is the right one.
//
// SQLite answers `WHERE project AND hostname = ? ORDER BY created_at LIMIT n`
// either from idx_records_project_created_uuid, betting that the page fills
// early, or by sorting every match. The walk loses for a value that is rare or
// whose records are all old: every record of the project is read to find a
// handful. The sort loses for a common one. Its statistics are averages per
// index, so it picks the same plan for both. Hence, in one read transaction, so
// every step sees the same rows:
//
//  1. List the matches from the index that holds the filter. Up to
//     selectiveListMax are fetched by rowid.
//  2. For more, try the first selectiveWindow records in page order, which a
//     common value fills a page from.
//  3. Otherwise try a window worth about what reading all the matches costs, and
//     read and sort them if the page is still not full.
//
// A window's result is used only when it is a full page, which is by
// construction the page the plain query returns.
func (qb *QueryBuilder) selectivePage(ctx context.Context, limit int, after *Keyset) (records []*HTTPRecord, ok bool, err error) {
	if limit <= 0 || !qb.selectiveEligible() {
		return nil, false, nil
	}
	// ReadOnly also keeps the driver from beginning with the write lock.
	tx, err := qb.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	page := recordPage{limit: limit, offset: qb.filters.Offset, after: after}
	if after != nil {
		page.offset = 0
	}
	need := page.offset + page.limit
	window := selectiveWindow + 2*need
	// The host and method indexes list their first matches at once. A status
	// filter alone reads the project's whole index when matches are few, so it
	// tries the window first and has nothing cheaper than the plain walk after.
	indexed := qb.hasExactHost() || len(qb.filters.Methods) > 0
	if !indexed {
		if records, ok, err = qb.windowPage(ctx, tx, page, window); ok || err != nil {
			return records, ok, err
		}
	}
	rowids := make([]int64, 0)
	if err = qb.selectiveKeys(tx).Limit(selectiveListMax+1).Scan(ctx, &rowids); err != nil {
		return nil, false, err
	}
	if len(rowids) <= selectiveListMax {
		records = make([]*HTTPRecord, 0)
		if len(rowids) > 0 {
			records, err = qb.lookupPage(ctx, tx, page, rowids)
		}
		return records, err == nil, err
	}
	if !indexed {
		return nil, false, nil
	}
	if records, ok, err = qb.windowPage(ctx, tx, page, window); ok || err != nil {
		return records, ok, err
	}

	var matches int
	if err = tx.NewSelect().ColumnExpr("count(*)").
		TableExpr("(?)", qb.selectiveKeys(tx).Limit(selectiveScanMax+1)).
		Scan(ctx, &matches); err != nil {
		return nil, false, err
	}
	if matches > selectiveScanMax {
		return nil, false, nil
	}
	if records, ok, err = qb.windowPage(ctx, tx, page, 2*matches+need); ok || err != nil {
		return records, ok, err
	}
	records, err = qb.lookupPage(ctx, tx, page, nil)
	return records, err == nil, err
}

// selectiveEligible reports whether this is the query shape selectivePage is
// for. PostgreSQL keeps per-value statistics and plans these itself.
func (qb *QueryBuilder) selectiveEligible() bool {
	f := &qb.filters
	return qb.db.Driver() != "postgres" &&
		f.ProjectUUID != "" &&
		(qb.hasExactHost() || len(f.Methods) > 0 || len(f.StatusCodes) > 0) &&
		qb.mapSortColumn(f.SortBy) == "r.created_at" &&
		// Selections that already have an index of their own, or a join.
		len(f.RecordUUIDs) == 0 && len(f.Severity) == 0
}

func (qb *QueryBuilder) hasExactHost() bool {
	h := ParseHostFilter(qb.filters.HostPattern)
	return h.Host != "" && !h.Glob()
}

// selectiveKeys selects the rowid of every record that passes the host, method
// and status filters, all of which an index covers. It can select more than the
// full filter set does, never less.
func (qb *QueryBuilder) selectiveKeys(tx bun.Tx) *bun.SelectQuery {
	q := tx.NewSelect().TableExpr("http_records AS r").ColumnExpr("r.rowid").
		Where("r.project_uuid = ?", qb.filters.ProjectUUID)
	if qb.hasExactHost() {
		q.Where("r.hostname = ?", ParseHostFilter(qb.filters.HostPattern).Host)
	}
	if len(qb.filters.Methods) > 0 {
		q.Where("r.method IN (?)", bun.List(qb.filters.Methods))
	}
	if len(qb.filters.StatusCodes) > 0 {
		q.Where("r.status_code IN (?)", bun.List(qb.filters.StatusCodes))
	}
	return q
}

// recordPage is one page of a record listing.
type recordPage struct {
	limit, offset int
	after         *Keyset
}

// windowPage runs the plain query over the first `window` records the page can
// draw from, in page order (plus any that tie with the last of them). ok is true
// only for a full page: a short one may have more matches further on.
func (qb *QueryBuilder) windowPage(ctx context.Context, tx bun.Tx, page recordPage, window int) ([]*HTTPRecord, bool, error) {
	order := qb.keysetOrder()
	edge := tx.NewSelect().TableExpr("http_records AS r").ColumnExpr("r.created_at").
		Where("r.project_uuid = ?", qb.filters.ProjectUUID)
	order.after(edge, page.after)
	order.apply(edge)
	edge.Limit(1).Offset(int64(window - 1))

	within := ">="
	if qb.filters.SortAsc {
		within = "<="
	}
	inOrder := *qb
	inOrder.orderFirst = true
	records := make([]*HTTPRecord, 0)
	query := inOrder.selectRecords(tx, &records).Where("r.created_at "+within+" (?)", edge)
	inOrder.applyFilters(query)
	order.after(query, page.after)
	order.apply(query)
	if err := applyRecordWindow(query, page.limit, page.offset).Scan(ctx); err != nil {
		return nil, false, err
	}
	return records, len(records) == page.limit, nil
}

// lookupPage reads every match, from rowids when there are any and otherwise
// through the host or method index, and sorts them for the page. Only the page's
// own rows are then loaded in full, so the sort holds no record columns.
func (qb *QueryBuilder) lookupPage(ctx context.Context, tx bun.Tx, page recordPage, rowids []int64) ([]*HTTPRecord, error) {
	order := qb.keysetOrder()
	matches := tx.NewSelect().TableExpr("http_records AS r").ColumnExpr("r.rowid")
	qb.applyFilters(matches)
	order.after(matches, page.after)
	if len(rowids) > 0 {
		matches.Where("r.rowid IN (?)", bun.List(rowids))
	}
	// The unary + stops SQLite from serving the order from its index, which is
	// the walk this avoids.
	order.expr, order.tie = "+"+order.expr, "+"+order.tie
	order.apply(matches)
	applyRecordWindow(matches, page.limit, page.offset)

	records := make([]*HTTPRecord, 0)
	query := qb.selectRecords(tx, &records).Where("r.rowid IN (?)", matches)
	order.apply(query)
	return records, query.Scan(ctx)
}

// selectRecords starts a query for the listing's columns.
func (qb *QueryBuilder) selectRecords(tx bun.Tx, records *[]*HTTPRecord) *bun.SelectQuery {
	query := tx.NewSelect().Model(records)
	if qb.omitBodies {
		query = query.ExcludeColumn(recordBodyColumns...)
	}
	return query
}
