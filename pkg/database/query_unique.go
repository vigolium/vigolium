package database

import "github.com/uptrace/bun"

// `traffic --unique` lists one record per page instead of every copy of it: a
// host sweep's top is otherwise filled by one product's login page on five
// hundred hosts. Records are copies when their response_shape is equal; the one
// that is listed is the first in the listing's own order, and similar_count says
// how many it stands for.
//
// The grouping is a join on every query applyFilters serves, not a step on the
// rows a page returned, so the total, --offset, --cursor and an unlimited
// listing all count pages, and no caller holds the selection in memory.

// recordPageKey is what identifies a record's page. A record without a shape
// (no response, or stored before the column existed) is a page of its own.
const recordPageKey = "COALESCE(NULLIF(r.response_shape, ''), r.uuid)"

// joinPageLeaders narrows query to the first record of each page among those the
// other filters select.
func (qb *QueryBuilder) joinPageLeaders(query *bun.SelectQuery) {
	order := qb.keysetOrder()
	dir := " ASC"
	if order.desc {
		dir = " DESC"
	}
	by := order.expr + dir
	if order.expr != order.tie {
		by += ", " + order.tie + dir
	}
	ranked := qb.db.NewSelect().TableExpr("http_records AS r").
		ColumnExpr("r.uuid AS uuid").
		ColumnExpr("ROW_NUMBER() OVER (PARTITION BY " + recordPageKey + " ORDER BY " + by + ") AS rn").
		ColumnExpr("COUNT(*) OVER (PARTITION BY " + recordPageKey + ") AS n")
	qb.applyRowFilters(ranked)
	query.Join("INNER JOIN (?) AS pg ON pg.uuid = r.uuid AND pg.rn = 1", ranked)
}

// selectRecords is the column list of a query that returns records.
func (qb *QueryBuilder) selectRecords(query *bun.SelectQuery) *bun.SelectQuery {
	if qb.omitBodies {
		query = query.ExcludeColumn(recordBodyColumns...)
	}
	if qb.filters.UniquePages {
		if !qb.omitBodies {
			query = query.ColumnExpr("?TableColumns")
		}
		query = query.ColumnExpr("pg.n AS similar_count")
	}
	return query
}
