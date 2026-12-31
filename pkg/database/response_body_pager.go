package database

import (
	"context"
	"fmt"

	"github.com/uptrace/bun"
)

// ResponseBodyPager reads a project's records that have a response body, one
// page at a time in uuid order (GetRecordsWithResponseBodyPage and
// GetReSpiderCandidates, without a cursor to carry).
//
// On SQLite it reads the ordered uuids once and fetches each page by primary
// key. A page asked for as `project_uuid = ? AND uuid > ? ORDER BY uuid LIMIT n`
// is served from an index on project_uuid, which has no uuid order, so every
// page sorts the whole project again. The list costs about 50 bytes a record.
//
// Records stored after the list was read are picked up by one more, short list
// once it is used up; they come last. PostgreSQL pages by cursor.
//
// Not safe for concurrent use.
type ResponseBodyPager struct {
	repo        *Repository
	projectUUID string
	hosts       []HostTarget

	after string // cursor: the last uuid read (PostgreSQL)
	done  bool

	uuids  []string // still to read
	lists  int      // uuid lists read
	maxRow int64    // the highest rowid listed
}

// NewResponseBodyPager returns a pager over projectUUID's records with a
// response body, "" meaning every project, limited to hosts when given.
func (r *Repository) NewResponseBodyPager(projectUUID string, hosts ...HostTarget) *ResponseBodyPager {
	return &ResponseBodyPager{repo: r, projectUUID: projectUUID, hosts: hosts}
}

// SecretScanPage returns the next page of at most limit records with the
// secret-scan columns. Only the bodies of uuids keep accepts are read (all when
// keep is nil), so records can be empty while more is true; more is false once
// there is nothing left to read.
func (p *ResponseBodyPager) SecretScanPage(ctx context.Context, limit int, keep func(uuid string) bool) (records []*HTTPRecord, more bool, err error) {
	if p.done {
		return nil, false, nil
	}
	if p.repo.db.Driver() == driverPostgres {
		records, last, n, err := p.repo.GetRecordsWithResponseBodyPage(ctx, p.projectUUID, p.after, limit, keep, p.hosts...)
		if err != nil {
			return nil, false, err
		}
		p.after, p.done = last, n < limit
		return records, n > 0, nil
	}
	uuids, err := p.nextUUIDs(ctx, limit)
	if err != nil || len(uuids) == 0 {
		return nil, false, err
	}
	records, err = p.repo.secretScanRecords(ctx, uuids, keep)
	return records, err == nil, err
}

// ReSpiderPage returns the next page of at most limit re-spider candidates;
// more is false once there is nothing left to read.
func (p *ResponseBodyPager) ReSpiderPage(ctx context.Context, limit int) (rows []ReSpiderCandidate, more bool, err error) {
	if p.done {
		return nil, false, nil
	}
	if p.repo.db.Driver() == driverPostgres {
		rows, err := p.repo.GetReSpiderCandidates(ctx, p.projectUUID, p.after, limit, p.hosts...)
		if err != nil || len(rows) == 0 {
			return nil, false, err
		}
		p.after, p.done = rows[len(rows)-1].UUID, len(rows) < limit
		return rows, true, nil
	}
	uuids, err := p.nextUUIDs(ctx, limit)
	if err != nil || len(uuids) == 0 {
		return nil, false, err
	}
	if err := p.repo.db.NewSelect().
		TableExpr("http_records").
		ColumnExpr(reSpiderColumns).
		Where("uuid IN (?)", bun.List(uuids)).
		OrderExpr("uuid ASC").Scan(ctx, &rows); err != nil {
		return nil, false, fmt.Errorf("failed to query re-spider candidates: %w", err)
	}
	return rows, true, nil
}

// nextUUIDs takes the next limit uuids off the list, reading it when needed.
// None left means the walk is over.
func (p *ResponseBodyPager) nextUUIDs(ctx context.Context, limit int) ([]string, error) {
	if len(p.uuids) == 0 {
		if err := p.listUUIDs(ctx); err != nil {
			return nil, err
		}
	}
	n := min(limit, len(p.uuids))
	page := p.uuids[:n]
	p.uuids = p.uuids[n:]
	if n == 0 {
		p.done = true
	}
	return page, nil
}

// listUUIDs reads the ordered uuids of the selection, and the second time those
// stored since the first. There is no third: a project that keeps growing must
// not keep the walk going.
func (p *ResponseBodyPager) listUUIDs(ctx context.Context) error {
	if p.lists == 2 {
		return nil
	}
	q := withResponseBody(p.repo.db.NewSelect().Model((*HTTPRecord)(nil)).ColumnExpr("uuid, rowid"), p.projectUUID, p.hosts)
	if p.lists > 0 {
		q = q.Where("rowid > ?", p.maxRow)
	}
	var rowids []int64
	if err := q.OrderExpr("uuid ASC").Scan(ctx, &p.uuids, &rowids); err != nil {
		return fmt.Errorf("failed to list records with response body: %w", err)
	}
	p.lists++
	for _, id := range rowids {
		p.maxRow = max(p.maxRow, id)
	}
	return nil
}
