package database

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

func TestDeleteBuilder_DeleteRecords(t *testing.T) {
	db := newTestDB(t)
	repo := NewRepository(db)
	ctx := context.Background()

	insertRecordP(t, repo, DefaultProjectUUID, "GET", "rmrec.example.com", "/a", 200)
	insertRecordP(t, repo, DefaultProjectUUID, "GET", "rmrec.example.com", "/b", 200)
	insertRecordP(t, repo, DefaultProjectUUID, "GET", "keep.example.com", "/c", 200)

	filters := QueryFilters{ProjectUUID: DefaultProjectUUID, HostPattern: "rmrec.example.com"}
	dbld := NewDeleteBuilder(db, filters)

	// Dry run returns the matched count without deleting.
	n, err := dbld.DeleteRecords(ctx, true)
	if err != nil {
		t.Fatalf("DeleteRecords(dryRun): %v", err)
	}
	if n != 2 {
		t.Errorf("dry run count = %d, want 2", n)
	}

	// Real delete.
	n, err = dbld.DeleteRecords(ctx, false)
	if err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	if n != 2 {
		t.Errorf("deleted = %d, want 2", n)
	}
	remaining, _ := db.NewSelect().Model((*HTTPRecord)(nil)).Count(ctx)
	if remaining != 1 {
		t.Errorf("remaining records = %d, want 1", remaining)
	}
}

func TestDeleteBuilder_DeleteFindingsAndOrphans(t *testing.T) {
	db := newTestDB(t)
	repo := NewRepository(db)
	ctx := context.Background()

	// A finding linked to an existing record (not orphan).
	recUUID := insertRecordP(t, repo, DefaultProjectUUID, "GET", "fdel.example.com", "/x", 200)
	saveFindingFull(t, repo, &Finding{HTTPRecordUUIDs: []string{recUUID}, ModuleName: "linked", Severity: SeverityHigh})

	// An orphan finding referencing a non-existent record.
	saveFindingFull(t, repo, &Finding{HTTPRecordUUIDs: []string{"ghost-uuid"}, ModuleName: "orphan", Severity: SeverityLow})

	dbld := NewDeleteBuilder(db, QueryFilters{ProjectUUID: DefaultProjectUUID})

	// DeleteOrphans dry run counts orphans (the one with no live junction row).
	orphans, err := dbld.DeleteOrphans(ctx, true)
	if err != nil {
		t.Fatalf("DeleteOrphans(dryRun): %v", err)
	}
	// Exactly one orphan was seeded (the "ghost-uuid" finding); the linked
	// finding must NOT be counted. == 1 catches a join regression that would
	// over-count (e.g. treating the linked finding as an orphan too).
	if orphans != 1 {
		t.Errorf("orphan dry run = %d, want exactly 1", orphans)
	}
	if _, err := dbld.DeleteOrphans(ctx, false); err != nil {
		t.Fatalf("DeleteOrphans: %v", err)
	}

	// DeleteFindings by module name filter.
	dbld2 := NewDeleteBuilder(db, QueryFilters{ProjectUUID: DefaultProjectUUID, ModuleName: "linked"})
	dn, err := dbld2.DeleteFindings(ctx, true)
	if err != nil {
		t.Fatalf("DeleteFindings(dryRun): %v", err)
	}
	if dn != 1 {
		t.Errorf("DeleteFindings dry run = %d, want 1", dn)
	}
	if _, err := dbld2.DeleteFindings(ctx, false); err != nil {
		t.Fatalf("DeleteFindings: %v", err)
	}
}

func TestDeleteBuilder_DeleteTableAndAll(t *testing.T) {
	db := newTestDB(t)
	repo := NewRepository(db)
	ctx := context.Background()

	insertRecordP(t, repo, DefaultProjectUUID, "GET", "tbl.example.com", "/a", 200)
	saveFindingFull(t, repo, &Finding{ModuleName: "m", Severity: SeverityHigh})

	dbld := NewDeleteBuilder(db, QueryFilters{})

	// DeleteTable rejects unknown tables.
	if _, err := dbld.DeleteTable(ctx, "not_a_table", false); err == nil {
		t.Error("DeleteTable(unknown) should error")
	}

	// DeleteTable on findings (cascades finding_records first).
	cnt, err := dbld.DeleteTable(ctx, "findings", true)
	if err != nil {
		t.Fatalf("DeleteTable(dryRun): %v", err)
	}
	if cnt != 1 {
		t.Errorf("findings dry count = %d, want 1", cnt)
	}
	if _, err := dbld.DeleteTable(ctx, "findings", false); err != nil {
		t.Fatalf("DeleteTable: %v", err)
	}

	// DeleteAllTables dry run returns per-table counts.
	counts, err := dbld.DeleteAllTables(ctx, true)
	if err != nil {
		t.Fatalf("DeleteAllTables(dryRun): %v", err)
	}
	if counts["http_records"] != 1 {
		t.Errorf("http_records count = %d, want 1", counts["http_records"])
	}
	if _, err := dbld.DeleteAllTables(ctx, false); err != nil {
		t.Fatalf("DeleteAllTables: %v", err)
	}
	left, _ := db.NewSelect().Model((*HTTPRecord)(nil)).Count(ctx)
	if left != 0 {
		t.Errorf("after DeleteAllTables records = %d, want 0", left)
	}

	// AllTablesDeleteOrder is exported.
	if len(AllTablesDeleteOrder()) == 0 {
		t.Error("AllTablesDeleteOrder() empty")
	}
}

func TestDeleteAllTablesCoversEveryProjectOwnedTable(t *testing.T) {
	inOrder := map[string]bool{}
	for _, tbl := range allTablesDeleteOrder {
		if inOrder[tbl] {
			t.Errorf("allTablesDeleteOrder lists %q twice", tbl)
		}
		inOrder[tbl] = true
	}
	// Every table that carries project data must be emptied by `db clean --all`.
	// projectOwnedTables is itself checked against the schema
	// (TestProjectOwnedTablesMatchesSchema), so a new project-owned table that
	// is forgotten here fails this test.
	for _, tbl := range projectOwnedTables {
		if !inOrder[tbl] {
			t.Errorf("project-owned table %q is missing from allTablesDeleteOrder: db clean --all would leave its rows behind", tbl)
		}
	}
	// And every listed table must exist, or the count pass fails at runtime.
	db := newTestDB(t)
	for _, tbl := range allTablesDeleteOrder {
		var n int64
		if err := db.NewRaw("SELECT COUNT(*) FROM "+tbl).Scan(context.Background(), &n); err != nil {
			t.Errorf("allTablesDeleteOrder lists %q, which the schema does not have: %v", tbl, err)
		}
	}
}

func TestDeleteAllTablesIsAtomic(t *testing.T) {
	db := newTestDB(t)
	repo := NewRepository(db)
	ctx := context.Background()

	insertRecordP(t, repo, DefaultProjectUUID, "GET", "atomic.example.com", "/a", 200)
	saveFindingFull(t, repo, &Finding{ModuleName: "m", Severity: SeverityHigh})
	if err := repo.CreateScan(ctx, &Scan{UUID: "atomic-scan", ProjectUUID: DefaultProjectUUID, Status: "completed"}); err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	// scans is the last table in the order: make its delete fail.
	if _, err := db.ExecContext(ctx,
		"CREATE TRIGGER block_scans_delete BEFORE DELETE ON scans BEGIN SELECT RAISE(ABORT, 'blocked for the test'); END"); err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	if _, err := NewDeleteBuilder(db, QueryFilters{}).DeleteAllTables(ctx, false); err == nil {
		t.Fatal("DeleteAllTables succeeded although the scans delete was blocked")
	}
	records, _ := db.NewSelect().Model((*HTTPRecord)(nil)).Count(ctx)
	findings, _ := db.NewSelect().Model((*Finding)(nil)).Count(ctx)
	if records != 1 || findings != 1 {
		t.Fatalf("a failed --all left a half-wiped store: records=%d findings=%d, want 1 and 1", records, findings)
	}
}

func TestDeleteBuilder_NoMatch(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	dbld := NewDeleteBuilder(db, QueryFilters{ProjectUUID: uuid.NewString()})
	n, err := dbld.DeleteRecords(ctx, false)
	if err != nil || n != 0 {
		t.Errorf("DeleteRecords(no match) = %d, %v", n, err)
	}
	fn, err := dbld.DeleteFindings(ctx, false)
	if err != nil || fn != 0 {
		t.Errorf("DeleteFindings(no match) = %d, %v", fn, err)
	}
}
