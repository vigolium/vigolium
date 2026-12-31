package database

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// insertPathAnswer stores a bare record: only the columns the path queries read.
func insertPathAnswer(t testing.TB, db *DB, project, host, path, source string, status int) {
	t.Helper()
	var id int
	if err := db.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM http_records").Scan(&id); err != nil {
		t.Fatal(err)
	}
	_, err := db.NewInsert().Model(&HTTPRecord{UUID: fmt.Sprintf("path-answer-%d", id), ProjectUUID: project, Scheme: "https",
		Hostname: host, Port: 443, Method: "GET", Path: path, URL: "https://" + host + path, HTTPVersion: "HTTP/1.1",
		RequestHash: fmt.Sprint(id), StatusCode: status, Source: source}).Exec(context.Background())
	if err != nil {
		t.Fatal(err)
	}
}

func scenarioDistinctPathAnswers(t *testing.T, db *DB) {
	ctx, repo := context.Background(), NewRepository(db)
	const project, other = "path-answers", "path-answers-other"
	for _, r := range []struct {
		project, host, path, source string
		status                      int
	}{
		{project, "a.test", "/guess", "fingerprint", 404},
		{project, "a.test", "/guess", "fingerprint", 410},
		{project, "a.test", "/crawled", "spidering", 404},
		{project, "a.test", "/both", "fingerprint", 404},
		{project, "a.test", "/both", "ingest-cli", 404},
		{project, "a.test", "/once", "fingerprint", 404},
		{project, "a.test", "/once", "fingerprint", 200},
		{project, "a.test", "/pending", "fingerprint", 0},
		{project, "a.test", "/denied", "fingerprint", 403},
		{project, "b.test", "/once", "fingerprint", 404},
		{other, "a.test", "/guess", "spidering", 200}, // must not count in project
		{project, "a.test", "/null-status", "fingerprint", 404},
		{project, "a.test", "/null-source", "fingerprint", 404},
	} {
		insertPathAnswer(t, db, r.project, r.host, r.path, r.source, r.status)
	}
	// A NULL status or source is unknown, never a missed guess.
	for path, column := range map[string]string{"/null-status": "status_code", "/null-source": "source"} {
		if _, err := db.ExecContext(ctx, "UPDATE http_records SET "+column+" = NULL WHERE path = ?", path); err != nil {
			t.Fatal(err)
		}
	}

	want := map[string]bool{ // path -> MissedGuess
		"a.test/guess": true, "a.test/crawled": false, "a.test/both": false, "a.test/once": false, "a.test/pending": false,
		"a.test/denied": false, "a.test/null-status": false, "a.test/null-source": false, "b.test/once": true,
	}
	check := func(label string, want map[string]bool, hosts ...HostTarget) {
		t.Helper()
		got, err := repo.GetDistinctPathAnswers(ctx, project, hosts...)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		plain, err := repo.GetDistinctPaths(ctx, project, hosts...)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if len(got) != len(want) || len(plain) != len(want) {
			t.Errorf("%s: %d answers and %d paths, want %d", label, len(got), len(plain), len(want))
		}
		for _, p := range got {
			if p.MissedGuess != want[p.Hostname+p.Path] || p.Scheme != "https" || p.Port != 443 {
				t.Errorf("%s: %+v, want %+v", label, p, want[p.Hostname+p.Path])
			}
		}
	}
	check("project", want)
	check("host scope", map[string]bool{"b.test/once": true}, HostTarget{Scheme: "https", Hostname: "b.test", Port: 443})
}

// The query reads the project's records through an index, once: no per-path
// subquery, no walk over the other projects' records.
func TestDistinctPathAnswersQueryPlan(t *testing.T) {
	db := newTestDB(t)
	repo := NewRepository(db)
	for name, hosts := range map[string][]HostTarget{
		"project": nil,
		"hosts":   {{Scheme: "https", Hostname: "a.test", Port: 443}},
	} {
		rows, err := db.QueryContext(context.Background(), "EXPLAIN QUERY PLAN "+repo.distinctPathAnswersQuery("p", hosts).String())
		if err != nil {
			t.Fatal(err)
		}
		reads := 0
		for rows.Next() {
			var detail string
			if err := rows.Scan(new(int), new(int), new(int), &detail); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(detail, "http_records") {
				reads++
				if !strings.HasPrefix(detail, "SEARCH") || !strings.Contains(detail, "project_uuid=?") {
					t.Errorf("%s: %s", name, detail)
				}
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		_ = rows.Close()
		if reads != 1 {
			t.Errorf("%s: http_records read %d times, want once", name, reads)
		}
	}
}
