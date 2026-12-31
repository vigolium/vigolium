package database

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"slices"
	"strings"
	"testing"
)

// plainRegionPredicate is the region search in its plainest spelling: cut the
// region out of every message and match it, with no whole-message match first
// and the blank line looked for in the whole text. regionPredicate must select
// exactly what this selects.
func plainRegionPredicate(driver string, region func(text, blankLine string) string) string {
	match := func(col string) string {
		text := rawText(driver, col)
		return fmt.Sprintf("COALESCE(%s, '') LIKE ?", region(text, dialectFor(driver).blankLineExpr(text)))
	}
	return WithLikeEscape("(" + match("r.raw_request") + " OR " + match("r.raw_response") + ")")
}

// regionMessages are raw messages chosen to break a careless split: every
// blank-line spelling in either order, NUL bytes on both sides of the boundary
// (SQLite's LIKE and substr stop at one, its instr does not), invalid UTF-8
// (where a character offset is not a byte offset), and random mixtures of those.
func regionMessages() [][]byte {
	msgs := [][]byte{
		nil,
		{},
		[]byte("needle"),
		[]byte("GET / HTTP/1.1\r\nX: needle\r\n\r\nplain"),
		[]byte("GET / HTTP/1.1\r\nX: plain\r\n\r\nNeEdLe"),
		[]byte("GET / HTTP/1.1\nX: needle\n\nplain"),
		[]byte("GET / HTTP/1.1\nX: plain\n\nneedle\r\n\r\nplain"),
		[]byte("GET / HTTP/1.1\r\nX: plain\r\n\r\nplain\n\nneedle"),
		[]byte("GET / HTTP/1.1\r\nX: needle"),
		[]byte("X: pla\x00in\r\n\r\nneedle"),
		[]byte("X: plain\r\n\r\npla\x00in needle"),
		[]byte("X: \x00\n\nneedle\r\n\r\nneedle"),
		[]byte("X: \xe9\x80\x80\x80\r\n\r\nneedle\x80\x80"),
		[]byte("a\x80\x80\x80\x80\x80\n\nneedle\r\n\r\nplain"),
		[]byte("x\x80\x80\x80\x80\x80\n\nn\r\n\r\nplain"),
		[]byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n\x1f\x8b\x08\x00needle\xff\xfe"),
		[]byte("nee\r\n\r\ndle"),
		[]byte("\r\n\r\nneedle"),
		[]byte("\n\nneedle"),
	}
	// A blank line at every position around the end of the window searched first.
	for shift := -8; shift <= 4; shift++ {
		pad := strings.Repeat("x", blankLineWindow+shift)
		for _, sep := range []string{"\r\n\r\n", "\n\n", "\r\n\n", "\n\r\n\r\n", "\r\n"} {
			msgs = append(msgs,
				[]byte(pad+sep+"needle\r\n\r\nn"),
				[]byte("needle"+pad+sep+"plain\n\nneedle"),
				[]byte(pad[:len(pad)-3]+"世"+sep+"needle\n\nn"))
		}
	}
	pieces := []string{
		"\r\n\r\n", "\n\n", "\r\n", "\n", "\r", "\x00", "\x80", "\xc3", "\xff", "\xf0\x9f",
		"é", "É", "世", "needle", "NEEDLE", "nee", "dle", "100%", "a_c", "abc", `\`, " ", "x",
	}
	r := rand.New(rand.NewSource(7))
	for i := range 1500 {
		var b strings.Builder
		pieces := pieces
		if i%3 == 0 {
			pieces = []string{"\r\n\r\n", "\n\n", "\x80", "\x80\x80\x80", "\x00", "x", "n"}
		}
		for range 1 + r.Intn(9) {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		msgs = append(msgs, []byte(b.String()))
	}
	return msgs
}

var regionTerms = []string{
	"needle", "NEEDLE", "n", "nee", "%", "_", "a_c", "100%", `\`, "é", "É", "世", "\u0080", "\ufffd", "\r\n", "\n", "\r\n\r\nn", "absent",
}

// checkRegionPredicates compares both region predicates, and their negations,
// with the plain spelling over every message and term.
func checkRegionPredicates(t *testing.T, db *DB, colType string) {
	t.Helper()
	ctx := context.Background()
	const table = "region_messages"
	if _, err := db.ExecContext(ctx, "CREATE TABLE "+table+" (id INTEGER, raw_request "+colType+", raw_response "+colType+")"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = db.ExecContext(ctx, "DROP TABLE "+table) }()
	msgs := regionMessages()
	for i, msg := range msgs {
		// The other column holds another message, so the OR is exercised too.
		for j, row := range [][2][]byte{{msg, msgs[(i*7+3)%len(msgs)]}, {nil, msg}} {
			if _, err := db.ExecContext(ctx, "INSERT INTO "+table+" VALUES (?, ?, ?)", 2*i+j, row[0], row[1]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if db.Driver() == driverSQLite {
		// SQLite keeps each value's own type, so the column can hold TEXT as well.
		if _, err := db.ExecContext(ctx, "INSERT INTO "+table+" SELECT id + ?, CAST(raw_request AS TEXT), CAST(raw_response AS TEXT) FROM "+table, 2*len(msgs)); err != nil {
			t.Fatal(err)
		}
	}

	d := dialectFor(db.Driver())
	ids := func(pred string, args ...any) []int {
		out := []int{}
		if err := db.NewSelect().TableExpr(table+" AS r").ColumnExpr("r.id").Where(pred, args...).OrderExpr("r.id").Scan(ctx, &out); err != nil {
			t.Fatalf("%s: %v", pred, err)
		}
		return out
	}
	matched := 0
	for _, region := range []struct {
		name  string
		pred  string
		plain string
	}{
		{"header", headerSearchPredicate(db.Driver()), plainRegionPredicate(db.Driver(), d.headerRegion)},
		{"body", bodySearchPredicate(db.Driver()), plainRegionPredicate(db.Driver(), d.bodyRegion)},
	} {
		for _, term := range regionTerms {
			p := LikeContains(term)
			for _, not := range []string{"", "NOT "} {
				got, want := ids(not+region.pred, p, p, p, p), ids(not+region.plain, p, p)
				if !slices.Equal(got, want) {
					t.Errorf("%s%s %q: %d rows, the plain spelling selects %d", not, region.name, term, len(got), len(want))
				}
				if not == "" {
					matched += len(want)
				}
			}
		}
	}
	if matched == 0 {
		t.Fatal("no term matched any message; the comparison shows nothing")
	}
}

func TestRegionPredicatesMatchPlainSpelling(t *testing.T) {
	checkRegionPredicates(t, newTestDB(t), "BLOB")
}

func TestPg_RegionPredicatesMatchPlainSpelling(t *testing.T) {
	if os.Getenv(pgTestDSNEnv) == "" {
		t.Skipf("%s not set; skipping Postgres test", pgTestDSNEnv)
	}
	checkRegionPredicates(t, openPGTestDB(t), "BYTEA")
}

// TestRegionPredicateScansCheaplyFirst pins what makes the search affordable:
// each message is matched whole before anything looks for its blank line, which
// is then looked for in the first bytes before the whole message.
func TestRegionPredicateScansCheaplyFirst(t *testing.T) {
	for _, driver := range []string{driverSQLite, driverPostgres} {
		d := dialectFor(driver)
		for name, pred := range map[string]string{"header": headerSearchPredicate(driver), "body": bodySearchPredicate(driver)} {
			for _, col := range []string{"r.raw_request", "r.raw_response"} {
				text := rawText(driver, col)
				if whole := "(COALESCE(" + text + ", '') LIKE ? ESCAPE '\\' AND COALESCE(substr("; !strings.Contains(pred, whole) {
					t.Errorf("%s/%s: %s is not matched whole first:\n%s", driver, name, col, pred)
				}
				cut := "substr(" + col
				if driver == driverSQLite {
					cut = "substr(CAST(" + col + " AS BLOB)"
				}
				window := strings.Index(pred, fmt.Sprintf("%s, 1, %d)", cut, blankLineWindow))
				full := strings.Index(pred, d.indexOf+"("+text+", ")
				if window < 0 || full < window {
					t.Errorf("%s/%s: the blank line of %s is not looked for in the window first:\n%s", driver, name, col, pred)
				}
			}
		}
	}
}
