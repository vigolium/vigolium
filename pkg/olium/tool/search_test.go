package tool

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Characterization tests for grep (both engines) and glob. See files_test.go
// for the conventions, including what a "CHARACTERIZATION:" comment means.

// searchFixture builds the tree the search tests walk:
//
//	main.go                    hit for "Alpha" (line 1) and "shared" (line 2)
//	sub/util.go                "ALPHA" (line 2) and "shared" (line 3)
//	notes.txt                  "shared" (line 1)
//	img.png                    "Alpha" and "shared", binary extension
//	node_modules/dep/index.js  "Alpha" and "shared", skipped directory
//	.git/config                "Alpha" and "shared", skipped directory
//
// The last three hold the same words on purpose: a walk that stopped skipping
// them would add hits.
func searchFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range map[string]string{
		"main.go":                   "func Alpha() {}\n// shared marker\n",
		"sub/util.go":               "func beta() {}\nconst ALPHA = 1\n// shared marker\n",
		"notes.txt":                 "shared marker in the notes\n",
		"img.png":                   "Alpha shared marker\n",
		"node_modules/dep/index.js": "Alpha shared marker\n",
		".git/config":               "Alpha shared marker\n",
	} {
		writeFixtureFile(t, filepath.Join(root, filepath.FromSlash(rel)), content, 0o644)
	}
	return root
}

// nativeGrep calls the Go engine directly, so the result does not depend on
// whether ripgrep is installed.
func nativeGrep(t *testing.T, pattern, root, glob string, maxMatches int, ignoreCase bool) Result {
	t.Helper()
	res, err := runNativeGrep(context.Background(), pattern, root, glob, maxMatches, ignoreCase)
	if err != nil {
		t.Fatalf("runNativeGrep returned an error: %v", err)
	}
	return res
}

// requireRipgrep skips the test when rg is not installed and neutralises the
// operator's ripgrep config file, which could otherwise add flags.
func requireRipgrep(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("rg"); err != nil {
		t.Skip("ripgrep not installed")
	}
	t.Setenv("RIPGREP_CONFIG_PATH", "")
}

func resultLines(content string) []string {
	trimmed := strings.TrimSuffix(content, "\n")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

// ---------- grep: native engine ----------

func TestSearchTool_NativeGrep_SkipsNoiseDirsAndBinaries(t *testing.T) {
	root := searchFixture(t)

	res := nativeGrep(t, "Alpha", root, "", 200, false)
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	// Exactly one line: the .png, node_modules and .git hits are skipped.
	if want := fmt.Sprintf("%s:1:func Alpha() {}\n", filepath.Join(root, "main.go")); res.Content != want {
		t.Errorf("content = %q, want %q", res.Content, want)
	}
	if res.Details["engine"] != "native" {
		t.Errorf("engine = %v, want native", res.Details["engine"])
	}
	if res.Details["matches"] != 1 {
		t.Errorf("matches = %v, want 1", res.Details["matches"])
	}
}

func TestSearchTool_NativeGrep_IgnoreCase(t *testing.T) {
	root := searchFixture(t)

	res := nativeGrep(t, "Alpha", root, "", 200, true)
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	want := fmt.Sprintf("%s:1:func Alpha() {}\n%s:2:const ALPHA = 1\n",
		filepath.Join(root, "main.go"), filepath.Join(root, "sub", "util.go"))
	if res.Content != want {
		t.Errorf("content = %q, want %q", res.Content, want)
	}
	if res.Details["matches"] != 2 {
		t.Errorf("matches = %v, want 2", res.Details["matches"])
	}
}

func TestSearchTool_NativeGrep_GlobFiltersByBaseName(t *testing.T) {
	root := searchFixture(t)

	// "shared" is in main.go, sub/util.go and notes.txt; the glob keeps one.
	res := nativeGrep(t, "shared", root, "*.txt", 200, false)
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if want := fmt.Sprintf("%s:1:shared marker in the notes\n", filepath.Join(root, "notes.txt")); res.Content != want {
		t.Errorf("content = %q, want %q", res.Content, want)
	}
}

func TestSearchTool_NativeGrep_MaxMatchesCapsTheTotal(t *testing.T) {
	root := searchFixture(t)

	uncapped := nativeGrep(t, "shared", root, "", 200, false)
	if got := len(resultLines(uncapped.Content)); got != 3 {
		t.Fatalf("fixture check: want 3 uncapped hits for %q, got %d: %q", "shared", got, uncapped.Content)
	}

	res := nativeGrep(t, "shared", root, "", 1, false)
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if want := fmt.Sprintf("%s:2:// shared marker\n", filepath.Join(root, "main.go")); res.Content != want {
		t.Errorf("content = %q, want exactly the first hit %q", res.Content, want)
	}
	if res.Details["matches"] != 1 {
		t.Errorf("matches = %v, want 1", res.Details["matches"])
	}
}

func TestSearchTool_NativeGrep_InvalidRegex(t *testing.T) {
	res := nativeGrep(t, "(", searchFixture(t), "", 200, false)
	if !res.IsError || !strings.HasPrefix(res.Content, "invalid regex:") {
		t.Fatalf("want IsError starting with %q, got IsError=%v %q", "invalid regex:", res.IsError, res.Content)
	}
}

func TestSearchTool_NativeGrep_NoMatches(t *testing.T) {
	res := nativeGrep(t, "no-such-token-anywhere", searchFixture(t), "", 200, false)
	if res.IsError {
		t.Fatalf("no hit is not an error today, got IsError with %q", res.Content)
	}
	if res.Content != "(no matches)" {
		t.Errorf("content = %q, want %q", res.Content, "(no matches)")
	}
}

// ---------- grep: Execute ----------

func TestSearchTool_Grep_RequiresPattern(t *testing.T) {
	root := searchFixture(t)
	for name, args := range map[string]map[string]any{
		"no pattern":    {"path": root},
		"empty pattern": {"pattern": "", "path": root},
	} {
		t.Run(name, func(t *testing.T) {
			res := run(t, NewGrep(), args)
			if !res.IsError || res.Content != "error: pattern is required" {
				t.Fatalf("want IsError %q, got IsError=%v %q", "error: pattern is required", res.IsError, res.Content)
			}
		})
	}
}

func TestSearchTool_Grep_FallsBackToNativeWithoutRipgrep(t *testing.T) {
	root := searchFixture(t)
	// An empty directory as the whole PATH: rg cannot be found.
	t.Setenv("PATH", t.TempDir())

	res := run(t, NewGrep(), map[string]any{"pattern": "Alpha", "path": root})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if res.Details["engine"] != "native" {
		t.Errorf("engine = %v, want native", res.Details["engine"])
	}
	if want := fmt.Sprintf("%s:1:func Alpha() {}\n", filepath.Join(root, "main.go")); res.Content != want {
		t.Errorf("content = %q, want %q", res.Content, want)
	}
}

// The optional arguments arrive as JSON values and must reach the engine.
func TestSearchTool_Grep_PassesOptionsToNativeEngine(t *testing.T) {
	root := searchFixture(t)
	t.Setenv("PATH", t.TempDir())

	res := run(t, NewGrep(), map[string]any{
		"pattern":     "SHARED",
		"path":        root,
		"glob":        "*.go",
		"max_matches": float64(1),
		"ignore_case": true,
	})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if want := fmt.Sprintf("%s:2:// shared marker\n", filepath.Join(root, "main.go")); res.Content != want {
		t.Errorf("content = %q, want %q", res.Content, want)
	}
	if res.Details["matches"] != 1 {
		t.Errorf("matches = %v, want 1", res.Details["matches"])
	}
}

// ---------- grep: ripgrep engine ----------

func TestSearchTool_Ripgrep_Hit(t *testing.T) {
	requireRipgrep(t)
	root := searchFixture(t)

	res, err := runRipgrep(context.Background(), "Alpha", root, "", 200, false)
	if err != nil {
		t.Fatalf("runRipgrep returned an error: %v", err)
	}
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if want := filepath.Join(root, "main.go") + ":1:"; !strings.Contains(res.Content, want) {
		t.Errorf("content = %q, want it to contain %q", res.Content, want)
	}
	if res.Details["engine"] != "ripgrep" {
		t.Errorf("engine = %v, want ripgrep", res.Details["engine"])
	}
}

func TestSearchTool_Ripgrep_NoMatches(t *testing.T) {
	requireRipgrep(t)

	res, err := runRipgrep(context.Background(), "no-such-token-anywhere", searchFixture(t), "", 200, false)
	if err != nil {
		t.Fatalf("runRipgrep returned an error: %v", err)
	}
	if res.IsError {
		t.Fatalf("no hit is not an error today, got IsError with %q", res.Content)
	}
	if res.Content != "(no matches)" {
		t.Errorf("content = %q, want %q", res.Content, "(no matches)")
	}
}

// CHARACTERIZATION: max_matches means different things in the two engines.
// The native engine stops after max_matches lines in total. The ripgrep
// engine passes the number as --max-count, which ripgrep applies to each
// file, so the total it returns is not bounded by max_matches.
func TestSearchTool_Ripgrep_MaxMatchesIsPerFile(t *testing.T) {
	requireRipgrep(t)
	dir := t.TempDir()
	writeFixtureFile(t, filepath.Join(dir, "a.txt"), "hit one\nhit two\n", 0o644)
	writeFixtureFile(t, filepath.Join(dir, "b.txt"), "hit three\nhit four\n", 0o644)

	native := nativeGrep(t, "hit", dir, "", 1, false)
	if got := len(resultLines(native.Content)); got != 1 {
		t.Fatalf("native engine: want 1 line for max_matches=1, got %d: %q", got, native.Content)
	}

	rg, err := runRipgrep(context.Background(), "hit", dir, "", 1, false)
	if err != nil {
		t.Fatalf("runRipgrep returned an error: %v", err)
	}
	if rg.IsError {
		t.Fatalf("unexpected error result: %q", rg.Content)
	}
	if got := len(resultLines(rg.Content)); got != 2 {
		t.Errorf("ripgrep engine: want 2 lines for max_matches=1 (one per file, current behaviour), got %d: %q",
			got, rg.Content)
	}
}

// ---------- glob ----------

func TestSearchTool_Glob_Patterns(t *testing.T) {
	root := searchFixture(t)
	mainGo := filepath.Join(root, "main.go")
	utilGo := filepath.Join(root, "sub", "util.go")

	cases := []struct {
		pattern string
		want    []string // nil means "(no matches)"
	}{
		{"**/*.go", []string{mainGo, utilGo}},
		{"*.go", []string{mainGo}},
		{"sub/*.go", []string{utilGo}},
		{"ma?n.go", []string{mainGo}},
		{"*.rs", nil},
		// The only .js file and the only file named config sit under
		// node_modules and .git, which the walk skips.
		{"**/*.js", nil},
		{"**/config", nil},
	}
	for _, tc := range cases {
		t.Run(tc.pattern, func(t *testing.T) {
			res := run(t, NewGlob(), map[string]any{"pattern": tc.pattern, "root": root})
			if res.IsError {
				t.Fatalf("unexpected error result: %q", res.Content)
			}
			if tc.want == nil {
				if res.Content != "(no matches)" {
					t.Fatalf("content = %q, want %q", res.Content, "(no matches)")
				}
				return
			}
			if want := strings.Join(tc.want, "\n"); res.Content != want {
				t.Errorf("content = %q, want %q", res.Content, want)
			}
			if res.Details["count"] != len(tc.want) {
				t.Errorf("count = %v, want %d", res.Details["count"], len(tc.want))
			}
			if _, set := res.Details["truncated"]; set {
				t.Errorf("truncated must not be set for %d matches", len(tc.want))
			}
		})
	}
}

func TestSearchTool_Glob_RequiresPattern(t *testing.T) {
	root := searchFixture(t)
	for name, args := range map[string]map[string]any{
		"no pattern":    {"root": root},
		"empty pattern": {"pattern": "", "root": root},
	} {
		t.Run(name, func(t *testing.T) {
			res := run(t, NewGlob(), args)
			if !res.IsError || res.Content != "error: pattern is required" {
				t.Fatalf("want IsError %q, got IsError=%v %q", "error: pattern is required", res.IsError, res.Content)
			}
		})
	}
}

// makeEmptyFiles creates n empty files named f0000.dat, f0001.dat, ... in dir.
func makeEmptyFiles(t *testing.T, dir string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		path := filepath.Join(dir, fmt.Sprintf("f%04d.dat", i))
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
}

const globTruncationNote = "\n\n[truncated at 1000 matches - narrow the pattern or the path for the rest]"

func TestSearchTool_Glob_TruncatesAtOneThousand(t *testing.T) {
	dir := t.TempDir()
	makeEmptyFiles(t, dir, 1001)

	res := run(t, NewGlob(), map[string]any{"pattern": "*.dat", "root": dir})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if !strings.HasSuffix(res.Content, globTruncationNote) {
		tail := res.Content
		if len(tail) > 120 {
			tail = tail[len(tail)-120:]
		}
		t.Fatalf("content must end with the truncation note, tail = %q", tail)
	}
	if res.Details["truncated"] != true {
		t.Errorf("truncated = %v, want true", res.Details["truncated"])
	}
	if res.Details["count"] != 1000 {
		t.Errorf("count = %v, want 1000", res.Details["count"])
	}
	listed := strings.Split(strings.TrimSuffix(res.Content, globTruncationNote), "\n")
	if len(listed) != 1000 {
		t.Errorf("listed %d paths, want 1000", len(listed))
	}
	// The walk is lexical, so the file left out is the last one.
	if last := filepath.Join(dir, "f1000.dat"); strings.Contains(res.Content, last) {
		t.Errorf("the 1001st file %q must not be listed", last)
	}
}

// CHARACTERIZATION: the truncation flag is set when the match count reaches
// the cap (>= 1000), not when a match was actually dropped. A tree with
// exactly 1000 matching files is listed in full and still reported as
// truncated.
func TestSearchTool_Glob_ExactlyOneThousandIsReportedTruncated(t *testing.T) {
	dir := t.TempDir()
	makeEmptyFiles(t, dir, 1000)

	res := run(t, NewGlob(), map[string]any{"pattern": "*.dat", "root": dir})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if res.Details["count"] != 1000 {
		t.Fatalf("count = %v, want 1000", res.Details["count"])
	}
	if !strings.Contains(res.Content, filepath.Join(dir, "f0999.dat")) {
		t.Errorf("every one of the 1000 files should be listed, the last is missing")
	}
	if res.Details["truncated"] != true || !strings.HasSuffix(res.Content, globTruncationNote) {
		t.Errorf("want the truncation note and truncated=true at exactly 1000 matches (current behaviour), got truncated=%v",
			res.Details["truncated"])
	}
}

func TestSearchTool_GlobToRegex(t *testing.T) {
	cases := []struct {
		glob    string
		matches []string
		rejects []string
	}{
		{
			glob:    "*.go",
			matches: []string{"main.go", ".go"},
			rejects: []string{"sub/util.go", "main.gox", "maingo"},
		},
		{
			glob:    "**/*.go",
			matches: []string{"main.go", "sub/util.go", "a/b/c.go"},
			rejects: []string{"main.txt", "sub/util.go.bak"},
		},
		{
			glob:    "a?c",
			matches: []string{"abc", "a.c"},
			rejects: []string{"ac", "a/c", "abbc"},
		},
		{
			// The dot is literal, not "any character".
			glob:    "a.b",
			matches: []string{"a.b"},
			rejects: []string{"axb", "a/b"},
		},
		{
			glob:    "cmd/**/main.go",
			matches: []string{"cmd/main.go", "cmd/vigolium/main.go", "cmd/a/b/main.go"},
			rejects: []string{"main.go", "pkg/cmd/main.go", "cmd/main.go.bak"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.glob, func(t *testing.T) {
			re, err := globToRegex(tc.glob)
			if err != nil {
				t.Fatalf("globToRegex(%q): %v", tc.glob, err)
			}
			for _, s := range tc.matches {
				if !re.MatchString(s) {
					t.Errorf("%q should match %q (regex %s)", tc.glob, s, re)
				}
			}
			for _, s := range tc.rejects {
				if re.MatchString(s) {
					t.Errorf("%q should not match %q (regex %s)", tc.glob, s, re)
				}
			}
		})
	}
}

// CHARACTERIZATION: "**/" becomes ".*" and the slash after it is dropped, so
// the name that follows is matched as a suffix of a path segment, not as a
// whole segment. "**/main.go" therefore also matches "domain.go".
func TestSearchTool_GlobToRegex_DoubleStarMatchesNameSuffix(t *testing.T) {
	for glob, path := range map[string]string{
		"**/main.go":     "pkg/domain.go",
		"cmd/**/main.go": "cmd/domain.go",
	} {
		re, err := globToRegex(glob)
		if err != nil {
			t.Fatalf("globToRegex(%q): %v", glob, err)
		}
		if !re.MatchString(path) {
			t.Errorf("%q matches %q today (regex %s); this test pins that", glob, path, re)
		}
	}
}
