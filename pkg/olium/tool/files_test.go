package tool

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// These are characterization tests for read_file, write_file, edit_file and
// ls: they pin what the tools do today, including behaviour that looks wrong.
// A test whose comment starts with "CHARACTERIZATION:" marks such a place; a
// later fix should change that test on purpose.

// run executes a tool with no update callback and fails the test on a non-nil
// error. The file and search tools report a handled failure as Result.IsError
// with a nil error, so an error here is always unexpected.
func run(t *testing.T, tool Tool, args map[string]any) Result {
	t.Helper()
	res, err := tool.Execute(context.Background(), args, nil)
	if err != nil {
		t.Fatalf("%s: Execute returned an error: %v", tool.Name(), err)
	}
	return res
}

// writeFixtureFile writes content to path and then sets mode explicitly, so
// the resulting permission bits do not depend on the process umask.
func writeFixtureFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

// readFixtureFile returns the bytes on disk, so assertions check the file and
// not only the text the tool answered with.
func readFixtureFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(raw)
}

func fixturePerm(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return info.Mode().Perm()
}

// ---------- read_file ----------

func TestFileTool_ReadFile_RequiresPath(t *testing.T) {
	for name, args := range map[string]map[string]any{
		"no path":         {},
		"empty path":      {"path": ""},
		"non-string path": {"path": 42},
	} {
		t.Run(name, func(t *testing.T) {
			res := run(t, NewReadFile(), args)
			if !res.IsError || res.Content != "error: path is required" {
				t.Fatalf("want IsError %q, got IsError=%v %q", "error: path is required", res.IsError, res.Content)
			}
		})
	}
}

func TestFileTool_ReadFile_MissingFile(t *testing.T) {
	res := run(t, NewReadFile(), map[string]any{"path": filepath.Join(t.TempDir(), "absent.txt")})
	if !res.IsError || !strings.HasPrefix(res.Content, "read error:") {
		t.Fatalf("want IsError starting with %q, got IsError=%v %q", "read error:", res.IsError, res.Content)
	}
}

func TestFileTool_ReadFile_NumbersLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "abc.txt")
	writeFixtureFile(t, path, "a\nb\nc", 0o644)

	res := run(t, NewReadFile(), map[string]any{"path": path})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if want := "    1\ta\n    2\tb\n    3\tc\n"; res.Content != want {
		t.Errorf("content = %q, want %q", res.Content, want)
	}
	if res.Details["total_lines"] != 3 {
		t.Errorf("total_lines = %v, want 3", res.Details["total_lines"])
	}
	if res.Details["shown"] != 3 {
		t.Errorf("shown = %v, want 3", res.Details["shown"])
	}
	if res.Details["path"] != path {
		t.Errorf("path = %v, want %q", res.Details["path"], path)
	}
}

func TestFileTool_ReadFile_OffsetAndLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "abc.txt")
	writeFixtureFile(t, path, "a\nb\nc", 0o644)

	res := run(t, NewReadFile(), map[string]any{"path": path, "offset": float64(2), "limit": float64(1)})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if want := "    2\tb\n\n... (1 more lines not shown; use offset/limit)\n"; res.Content != want {
		t.Errorf("content = %q, want %q", res.Content, want)
	}
	if res.Details["total_lines"] != 3 || res.Details["shown"] != 1 {
		t.Errorf("details = %v, want total_lines 3 and shown 1", res.Details)
	}
}

func TestFileTool_ReadFile_OffsetPastEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "abc.txt")
	writeFixtureFile(t, path, "a\nb\nc", 0o644)

	res := run(t, NewReadFile(), map[string]any{"path": path, "offset": float64(10)})
	if res.IsError {
		t.Fatalf("an offset past the end is not an error today, got IsError with %q", res.Content)
	}
	if want := "(empty range; file has 3 lines)"; res.Content != want {
		t.Errorf("content = %q, want %q", res.Content, want)
	}
}

// CHARACTERIZATION: read_file splits on "\n" without dropping the empty piece
// after a final newline, so a file that ends with a newline reports one line
// more than it has and prints an empty numbered line at the end. An empty file
// reads as one empty line for the same reason.
func TestFileTool_ReadFile_TrailingNewlineCountsAsLine(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name      string
		content   string
		wantLines int
		wantText  string
	}{
		{"two lines with trailing newline", "a\nb\n", 3, "    1\ta\n    2\tb\n    3\t\n"},
		{"empty file", "", 1, "    1\t\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+".txt")
			writeFixtureFile(t, path, tc.content, 0o644)

			res := run(t, NewReadFile(), map[string]any{"path": path})
			if res.IsError {
				t.Fatalf("unexpected error result: %q", res.Content)
			}
			if res.Details["total_lines"] != tc.wantLines {
				t.Errorf("total_lines = %v, want %d", res.Details["total_lines"], tc.wantLines)
			}
			if res.Details["shown"] != tc.wantLines {
				t.Errorf("shown = %v, want %d", res.Details["shown"], tc.wantLines)
			}
			if res.Content != tc.wantText {
				t.Errorf("content = %q, want %q", res.Content, tc.wantText)
			}
		})
	}
}

// CHARACTERIZATION: offset and limit are read only as float64 (the type a
// JSON-decoded number has). A Go int is silently ignored and the default
// applies, so an in-process caller that passes int gets the whole file from
// line 1 with no error.
func TestFileTool_ReadFile_IntArgumentsAreIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "abc.txt")
	writeFixtureFile(t, path, "a\nb\nc", 0o644)

	res := run(t, NewReadFile(), map[string]any{"path": path, "offset": 2, "limit": 1})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if want := "    1\ta\n    2\tb\n    3\tc\n"; res.Content != want {
		t.Errorf("content = %q, want %q (int offset/limit are not honoured today)", res.Content, want)
	}
	if res.Details["shown"] != 3 {
		t.Errorf("shown = %v, want 3", res.Details["shown"])
	}
}

// ---------- write_file ----------

func TestFileTool_WriteFile_CreatesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.txt")

	res := run(t, NewWriteFile(), map[string]any{"path": path, "content": "hello"})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if got := readFixtureFile(t, path); got != "hello" {
		t.Errorf("file on disk = %q, want %q", got, "hello")
	}
	if want := fmt.Sprintf("wrote 5 bytes to %s", path); res.Content != want {
		t.Errorf("content = %q, want %q", res.Content, want)
	}
	if res.Details["bytes"] != 5 {
		t.Errorf("bytes = %v, want 5", res.Details["bytes"])
	}
	if res.Details["path"] != path {
		t.Errorf("path = %v, want %q", res.Details["path"], path)
	}
}

func TestFileTool_WriteFile_OverwritesCompletely(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.txt")
	writeFixtureFile(t, path, "a much longer original body\n", 0o644)

	res := run(t, NewWriteFile(), map[string]any{"path": path, "content": "short"})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if got := readFixtureFile(t, path); got != "short" {
		t.Errorf("file on disk = %q, want exactly %q (no tail of the old content)", got, "short")
	}
}

func TestFileTool_WriteFile_MissingParent(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "no-such-dir")
	path := filepath.Join(parent, "new.txt")

	res := run(t, NewWriteFile(), map[string]any{"path": path, "content": "hello"})
	if !res.IsError || !strings.HasPrefix(res.Content, "write error:") {
		t.Fatalf("want IsError starting with %q, got IsError=%v %q", "write error:", res.IsError, res.Content)
	}
	if _, err := os.Lstat(parent); !os.IsNotExist(err) {
		t.Errorf("parent directory must not be created, Lstat err = %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("file must not be created, Lstat err = %v", err)
	}
}

func TestFileTool_WriteFile_RequiresPath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	for name, args := range map[string]map[string]any{
		"no path":    {"content": "hello"},
		"empty path": {"path": "", "content": "hello"},
	} {
		t.Run(name, func(t *testing.T) {
			res := run(t, NewWriteFile(), args)
			if !res.IsError || res.Content != "error: path is required" {
				t.Fatalf("want IsError %q, got IsError=%v %q", "error: path is required", res.IsError, res.Content)
			}
		})
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("nothing may be written without a path, working directory now holds %d entries", len(entries))
	}
}

func TestFileTool_WriteFile_KeepsExistingMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits are not meaningful on Windows")
	}
	path := filepath.Join(t.TempDir(), "private.txt")
	writeFixtureFile(t, path, "before", 0o600)

	res := run(t, NewWriteFile(), map[string]any{"path": path, "content": "after"})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if got := readFixtureFile(t, path); got != "after" {
		t.Errorf("file on disk = %q, want %q", got, "after")
	}
	if got := fixturePerm(t, path); got != 0o600 {
		t.Errorf("mode after write_file = %o, want 600 (an existing file keeps its mode)", got)
	}
}

// A call with no content, or with content that is not a string, is an error
// and leaves an existing file untouched.
func TestFileTool_WriteFile_MissingContentIsError(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"content absent":     {},
		"content nil":        {"content": nil},
		"content not string": {"content": map[string]any{"text": "hello"}},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "source.go")
			writeFixtureFile(t, path, "package main\n", 0o644)

			args := map[string]any{"path": path}
			for k, v := range extra {
				args[k] = v
			}
			res := run(t, NewWriteFile(), args)
			if want := "error: content is required and must be a string"; !res.IsError || res.Content != want {
				t.Fatalf("want IsError %q, got IsError=%v %q", want, res.IsError, res.Content)
			}
			if got := readFixtureFile(t, path); got != "package main\n" {
				t.Errorf("file on disk = %q, want it untouched", got)
			}
		})
	}
}

// An explicit empty string still empties the file.
func TestFileTool_WriteFile_EmptyContentEmptiesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source.go")
	writeFixtureFile(t, path, "package main\n", 0o644)

	res := run(t, NewWriteFile(), map[string]any{"path": path, "content": ""})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if want := fmt.Sprintf("wrote 0 bytes to %s", path); res.Content != want {
		t.Errorf("content = %q, want %q", res.Content, want)
	}
	if got := readFixtureFile(t, path); got != "" {
		t.Errorf("file on disk = %q, want it emptied", got)
	}
}

// ---------- edit_file ----------

func TestFileTool_EditFile_SingleOccurrence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "code.go")
	writeFixtureFile(t, path, "one two three\n", 0o644)

	res := run(t, NewEditFile(), map[string]any{"path": path, "old_string": "two", "new_string": "2"})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if got := readFixtureFile(t, path); got != "one 2 three\n" {
		t.Errorf("file on disk = %q, want %q", got, "one 2 three\n")
	}
	if want := fmt.Sprintf("edited %s (1 replacement)", path); res.Content != want {
		t.Errorf("content = %q, want %q", res.Content, want)
	}
	if res.Details["replacements"] != 1 {
		t.Errorf("replacements = %v, want 1", res.Details["replacements"])
	}
}

// A refused edit must leave the file byte-for-byte as it was.
func TestFileTool_EditFile_RefusalsLeaveFileUnchanged(t *testing.T) {
	const original = "x = 1\nx = 2\nx = 3\n"
	cases := []struct {
		name      string
		oldString string
		check     func(content string) bool
		wantDesc  string
	}{
		{
			name:      "old_string absent",
			oldString: "y = ",
			check:     func(c string) bool { return c == "old_string not found in file" },
			wantDesc:  `exactly "old_string not found in file"`,
		},
		{
			name:      "three occurrences without replace_all",
			oldString: "x = ",
			check:     func(c string) bool { return strings.Contains(c, "3 times") },
			wantDesc:  `a message containing "3 times"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "code.py")
			writeFixtureFile(t, path, original, 0o644)

			res := run(t, NewEditFile(), map[string]any{"path": path, "old_string": tc.oldString, "new_string": "z = "})
			if !res.IsError || !tc.check(res.Content) {
				t.Fatalf("want IsError with %s, got IsError=%v %q", tc.wantDesc, res.IsError, res.Content)
			}
			if got := readFixtureFile(t, path); got != original {
				t.Errorf("file on disk changed to %q, want it untouched", got)
			}
		})
	}
}

func TestFileTool_EditFile_ReplaceAll(t *testing.T) {
	path := filepath.Join(t.TempDir(), "code.py")
	writeFixtureFile(t, path, "x = 1\nx = 2\nx = 3\n", 0o644)

	res := run(t, NewEditFile(), map[string]any{
		"path": path, "old_string": "x = ", "new_string": "y = ", "replace_all": true,
	})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if got := readFixtureFile(t, path); got != "y = 1\ny = 2\ny = 3\n" {
		t.Errorf("file on disk = %q, want every occurrence replaced", got)
	}
	if !strings.Contains(res.Content, "(3 replacements)") {
		t.Errorf("content = %q, want it to contain %q", res.Content, "(3 replacements)")
	}
	if res.Details["replacements"] != 3 {
		t.Errorf("replacements = %v, want 3", res.Details["replacements"])
	}
}

func TestFileTool_EditFile_EmptyNewStringDeletes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "code.go")
	writeFixtureFile(t, path, "keep REMOVE-ME keep\n", 0o644)

	res := run(t, NewEditFile(), map[string]any{"path": path, "old_string": "REMOVE-ME ", "new_string": ""})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if got := readFixtureFile(t, path); got != "keep keep\n" {
		t.Errorf("file on disk = %q, want %q", got, "keep keep\n")
	}
}

func TestFileTool_EditFile_RequiredArguments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "code.go")
	const original = "one two three\n"
	writeFixtureFile(t, path, original, 0o644)

	for name, args := range map[string]map[string]any{
		"no path":          {"old_string": "two", "new_string": "2"},
		"empty path":       {"path": "", "old_string": "two", "new_string": "2"},
		"no old_string":    {"path": path, "new_string": "2"},
		"empty old_string": {"path": path, "old_string": "", "new_string": "2"},
	} {
		t.Run(name, func(t *testing.T) {
			res := run(t, NewEditFile(), args)
			if !res.IsError || res.Content != "error: path and old_string are required" {
				t.Fatalf("want IsError %q, got IsError=%v %q",
					"error: path and old_string are required", res.IsError, res.Content)
			}
		})
	}
	if got := readFixtureFile(t, path); got != original {
		t.Errorf("file on disk changed to %q, want it untouched", got)
	}
}

func TestFileTool_EditFile_MissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.go")

	res := run(t, NewEditFile(), map[string]any{"path": path, "old_string": "a", "new_string": "b"})
	if !res.IsError || !strings.HasPrefix(res.Content, "read error:") {
		t.Fatalf("want IsError starting with %q, got IsError=%v %q", "read error:", res.IsError, res.Content)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("a failed edit must not create the file, Lstat err = %v", err)
	}
}

// Bytes outside the replaced text must come back exactly: no line-ending
// normalisation and no newline added at the end.
func TestFileTool_EditFile_PreservesSurroundingBytes(t *testing.T) {
	cases := []struct {
		name    string
		before  string
		oldStr  string
		newStr  string
		wantRaw string
	}{
		{
			name:    "crlf line endings",
			before:  "first\r\nsecond\r\nthird\r\n",
			oldStr:  "second",
			newStr:  "2nd",
			wantRaw: "first\r\n2nd\r\nthird\r\n",
		},
		{
			name:    "no trailing newline",
			before:  "alpha\nbeta",
			oldStr:  "alpha",
			newStr:  "ALPHA",
			wantRaw: "ALPHA\nbeta",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "file.txt")
			writeFixtureFile(t, path, tc.before, 0o644)

			res := run(t, NewEditFile(), map[string]any{"path": path, "old_string": tc.oldStr, "new_string": tc.newStr})
			if res.IsError {
				t.Fatalf("unexpected error result: %q", res.Content)
			}
			if got := readFixtureFile(t, path); got != tc.wantRaw {
				t.Errorf("file on disk = %q, want %q", got, tc.wantRaw)
			}
		})
	}
}

func TestFileTool_EditFile_KeepsExecutableMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits are not meaningful on Windows")
	}
	path := filepath.Join(t.TempDir(), "run.sh")
	writeFixtureFile(t, path, "#!/bin/sh\necho old\n", 0o755)

	res := run(t, NewEditFile(), map[string]any{"path": path, "old_string": "old", "new_string": "new"})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if got := readFixtureFile(t, path); got != "#!/bin/sh\necho new\n" {
		t.Errorf("file on disk = %q, want the edited script", got)
	}
	if got := fixturePerm(t, path); got != 0o755 {
		t.Errorf("mode after edit_file = %o, want 755 (an existing file keeps its mode)", got)
	}
}

// ---------- ls ----------

func TestFileTool_Ls_ListsEntries(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, filepath.Join(dir, "a.txt"), "abc", 0o644)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	res := run(t, NewLs(), map[string]any{"path": dir})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}

	lines := strings.Split(strings.TrimSuffix(res.Content, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 lines, got %d: %q", len(lines), res.Content)
	}
	if want := fmt.Sprintf("%-5s %10d  %s", "file", 3, "a.txt"); lines[0] != want {
		t.Errorf("file line = %q, want %q", lines[0], want)
	}
	if !strings.HasPrefix(lines[1], "dir ") || !strings.HasSuffix(lines[1], "  sub") {
		t.Errorf("directory line = %q, want it to start with %q and end with %q", lines[1], "dir ", "  sub")
	}
	if res.Details["count"] != 2 {
		t.Errorf("count = %v, want 2", res.Details["count"])
	}
	gotPath, _ := res.Details["path"].(string)
	if !filepath.IsAbs(gotPath) || gotPath != dir {
		t.Errorf("path = %q, want the absolute directory %q", gotPath, dir)
	}
}

func TestFileTool_Ls_MissingDirectory(t *testing.T) {
	res := run(t, NewLs(), map[string]any{"path": filepath.Join(t.TempDir(), "no-such-dir")})
	if !res.IsError || !strings.HasPrefix(res.Content, "ls error:") {
		t.Fatalf("want IsError starting with %q, got IsError=%v %q", "ls error:", res.IsError, res.Content)
	}
}

func TestFileTool_Ls_DefaultsToWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, filepath.Join(dir, "only-here.txt"), "abc", 0o644)
	t.Chdir(dir)

	res := run(t, NewLs(), map[string]any{})
	if res.IsError {
		t.Fatalf("unexpected error result: %q", res.Content)
	}
	if want := fmt.Sprintf("%-5s %10d  %s\n", "file", 3, "only-here.txt"); res.Content != want {
		t.Errorf("content = %q, want %q", res.Content, want)
	}
	if res.Details["count"] != 1 {
		t.Errorf("count = %v, want 1", res.Details["count"])
	}

	// The reported path is absolute and names the working directory. macOS
	// reaches the temp directory through a symlink, so compare resolved paths.
	gotPath, _ := res.Details["path"].(string)
	if !filepath.IsAbs(gotPath) {
		t.Fatalf("path = %q, want an absolute path", gotPath)
	}
	gotResolved, err := filepath.EvalSymlinks(gotPath)
	if err != nil {
		t.Fatalf("resolve %s: %v", gotPath, err)
	}
	wantResolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("resolve %s: %v", dir, err)
	}
	if gotResolved != wantResolved {
		t.Errorf("path resolves to %q, want %q", gotResolved, wantResolved)
	}
}
