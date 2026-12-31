package atomicfile

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWriteBytesReplacesCleanlyAndIsReadable(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "body.json")

	if err := WriteBytes(dest, []byte(`{"a":1}`)); err != nil {
		t.Fatalf("WriteBytes: %v", err)
	}
	if data, err := os.ReadFile(dest); err != nil {
		t.Fatal(err)
	} else if string(data) != `{"a":1}` {
		t.Errorf("contents = %q", data)
	}

	if err := WriteBytes(dest, []byte(`{"b":2}`)); err != nil {
		t.Fatalf("second write: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Errorf("temporary files survived the rename: %v", names)
	}

	info, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	// CreateTemp's 0600 would make every artifact the CLI writes owner-only,
	// which is not what a file the caller named should be. Compared against a
	// reference open(2) rather than the literal 0644, because the mode is now
	// applied at creation and the umask applies to it — which is the point of
	// WriteFile, and a test that pinned the literal would fail for anyone
	// running with a restrictive umask instead of reporting a real regression.
	want := referencePerm(t, filepath.Join(dir, "reference"), 0o644)
	if perm := info.Mode().Perm(); perm != want {
		t.Errorf("mode = %o, want %o", perm, want)
	}
}

// referencePerm creates a file at path with mode and returns the mode it
// actually landed at, i.e. mode minus the process umask.
func referencePerm(t *testing.T, path string, mode os.FileMode) os.FileMode {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		t.Fatalf("reference open: %v", err)
	}
	_ = f.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("reference stat: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("reference remove: %v", err)
	}
	return info.Mode().Perm()
}

// A failed write fn must leave the previous destination intact and clear its own
// staging file away, not just avoid the rename.
func TestWriteFailureKeepsPrevious(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "report.jsonl")
	if err := os.WriteFile(dest, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	boom := errors.New("read failed halfway")
	err := WriteFile(dest, 0o644, func(w *bufio.Writer) error {
		if _, werr := w.WriteString("partial line without a newline"); werr != nil {
			return werr
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want %v", err, boom)
	}

	data, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "old" {
		t.Errorf("destination = %q, want the previous content", data)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("staging file survived the failure: %s", e.Name())
		}
	}
}

// Write (no mode) keeps the temp file's 0600, which is right for a path the
// caller did not name and did not ask to publish.
func TestWriteKeeps0600(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "stage.jsonl")
	if err := Write(dest, func(w *bufio.Writer) error {
		_, err := w.WriteString("{}\n")
		return err
	}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode = %o, want 600", perm)
	}
}

// A failed write must leave any existing destination exactly as it was — the
// whole reason for temp-and-rename over a direct open.
func TestWriteBytesLeavesDestinationOnFailure(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "evidence.bin")
	if err := os.WriteFile(dest, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Skipf("cannot make the directory read-only here: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	if err := WriteBytes(dest, []byte("replacement")); err == nil {
		t.Fatal("expected a failure writing into a read-only directory")
	}
	data, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "original" {
		t.Errorf("destination was damaged by a failed write: %q", data)
	}
}

// The staging file has to live in the destination directory for the rename to
// be atomic, so a process killed between creating one and renaming it leaves a
// ".tmp" behind. The next write to the same destination collects it.
func TestWriteSweepsAbandonedStagingFiles(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "export.jsonl")

	stale := filepath.Join(dir, ".export.jsonl.deadbeef.tmp")
	if err := os.WriteFile(stale, []byte("half an export"), 0o600); err != nil {
		t.Fatalf("seed stale staging file: %v", err)
	}
	old := time.Now().Add(-StaleAge - time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatalf("age the stale file: %v", err)
	}

	// A staging file another process may still be filling, and an unrelated
	// dotfile for a different destination: neither is ours to remove.
	live := filepath.Join(dir, ".export.jsonl.cafebabe.tmp")
	other := filepath.Join(dir, ".somethingelse.0001.tmp")
	for _, p := range []string{live, other} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatalf("seed %s: %v", p, err)
		}
	}
	if err := os.Chtimes(other, old, old); err != nil {
		t.Fatalf("age the unrelated file: %v", err)
	}

	if err := WriteBytes(dest, []byte("fresh\n")); err != nil {
		t.Fatalf("WriteBytes: %v", err)
	}

	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an abandoned staging file for this destination must be collected (err=%v)", err)
	}
	if _, err := os.Stat(live); err != nil {
		t.Errorf("a recent staging file may belong to a live writer: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("a staging name for a different destination is not ours to remove: %v", err)
	}
	if got, err := os.ReadFile(dest); err != nil || string(got) != "fresh\n" {
		t.Errorf("destination = %q, %v; want \"fresh\\n\"", got, err)
	}
}

// SweepStale runs on the way in to every write, including into a directory that
// does not exist yet. It must not fail, and it must not create one.
func TestSweepStaleToleratesAMissingDirectory(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope")
	if n := SweepStale(missing, ".x.*.tmp"); n != 0 {
		t.Errorf("swept %d entries from a directory that does not exist", n)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the sweep must not create the directory (err=%v)", err)
	}
}

// countListings counts directory listings made by writes for the rest of the test.
func countListings(t *testing.T) *int {
	t.Helper()
	n := 0
	prev := listNames
	listNames = func(dir string) ([]string, error) {
		n++
		return prev(dir)
	}
	t.Cleanup(func() { listNames = prev })
	return &n
}

// seedStaging creates a staging-shaped file aged by age.
func seedStaging(t *testing.T, path string, age time.Duration) {
	t.Helper()
	if err := os.WriteFile(path, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	ageFile(t, path, age)
}

func ageFile(t *testing.T, path string, age time.Duration) {
	t.Helper()
	at := time.Now().Add(-age)
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// Listing the directory once per new file made filling one directory quadratic.
func TestWritesListADirectoryOnce(t *testing.T) {
	listings := countListings(t)
	dir := t.TempDir()
	for i := range 200 {
		if err := WriteBytes(filepath.Join(dir, fmt.Sprintf("%04d.req", i)), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if *listings != 1 {
		t.Errorf("200 new files in one directory took %d listings, want 1", *listings)
	}
}

// One listing has to serve every destination: litter is still collected when
// its own name comes up, not only for the file that triggered the listing.
func TestSweepCoversEveryDestinationFromOneListing(t *testing.T) {
	listings := countListings(t)
	dir := t.TempDir()
	stale := StaleAge + time.Hour
	first := filepath.Join(dir, ".0001.req.deadbeef.tmp")
	second := filepath.Join(dir, ".0002.req.deadbeef.tmp")
	unwritten := filepath.Join(dir, ".0003.req.deadbeef.tmp")
	young := filepath.Join(dir, ".0002.req.cafebabe.tmp")
	for _, p := range []string{first, second, unwritten} {
		seedStaging(t, p, stale)
	}
	seedStaging(t, young, time.Minute)

	write := func(name string) {
		t.Helper()
		if err := WriteBytes(filepath.Join(dir, name), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	write("0001.req")
	if exists(first) || !exists(second) {
		t.Errorf("after 0001.req: first exists=%v (want false), second exists=%v (want true)", exists(first), exists(second))
	}
	write("0002.req")
	if exists(second) || !exists(young) || !exists(unwritten) {
		t.Errorf("after 0002.req: second=%v (want false), young=%v, unwritten=%v (want true)",
			exists(second), exists(young), exists(unwritten))
	}

	// Listed while it might have been live, abandoned since: age is judged at
	// sweep time.
	ageFile(t, young, stale)
	write("0002.req")
	if exists(young) {
		t.Error("an entry that turned stale after the listing must be collected")
	}
	if *listings != 1 {
		t.Errorf("listings = %d, want 1", *listings)
	}
}

// Another process can die after our listing. Its litter turns stale no sooner
// than the listing does, so the redone listing finds it.
func TestSweepListsAgainAfterStaleAge(t *testing.T) {
	dir := t.TempDir()
	if err := WriteBytes(filepath.Join(dir, "a"), []byte("x")); err != nil {
		t.Fatal(err)
	}
	late := filepath.Join(dir, ".b.deadbeef.tmp")
	seedStaging(t, late, StaleAge+time.Minute)
	d := litterFor(dir)
	d.mu.Lock()
	d.listedAt = d.listedAt.Add(-StaleAge - time.Hour)
	d.mu.Unlock()

	if err := WriteBytes(filepath.Join(dir, "b"), []byte("x")); err != nil {
		t.Fatal(err)
	}
	if exists(late) {
		t.Error("litter from a process that died after the first listing was never collected")
	}
}

// A destination name is matched literally: as a glob, "*" swept every
// destination's litter and "[x]" missed its own.
func TestSweepMatchesDestinationLiterally(t *testing.T) {
	dir := t.TempDir()
	own := filepath.Join(dir, ".[id].js.deadbeef.tmp")
	other := filepath.Join(dir, ".i.js.deadbeef.tmp")
	seedStaging(t, own, StaleAge+time.Hour)
	seedStaging(t, other, StaleAge+time.Hour)
	if err := WriteBytes(filepath.Join(dir, "[id].js"), []byte("x")); err != nil {
		t.Fatal(err)
	}
	if exists(own) || !exists(other) {
		t.Errorf("own exists=%v (want false), other exists=%v (want true)", exists(own), exists(other))
	}
}

func TestTrackedDirectoriesStayBounded(t *testing.T) {
	for i := range maxTrackedDirs + 100 {
		litterFor(fmt.Sprintf("/bounded/%d", i))
	}
	stagedLitterMu.Lock()
	defer stagedLitterMu.Unlock()
	if n := len(stagedLitter); n > maxTrackedDirs {
		t.Errorf("tracking %d directories, cap is %d", n, maxTrackedDirs)
	}
}

// Concurrent writers share one directory's listing; none may lose its own
// staging file to another's sweep.
func TestConcurrentWritesShareASweep(t *testing.T) {
	dir := t.TempDir()
	corpse := filepath.Join(dir, ".07-007.deadbeef.tmp")
	seedStaging(t, corpse, StaleAge+time.Hour)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 25 {
				if err := WriteBytes(filepath.Join(dir, fmt.Sprintf("%02d-%03d", g, i)), []byte("x")); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 200 || exists(corpse) {
		t.Errorf("entries = %d (want 200), corpse exists=%v (want false)", len(entries), exists(corpse))
	}
}

// BenchmarkWriteNewFiles fills one directory; ns/op should not grow with b.N.
func BenchmarkWriteNewFiles(b *testing.B) {
	dir := b.TempDir()
	for i := 0; b.Loop(); i++ {
		if err := WriteBytes(filepath.Join(dir, fmt.Sprintf("%07d", i)), []byte("x")); err != nil {
			b.Fatal(err)
		}
	}
}
