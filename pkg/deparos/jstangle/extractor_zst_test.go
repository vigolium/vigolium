package jstangle

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vigolium/vigolium/internal/helperblob"
)

// setEmbeddedForTest swaps the embedded helper for a synthetic one and
// restores the real one when the test ends. Not parallel-safe: the embedded
// blob is package state.
func setEmbeddedForTest(t *testing.T, blob, pin []byte) {
	t.Helper()
	oldBlob, oldPin, oldName := embeddedBlob, embeddedPinData, binaryName
	embeddedBlob, embeddedPinData = blob, pin
	if binaryName == "" {
		binaryName = "jstangle"
	}
	embeddedPinOnce = sync.Once{}
	t.Cleanup(func() {
		embeddedBlob, embeddedPinData, binaryName = oldBlob, oldPin, oldName
		embeddedPinOnce = sync.Once{}
	})
}

// fakeHelper returns a compressed payload and the pin of its raw bytes.
func fakeHelper(t *testing.T) (raw, blob []byte, pin helperblob.Pin) {
	t.Helper()
	raw = make([]byte, 64<<10)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := helperblob.Compress(&buf, bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return raw, buf.Bytes(), helperblob.Pin{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(raw))}
}

func marshalPin(t *testing.T, pin helperblob.Pin) []byte {
	t.Helper()
	b, err := pin.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The embedded helper is zstd-compressed; extraction must reproduce the exact
// uncompressed bytes and record the pinned (uncompressed) sha256 as checksum.
func TestExtractor_CompressedRoundTrip(t *testing.T) {
	raw, blob, pin := fakeHelper(t)
	setEmbeddedForTest(t, blob, marshalPin(t, pin))

	ext, err := NewExtractor(&Config{CacheDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewExtractor: %v", err)
	}
	cached, err := ext.GetBinary()
	if err != nil {
		t.Fatalf("GetBinary: %v", err)
	}
	got, err := os.ReadFile(cached.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("extracted %d bytes differ from the uncompressed helper (%d bytes)", len(got), len(raw))
	}
	if cached.Checksum != pin.SHA256 {
		t.Errorf("checksum = %s, want the pinned uncompressed sha256 %s", cached.Checksum, pin.SHA256)
	}
	if info, err := os.Stat(cached.Path); err != nil || info.Mode().Perm()&0o111 == 0 {
		t.Errorf("extracted helper is not executable (err=%v)", err)
	}
	entries, _ := os.ReadDir(ext.CacheDir())
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("temp file %s left behind", e.Name())
		}
	}
}

// A blob that does not decompress to its pin is a hard error naming both
// hashes, and nothing is left at the binary path.
func TestExtractor_PinMismatchIsHardError(t *testing.T) {
	_, blob, pin := fakeHelper(t)
	wrong := pin
	wrong.SHA256 = strings.Repeat("ab", 32)
	setEmbeddedForTest(t, blob, marshalPin(t, wrong))

	dir := t.TempDir()
	ext, err := NewExtractor(&Config{CacheDir: dir})
	if err != nil {
		t.Fatalf("NewExtractor: %v", err)
	}
	_, err = ext.GetBinary()
	if err == nil {
		t.Fatal("GetBinary succeeded with a mismatching pin")
	}
	if !errors.Is(err, helperblob.ErrChecksumMismatch) || !errors.Is(err, ErrExtractionFailed) {
		t.Errorf("error %v should wrap ErrChecksumMismatch and ErrExtractionFailed", err)
	}
	for _, want := range []string{wrong.SHA256, pin.SHA256} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name sha256 %s", err, want)
		}
	}
	if _, statErr := os.Stat(filepath.Join(dir, binaryName)); !os.IsNotExist(statErr) {
		t.Errorf("a binary was installed despite the mismatch (stat err=%v)", statErr)
	}
}

func TestExtractor_RefusesForeignPlatformPin(t *testing.T) {
	_, blob, pin := fakeHelper(t)
	pin.Platform = "plan9/mips"
	setEmbeddedForTest(t, blob, marshalPin(t, pin))
	ext, err := NewExtractor(&Config{CacheDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewExtractor: %v", err)
	}
	if _, err := ext.GetBinary(); err == nil || !strings.Contains(err.Error(), "plan9/mips") {
		t.Fatalf("err = %v, want a platform refusal naming plan9/mips", err)
	}
}

// getBinaryFresh asks a new Extractor on dir for the helper, the way a later
// process sharing the cache directory would: nothing is held in memory, so the
// answer comes from what is on disk.
func getBinaryFresh(t *testing.T, dir string) *CachedBinary {
	t.Helper()
	ext, err := NewExtractor(&Config{CacheDir: dir})
	if err != nil {
		t.Fatalf("NewExtractor: %v", err)
	}
	cached, err := ext.GetBinary()
	if err != nil {
		t.Fatalf("GetBinary: %v", err)
	}
	return cached
}

// populateFakeCache swaps in a synthetic helper and extracts it into a fresh
// cache directory. It returns the helper's bytes, the directory and the path
// the helper was cached at.
func populateFakeCache(t *testing.T) (raw []byte, dir, path string) {
	t.Helper()
	raw, blob, pin := fakeHelper(t)
	setEmbeddedForTest(t, blob, marshalPin(t, pin))
	dir = t.TempDir()
	return raw, dir, getBinaryFresh(t, dir).Path
}

// checksum.txt still names the pinned helper, so the file beside it used to be
// handed back for execution whatever it contained.
func TestExtractor_ReextractsATamperedCachedHelper(t *testing.T) {
	raw, dir, path := populateFakeCache(t)

	// The same length as the real helper, so only the hash can tell them apart.
	tampered := make([]byte, len(raw))
	for i, b := range raw {
		tampered[i] = ^b
	}
	if err := os.WriteFile(path, tampered, 0o755); err != nil {
		t.Fatal(err)
	}

	cached := getBinaryFresh(t, dir)
	got, err := os.ReadFile(cached.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatal("a tampered cached helper was returned instead of a verified copy")
	}
}

// The link's target is byte for byte the pinned helper, so only refusing the
// link itself keeps the cache path from pointing somewhere this process does
// not control.
func TestExtractor_ReplacesASymlinkedCachedHelper(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege on windows")
	}
	raw, dir, path := populateFakeCache(t)

	elsewhere := filepath.Join(t.TempDir(), "helper")
	if err := os.WriteFile(elsewhere, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, path); err != nil {
		t.Fatal(err)
	}

	cached := getBinaryFresh(t, dir)
	info, err := os.Lstat(cached.Path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		t.Fatalf("the cached helper is %v, want a regular file", info.Mode())
	}
	got, err := os.ReadFile(cached.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatal("the helper that replaced the symlink is not the pinned one")
	}
}

// Verifying must not cost a re-extraction: a cached helper that is the pinned
// one is left exactly as it is.
func TestExtractor_KeepsAVerifiedCachedHelper(t *testing.T) {
	_, dir, path := populateFakeCache(t)

	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if cached := getBinaryFresh(t, dir); cached.Path != path {
		t.Fatalf("the helper moved from %s to %s", path, cached.Path)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("mtime moved from %v to %v: a verified helper was extracted again", before.ModTime(), after.ModTime())
	}
}
