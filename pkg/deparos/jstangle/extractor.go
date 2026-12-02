package jstangle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/vigolium/vigolium/internal/helperblob"
	"github.com/vigolium/vigolium/internal/paths"
)

const (
	// DefaultCacheSubdir is the subdirectory under user cache for jstangle.
	DefaultCacheSubdir = "jstangle"

	// ChecksumFileName stores the cached checksum info.
	ChecksumFileName = "checksum.txt"

	// staleHelperAge is how long another build's helper directory may go
	// unused before an extractor removes it (pruneStaleHelpers).
	staleHelperAge = 30 * 24 * time.Hour
)

// getEmbeddedChecksum returns the pinned sha256 of the uncompressed embedded
// helper, or "" when no valid pin was embedded. The pin is written at stage
// time (internal/tools/blobpack), so this never decompresses the blob.
func getEmbeddedChecksum() string {
	pin, err := embeddedPin()
	if err != nil {
		return ""
	}
	return pin.SHA256
}

// Extractor handles extracting and caching the jstangle binary.
// Thread-safe for concurrent access.
//
// The helper is cached per embedded pin: <cacheDir>/<pin sha256[:12]>/ holds
// the binary and checksum.txt. Two vigolium builds embedding different helpers
// share cacheDir but never each other's file, so neither extracts over the
// other's copy (which also fails on Windows while that copy is running).
type Extractor struct {
	mu       sync.RWMutex
	config   *Config
	cacheDir string
	binDir   string // cacheDir/<pin key>: this build's helper and checksum.txt
	cached   *CachedBinary

	pruneOnce sync.Once
}

// NewExtractor creates a new Extractor with the given configuration.
// It initializes the cache directory but does not extract the binary yet (lazy loading).
func NewExtractor(config *Config) (*Extractor, error) {
	if config == nil {
		config = DefaultConfig()
	}

	if !isEmbeddedBinaryValid() {
		return nil, ErrUnsupportedPlatform
	}

	cacheDir, err := resolveCacheDir(config.CacheDir)
	if err != nil {
		return nil, fmt.Errorf("resolve cache dir: %w", err)
	}
	pin, err := embeddedPin()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrExtractionFailed, err)
	}
	binDir := filepath.Join(cacheDir, pin.Short())

	if err := os.MkdirAll(binDir, 0755); err != nil {
		return nil, fmt.Errorf("create cache dir %s: %w", binDir, err)
	}

	return &Extractor{
		config:   config,
		cacheDir: cacheDir,
		binDir:   binDir,
	}, nil
}

// resolveCacheDir returns the directory the per-pin helper directories live
// in. Uses the user cache dir's jstangle/ by default, and
// $VIGOLIUM_STATE_DIR/cache/jstangle/ when that is set.
func resolveCacheDir(override string) (string, error) {
	if override != "" {
		return override, nil
	}
	if paths.StateDirSet() {
		return paths.UserCacheDir(DefaultCacheSubdir), nil
	}

	cacheBase, err := os.UserCacheDir()
	if err != nil {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("get user home dir: %w", err)
		}
		cacheBase = filepath.Join(home, ".cache")
	}

	dir := filepath.Join(cacheBase, DefaultCacheSubdir)
	// A stateless (-S) scan may reuse the cache but must not depend on
	// writing under $HOME: an unwritable cache extracts to scratch instead.
	if paths.Stateless() && !paths.Writable(dir) {
		return paths.StateDir(DefaultCacheSubdir, dir), nil
	}
	return dir, nil
}

// GetBinary returns the path to the jstangle binary, extracting if necessary.
// Uses double-check locking for thread safety with lazy initialization.
func (e *Extractor) GetBinary() (*CachedBinary, error) {
	e.mu.RLock()
	if e.cached != nil && e.isBinaryValid(e.cached.Path) && e.isChecksumCurrent(e.cached.Checksum) {
		cached := e.cached
		e.mu.RUnlock()
		return cached, nil
	}
	e.mu.RUnlock()

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.cached != nil && e.isBinaryValid(e.cached.Path) && e.isChecksumCurrent(e.cached.Checksum) {
		return e.cached, nil
	}

	// Mark this build's helper directory in use before reading it, so another
	// build's prune (pruneStaleHelpers) leaves it alone.
	now := time.Now()
	_ = os.Chtimes(e.binDir, now, now)
	defer e.pruneOnce.Do(func() { pruneStaleHelpers(e.cacheDir, filepath.Base(e.binDir), now) })

	cached, err := e.loadFromDisk()
	if err == nil && cached != nil && e.isChecksumCurrent(cached.Checksum) {
		// Hashed once per Extractor: after this the in-memory record is used.
		if pin, pinErr := embeddedPin(); pinErr == nil && verifyCachedBinary(cached.Path, pin) {
			e.cached = cached
			return cached, nil
		}
		// checksum.txt names the pinned helper but the file is not it: extract a
		// verified copy over it.
	}

	cached, err = e.extractAndCache()
	if err != nil {
		return nil, err
	}

	e.cached = cached
	return cached, nil
}

// isChecksumCurrent checks if the given checksum matches the embedded binary checksum.
func (e *Extractor) isChecksumCurrent(checksum string) bool {
	return checksum == getEmbeddedChecksum()
}

// extractAndCache extracts the embedded binary to the cache directory.
func (e *Extractor) extractAndCache() (*CachedBinary, error) {
	pin, err := embeddedPin()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrExtractionFailed, err)
	}
	// The pin's platform was decoded from the executable header at stage
	// time; a foreign one means the release embedded the wrong helper.
	if host := runtime.GOOS + "/" + runtime.GOARCH; pin.Platform != "" && pin.Platform != host {
		return nil, fmt.Errorf("%w: embedded jstangle targets %s but this build runs on %s (packaging bug, please report)", ErrExtractionFailed, pin.Platform, host)
	}
	// Install decompresses into a temp file, checks the result against the
	// pin (a mismatch is a hard error naming expected vs actual sha256) and
	// only then renames it to binaryPath.
	binaryPath, err := helperblob.Install(bytes.NewReader(embeddedBlob), pin, e.binDir, binaryName)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrExtractionFailed, err)
	}
	// Install can adopt a file already at the path when it cannot replace it
	// (Windows, while the file is running). Adopt only the real helper.
	if !verifyCachedBinary(binaryPath, pin) {
		return nil, fmt.Errorf("%w: the helper at %s does not match the embedded pin and could not be replaced", ErrExtractionFailed, binaryPath)
	}

	currentChecksum := pin.SHA256

	checksumPath := filepath.Join(e.binDir, ChecksumFileName)
	checksumData := fmt.Sprintf("%s\n%s", currentChecksum, time.Now().Format(time.RFC3339))
	if err := os.WriteFile(checksumPath, []byte(checksumData), 0644); err != nil {
		return nil, fmt.Errorf("write checksum file: %w", err)
	}

	return &CachedBinary{
		Path:        binaryPath,
		Checksum:    currentChecksum,
		ExtractedAt: time.Now(),
	}, nil
}

// loadFromDisk attempts to load cached binary info from disk.
func (e *Extractor) loadFromDisk() (*CachedBinary, error) {
	binaryPath := filepath.Join(e.binDir, binaryName)
	checksumPath := filepath.Join(e.binDir, ChecksumFileName)

	if !e.isBinaryValid(binaryPath) {
		return nil, fmt.Errorf("binary not found or invalid")
	}

	data, err := os.ReadFile(checksumPath)
	if err != nil {
		return nil, fmt.Errorf("read checksum file: %w", err)
	}

	lines := splitLines(string(data))
	if len(lines) < 2 {
		return nil, fmt.Errorf("invalid checksum file format")
	}

	extractedAt, err := time.Parse(time.RFC3339, lines[1])
	if err != nil {
		extractedAt = time.Now()
	}

	return &CachedBinary{
		Path:        binaryPath,
		Checksum:    lines[0],
		ExtractedAt: extractedAt,
	}, nil
}

// verifyCachedBinary reports whether the file at path is exactly the pinned
// helper: a regular file (never a symlink) of the pinned size whose sha256 is
// the pin's. The cache directory outlives this binary and is shared with every
// other version, so a matching checksum.txt proves nothing about the
// executable beside it.
func verifyCachedBinary(path string, pin helperblob.Pin) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != pin.Size {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return false
	}
	return strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), pin.SHA256)
}

// binaryModeOK reports whether a file with this mode can be the helper on
// goos: a regular file and, on the unixes, one with an execute bit. Windows has
// no execute bit — Go reports every regular file there as 0666 or 0444 — so
// requiring one made the cached helper look invalid on every lookup, and the
// whole helper (over 100 MiB) was decompressed and rewritten each time.
func binaryModeOK(mode fs.FileMode, goos string) bool {
	if !mode.IsRegular() {
		return false
	}
	return goos == "windows" || mode.Perm()&0o111 != 0
}

// isBinaryValid checks if a binary file exists and can be executed.
func (e *Extractor) isBinaryValid(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return binaryModeOK(info.Mode(), runtime.GOOS)
}

// splitLines splits a string into lines, trimming whitespace.
func splitLines(s string) []string {
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// CacheDir returns the resolved cache directory path. The helper itself lives
// in a per-pin subdirectory of it.
func (e *Extractor) CacheDir() string {
	return e.cacheDir
}

// pruneStaleHelpers removes from the shared cache directory base what other
// builds left there and nobody has used for staleHelperAge: per-pin helper
// directories (an extractor touches its own on every lookup that reaches the
// disk) and the flat jstangle + checksum.txt that builds before per-pin
// directories wrote straight into base. keep, this build's own directory, is
// never touched. Each helper is over 100 MiB, so without this every upgrade
// would leave one behind for good.
//
// A long-running process whose directory is removed here (it last looked up
// its helper more than staleHelperAge ago) extracts the helper again on its
// next lookup: GetBinary checks the file still exists before reusing it.
// Pruning is best effort; errors are ignored.
func pruneStaleHelpers(base, keep string, now time.Time) {
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, ent := range entries {
		name := ent.Name()
		if name == keep {
			continue
		}
		info, err := ent.Info()
		if err != nil || now.Sub(info.ModTime()) < staleHelperAge {
			continue
		}
		path := filepath.Join(base, name)
		switch {
		case ent.IsDir() && isPinKey(name) && holdsHelper(path):
			_ = os.RemoveAll(path)
		case ent.Type().IsRegular() && (name == binaryName || name == ChecksumFileName):
			_ = os.Remove(path)
		}
	}
}

// isPinKey reports whether name is a per-pin directory name: the first 12 hex
// characters of a sha256 (helperblob.Pin.Short).
func isPinKey(name string) bool {
	if len(name) != 12 {
		return false
	}
	_, err := hex.DecodeString(name)
	return err == nil
}

// holdsHelper reports whether dir looks like a helper directory an extractor
// wrote (it holds the helper or a checksum.txt), so a directory that merely has
// a hex name is left alone.
func holdsHelper(dir string) bool {
	for _, name := range []string{binaryName, ChecksumFileName} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

// Clear removes the cached binary and checksum file.
func (e *Extractor) Clear() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.cached = nil

	binaryPath := filepath.Join(e.binDir, binaryName)
	checksumPath := filepath.Join(e.binDir, ChecksumFileName)

	_ = os.Remove(binaryPath)
	_ = os.Remove(checksumPath)

	return nil
}
