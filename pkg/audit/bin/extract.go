package bin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/vigolium/vigolium/internal/helperblob"
	"github.com/vigolium/vigolium/internal/paths"
)

// CacheDirEnv overrides the per-user cache directory used for extraction.
// Set it to a writable absolute path when the default user-cache dir is
// not appropriate (e.g. ephemeral CI containers, sandboxed test runs).
const CacheDirEnv = "VIGOLIUM_AUDIT_CACHE_DIR"

// BinaryEnv points vigolium at a vigolium-audit executable on disk, bypassing
// the downloaded or embedded helper entirely. It is the air-gapped escape
// hatch and works in every build.
const BinaryEnv = "VIGOLIUM_AUDIT_BINARY"

// Helper source kinds reported by Status.
const (
	SourceOverride = "override" // VIGOLIUM_AUDIT_BINARY
	SourceEmbedded = "embedded" // -tags audit_embed
	SourceDownload = "download" // default builds (npm)
)

// ErrBinaryMissing is returned by Path when no vigolium-audit binary is
// available to this build: the build pins no npm helper for this platform, or
// an `audit_embed` build embedded nothing (`make build-audit` did not run before
// `go build -tags audit_embed`). The wrapped error carries the remediation.
var ErrBinaryMissing = errors.New("vigolium-audit helper not available in this build")

// ErrHelperUnavailable is returned when a downloading build cannot fetch its
// pinned helper: the npm registry URL is not https, or the download failed. The error text carries the remediation.
var ErrHelperUnavailable = errors.New("vigolium-audit helper unavailable")

// ErrChecksumMismatch is returned when the decompressed or downloaded helper
// does not hash to its pin. It is a hard error: nothing is installed.
var ErrChecksumMismatch = helperblob.ErrChecksumMismatch

// source supplies the pinned, zstd-compressed helper: downloaded from npm in
// default builds (external.go), embedded in `audit_embed` builds (embed.go).
type source interface {
	kind() string
	// pin returns the pin for this platform, or an error wrapping
	// ErrBinaryMissing when the build carries none.
	pin() (helperblob.Pin, error)
	// open returns the compressed helper stream.
	open(ctx context.Context, pin helperblob.Pin) (io.ReadCloser, error)
	// check reports why open cannot be expected to succeed, without trying
	// it or touching the network; nil when it can.
	check(pin helperblob.Pin) error
	// origin describes where open reads from, for diagnostics.
	origin(pin helperblob.Pin) string
}

var (
	pathMu     sync.Mutex
	cachedPath string
)

// minBinarySize is the smallest the vigolium-audit binary can plausibly be.
// A real build is ~60–90 MiB; the threshold rejects stubs and Git-LFS
// pointer files.
const minBinarySize = 1 << 20 // 1 MiB

// Path returns the absolute path to the vigolium-audit binary, installing it
// on first use: the pinned blob is decompressed (or downloaded and
// decompressed) to <cacheDir>/vigolium-audit-<sha12>/vigolium-audit, verified
// against the pinned sha256 and made executable. Subsequent calls return the
// cached path. The hash-suffixed cache directory means a vigolium upgrade that
// ships a new helper installs to a new path automatically. A failure is not
// cached, so a later call can retry (e.g. after the network comes back).
func Path() (string, error) {
	return PathContext(context.Background())
}

// PathContext is Path with a context bounding the download.
func PathContext(ctx context.Context) (string, error) {
	if p := os.Getenv(BinaryEnv); p != "" {
		return checkOverride(p)
	}
	pathMu.Lock()
	defer pathMu.Unlock()
	if cachedPath != "" {
		return cachedPath, nil
	}
	p, err := install(ctx, helperSource)
	if err != nil {
		return "", err
	}
	cachedPath = p
	return p, nil
}

// ErrNotDownloaded is returned by LocalPath when a downloading build has not
// fetched its helper yet.
var ErrNotDownloaded = errors.New("vigolium-audit helper not downloaded yet")

// LocalPath is Path without the network: it returns the override, the cached
// helper, or (in audit_embed builds) the extracted one, and ErrNotDownloaded
// when a downloading build has not fetched the helper yet. Callers outside
// `vigolium agent audit` use it so only an audit run ever downloads.
func LocalPath() (string, error) {
	if os.Getenv(BinaryEnv) != "" || !External() {
		return Path()
	}
	pin, err := helperSource.pin()
	if err != nil {
		return "", err
	}
	dst, err := cachedBinaryPath(pin)
	if err != nil {
		return "", err
	}
	if !helperblob.Cached(dst, pin) {
		return "", fmt.Errorf("%w; run `vigolium agent audit` once or `vigolium doctor --fix --only vigolium-audit`", ErrNotDownloaded)
	}
	return dst, nil
}

// Check reports why a vigolium-audit binary cannot be provided, or nil when
// it can: an override that exists, or a plausible pin whose source is ready
// (always for embedded builds; for downloading builds, already cached or a
// valid https registry configured). It never touches the network, and its
// error carries the remediation, so callers wrap it rather than invent one.
func Check() error {
	if p := os.Getenv(BinaryEnv); p != "" {
		_, err := checkOverride(p)
		return err
	}
	pin, err := helperSource.pin()
	if err != nil {
		return err
	}
	if pin.Size < minBinarySize {
		return fmt.Errorf("%w: pinned helper is only %d bytes (stub?)", ErrBinaryMissing, pin.Size)
	}
	if err := verifyPinForHost(pin); err != nil {
		return err
	}
	if dst, err := cachedBinaryPath(pin); err == nil && helperblob.Cached(dst, pin) {
		return nil
	}
	return helperSource.check(pin)
}

// Available reports whether Check finds nothing wrong. Cheap enough for the
// server hot path.
func Available() bool { return Check() == nil }

// External reports whether this build downloads the helper (the default)
// rather than embedding it (`-tags audit_embed`).
func External() bool { return helperSource.kind() == SourceDownload }

// HelperStatus describes where the vigolium-audit helper comes from and
// whether it is already installed, without installing or downloading it.
type HelperStatus struct {
	Source string // SourceOverride, SourceEmbedded or SourceDownload
	SHA256 string // pinned sha256 of the uncompressed helper ("" for override)
	Size   int64
	Path   string // where the helper is (or will be) installed
	Cached bool   // Path already holds the verified helper
	Origin string // "embedded", the download URL, or the override path
	Err    error  // why the helper cannot be provided, if known up front
}

// Status reports the helper's provenance and cache state. It never extracts
// or downloads; use Path (or PathContext) for that.
func Status() HelperStatus {
	if p := os.Getenv(BinaryEnv); p != "" {
		abs, err := checkOverride(p)
		if abs == "" {
			abs = p
		}
		return HelperStatus{Source: SourceOverride, Path: abs, Cached: err == nil, Origin: p, Err: err}
	}
	st := HelperStatus{Source: helperSource.kind()}
	pin, err := helperSource.pin()
	if err != nil {
		st.Err = err
		return st
	}
	st.SHA256, st.Size = pin.SHA256, pin.Size
	st.Origin = helperSource.origin(pin)
	if err := verifyPinForHost(pin); err != nil {
		st.Err = err
		return st
	}
	dst, err := cachedBinaryPath(pin)
	if err != nil {
		st.Err = err
		return st
	}
	st.Path = dst
	st.Cached = helperblob.Cached(dst, pin)
	if !st.Cached {
		st.Err = helperSource.check(pin)
	}
	return st
}

func install(ctx context.Context, src source) (string, error) {
	pin, err := src.pin()
	if err != nil {
		return "", err
	}
	if pin.Size < minBinarySize {
		return "", fmt.Errorf("%w: pinned helper is only %d bytes (stub?)", ErrBinaryMissing, pin.Size)
	}
	if err := verifyPinForHost(pin); err != nil {
		return "", err
	}
	dst, err := cachedBinaryPath(pin)
	if err != nil {
		return "", err
	}
	// Hash-suffixed dir: a file of the pinned size there was verified by
	// Install when it was written. Skip re-extract.
	if helperblob.Cached(dst, pin) {
		return dst, nil
	}
	if src.kind() == SourceDownload {
		fmt.Fprintf(os.Stderr, "[vigolium] downloading the vigolium-audit helper (first audit run only) from %s\n", src.origin(pin))
	}
	rc, err := src.open(ctx, pin)
	if err != nil {
		return "", err
	}
	defer func() { _ = rc.Close() }()
	return helperblob.Install(rc, pin, filepath.Dir(dst), filepath.Base(dst))
}

// checkOverride validates a VIGOLIUM_AUDIT_BINARY path.
func checkOverride(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("%s=%q: %w", BinaryEnv, p, err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return abs, fmt.Errorf("%s=%q: %w", BinaryEnv, p, err)
	}
	if !info.Mode().IsRegular() {
		return abs, fmt.Errorf("%s=%q is not a regular file", BinaryEnv, p)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
		return abs, fmt.Errorf("%s=%q is not executable", BinaryEnv, p)
	}
	return abs, nil
}

func binaryFileName() string {
	if runtime.GOOS == "windows" {
		return "vigolium-audit.exe"
	}
	return "vigolium-audit"
}

func cachedBinaryPath(pin helperblob.Pin) (string, error) {
	dir, err := resolveCacheDir(pin.Short())
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, binaryFileName()), nil
}

func resolveCacheDir(hash string) (string, error) {
	if dir := os.Getenv(CacheDirEnv); dir != "" {
		return filepath.Join(dir, "vigolium-audit-"+hash), nil
	}
	if paths.StateDirSet() {
		return filepath.Join(paths.UserCacheDir("vigolium"), "vigolium-audit-"+hash), nil
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("locate user cache dir: %w", err)
	}
	return filepath.Join(base, "vigolium", "vigolium-audit-"+hash), nil
}
