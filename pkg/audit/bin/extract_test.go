package bin

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vigolium/vigolium/internal/helperblob"
)

// fakeHelper returns an executable-sized payload for the host platform, its
// zstd-compressed form and its pin.
func fakeHelper(t *testing.T) (raw, blob []byte, pin helperblob.Pin) {
	t.Helper()
	raw = bytes.Repeat([]byte("vigolium-audit-fake-helper\x00"), (minBinarySize/27)+64)
	copy(raw, synthHeader(runtime.GOOS, runtime.GOARCH))
	var buf bytes.Buffer
	if err := helperblob.Compress(&buf, bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	pin = helperblob.Pin{
		SHA256:   hex.EncodeToString(sum[:]),
		Size:     int64(len(raw)),
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
	}
	return raw, buf.Bytes(), pin
}

// memSource serves a compressed helper from memory, like the embedded source.
type memSource struct {
	p    helperblob.Pin
	blob []byte
}

func (memSource) kind() string                   { return SourceEmbedded }
func (s memSource) pin() (helperblob.Pin, error) { return s.p, nil }
func (memSource) check(helperblob.Pin) error     { return nil }
func (memSource) origin(helperblob.Pin) string   { return "memory" }
func (s memSource) open(context.Context, helperblob.Pin) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(s.blob)), nil
}

func TestInstallCompressedRoundTrip(t *testing.T) {
	t.Setenv(CacheDirEnv, t.TempDir())
	raw, blob, pin := fakeHelper(t)

	path, err := install(context.Background(), memSource{p: pin, blob: blob})
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if want := "vigolium-audit-" + pin.SHA256[:12]; filepath.Base(filepath.Dir(path)) != want {
		t.Errorf("cache dir %s is not keyed by the uncompressed sha (%s)", filepath.Dir(path), want)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatal("installed helper differs from the uncompressed bytes")
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm()&0o111 == 0 {
			t.Error("installed helper is not executable")
		}
	}
	// Second call is a cache hit: a source that cannot be opened must not be
	// touched.
	again, err := install(context.Background(), memSource{p: pin, blob: nil})
	if err != nil || again != path {
		t.Fatalf("cached install = %q, %v; want %q", again, err, path)
	}
}

func TestInstallPinMismatchIsHardError(t *testing.T) {
	t.Setenv(CacheDirEnv, t.TempDir())
	_, blob, pin := fakeHelper(t)
	wrong := pin
	wrong.SHA256 = strings.Repeat("cd", 32)

	_, err := install(context.Background(), memSource{p: wrong, blob: blob})
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("err = %v, want ErrChecksumMismatch", err)
	}
	for _, want := range []string{"expected sha256 " + wrong.SHA256, "got " + pin.SHA256} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	dst, _ := cachedBinaryPath(wrong)
	if _, statErr := os.Stat(dst); !os.IsNotExist(statErr) {
		t.Errorf("helper installed despite mismatch (stat err=%v)", statErr)
	}
}

func TestInstallRefusesForeignPlatformPin(t *testing.T) {
	t.Setenv(CacheDirEnv, t.TempDir())
	_, blob, pin := fakeHelper(t)
	pin.Platform = "plan9/mips"
	_, err := install(context.Background(), memSource{p: pin, blob: blob})
	if !errors.Is(err, ErrBinaryPlatformMismatch) {
		t.Fatalf("err = %v, want ErrBinaryPlatformMismatch", err)
	}
}

// withExternal installs pin as this platform's npm pin and points the
// download client and registry at srv.
func withExternal(t *testing.T, pin helperblob.Pin, srv *httptest.Server) {
	t.Helper()
	oldPins, oldClient := npmPins, httpClient
	npmPins = map[string]npmPin{runtime.GOOS + "_" + runtime.GOARCH: {Pin: pin, Version: testVersion(pin)}}
	if srv != nil {
		httpClient = srv.Client()
		t.Setenv(RegistryEnv, srv.URL+"/npm/")
	}
	t.Setenv(CacheDirEnv, t.TempDir())
	t.Cleanup(func() { npmPins, httpClient = oldPins, oldClient })
}

func testVersion(pin helperblob.Pin) string { return "0.1.0-test.g" + pin.Short() }

type tarEntry struct {
	name string
	data []byte
}

// npmTarball packs blob the way `npm pack` does: a gzip'd tar whose members
// live under package/, with package.json ahead of the helper.
func npmTarball(t *testing.T, blob []byte) []byte {
	t.Helper()
	return tarGz(t,
		tarEntry{"package/package.json", []byte(`{"name":"@vigolium/vigolium-audit"}`)},
		tarEntry{npmBlobEntry, blob})
}

func tarGz(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// helperServer serves the npm tarball of blob at pin's tarball path.
func helperServer(t *testing.T, pin helperblob.Pin, blob []byte, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	tgz := npmTarball(t, blob)
	want := "/npm/@vigolium/vigolium-audit/-/vigolium-audit-" + testVersion(pin) + ".tgz"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != want {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(tgz)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestTarballURL(t *testing.T) {
	got := tarballURL(DefaultRegistry+"/", "0.1.21-alpha-darwin-arm64.gad6503043dde")
	want := "https://registry.npmjs.org/@vigolium/vigolium-audit/-/vigolium-audit-0.1.21-alpha-darwin-arm64.gad6503043dde.tgz"
	if got != want {
		t.Errorf("tarballURL = %q, want %q", got, want)
	}
}

func TestDownloadVerifiesAndCaches(t *testing.T) {
	raw, blob, pin := fakeHelper(t)
	var hits atomic.Int32
	withExternal(t, pin, helperServer(t, pin, blob, &hits))

	src := npmSource{}
	if err := src.check(pin); err != nil {
		t.Fatalf("npm source not ready with an https registry: %v", err)
	}
	path, err := install(context.Background(), src)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, raw) {
		t.Fatal("downloaded helper differs from the pinned bytes")
	}
	if _, err := install(context.Background(), src); err != nil {
		t.Fatalf("cached install: %v", err)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("server hit %d times, want 1 (second install must use the cache)", n)
	}
}

func TestDownloadPinMismatch(t *testing.T) {
	_, blob, pin := fakeHelper(t)
	wrong := pin
	wrong.SHA256 = strings.Repeat("ef", 32)
	var hits atomic.Int32
	// The registry serves the real blob under the wrong pin's version.
	withExternal(t, wrong, helperServer(t, wrong, blob, &hits))

	_, err := install(context.Background(), npmSource{})
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("err = %v, want ErrChecksumMismatch", err)
	}
	if !strings.Contains(err.Error(), wrong.SHA256) || !strings.Contains(err.Error(), pin.SHA256) {
		t.Errorf("error %q must name expected and actual sha256", err)
	}
}

func TestDownloadUnavailable(t *testing.T) {
	_, blob, pin := fakeHelper(t)

	t.Run("offline", func(t *testing.T) {
		var hits atomic.Int32
		srv := helperServer(t, pin, blob, &hits)
		withExternal(t, pin, srv)
		srv.Close()
		_, err := install(context.Background(), npmSource{})
		if !errors.Is(err, ErrHelperUnavailable) || !strings.Contains(err.Error(), BinaryEnv) {
			t.Fatalf("err = %v, want ErrHelperUnavailable with a %s hint", err, BinaryEnv)
		}
	})
	t.Run("not published", func(t *testing.T) {
		var hits atomic.Int32
		other := pin
		other.SHA256 = strings.Repeat("01", 32)
		withExternal(t, pin, helperServer(t, other, blob, &hits))
		_, err := install(context.Background(), npmSource{})
		if !errors.Is(err, ErrHelperUnavailable) || !strings.Contains(err.Error(), "HTTP 404") {
			t.Fatalf("err = %v, want ErrHelperUnavailable for HTTP 404", err)
		}
	})
	t.Run("tarball without helper", func(t *testing.T) {
		// A gzip'd tar that is not an npm helper package.
		tgz := tarGz(t, tarEntry{"package/README.md", []byte("hi")})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(tgz)
		}))
		t.Cleanup(srv.Close)
		withExternal(t, pin, srv)
		_, err := install(context.Background(), npmSource{})
		if !errors.Is(err, ErrHelperUnavailable) || !strings.Contains(err.Error(), npmBlobEntry) {
			t.Fatalf("err = %v, want ErrHelperUnavailable naming %s", err, npmBlobEntry)
		}
	})
	t.Run("plain http refused", func(t *testing.T) {
		withExternal(t, pin, nil)
		t.Setenv(RegistryEnv, "http://127.0.0.1:1/npm")
		src := npmSource{}
		if src.check(pin) == nil {
			t.Error("ready with a plain-http registry")
		}
		if _, err := install(context.Background(), src); !errors.Is(err, ErrHelperUnavailable) || !strings.Contains(err.Error(), "https") {
			t.Fatalf("err = %v, want an https-only ErrHelperUnavailable", err)
		}
	})
	t.Run("no pin for platform", func(t *testing.T) {
		withExternal(t, pin, nil)
		npmPins = nil
		if _, err := install(context.Background(), npmSource{}); !errors.Is(err, ErrBinaryMissing) {
			t.Fatalf("err = %v, want ErrBinaryMissing", err)
		}
	})
}

// LocalPath never downloads: only an audit run (Path) fetches the helper, so
// the olium bridge and other non-audit callers cannot trigger a download.
func TestLocalPathNeverDownloads(t *testing.T) {
	_, blob, pin := fakeHelper(t)
	var hits atomic.Int32
	withExternal(t, pin, helperServer(t, pin, blob, &hits))
	old := helperSource
	helperSource = npmSource{}
	t.Cleanup(func() { helperSource = old })

	if _, err := LocalPath(); !errors.Is(err, ErrNotDownloaded) {
		t.Fatalf("LocalPath before download: err = %v, want ErrNotDownloaded", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("LocalPath hit the registry %d times", n)
	}
	want, err := install(context.Background(), npmSource{})
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if got, err := LocalPath(); err != nil || got != want {
		t.Fatalf("LocalPath after download = %q, %v; want %q", got, err, want)
	}
}

// The committed pins table must cover every shipped platform with a version
// that names the pinned bytes, or a release would ship a platform whose audit
// helper cannot be fetched.
func TestCommittedPinsCoverReleaseMatrix(t *testing.T) {
	if len(npmPins) == 0 {
		t.Skip("pins_gen.go pins no helper (fresh tree before `make audit-npm-publish`)")
	}
	for _, key := range []string{"darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64", "windows_amd64"} {
		p, ok := npmPins[key]
		if !ok {
			t.Errorf("no vigolium-audit pin for %s", key)
			continue
		}
		if err := p.Validate(); err != nil {
			t.Errorf("%s: %v", key, err)
		}
		if want := strings.Replace(key, "_", "/", 1); p.Platform != want {
			t.Errorf("%s: pin platform %q, want %q", key, p.Platform, want)
		}
		if !strings.HasSuffix(p.Version, ".g"+p.Short()) {
			t.Errorf("%s: npm version %q does not end in .g%s", key, p.Version, p.Short())
		}
	}
}

func TestBinaryOverride(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "vigolium-audit")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(BinaryEnv, exe)
	got, err := Path()
	if err != nil || got != exe {
		t.Fatalf("Path() = %q, %v; want the override %q", got, err, exe)
	}
	if !Available() {
		t.Error("Available() false with a valid override")
	}
	if st := Status(); st.Source != SourceOverride || !st.Cached || st.Err != nil {
		t.Errorf("Status() = %+v, want a usable override", st)
	}

	t.Setenv(BinaryEnv, filepath.Join(dir, "missing"))
	if _, err := Path(); err == nil {
		t.Error("Path() accepted a missing override")
	}
	if Available() {
		t.Error("Available() true for a missing override")
	}
}
