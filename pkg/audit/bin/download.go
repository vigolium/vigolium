package bin

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/vigolium/vigolium/internal/helperblob"
)

// NPMPackage is the npm package that carries the prebuilt vigolium-audit
// helpers. Every platform build is one version of it,
// `<audit version>-<os>-<arch>.g<sha12>` (see internal/tools/blobpack), so a
// version names exactly one executable and can never be republished with
// different bytes.
const NPMPackage = "@vigolium/vigolium-audit"

// npmBlobEntry is the tarball member holding the zstd-compressed helper.
// npm packs every file under a top-level "package/" directory.
const npmBlobEntry = "package/vigolium-audit.zst"

// RegistryEnv overrides the npm registry the helper is fetched from, for a
// mirror or a corporate proxy (Artifactory, Nexus, Verdaccio) that serves the
// standard `<registry>/<name>/-/<file>.tgz` tarball layout. https only.
const RegistryEnv = "VIGOLIUM_AUDIT_NPM_REGISTRY"

// DefaultRegistry is the public npm registry.
const DefaultRegistry = "https://registry.npmjs.org"

// npmPin is one platform's pinned helper and the npm version that carries it.
type npmPin struct {
	helperblob.Pin
	Version string
}

// npmPins maps "<goos>_<goarch>" to the pinned helper. It is populated by the
// generated, committed pins_gen.go (`make audit-npm-publish`).
var npmPins map[string]npmPin

// httpClient fetches helpers; tests swap it for an httptest TLS client.
var httpClient = &http.Client{Timeout: 10 * time.Minute}

// unavailableHint is the remediation appended to every ErrHelperUnavailable.
const unavailableHint = "check network access to the npm registry, set " + RegistryEnv + "=https://<mirror> " +
	"to an npm mirror, or " + BinaryEnv + "=/path/to/vigolium-audit for an offline install; " +
	"`vigolium doctor --fix --only vigolium-audit` prefetches it once online"

// npmSource fetches the pinned helper from the npm registry. It is the
// default helper source; `-tags audit_embed` builds embed the helper instead.
type npmSource struct{}

func (npmSource) kind() string { return SourceDownload }

func (npmSource) pin() (helperblob.Pin, error) {
	p, err := platformPin()
	if err != nil {
		return helperblob.Pin{}, err
	}
	return p.Pin, nil
}

func (npmSource) open(ctx context.Context, pin helperblob.Pin) (io.ReadCloser, error) {
	return download(ctx, pin)
}

func (npmSource) check(helperblob.Pin) error {
	_, err := downloadURL()
	return err
}

func (npmSource) origin(helperblob.Pin) string {
	u, err := downloadURL()
	if err != nil {
		return "(no download URL: " + err.Error() + ")"
	}
	return u
}

// platformPin returns this platform's pin from the generated table.
func platformPin() (npmPin, error) {
	key := runtime.GOOS + "_" + runtime.GOARCH
	p, ok := npmPins[key]
	if !ok {
		return npmPin{}, fmt.Errorf("%w: this build pins no vigolium-audit for %s/%s (regenerate pkg/audit/bin/pins_gen.go with `make audit-npm-publish`), or set %s",
			ErrBinaryMissing, runtime.GOOS, runtime.GOARCH, BinaryEnv)
	}
	if err := p.Validate(); err != nil {
		return npmPin{}, err
	}
	if p.Version == "" {
		return npmPin{}, fmt.Errorf("%w: the vigolium-audit pin for %s/%s names no npm version", ErrBinaryMissing, runtime.GOOS, runtime.GOARCH)
	}
	return p, nil
}

// tarballURL is the registry path of a scoped package version's tarball:
// <registry>/@scope/name/-/name-<version>.tgz.
func tarballURL(registry, version string) string {
	_, short, _ := strings.Cut(NPMPackage, "/")
	return strings.TrimRight(registry, "/") + "/" + NPMPackage + "/-/" + short + "-" + version + ".tgz"
}

// downloadURL resolves this platform's helper tarball URL, refusing anything
// but https.
func downloadURL() (string, error) {
	p, err := platformPin()
	if err != nil {
		return "", err
	}
	registry := os.Getenv(RegistryEnv)
	if registry == "" {
		registry = DefaultRegistry
	}
	u, err := url.Parse(registry)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("%w: npm registry %q must be an https URL; %s", ErrHelperUnavailable, registry, unavailableHint)
	}
	return tarballURL(registry, p.Version), nil
}

// download opens the compressed helper inside the npm tarball. The caller
// (helperblob.Install) verifies the decompressed bytes against the pin, so the
// registry and transport are not trusted for integrity; redirects must stay on
// https.
func download(ctx context.Context, pin helperblob.Pin) (io.ReadCloser, error) {
	target, err := downloadURL()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w; %s", ErrHelperUnavailable, err, unavailableHint)
	}
	client := *httpClient
	client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" {
			return fmt.Errorf("refusing redirect to non-https %s", r.URL.Redacted())
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: download %s: %w; %s", ErrHelperUnavailable, target, err, unavailableHint)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%w: download %s: HTTP %d; %s", ErrHelperUnavailable, target, resp.StatusCode, unavailableHint)
	}
	// The compressed helper is far smaller than the executable; the slack
	// covers tar/gzip framing and the package's small metadata files.
	body := io.LimitReader(resp.Body, pin.Size+4<<20)
	blob, err := tarMember(body, npmBlobEntry, pin.Size+1<<20)
	if err != nil {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%w: %s: %w; %s", ErrHelperUnavailable, target, err, unavailableHint)
	}
	return readCloser{Reader: blob, Closer: resp.Body}, nil
}

// tarMember positions a gzip'd tar stream at the regular file named name and
// returns a reader over its contents, refusing a member larger than limit.
func tarMember(r io.Reader, name string, limit int64) (io.Reader, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("not a gzip tarball: %w", err)
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("tarball has no %s", name)
		}
		if err != nil {
			return nil, fmt.Errorf("read tarball: %w", err)
		}
		if hdr.Name != name || hdr.Typeflag != tar.TypeReg {
			continue
		}
		if hdr.Size > limit {
			return nil, fmt.Errorf("%s is %d bytes, larger than the pinned helper allows", name, hdr.Size)
		}
		return tr, nil
	}
}

type readCloser struct {
	io.Reader
	io.Closer
}
