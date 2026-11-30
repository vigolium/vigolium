//go:build audit_embed

// Package bin provides the vigolium-audit host binary to vigolium and
// installs it into a per-user cache directory on first use.
//
// Default builds download the pinned helper from npm on first use
// (external.go, download.go). This file is the offline alternative: builds
// with `-tags audit_embed` (`make build-full`) embed the helper. It is built
// from platform/vigolium-audit/ by `make update-audit`, then zstd-compressed by
// internal/tools/blobpack into _bin/vigolium-audit.zst with its pin
// _bin/vigolium-audit.pin (sha256 and size of the UNCOMPRESSED executable, see
// internal/helperblob). A cross-compiled audit_embed build must first stage the
// target's blob with build/scripts/stage-audit-blob.sh <goos> <goarch>; the
// pin's platform guards against a wrong-platform blob at runtime.
package bin

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sync"

	"github.com/vigolium/vigolium/internal/helperblob"
)

// binFS holds whatever lives under _bin at compile time. `all:` lets the
// embed directive match an empty _bin (only the tracked .gitkeep) on
// fresh clones — missing-binary surfaces as a runtime extract error
// rather than a build failure. Only the compressed blob and its pin may live
// here; TestEmbedCarriesOnlyCompressedBlob fails if a raw executable was
// staged, since `all:_bin` would silently embed it uncompressed.
//
//go:embed all:_bin
var binFS embed.FS

const (
	embeddedBlobName = "_bin/vigolium-audit.zst"
	embeddedPinName  = "_bin/vigolium-audit.pin"
)

var helperSource source = &embeddedSource{}

// embeddedSource serves the compressed helper from binFS.
type embeddedSource struct {
	once sync.Once
	p    helperblob.Pin
	err  error
}

func (*embeddedSource) kind() string { return SourceEmbedded }

func (s *embeddedSource) pin() (helperblob.Pin, error) {
	s.once.Do(func() {
		data, err := binFS.ReadFile(embeddedPinName)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				s.err = fmt.Errorf("%w: run `make build-audit` and rebuild with `make build-full`", ErrBinaryMissing)
				return
			}
			s.err = fmt.Errorf("read embedded vigolium-audit pin: %w", err)
			return
		}
		if st, err := fs.Stat(binFS, embeddedBlobName); err != nil || st.Size() == 0 {
			s.err = fmt.Errorf("%w: pin present but %s is missing; run `make build-audit` and rebuild with `make build-full`", ErrBinaryMissing, embeddedBlobName)
			return
		}
		s.p, s.err = helperblob.ParsePin(data)
	})
	return s.p, s.err
}

func (*embeddedSource) open(_ context.Context, _ helperblob.Pin) (io.ReadCloser, error) {
	f, err := binFS.Open(embeddedBlobName)
	if err != nil {
		return nil, fmt.Errorf("read embedded vigolium-audit: %w", err)
	}
	return f, nil
}

// check: an embedded blob can always be installed once its pin parsed.
func (*embeddedSource) check(helperblob.Pin) error { return nil }

func (*embeddedSource) origin(helperblob.Pin) string { return "embedded" }
