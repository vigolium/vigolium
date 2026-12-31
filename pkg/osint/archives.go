package osint

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/vigolium/vigolium/pkg/httpmsg"
)

const (
	// archivesAtOnce is how many packages are downloaded and read at once.
	archivesAtOnce = 12
	// archiveMaxBody is the largest package read; bigger ones are mostly media.
	archiveMaxBody = 24 << 20
	// archiveMaxFile and archiveMaxTotal bound what one package unpacks to.
	archiveMaxFile  = 16 << 20
	archiveMaxTotal = 256 << 20
	// archiveMaxHits is how many files of one package are reported.
	archiveMaxHits = 20
)

// archive is a published package whose files are searched.
type archive struct {
	repo, page, about string
	// url is the file to download. find, when set, fills in it and the fields
	// that take a request of their own.
	url  string
	find func(*archive) error
	// file is the address of one file inside.
	file func(path string) string
}

var errArchiveTooBig = errors.New("too big to read")

// searchArchives downloads each package and reports the files that contain the
// text, or the package itself when only its name or description mentions it.
func searchArchives(ctx context.Context, q *sourceQuery, in []archive, emit func(CodeMatch)) error {
	var (
		failed atomic.Int64
		once   sync.Once
		first  error
		name   = searchName(q.domain)
	)
	fail := func(a archive, err error) {
		failed.Add(1)
		once.Do(func() { first = fmt.Errorf("%s: %w", a.repo, err) })
	}
	_ = eachOf(q, archivesAtOnce, in, func(error) bool { return ctx.Err() != nil }, func(q *sourceQuery, a archive) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		hits := 0
		var err error
		if a.find != nil {
			err = a.find(&a)
		}
		if err == nil && a.url != "" {
			err = readArchive(ctx, q, a.url, func(path string, body []byte) bool {
				snippet := linesWith(body, []byte(q.domain))
				if snippet == "" {
					return true
				}
				hits++
				m := CodeMatch{Repo: a.repo, Path: path, URL: a.page, Snippet: snippet}
				if a.file != nil {
					m.URL = a.file(path)
				}
				emit(m)
				return hits < archiveMaxHits
			})
		}
		if err != nil {
			fail(a, err)
		}
		if hits == 0 && anyContains(name, a.repo, a.about) {
			emit(CodeMatch{Repo: a.repo, URL: a.page, Snippet: oneLine(a.about)})
		}
		return nil
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if n := failed.Load(); n > 0 {
		return fmt.Errorf("%d of %d packages could not be read, such as %w", n, len(in), first)
	}
	return nil
}

// readArchive downloads a zip (wheels and browser extensions are zips too) or a
// compressed tar and shows visit each file until it returns false. body is only
// valid during the call.
func readArchive(ctx context.Context, q *sourceQuery, rawURL string, visit func(path string, body []byte) bool) error {
	if err := q.pace.wait(ctx); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", httpmsg.BuiltinUserAgent)
	resp, err := q.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNoContent:
		return nil // the extension store has no package for a theme or a withdrawn one
	case resp.StatusCode != http.StatusOK:
		return statusError{host: req.URL.Host, code: resp.StatusCode}
	case resp.ContentLength > archiveMaxBody:
		return errArchiveTooBig
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, archiveMaxBody+1))
	if err != nil {
		return err
	}
	if len(raw) > archiveMaxBody {
		return errArchiveTooBig
	}
	if bytes.HasPrefix(raw, []byte{0x1f, 0x8b}) {
		return readTar(raw, visit)
	}
	return readZip(raw, visit)
}

func readTar(raw []byte, visit func(string, []byte) bool) error {
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	files := tar.NewReader(io.LimitReader(gz, archiveMaxTotal))
	for {
		h, err := files.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		buf.Reset()
		if _, err := buf.ReadFrom(io.LimitReader(files, archiveMaxFile)); err != nil {
			return err
		}
		if !visit(h.Name, buf.Bytes()) {
			return nil
		}
	}
}

func readZip(raw []byte, visit func(string, []byte) bool) error {
	// An extension's signature goes before the zip, which the reader allows for.
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	left := int64(archiveMaxTotal)
	for _, f := range z.File {
		if f.FileInfo().IsDir() {
			continue
		}
		r, err := f.Open()
		if err != nil {
			return err
		}
		buf.Reset()
		n, err := buf.ReadFrom(io.LimitReader(r, min(left, archiveMaxFile)))
		_ = r.Close()
		if err != nil {
			return err
		}
		if left -= n; left <= 0 || !visit(f.Name, buf.Bytes()) {
			return nil
		}
	}
	return nil
}
