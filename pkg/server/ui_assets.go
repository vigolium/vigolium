package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"strings"
	"sync"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/static"
)

const (
	// uiCacheImmutable is for files whose name changes with their content.
	uiCacheImmutable = "public, max-age=31536000, immutable"
	// uiCacheRevalidate lets a browser keep its copy but makes it ask before
	// every use. The HTML needs this: a page kept from an older binary names
	// chunks the new one no longer embeds, and never finishes loading.
	uiCacheRevalidate = "no-cache"
)

// uiGzipWriters is shared because one writer takes about 800 KB, more than all
// the compressed files together.
var uiGzipWriters = sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }}

// uiHashedName reports whether name is bundler output with a content hash in it,
// such as _next/static/chunks/turbopack-3-ry682tkyiqk.js. The manifests under
// _next/static/<buildId>/ and the files copied from the UI's public/ have none.
func uiHashedName(name string) bool {
	return strings.HasPrefix(name, "_next/static/chunks/") || strings.HasPrefix(name, "_next/static/media/")
}

// uiAsset holds what is derived from one embedded file, computed on first use.
type uiAsset struct {
	once sync.Once
	etag string // quoted; empty when the file could not be read
	gzip []byte // nil when compressing does not pay, as for images
}

// uiAssets adds caching and compression to the embedded dashboard. fiber's
// static middleware still finds and serves the file. It cannot do either by
// itself: embedded files have no modification time, so it sends no validator,
// and its compressed copies are dropped after CacheDuration and made again.
type uiAssets struct {
	fsys   fs.FS
	assets map[string]*uiAsset // by path; only files that exist, so requests cannot grow it
}

// newUIHandler serves the dashboard in fsys. Paths with no matching file go on
// to the next handler with no header set.
func newUIHandler(fsys fs.FS) fiber.Handler {
	u := &uiAssets{fsys: fsys, assets: make(map[string]*uiAsset)}
	_ = fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			u.assets[name] = &uiAsset{}
		}
		return nil
	})
	return static.New("", static.Config{
		FS:             fsys,
		IndexNames:     []string{"index.html"},
		ModifyResponse: u.modifyResponse,
	})
}

// modifyResponse runs after the static middleware has put a file in the response.
func (u *uiAssets) modifyResponse(c fiber.Ctx) error {
	if c.Response().StatusCode() != fiber.StatusOK {
		return nil
	}
	name, asset := u.lookup(c.Path())
	if asset == nil {
		// The static middleware decoded an escape that lookup does not, so the
		// file is unknown here: serve it plain.
		c.Set(fiber.HeaderCacheControl, uiCacheRevalidate)
		return nil
	}
	if uiHashedName(name) {
		c.Set(fiber.HeaderCacheControl, uiCacheImmutable)
	} else {
		c.Set(fiber.HeaderCacheControl, uiCacheRevalidate)
	}
	asset.prepare(u.fsys, name)
	if asset.etag == "" {
		return nil
	}

	etag, useGzip := asset.etag, false
	if asset.gzip != nil {
		c.Vary(fiber.HeaderAcceptEncoding)
		// AcceptsEncodings takes a missing header as "anything goes", but a
		// client that sends none, such as curl, does not decode gzip.
		if c.Get(fiber.HeaderAcceptEncoding) != "" && c.AcceptsEncodings("gzip") != "" {
			// Its own bytes, so its own strong ETag.
			etag, useGzip = strings.TrimSuffix(etag, `"`)+`-gzip"`, true
		}
	}
	c.Set(fiber.HeaderETag, etag)
	if c.Fresh() {
		return c.SendStatus(fiber.StatusNotModified)
	}
	if useGzip {
		c.Set(fiber.HeaderContentEncoding, "gzip")
		c.Response().SetBodyRaw(asset.gzip)
	}
	return nil
}

// lookup returns the file the static middleware serves for a request path.
func (u *uiAssets) lookup(path string) (string, *uiAsset) {
	name := strings.Trim(path, "/")
	if asset, ok := u.assets[name]; ok {
		return name, asset
	}
	name = strings.TrimPrefix(name+"/index.html", "/")
	return name, u.assets[name]
}

// prepare fills the asset in on its first use and is safe for concurrent requests.
func (a *uiAsset) prepare(fsys fs.FS, name string) {
	a.once.Do(func() { a.load(fsys, name) })
}

// load computes the ETag and the gzip copy in one pass over the file.
func (a *uiAsset) load(fsys fs.FS, name string) {
	f, err := fsys.Open(name)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()

	var compressed bytes.Buffer
	sum, zw := sha256.New(), uiGzipWriters.Get().(*gzip.Writer)
	defer uiGzipWriters.Put(zw)
	zw.Reset(&compressed)
	size, err := io.Copy(io.MultiWriter(sum, zw), f)
	if err != nil || zw.Close() != nil {
		return
	}
	zw.Reset(io.Discard) // the pooled writer must not keep the buffer alive
	a.etag = `"` + hex.EncodeToString(sum.Sum(nil)[:16]) + `"`
	if int64(compressed.Len()) < size-size/8 {
		a.gzip = bytes.Clone(compressed.Bytes()) // Clone drops the buffer's spare capacity
	}
}
