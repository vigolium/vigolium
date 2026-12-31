package server

import (
	"bytes"
	"io"
	"strings"
	"sync"

	"github.com/gofiber/fiber/v3"
	"github.com/klauspost/compress/gzip"
)

// minCompressBytes is about one network packet: a smaller body arrives no sooner
// compressed, and the endpoints a dashboard polls most answer in less.
const minCompressBytes = 1400

// jsonGzipWriters reuses writers, which cost far more to make than to run. At
// BestSpeed a list page shrinks about 4x for a few milliseconds of CPU; the
// default level takes twice as long for another 10%.
var jsonGzipWriters = sync.Pool{New: func() any {
	zw, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed) // errs only on an invalid level
	return zw
}}

// CompressJSONMiddleware gzips large JSON answers to GET requests from clients
// that accept it. It acts on a finished in-memory body only, so event streams,
// log tails and downloads, which are all sent as streams, are never touched.
//
// Loopback peers are not exempt: the server binds 127.0.0.1 by default, so a
// remote user behind a reverse proxy or an SSH tunnel is a loopback peer too.
//
// Compression can leak a secret by length (BREACH) when someone who can see the
// size of encrypted answers also gets chosen text into the same answer. Another
// site cannot do that through a victim's browser: requests are authorized by a
// header it cannot attach, and no GET echoes its query beside stored data. Keep
// both true, above all if cookie authentication is ever added.
func CompressJSONMiddleware() fiber.Handler {
	return func(c fiber.Ctx) error {
		if err := c.Next(); err != nil {
			return err
		}
		resp := c.Response()
		// The stream check comes first: Body() would drain a stream.
		if resp.IsBodyStream() || resp.StatusCode() != fiber.StatusOK || len(resp.Body()) < minCompressBytes ||
			!strings.HasPrefix(string(resp.Header.ContentType()), fiber.MIMEApplicationJSON) ||
			len(resp.Header.ContentEncoding()) > 0 || len(resp.Header.Peek(fiber.HeaderETag)) > 0 {
			return nil
		}
		c.Vary(fiber.HeaderAcceptEncoding)
		if c.Method() != fiber.MethodGet || c.Get(fiber.HeaderRange) != "" || !acceptsGzip(c) {
			return nil
		}
		if zipped := gzipJSON(resp.Body()); len(zipped) < len(resp.Body()) {
			c.Set(fiber.HeaderContentEncoding, "gzip")
			resp.SetBodyRaw(zipped)
		}
		return nil
	}
}

// acceptsGzip reports whether the client asked for gzip. AcceptsEncodings takes a
// missing header as "anything goes", but a client that sends none, such as curl,
// does not decode gzip.
func acceptsGzip(c fiber.Ctx) bool {
	return c.Get(fiber.HeaderAcceptEncoding) != "" && c.AcceptsEncodings("gzip") != ""
}

// gzipJSON returns a compressed copy of body.
func gzipJSON(body []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(body) / 3) // enough for most answers, so the buffer grows once
	zw := jsonGzipWriters.Get().(*gzip.Writer)
	defer jsonGzipWriters.Put(zw)
	zw.Reset(&out)
	_, _ = zw.Write(body) // a bytes.Buffer never fails
	_ = zw.Close()
	zw.Reset(io.Discard) // the pooled writer must not keep the buffer alive
	return out.Bytes()
}
