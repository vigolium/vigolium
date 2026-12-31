package responsechain

import (
	"bufio"
	"bytes"
	"net/http"
	"testing"
)

// FuzzResponseChain reads a raw wire response as the crawler does. Whatever the
// encodings claim, the kept body never exceeds the configured cap.
func FuzzResponseChain(f *testing.F) {
	for _, s := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
		"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nnot gzip",
		"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xffJ\x04\x00",
		"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n\r\n\x1b\x00",
		"HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\n\r\n\x28\xb5\x2f\xfd\x04\x00",
		"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Type: text/html; charset=gbk\r\n\r\n\x78\x9c",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nx",
		"HTTP/1.1 101 S\r\n\r\n",
	} {
		f.Add([]byte(s))
	}
	const maxBody = 1 << 16
	f.Fuzz(func(t *testing.T, raw []byte) {
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
		if err != nil {
			return
		}
		rc := NewResponseChain(resp, maxBody)
		defer rc.Close()
		if err := rc.Fill(); err != nil {
			return
		}
		if n := len(rc.BodyBytes()); n > maxBody {
			t.Fatalf("kept %d body bytes, cap %d", n, maxBody)
		}
		_ = rc.FullResponseBytes()
		_, _ = rc.ParseHTML()
	})
}
