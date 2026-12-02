package httpmsg

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
)

// readBuilt parses a built request with net/http, the way a server would,
// and returns it with its body.
func readBuilt(t *testing.T, raw []byte) (*http.Request, string) {
	t.Helper()
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatalf("built request does not parse: %v\n%s", err, raw)
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatalf("built request body: %v\n%s", err, raw)
	}
	return req, string(body)
}

func pointByID(t *testing.T, ips []InsertionPoint, id string) InsertionPoint {
	t.Helper()
	ip := FindInsertionPointByID(ips, id)
	if ip == nil {
		var have []string
		for _, p := range ips {
			have = append(have, PointID(p))
		}
		t.Fatalf("no point %s; have %v", id, have)
	}
	return ip
}

func hasType(ips []InsertionPoint, types ...InsertionPointType) bool {
	for _, ip := range ips {
		for _, t := range types {
			if ip.Type() == t {
				return true
			}
		}
	}
	return false
}

// assertNormalized checks a built request carries no transfer or content
// coding and a Content-Length that matches its body.
func assertNormalized(t *testing.T, raw []byte, wantBody string) {
	t.Helper()
	req, body := readBuilt(t, raw)
	if len(req.TransferEncoding) != 0 || req.Header.Get("Content-Encoding") != "" {
		t.Fatalf("built request still carries a coding: TE=%v CE=%q\n%s", req.TransferEncoding, req.Header.Get("Content-Encoding"), raw)
	}
	if req.ContentLength != int64(len(body)) || body != wantBody {
		t.Fatalf("Content-Length %d, body %q; want body %q\n%s", req.ContentLength, body, wantBody, raw)
	}
}

func chunked(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(strconv.FormatInt(int64(len(p)), 16) + "\r\n" + p + "\r\n")
	}
	b.WriteString("0\r\n\r\n")
	return b.String()
}

func gzipped(t *testing.T, s string) string {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestInsertionBase_ChunkedJSON(t *testing.T) {
	raw := []byte("POST /api?x=1 HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/json\r\n" +
		"Transfer-Encoding: chunked\r\n\r\n" + chunked(`{"user":"bo`, `b","id":5}`))
	orig := bytes.Clone(raw)

	ips, err := CreateAllInsertionPoints(raw, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, orig) {
		t.Fatal("the input request was modified")
	}
	user := pointByID(t, ips, "JSON_PARAM:user")
	if user.BaseValue() != "bob" {
		t.Fatalf("user = %q", user.BaseValue())
	}
	assertNormalized(t, user.BuildRequest([]byte("X")), `{"user":"X","id":5}`)
	assertNormalized(t, pointByID(t, ips, "JSON_PARAM:id").BuildRequest([]byte("6")), `{"user":"bob","id":6}`)
	// A point outside the body builds the same normalized message.
	assertNormalized(t, pointByID(t, ips, "URL_PARAM:x").BuildRequest([]byte("2")), `{"user":"bob","id":5}`)
}

func TestInsertionBase_GzipForm(t *testing.T) {
	enc := gzipped(t, "a=1&b=2")
	raw := []byte("POST /f HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\n" +
		"Content-Encoding: gzip\r\nContent-Length: " + strconv.Itoa(len(enc)) + "\r\n\r\n" + enc)

	ips, err := CreateAllInsertionPoints(raw, false)
	if err != nil {
		t.Fatal(err)
	}
	a := pointByID(t, ips, "BODY_PARAM:a")
	if a.BaseValue() != "1" {
		t.Fatalf("a = %q", a.BaseValue())
	}
	assertNormalized(t, a.BuildRequest([]byte("X")), "a=X&b=2")
	assertNormalized(t, pointByID(t, ips, "BODY_PARAM:b").BuildRequest([]byte("Y")), "a=1&b=Y")

	// The batch builder resolves offsets against the same normalized base.
	built, err := BuildRequestWithPayloads(raw, PayloadMap{a: []byte("X")})
	if err != nil || len(built) != 1 {
		t.Fatalf("BuildRequestWithPayloads: %v %d", err, len(built))
	}
	assertNormalized(t, built[0], "a=X&b=2")
}

func TestInsertionBase_ChunkedBrotli(t *testing.T) {
	var buf bytes.Buffer
	w := brotli.NewWriter(&buf)
	_, _ = w.Write([]byte(`{"q":"v"}`))
	_ = w.Close()
	raw := []byte("POST /b HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/json\r\n" +
		"Content-Encoding: br\r\nTransfer-Encoding: chunked\r\n\r\n" + chunked(buf.String()))

	ips, err := CreateAllInsertionPoints(raw, false)
	if err != nil {
		t.Fatal(err)
	}
	assertNormalized(t, pointByID(t, ips, "JSON_PARAM:q").BuildRequest([]byte("w")), `{"q":"w"}`)
}

// TestInsertionBase_BombRefused: a body that decodes past the cap is not
// decoded. The body stays opaque — no body point is built, so nothing writes
// into the compressed bytes — while query and header points remain.
func TestInsertionBase_BombRefused(t *testing.T) {
	var buf bytes.Buffer
	w, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	zeros := make([]byte, 1<<20)
	for written := 0; written <= maxDecodedInsertionBody; written += len(zeros) {
		_, _ = w.Write(zeros)
	}
	_ = w.Close()
	if buf.Len() > 1<<20 {
		t.Fatalf("bomb is %d bytes compressed", buf.Len())
	}
	raw := []byte("POST /f?x=1 HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\n" +
		"Content-Encoding: gzip\r\nContent-Length: " + strconv.Itoa(buf.Len()) + "\r\n\r\n" + buf.String())

	base, parsable := PrepareInsertionBase(raw)
	if parsable || !bytes.Equal(base, raw) {
		t.Fatalf("a bomb must be refused: parsable=%v, base changed=%v", parsable, !bytes.Equal(base, raw))
	}
	ips, err := CreateInsertionPoints(raw, InsertionPointOptions{EntireBody: true, ParamNames: true})
	if err != nil {
		t.Fatal(err)
	}
	if hasType(ips, INS_PARAM_BODY, INS_PARAM_NAME_BODY, INS_ENTIRE_BODY) {
		t.Fatal("no point may write into a body that could not be decoded")
	}
	pointByID(t, ips, "URL_PARAM:x")
}

// TestInsertionBase_UnsupportedFramingOpaque: framing this parser does not
// take apart (another transfer-coding, a stacked content-coding, malformed
// chunks) leaves the request as it is with its body untouched by any point.
func TestInsertionBase_UnsupportedFramingOpaque(t *testing.T) {
	for name, raw := range map[string]string{
		"gzip, chunked":  "POST /f?x=1 HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: gzip, chunked\r\n\r\n" + chunked("a=1"),
		"two TE headers": "POST /f?x=1 HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nTransfer-encoding: x\r\n\r\n" + chunked("a=1"),
		"stacked coding": "POST /f?x=1 HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Encoding: gzip, br\r\nContent-Length: 3\r\n\r\na=1",
		"bad chunks":     "POST /f?x=1 HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\na=1\r\n",
		"not gzip":       "POST /f?x=1 HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\na=1",
	} {
		t.Run(name, func(t *testing.T) {
			base, parsable := PrepareInsertionBase([]byte(raw))
			if parsable || string(base) != raw {
				t.Fatalf("want the request unchanged and its body opaque, parsable=%v", parsable)
			}
			ips, err := CreateInsertionPoints([]byte(raw), InsertionPointOptions{EntireBody: true})
			if err != nil {
				t.Fatal(err)
			}
			if hasType(ips, INS_PARAM_BODY, INS_ENTIRE_BODY) {
				t.Fatal("a body point was built on an opaque body")
			}
			if got := string(pointByID(t, ips, "URL_PARAM:x").BuildRequest([]byte("2"))); !strings.HasSuffix(got, raw[strings.Index(raw, "\r\n\r\n"):]) {
				t.Fatalf("a query point must keep the opaque body and its framing as they were:\n%q", got)
			}
		})
	}
}

func TestInsertionBase_PlainRequestUntouched(t *testing.T) {
	raw := []byte("POST /f HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\na=1")
	base, parsable := PrepareInsertionBase(raw)
	if !parsable || &base[0] != &raw[0] {
		t.Fatal("a request with no coding must be returned as is")
	}
	// A Content-Encoding on an empty body has nothing to decode.
	get := []byte("GET /f HTTP/1.1\r\nHost: a.test\r\nContent-Encoding: gzip\r\n\r\n")
	if base, parsable := PrepareInsertionBase(get); !parsable || !bytes.Equal(base, get) {
		t.Fatal("an empty encoded body is left alone")
	}
}
