package httpmsg

import (
	"bufio"
	"bytes"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Fuzz targets for the raw HTTP parsers. The seeds run as ordinary tests; use
// `make fuzz` to explore.

var fuzzRequestSeeds = []string{
	"",
	"GET",
	"GET / HTTP/1.1\r\n\r\n",
	"GET /a/b.php;v=1?id=1&x=%zz&=&&y HTTP/1.1\r\nHost: example.com\r\nCookie: a=b; c; =d\r\n\r\n",
	"POST /p HTTP/1.1\nHost: x\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 7\n\na=1&b=2",
	"POST /p HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\r\n{\"a\":{\"b\":[1,\"x\\u00e9\",null]},\"c\":\"eyJhIjoxfQ==\"}",
	"POST /p HTTP/1.1\r\nHost: x\r\nContent-Type: text/xml\r\n\r\n<?xml version=\"1.0\"?><a b=\"c\"><d>e</d><f/></a>",
	"POST /p HTTP/1.1\r\nHost: x\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nv\r\n--B--\r\n",
	"POST /?q=%7B%22u%22%3A%22v%22%7D HTTP/2\r\nHost: [::1]:99999\r\n\r\n",
	"GET / HTTP/1.1\r\nCookie: a\x01b; c=d\x00=\x02\r\n\r\n", // looped forever
	"GET http://h:80/x HTTP/1.1\r\nHost: \xff\u023a\r\nCookie: j=%7B%22a%22%3A1%7D\r\n\r\n",
}

// checkOffsets fails unless offsets (start, end pairs) lie inside built.
func checkOffsets(t *testing.T, what string, built []byte, offsets []int) {
	t.Helper()
	for i := 0; i+1 < len(offsets); i += 2 {
		if offsets[i] < 0 || offsets[i+1] < offsets[i] || offsets[i+1] > len(built) {
			t.Fatalf("%s: offsets %v outside the %d-byte request", what, offsets, len(built))
		}
	}
}

func FuzzRequestInsertionPoints(f *testing.F) {
	for _, s := range fuzzRequestSeeds {
		f.Add([]byte(s), []byte("'\"><x"))
	}
	f.Fuzz(func(t *testing.T, raw, payload []byte) {
		if len(raw) > 1<<14 || len(payload) > 256 {
			return
		}
		orig := bytes.Clone(raw)
		points, err := CreateInsertionPoints(raw, InsertionPointOptions{
			IncludeNested: true, ParamNames: true, EntireBody: true, NewParam: &NewParamSpec{},
		})
		if err != nil {
			return
		}
		if len(points) > 200 {
			points = points[:200]
		}
		for _, p := range points {
			what := p.Type().String() + " " + strconv.Quote(p.Name())
			built := p.BuildRequest(payload)
			checkOffsets(t, what, built, p.PayloadOffsets(payload))
			_ = p.BuildRequest([]byte(p.BaseValue()))
			_ = p.BuildRequest([]byte{})
		}
		if !bytes.Equal(raw, orig) {
			t.Fatal("the base request was modified")
		}
	})
}

func FuzzRequestBuilders(f *testing.F) {
	for _, s := range fuzzRequestSeeds {
		f.Add([]byte(s), "id", "v w&=\u023a")
	}
	f.Fuzz(func(t *testing.T, raw []byte, name, value string) {
		if len(raw) > 1<<14 {
			return
		}
		orig := bytes.Clone(raw)
		if out, err := UpdateContentLength(raw); err == nil {
			again, err := UpdateContentLength(out)
			if err != nil || !bytes.Equal(out, again) {
				t.Fatalf("UpdateContentLength is not idempotent: %q then %q (%v)", out, again, err)
			}
		}
		for _, ptype := range []ParamType{ParamURL, ParamBody, ParamCookie, ParamJSON, ParamXML, ParamPathFolder, ParamPathFilename} {
			p := NewParam(ptype, name, value)
			_, _ = AddParameter(raw, p)
			_, _ = UpdateParameter(raw, p)
			_, _ = RemoveParameter(raw, p)
			_, _ = RemoveAllParametersByType(raw, ptype)
		}
		params, _ := GetAllParameters(raw)
		for i, p := range params {
			if i > 50 {
				break
			}
			if p.HasOffsets() && (p.ValueStart() < 0 || p.ValueEnd() < p.ValueStart() || p.ValueEnd() > len(raw)) {
				t.Fatalf("%v %q: value [%d:%d] outside the %d-byte request", p.Type(), p.Name(), p.ValueStart(), p.ValueEnd(), len(raw))
			}
			if p.HasNameOffsets() && p.NameEnd() > len(raw) {
				t.Fatalf("%v %q: name end %d outside the %d-byte request", p.Type(), p.Name(), p.NameEnd(), len(raw))
			}
			_, _ = RemoveParameter(raw, p)
			_, _ = UpdateParameter(raw, p.WithValue(value))
		}
		_, _ = ToggleRequestMethod(raw)
		_, _ = SwitchMethod(raw, "POST")
		_, _ = SetPathOnly(raw, value)
		_, _ = SetQueryString(raw, value)
		_, _ = AppendToPath(raw, value)
		_, _ = AppendURLParameter(raw, name, value)
		_, _ = AppendBodyParameter(raw, name, value)
		_, _ = SetCookie(raw, name, value)
		_, _ = RemoveCookie(raw, name)
		_, _ = AddOrReplaceHeader(raw, name, value)
		_, _ = AppendToHeader(raw, name, value)
		_, _ = RemoveHeader(raw, name)
		_, _ = GetExtension(raw)
		_, _ = PrependBody(raw, []byte(value))
		_ = GetHeaderOffsets(raw, name)
		_ = ConvertToHTTP1(raw)
		_ = NormalizeLineEndings(raw)
		_ = StripTrailingData(raw)
		_ = ReconcileDeclaredBody(raw)
		_ = GetURLFromRequest("https", raw)
		_, _ = ToCurl(raw, "http://h/", CurlOptions{})
		_, _ = ParseMultipartRequest(raw)
		_, _ = ParsePathParameters(raw)
		if !bytes.Equal(raw, orig) {
			t.Fatal("the input request was modified")
		}

		req := NewHttpRequestWithService(NewServiceSecure("h", 443, true), raw)
		rr := NewHttpRequestResponse(req, nil)
		_, _ = rr.URL()
		_ = rr.ID()
		_ = rr.Target()
		_ = req.IdentityFingerprint()
		_, _ = rr.BuildRetryableRequest()
		if b, err := rr.MarshalJSON(); err == nil {
			_ = new(HttpRequestResponse).UnmarshalJSON(b)
		}
		// ParseRawRequest turns a parser panic into this error.
		if _, err := ParseRawRequest(string(raw)); err != nil && strings.HasPrefix(err.Error(), "panic:") {
			t.Fatal(err)
		}
	})
}

func FuzzResponse(f *testing.F) {
	for _, s := range []string{
		"",
		"HTTP/1.1",
		"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=\"x\"\r\nSet-Cookie: a=b; Max-Age=99999999999999999999; Expires=x; Path\r\n\r\n<html>",
		"HTTP/1.1 99999999999 X\nSet-Cookie: =; ;=\nContent-Type:\n\n\xff\xfe\u023a",
		"HTTP/2 304\r\n: x\r\n\r\nHTTP/1.1 200 OK\r\n\r\nnested",
		"\r\n\r\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		info, err := AnalyzeResponse(raw)
		if err == nil && info != nil && (info.BodyOffset < 0 || info.BodyOffset > len(raw)) {
			t.Fatalf("body offset %d outside the %d-byte response", info.BodyOffset, len(raw))
		}
		_, _ = IsResponse(raw), GetStatusCode(raw)
		_, _ = GetStartType(raw), GetNestedResponse(raw)

		r := NewHttpResponse(raw)
		if got := len(r.Head()) + len(r.Body()); got > len(raw) {
			t.Fatalf("head and body cover %d of %d bytes", got, len(raw))
		}
		_, _, _ = r.StatusCode(), r.Cookies(), r.ID()
		_, _ = r.BodyLowerString(), r.BodyText()
		_, _ = r.HTMLDocument()
		_ = r.WithStatusCode(500).WithHeader("X-A", "b").WithRemovedHeader("Content-Type").Raw()
		if got := r.WithBody([]byte("new")).Body(); string(got) != "new" {
			t.Fatalf("WithBody: body is %q", got)
		}
		c := r.Clone()
		c.TruncateBody(3)
		if len(c.Body()) > 3 {
			t.Fatalf("truncated body is %d bytes", len(c.Body()))
		}
	})
}

// FuzzRequestAgainstNetHTTP compares the parser with net/http on requests both
// accept. Folded header lines (deprecated by RFC 9112) are left out: net/http
// joins them, this parser keeps the lines as sent.
func FuzzRequestAgainstNetHTTP(f *testing.F) {
	for _, s := range fuzzRequestSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		std, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
		if err != nil || bytes.HasPrefix(raw, []byte("\r")) || bytes.HasPrefix(raw, []byte("\n")) {
			return
		}
		if bytes.Contains(raw, []byte("\n ")) || bytes.Contains(raw, []byte("\n\t")) {
			return
		}
		r := NewHttpRequest(raw)
		if r.Method() != std.Method {
			t.Fatalf("method %q, net/http %q", r.Method(), std.Method)
		}
		if r.Path() != std.RequestURI {
			t.Fatalf("path %q, net/http %q", r.Path(), std.RequestURI)
		}
		for name, vals := range std.Header {
			// Trailing blanks are kept as sent too.
			if len(vals) == 1 && strings.TrimRight(r.Header(name), " \t") != vals[0] {
				t.Fatalf("header %s = %q, net/http %q", name, r.Header(name), vals[0])
			}
		}
	})
}

func FuzzEncodings(f *testing.F) {
	for _, s := range []string{"", "a b+c%zz%", "\xff\u023a\u212a", "'\"\\\n\x00", "%u0041"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for name, got := range map[string]string{
			"UrlDecode":        UrlDecode(UrlEncode(s)),
			"DecodeQueryValue": DecodeQueryValue(EncodeQueryValue(s)),
			"DecodePathValue":  DecodePathValue(EncodePathValue(s)),
			"URLEncoder":       string((&URLEncoder{}).Decode((&URLEncoder{}).Encode([]byte(s), nil))),
			"Base64Encoder":    string((&Base64Encoder{}).Decode((&Base64Encoder{}).Encode([]byte(s), nil))),
			"GzipEncoder":      string((&GzipEncoder{}).Decode((&GzipEncoder{}).Encode([]byte(s), nil))),
			"DecompressBytes":  string(DecompressBytes(CompressBytes([]byte(s)))),
		} {
			if got != s {
				t.Errorf("%s: %q did not survive a round trip: %q", name, s, got)
			}
		}
		b := []byte(s)
		for _, enc := range []Encoder{&JSONStringEncoder{}, &JSONEscapeEncoder{}, &URLEncoderExtended{}, &URLEncoder{}, &Base64Encoder{}, &GzipEncoder{}} {
			offsets := []int{0, len(b)}
			out := enc.Encode(b, offsets)
			checkOffsets(t, "encoder", out, offsets)
			_ = enc.Decode(b)
		}
		_, _ = UrlDecode(s), DecodeQueryValue(s)
		_, _ = ParseURL(b)
		_, _ = ParseHostPort(b)
		_ = ParseHttpHeader(s)
		_ = ParseParameter(s, "a")
		_ = DetectParameterFormat(s)
		_, _ = ClassifyMediaType(s, b)
		_ = NewHexValue(s)
		_ = NormalizeHost(s)
		_ = MergeCookieHeaders(s, s)
		_ = OverrideCookieHeaders(s, "a=b")
		if d, ok := ParseRetryAfter(s, time.Unix(0, 0)); ok && d < 0 {
			t.Errorf("ParseRetryAfter(%q) = %v", s, d)
		}
	})
}
