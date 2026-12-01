package network

import (
	"bufio"
	"bytes"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// headerBlock is the part of a raw message before the blank line.
func headerBlock(t *testing.T, raw []byte) string {
	t.Helper()
	head, _, found := strings.Cut(string(raw), "\r\n\r\n")
	if !found {
		t.Fatalf("no end of headers in %q", raw)
	}
	return head
}

// assertNoBareLineBreak fails when a header block holds a CR or LF that is not
// part of a CRLF line ending.
func assertNoBareLineBreak(t *testing.T, head string) {
	t.Helper()
	if rest := strings.ReplaceAll(head, "\r\n", ""); strings.ContainsAny(rest, "\r\n") {
		t.Errorf("header block holds a bare CR or LF: %q", head)
	}
}

// The browser protocol joins a repeated header's values with "\n". The stored
// response must carry one header line per value.
func TestBuildRawResponseSplitsMultiValuedHeaders(t *testing.T) {
	entry := &TrafficEntry{Response: &ResponseData{
		Status: 200,
		Headers: map[string]string{
			"Set-Cookie":   "sid=abc; Path=/\nprefs=dark; HttpOnly",
			"Content-Type": "text/html",
			"X-Empty":      "",
		},
		Body: []byte("ok"),
	}}
	raw := buildRawResponse(entry)
	assertNoBareLineBreak(t, headerBlock(t, raw))

	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	if err != nil {
		t.Fatalf("the stored response does not parse: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	got := resp.Header.Values("Set-Cookie")
	if len(got) != 2 || got[0] != "sid=abc; Path=/" || got[1] != "prefs=dark; HttpOnly" {
		t.Errorf("Set-Cookie values = %q, want the two cookies as two header lines", got)
	}
	if resp.Header.Get("Content-Type") != "text/html" {
		t.Errorf("Content-Type = %q, want text/html", resp.Header.Get("Content-Type"))
	}
	if _, ok := resp.Header["X-Empty"]; !ok {
		t.Error("an empty header value must still produce its header line")
	}
}

func TestBuildRawRequestSplitsMultiValuedHeaders(t *testing.T) {
	u, err := url.Parse("https://app.test/api?x=1")
	if err != nil {
		t.Fatal(err)
	}
	entry := &TrafficEntry{Request: RequestData{
		Method:  "GET",
		URL:     u.String(),
		Headers: map[string]string{"X-Trace": "one\r\ntwo", "Accept": "*/*"},
	}}
	raw := buildRawRequest(entry, u)
	assertNoBareLineBreak(t, headerBlock(t, raw))

	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatalf("the stored request does not parse: %v", err)
	}
	if got := req.Header.Values("X-Trace"); len(got) != 2 || got[0] != "one" || got[1] != "two" {
		t.Errorf("X-Trace values = %q, want [one two]", got)
	}
	if req.Host != "app.test" {
		t.Errorf("Host = %q, want app.test", req.Host)
	}
}
