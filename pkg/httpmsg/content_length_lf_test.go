package httpmsg

import (
	"bytes"
	"fmt"
	"testing"
)

// bodyPoint returns the form-body insertion point called name.
func bodyPoint(t *testing.T, request []byte, name string) InsertionPoint {
	t.Helper()
	points, err := CreateAllInsertionPoints(request, false)
	if err != nil {
		t.Fatalf("CreateAllInsertionPoints: %v", err)
	}
	for _, ip := range points {
		if ip.Type() == INS_PARAM_BODY && ip.Name() == name {
			return ip
		}
	}
	t.Fatalf("no body insertion point named %q", name)
	return nil
}

// A request whose header lines end in bare LF gets a correct Content-Length
// after a body substitution, and a CRLF request builds exactly as before.
func TestBuildRequest_ContentLengthOnLFOnlyRequests(t *testing.T) {
	const ct = "Content-Type: application/x-www-form-urlencoded"
	tests := []struct {
		name    string
		request string
		want    string
	}{
		{
			name:    "one Content-Length header is patched in place and line endings are kept",
			request: "POST /x HTTP/1.1\nHost: h\n" + ct + "\nContent-Length: 7\n\na=1&b=2",
			want:    "POST /x HTTP/1.1\nHost: h\n" + ct + "\nContent-Length: 12\n\na=LONGER&b=2",
		},
		{
			name:    "no Content-Length header: rebuilt with CRLF and the header added",
			request: "POST /x HTTP/1.1\nHost: h\n" + ct + "\n\na=1&b=2",
			want:    "POST /x HTTP/1.1\r\nHost: h\r\n" + ct + "\r\nContent-Length: 12\r\n\r\na=LONGER&b=2",
		},
		{
			name:    "LF headers with CRLF CRLF inside the body",
			request: "POST /x HTTP/1.1\nHost: h\n" + ct + "\nContent-Length: 15\n\na=1&x=\r\n\r\n&b=2",
			want:    "POST /x HTTP/1.1\nHost: h\n" + ct + "\nContent-Length: 19\n\na=LONGER&x=\r\n\r\n&b=2",
		},
		{
			name:    "CRLF request (unchanged behaviour)",
			request: "POST /x HTTP/1.1\r\nHost: h\r\n" + ct + "\r\nContent-Length: 7\r\n\r\na=1&b=2",
			want:    "POST /x HTTP/1.1\r\nHost: h\r\n" + ct + "\r\nContent-Length: 12\r\n\r\na=LONGER&b=2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := bodyPoint(t, []byte(tt.request), "a").BuildRequest([]byte("LONGER"))
			if string(got) != tt.want {
				t.Fatalf("\n got %q\nwant %q", got, tt.want)
			}
			// What a module does next: re-parse the built bytes. The body must
			// survive that whole.
			rr, err := ParseRawRequest(string(got))
			if err != nil {
				t.Fatalf("ParseRawRequest(built): %v", err)
			}
			if !bytes.HasSuffix(rr.Request().Raw(), []byte("&b=2")) {
				t.Errorf("re-parsed request lost the end of its body: %q", rr.Request().Raw())
			}
		})
	}
}

// UpdateContentLength locates the body with the same rule the header parser
// uses, and leaves CRLF messages exactly as it always did.
func TestUpdateContentLength_SeparatorRule(t *testing.T) {
	tests := []struct {
		name    string
		message string
		want    string
	}{
		{"LF-only with a stale value", "POST /x HTTP/1.1\nHost: h\nContent-Length: 1\n\nabc", "POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc"},
		{"LF-only headers, CRLF CRLF in the body", "POST /x HTTP/1.1\nHost: h\nContent-Length: 1\n\nab\r\n\r\ncd", "POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 8\r\n\r\nab\r\n\r\ncd"},
		{"CRLF with a correct value is unchanged", "POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc", "POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc"},
		{"CRLF with a stale value", "POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 9\r\n\r\nabc", "POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc"},
		{"no separator is unchanged", "GET / HTTP/1.1\r\nHost: h", "GET / HTTP/1.1\r\nHost: h"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := UpdateContentLength([]byte(tt.message))
			if err != nil {
				t.Fatalf("UpdateContentLength: %v", err)
			}
			if string(got) != tt.want {
				t.Fatalf("\n got %q\nwant %q", got, tt.want)
			}
		})
	}
}

// A document nested in a parameter is not an HTTP message: a blank line inside
// it must never be read as a header/body separator.
func TestNestedDocumentWithBlankLineGetsNoContentLength(t *testing.T) {
	docs := []struct{ name, doc string }{
		{"json with a CRLF blank line", "{\"a\":\"x\",\r\n\r\n\"b\":\"y\"}"},
		{"json with an LF blank line", "{\"a\":\"x\",\n\n\"b\":\"y\"}"},
		{"xml with an LF blank line", "<r>\n\n<a>x</a></r>"},
	}
	for _, d := range docs {
		t.Run(d.name, func(t *testing.T) {
			body := "data=" + EncodeQueryValue(d.doc)
			raw := []byte("POST /a HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\n" +
				fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body)) + body)
			points, err := CreateAllInsertionPoints(raw, true)
			if err != nil {
				t.Fatalf("CreateAllInsertionPoints: %v", err)
			}
			nested := 0
			for _, ip := range points {
				nip, ok := ip.(*NestedInsertionPoint)
				if !ok {
					continue
				}
				nested++
				if child := nip.getChildEncodedValue([]byte("P")); bytes.Contains(child, []byte("Content-Length")) {
					t.Errorf("child %q: a Content-Length line was written into the document: %q", nip.Name(), child)
				}
				built := nip.BuildRequest([]byte("P"))
				if n := bytes.Count(built, []byte("Content-Length")); n != 1 {
					t.Errorf("child %q: built request mentions Content-Length %d times, want 1: %q", nip.Name(), n, built)
				}
			}
			if nested == 0 {
				t.Fatal("no nested insertion points discovered")
			}
		})
	}
}
