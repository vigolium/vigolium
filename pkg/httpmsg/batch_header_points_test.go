package httpmsg

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A batch build places header points too: an existing header is replaced, a
// missing one is added, and the result is the same on every call.
func TestBuildRequestWithPayloads_HeaderPoints(t *testing.T) {
	raw := []byte("POST /?id=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: ua\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\na=1")
	points, err := CreateAllInsertionPoints(raw, false)
	if err != nil {
		t.Fatalf("CreateAllInsertionPoints: %v", err)
	}
	payloads := PayloadMap{}
	for _, ip := range points {
		switch {
		case ip.Type() == INS_HEADER && (ip.Name() == "User-Agent" || ip.Name() == "X-Real-IP" || ip.Name() == "X-Forwarded-For"):
			payloads[ip] = []byte("EVIL")
		case ip.Type() == INS_PARAM_URL && ip.Name() == "id", ip.Type() == INS_PARAM_BODY && ip.Name() == "a":
			payloads[ip] = []byte("LONGER")
		}
	}
	if len(payloads) != 5 {
		t.Fatalf("selected %d points, want 5", len(payloads))
	}
	want := "POST /?id=LONGER HTTP/1.1\r\nHost: example.com\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 8\r\n" +
		"User-Agent: EVIL\r\nX-Forwarded-For: EVIL\r\nX-Real-IP: EVIL\r\n\r\na=LONGER"
	for i := 0; i < 20; i++ {
		built, err := BuildRequestWithPayloads(raw, payloads)
		if err != nil {
			t.Fatalf("BuildRequestWithPayloads: %v", err)
		}
		if len(built) != 1 || string(built[0]) != want {
			t.Fatalf("call %d:\n got %q\nwant %q", i, built, want)
		}
	}
}

// A point the batch builder cannot place is an error, not a request that
// silently lacks the payload.
func TestBuildRequestWithPayloads_UnsupportedPointIsAnError(t *testing.T) {
	raw := []byte("POST / HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\na=1")
	points, err := CreateInsertionPoints(raw, InsertionPointOptions{EntireBody: true})
	if err != nil {
		t.Fatalf("CreateInsertionPoints: %v", err)
	}
	for _, ip := range points {
		if ip.Type() != INS_ENTIRE_BODY {
			continue
		}
		built, err := BuildRequestWithPayloads(raw, PayloadMap{ip: []byte("x")})
		if err == nil {
			t.Fatalf("BuildRequestWithPayloads accepted a point it cannot place and returned %q", built)
		}
		if !strings.Contains(err.Error(), "cannot be combined in a batch build") {
			t.Fatalf("error = %v", err)
		}
		return
	}
	t.Fatal("no entire-body insertion point")
}

// The filename attribute belongs to the header line being parsed; looking for
// it must not walk the rest of the request once per part.
func TestParseMultipartBody_FilenameSearchStaysOnItsLine(t *testing.T) {
	const boundary = "----B"
	var b strings.Builder
	const fields = 4000
	for i := 0; i < fields; i++ {
		fmt.Fprintf(&b, "--%s\r\nContent-Disposition: form-data; name=\"f%d\"\r\n\r\nv%d\r\n", boundary, i, i)
	}
	fmt.Fprintf(&b, "--%s\r\nContent-Disposition: form-data; name=\"up\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--%s--\r\n", boundary, boundary)
	request := []byte("POST /u HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=" + boundary + "\r\n\r\n" + b.String())

	start := time.Now()
	params, err := ParseMultipartBody(request, FindBodyOffset(request), boundary)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ParseMultipartBody: %v", err)
	}
	filenames := 0
	for _, p := range params {
		if p.Type() == ParamMultipartAttr && p.Name() == "filename" {
			filenames++
			if p.Value() != "a.txt" {
				t.Errorf("filename = %q, want a.txt", p.Value())
			}
		}
	}
	if filenames != 1 {
		t.Errorf("filename params = %d, want 1 (only the file part has one)", filenames)
	}
	if len(params) != fields+2 {
		t.Errorf("params = %d, want %d", len(params), fields+2)
	}
	// The scan used to restart from each part to the end of the request: about
	// a second for this body. Linear is about a millisecond.
	if elapsed > 300*time.Millisecond {
		t.Errorf("parsing %d parts took %v; the filename search is scanning past its header line again", fields, elapsed)
	}
}
