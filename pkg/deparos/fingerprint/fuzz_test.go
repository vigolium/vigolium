package fingerprint

import (
	"net/http"
	"net/url"
	"testing"
)

func FuzzSampleFromResponse(f *testing.F) {
	for _, s := range [][3]string{
		{"http://h/abcdef/x?q=longvalue", "text/html", "<title>abcdef</title><a href=/abcdef/x>longvalue</a>"},
		{"http://h/%C8%BA%C8%BA%C8%BA", "text/plain", "\u023a\u023a\u023a \xff"},
		{"http://h/%25%zz", "", ""},
	} {
		f.Add(s[0], s[1], s[2], []byte(s[2]), 200)
	}
	f.Fuzz(func(t *testing.T, rawURL, contentType, header string, body []byte, status int) {
		u, err := url.Parse(rawURL)
		if err != nil || len(body) > 1<<15 {
			return
		}
		h := http.Header{"Content-Type": {contentType}, "Set-Cookie": {header, "=", ""}, "Location": {header}, "Retry-After": {header}}
		_ = NewSampleFromParts(u, status, h, body)
		_ = IsThrottledResponse(status, h, body)
		_ = NormalizeBody(body, u)
	})
}
