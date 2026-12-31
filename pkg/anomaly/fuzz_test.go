package anomaly

import "testing"

func FuzzExtractAttributes(f *testing.F) {
	for _, s := range [][2]string{
		{"text/html", "<title>a</title><form><input type=submit value=x></form><a href=/x>y</a>"},
		{"", "\xff\xfe<ht\u023aml>"},
		{"a/b; charset=\"", "<!-- <input"},
	} {
		f.Add(s[0], s[0], s[1], 200)
	}
	f.Fuzz(func(t *testing.T, contentType, header, body string, status int) {
		if len(body) > 1<<15 {
			return
		}
		h := map[string][]string{"Content-Type": {contentType}, "Set-Cookie": {header, ""}, "Location": {header}, "Etag": {}, "Content-Length": {header}}
		if _, err := ExtractAttributesFromRaw(status, body, h); err != nil {
			t.Fatal(err)
		}
		_ = NewMimetypeDetector(h, body)
	})
}
