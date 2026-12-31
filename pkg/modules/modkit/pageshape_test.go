package modkit

import (
	"fmt"
	"strings"
	"testing"
)

const shapeHTML = "text/html; charset=utf-8"

func loginPage(host, token, when string) []byte {
	return []byte(`<!DOCTYPE html><html><head><title>Sign in to ` + host + `</title>
<!-- built ` + when + ` --><meta name="csrf" content="` + token + `"><script nonce="` + token + `">var t="` + token + `";</script></head>
<body class="c-` + token + `"><h1>Welcome to ` + strings.SplitN(host, ".", 2)[0] + `</h1><form action="https://` + host + `/s?t=` + token + `">
<input type="hidden" value="` + token + `"></form><p>Server time: ` + when + `. Ref ` + token + `</p></body></html>`)
}

// TestPageShapeSamePage: what varies between two copies of one page must not
// split them, and NormalizedBodyHash is shown not to be enough.
func TestPageShapeSamePage(t *testing.T) {
	a := loginPage("alpha.example.com", "kQzT-xYbW_a9", "Thu, 31 Dec 2026 10:11:12 GMT")
	b := loginPage("beta-two.example.net", "ZpLmWnOq77Vx", "Fri, 1 Jan 2027 03:04:05 GMT")
	if x, y := PageShape(200, shapeHTML, "", "alpha.example.com", a), PageShape(200, shapeHTML, "", "beta-two.example.net", b); x != y {
		t.Errorf("one page on two hosts has shapes %s and %s", x, y)
	}
	if NormalizedBodyHash(string(a), "/", "https://alpha.example.com/") == NormalizedBodyHash(string(b), "/", "https://beta-two.example.net/") {
		t.Error("NormalizedBodyHash now groups these too: PageShape may be redundant")
	}
}

func TestPageShapeTellsPagesApart(t *testing.T) {
	seen := map[string]string{}
	add := func(name, shape string) {
		if len(shape) != 16 {
			t.Errorf("%s: shape %q is not 16 hex digits", name, shape)
		}
		if other, dup := seen[shape]; dup {
			t.Errorf("%s and %s share a shape", name, other)
		}
		seen[shape] = name
	}
	html := func(status int, body string) string {
		return PageShape(status, shapeHTML, "", "h.example", []byte(body))
	}
	add("spa grafana", html(200, `<html><head><title>Grafana</title></head><body><div id="root"></div></body></html>`))
	add("spa kibana", html(200, `<html><head><title>Kibana</title></head><body><div id="root"></div></body></html>`))
	add("same page, 403", html(403, `<html><head><title>Kibana</title></head><body><div id="root"></div></body></html>`))
	add("extra form", html(200, `<html><head><title>Kibana</title></head><body><div id="root"></div><form></form></body></html>`))
	add("empty 200", html(200, ""))
	add("empty 204", html(204, ""))
	add("json error", PageShape(200, "application/json", "", "h.example", []byte(`{"error":"unauthorized"}`)))
	add("json items", PageShape(200, "application/json", "", "h.example", []byte(`{"items":[]}`)))
	add("redirect login", PageShape(302, shapeHTML, "/login", "h.example", nil))
	add("redirect home", PageShape(302, shapeHTML, "/home", "h.example", nil))
	add("redirect idp", PageShape(302, shapeHTML, "https://login.okta.com/x", "h.example", nil))
	add("js a", PageShape(200, "application/javascript", "", "h.example", []byte("var a=1")))
	add("js b", PageShape(200, "application/javascript", "", "h.example", []byte("var a=2")))
}

func TestPageShapeOtherVariation(t *testing.T) {
	same := func(name, a, b string) {
		t.Helper()
		if a != b {
			t.Errorf("%s: %s != %s", name, a, b)
		}
	}
	js := "application/json"
	same("json ids and times",
		PageShape(404, js, "", "a.example", []byte(`{"message":"no Route matched","request_id":"9f0a11","ts":1767170000}`)),
		PageShape(404, js, "", "b.example", []byte(`{"message":"no Route matched","request_id":"77bbe2","ts":1767179999}`)))
	same("redirect to own host",
		PageShape(301, "", "https://a.example/?s=1", "a.example", nil), PageShape(301, "", "https://www.b.example/", "www.b.example", nil))
	same("ray id",
		PageShape(403, shapeHTML, "", "a.example", []byte("<p>Access Denied. Reference #18.abc</p>")),
		PageShape(403, shapeHTML, "", "a.example", []byte("<p>Access Denied. Reference #18.9ff01</p>")))
}

func TestPageShapeTruncatedInput(t *testing.T) {
	page := string(loginPage("a.example", "tok3n", "Thu"))
	for i := range page {
		PageShape(200, shapeHTML, "", "a.example", []byte(page[:i])) // must not panic
		PageShape(200, "application/json", "", "", []byte(`{"a\`+page[:i]))
	}
}

func BenchmarkPageShape(b *testing.B) {
	var sb strings.Builder
	for i := 0; sb.Len() < 64<<10; i++ {
		fmt.Fprintf(&sb, "<div class=\"card c%d\"><h2>Product Number %d</h2><p>The Quick brown fox jumps over the lazy dog.</p><script>var x=%d;</script></div>\n", i, i, i)
	}
	body := []byte(sb.String())
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		PageShape(200, shapeHTML, "", "shop.example.com", body)
	}
}

func BenchmarkNormalizedBodyHash64k(b *testing.B) {
	body := strings.Repeat("<div class=\"card\"><p>The Quick brown fox jumps over 123456 lazy dogs.</p></div>\n", 820)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		NormalizedBodyHash(body, "/", "https://shop.example.com/")
	}
}
