package spider

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// FuzzExtract runs the whole extraction pipeline on a response a scanned
// target controls: its headers and its body.
func FuzzExtract(f *testing.F) {
	for _, s := range []struct{ ct, header, body string }{
		{"text/html", "0; url=/next", `<a href="/a?b=c">x</a><meta http-equiv="refresh" content="0; url=http://h/x"><!-- http://h/c -->`},
		// Lower-casing these runes changes their byte length.
		{"text/html", strings.Repeat("\u023a", 9) + "url=x", `<meta http-equiv="refresh" content="` + strings.Repeat("\u023a", 9) + `url=x">`},
		{"text/html", strings.Repeat("\xff", 9) + "url='x", `<meta http-equiv="refresh" content="` + strings.Repeat("\xff", 9) + `url=/x">`},
		{"application/javascript", "url='", "fetch('/api/v1/'+x);var a=\"http://h/\\u0041\\x4\";`${a}/b`//"},
		{"text/html", "", `<form action="?x" method=post><select name=a><option>1<option>2</select><input type=radio name=r value=1><input type=file name=f><button name=b>`},
		{"text/html", "", `<img srcset="a 1x, ,b" src="//h/:"><base href="::"><script>location='/x'</script><div onclick="open('/y')">`},
		{"text/plain", "", "User-agent: *\nDisallow: /a*$ # c\nAllow:\nSitemap: http://h/s.xml"},
	} {
		f.Add(s.ct, s.header, []byte(s.body), "/robots.txt")
	}
	coordinator := NewExtractorFactory(NewURLResolver()).CreateCoordinator()
	f.Fuzz(func(t *testing.T, ct, header string, body []byte, path string) {
		if len(body) > 1<<16 {
			return
		}
		base := &url.URL{Scheme: "http", Host: "h", Path: path}
		h := http.Header{
			"Content-Type":     {ct},
			"Refresh":          {header},
			"Link":             {header, `<` + header + `>; rel="canonical"`},
			"Location":         {header},
			"Content-Location": {header},
		}
		res, err := coordinator.extractInternal(context.Background(), base, NewHTTPResponse(base, h, body, 0))
		if err != nil {
			return
		}
		for _, l := range res.DiscoveredLinks {
			if l == nil || l.URL == nil {
				t.Fatal("extracted a link without a URL")
			}
		}
	})
}

func FuzzParseSitemap(f *testing.F) {
	for _, s := range []string{
		"",
		"http://h/a\nhttp://h/b",
		`<?xml version="1.0"?><urlset><url><loc>http://h/a</loc></url></urlset>`,
		`<sitemapindex><sitemap><loc><![CDATA[http://h/s.xml]]></loc></sitemap></sitemapindex>`,
		`<!DOCTYPE x [<!ENTITY a "b">]><urlset><loc>&a;</loc>`,
		"\x1f\x8b\x08\x00",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		_, _ = ParseSitemap(bytes.NewReader(body), func(SitemapKind, string) bool { return true })
		u := &url.URL{Scheme: "http", Host: "h", Path: "/robots.txt"}
		_ = NewRobotsTxtParser(NewURLResolver()).SitemapURLs(u, body)
	})
}
