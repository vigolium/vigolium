package surface_scoring

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/modules/modkit"
)

// benchBody is an ordinary page of about n bytes: markup, prose, inline script.
func benchBody(n int) string {
	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html><head><title>Acme - Home</title><meta property=\"og:type\" content=\"website\"></head><body>")
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "<div class=\"card c%d\"><h2>Product Number %d</h2><p>The Quick brown fox jumps over the lazy dog and settles in for the evening.</p><a href=\"/p/%d\">Read more</a></div>\n<script>var x%d={a:1,b:\"two\",c:[1,2,3]};window.dataLayer.push(x%d);</script>\n", i, i, i, i, i)
	}
	b.WriteString(`<form action="/search"><input name="q"></form></body></html>`)
	return b.String()
}

var benchHeaders = map[string]string{
	"Content-Type": "text/html; charset=utf-8", "Server": "nginx", "Date": "Thu, 31 Dec 2026 00:00:00 GMT",
	"Cache-Control": "private, max-age=0", "Vary": "Accept-Encoding", "X-Frame-Options": "DENY",
	"Strict-Transport-Security": "max-age=31536000", "Set-Cookie": "sid=abc; Path=/",
}

func benchScore(b *testing.B, a archetype, run func(*httpmsg.HttpRequestResponse)) {
	item := a.item(b)
	raw := item.Response().Raw()
	req := item.Request()
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// A fresh response each time: the memoized lowercase body is part of the cost.
		b.StopTimer()
		it := httpmsg.NewHttpRequestResponse(req, httpmsg.NewHttpResponse(raw))
		it.Response().Headers()
		b.StartTimer()
		run(it)
	}
}

func BenchmarkIngestScore(b *testing.B) {
	benchPages(b, func(it *httpmsg.HttpRequestResponse) { IngestScore(it) })
}

// BenchmarkIngestRecord is all the CPU work of storing one record: every derived
// column, and the score.
func BenchmarkIngestRecord(b *testing.B) {
	benchPages(b, func(it *httpmsg.HttpRequestResponse) {
		if err := new(database.HTTPRecord).FromHttpRequestResponse(it); err != nil {
			b.Fatal(err)
		}
		IngestScore(it)
	})
}

func benchPages(b *testing.B, run func(*httpmsg.HttpRequestResponse)) {
	jsonBody := `{"items":[` + strings.Repeat(`{"id":1,"name":"Widget"},`, 2600) + `{}]}`
	for _, c := range []struct {
		name string
		a    archetype
	}{
		{"html2k", archetype{headers: benchHeaders, body: benchBody(2 << 10)}},
		{"html64k", archetype{headers: benchHeaders, body: benchBody(64 << 10)}},
		{"html1m", archetype{headers: benchHeaders, body: benchBody(1 << 20)}},
		{"json64k", archetype{headers: jsonCT, body: jsonBody}},
		{"js256k", archetype{req: reqSpec{rawURL: "https://www.shop.example/app.js"}, headers: map[string]string{"Content-Type": "application/javascript"}, body: strings.Repeat("function a(b){return b.Value+1};", 8<<10)}},
		{"err404", archetype{status: 404, headers: benchHeaders, body: page("404 Not Found", "<center>nginx</center>")}},
	} {
		b.Run(c.name, func(b *testing.B) { benchScore(b, c.a, run) })
	}
}

// BenchmarkFlush200k is the end-of-scan pass over a full buffer, without the
// database half (see BenchmarkUpdateSurface in pkg/database for that).
func BenchmarkFlush200k(b *testing.B) {
	const n = 200_000
	resolver := &fakeResolver{byHash: make(map[string]string, n)}
	hashes := make([]string, n)
	for i := range hashes {
		hashes[i] = fmt.Sprintf("hash-%d", i)
		resolver.byHash[hashes[i]] = fmt.Sprintf("uuid-%d", i)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		scanCtx := scanContextWith(nil, resolver)
		scanCtx.SurfaceScoreUpdater = discardUpdater{}
		m := New()
		st := m.scans.Get(scanCtx, newRecordBuffer)
		for j, h := range hashes {
			host := fmt.Sprintf("host%d.example", j/100)
			st.buffers[host] = append(st.buffers[host], bufferedEntry{requestHash: h, signals: Signal(j % 512)})
		}
		scanCtx.TechStack = modkit.NewTechRegistry()
		b.StartTimer()
		m.Flush(scanCtx)
	}
}

type discardUpdater struct{}

func (discardUpdater) UpdateSurface(context.Context, []modkit.SurfaceGroup) error { return nil }
