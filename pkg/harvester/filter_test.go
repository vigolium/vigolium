package harvester

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestCaptureFilter_Query(t *testing.T) {
	f := CaptureFilter{From: "2015", To: "201612", MatchStatus: []string{"200", "403"}, DropMIME: []string{"image/*", "image/svg+xml"}}
	assert.Equal(t, "&from=2015&to=201612&filter=statuscode%3A%28200%7C403%29%24&filter=%21mimetype%3A%28image%2F.%2A%7Cimage%2Fsvg%5C%2Bxml%29%24", f.query(waybackCDX))
	assert.Equal(t, "&filter=~status%3A%28200%29%24", CaptureFilter{MatchStatus: []string{"200"}}.query(pywbCDX))
	assert.Empty(t, CaptureFilter{}.query(pywbCDX))
}

func TestCaptureFilter_Validate(t *testing.T) {
	for _, f := range []CaptureFilter{
		{From: "20"}, {To: "201613"}, {From: "2020", To: "201912"}, {MatchStatus: []string{"2xx"}}, {DropMIME: []string{"html"}},
	} {
		assert.Error(t, f.Validate(), "%+v", f)
	}
	assert.NoError(t, CaptureFilter{From: "201903", To: "2019", MatchMIME: []string{"text/*"}}.Validate())
}

func TestCaptureFilter_Keeps(t *testing.T) {
	f := CaptureFilter{From: "202601", To: "2026", MatchStatus: []string{"200"}, DropMIME: []string{"image/*"}}
	assert.True(t, f.keeps("2026-12-31T13:59:38.812Z", "200", "text/html"))
	assert.False(t, f.keeps("2025-12-31T13:59:38.812Z", "200", "text/html"))
	assert.False(t, f.keeps("2026-12-31T13:59:38.812Z", "404", "text/html"))
	assert.False(t, f.keeps("2026-12-31T13:59:38.812Z", "200", "image/png"))
	assert.True(t, CaptureFilter{}.keeps("", "", ""))
}

func TestSelectCollections_DateRange(t *testing.T) {
	idx := []ccIndexEntry{
		{ID: "CC-MAIN-2016-50", APIURL: "c", From: "2016-12-02T00:00:00", To: "2016-12-11T00:00:00"},
		{ID: "CC-MAIN-2016-07", APIURL: "b", From: "2016-02-05T00:00:00", To: "2016-02-14T00:00:00"},
		{ID: "CC-MAIN-2015-48", APIURL: "a", From: "2015-11-24T00:00:00", To: "2015-12-02T00:00:00"},
	}
	f := CaptureFilter{To: "201611"}
	assert.Equal(t, []string{"b", "a"}, selectCollections(idx, 0, 2026, f))
	assert.Equal(t, []string{"a"}, selectCollections(idx, -1, 2026, CaptureFilter{To: "2015"}))
}

// A filter the caller sets replaces the default one of the same kind.
func TestWaybackIndexURL_Filter(t *testing.T) {
	c := newWaybackClient()
	c.filter = CaptureFilter{MatchStatus: []string{"404"}}
	u := c.indexURL("example.com", 10, "", true)
	assert.NotContains(t, u, "%21statuscode")
	assert.Contains(t, u, "%21mimetype")
	assert.Contains(t, u, "statuscode%3A%28404%29%24")
}

func TestCommonCrawlSource_StopsAtRefusal(t *testing.T) {
	calls := 0
	s := NewCommonCrawlSource()
	base := ""
	base = serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/info" {
			year := time.Now().Year()
			_, _ = fmt.Fprintf(w, `[{"id":"CC-MAIN-%d-1","cdx-api":"%s/a"},{"id":"CC-MAIN-%d-1","cdx-api":"%s/b"}]`, year, base, year-1, base)
			return
		}
		calls++
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	s.indexURL = base + "/info"
	_, errs := drain(s.Run(context.Background(), "example.com"))
	assert.Len(t, errs, 1)
	_, errs = drain(s.Run(context.Background(), "example.org"))
	assert.Len(t, errs, 1, "a later domain says it was not asked")
	assert.Equal(t, 1, calls)
}

func TestMatchURL(t *testing.T) {
	f := CaptureFilter{MatchURL: []string{"Example", "a.b"}}
	assert.False(t, f.Active(), "every source can apply it")
	assert.True(t, f.keepsURL("https://notion.so/EXAMPLE-1"))
	assert.True(t, f.keepsURL("https://notion.so/a.b"))
	assert.False(t, f.keepsURL("https://notion.so/axb"))
	assert.Equal(t, "&filter="+url.QueryEscape(`original:(?i).*(Example|a\.b).*`), f.query(waybackCDX))
	assert.Equal(t, "&filter="+url.QueryEscape(`~url:(?i).*(Example|a\.b).*`), f.query(pywbCDX))
	assert.Error(t, CaptureFilter{MatchURL: []string{""}}.Validate())
}
