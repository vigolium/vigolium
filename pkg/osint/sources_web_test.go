package osint

import (
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

// isSite reports whether r carries the site: query, in its URL or body.
func isSite(r *http.Request) bool {
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		return strings.Contains(string(b), "site:example.com")
	}
	return strings.Contains(r.URL.RawQuery, "site%3Aexample.com")
}

func TestWebSearchSources(t *testing.T) {
	const siteHost, quoteHost = "a.example.com", "b.example.com"
	tests := []struct {
		name string
		keys []string
		// header must carry the key; "" when the source has none or takes it in the URL.
		header string
		// hit is an answer with %s where a host goes, empty one without results.
		hit, empty string
		// refused are answers that must be errors.
		refused []string
	}{
		{"brave", []string{"k"}, "X-Subscription-Token",
			`{"type":"search","query":{"more_results_available":false},"web":{"results":[{"title":"x","url":"https://%s/p","description":"d","extra_snippets":["s"]}]}}`,
			`{"type":"search","query":{"more_results_available":false}}`, []string{`{"error":{"code":"QUOTA"}}`}},
		{"searchapi", []string{"k"}, "Authorization",
			`{"search_metadata":{"id":"1"},"organic_results":[{"title":"x","link":"https://www.google.com/goto?url=tok","displayed_link":"https://%s › docs"}]}`,
			`{"search_metadata":{"id":"1"},"error":"Google hasn't returned any results for this query."}`, []string{`{"error":"out of searches"}`}},
		{"serply", []string{"k"}, "X-Api-Key",
			`{"results":[{"title":"x","link":"https://%s/","description":"d"}]}`, `{"results":[]}`, []string{`{"detail":"no credits"}`}},
		{"specstream", []string{"k"}, "Authorization",
			`{"data":{"sources":[{"url":"https://%s/","title":"x","snippet":"y"}],"next_page":null}}`, `{"data":{"sources":[]}}`, []string{`{"error":{"code":"x"}}`}},
		{"outcrawl", []string{"k"}, "Authorization",
			`{"hits":[{"url":"https://%s/","title":"x","snippet":"y"}]}`, `{"hits":[]}`, []string{`{"code":"x","message":"no credits"}`}},
		{"mojeek", []string{"k"}, "",
			`{"response":{"status":"OK","results":[{"url":"https:\/\/%s\/","title":"x","desc":"y"}]}}`, `{"response":{"status":"OK","results":[]}}`,
			[]string{`{"response":{"status":"ERROR: Daily Limit Reached"}}`, `{"response":{"status":"ERROR: x","results":[]}}`, `{}`}},
		{"mojeek", nil, "",
			`<a href="https://blog.mojeek.com/">blog</a><ul class="results-standard"><li><a class="ob" href="https://%s/x">x</a></li></ul>`,
			`<p>No results found</p>`, []string{`<a href="https://blog.mojeek.com/">blog</a><p>Access denied</p>`}},
		{"yahoo", nil, "",
			`<a href="https://r.search.yahoo.com/_ylt=A/RV=2/RE=1/RO=10/RU=https%%3a%%2f%%2f%s%%2fx/RK=2/RS=z-">x</a>`,
			`<p>We did not find results for: x</p>`, []string{`<p>verify you are human</p>`}},
		{"baidu", nil, "",
			`<div class="result c-container" mu="https://%s/x">x</div>`, `<p>很抱歉，没有找到与“x”相关的网页。</p>`, []string{`<title>百度安全验证</title>`}},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s keys=%d", tt.name, len(tt.keys)), func(t *testing.T) {
			got, err := askSource(t, tt.name, tt.keys, func(r *http.Request) (int, string) {
				if tt.header != "" {
					if v := r.Header.Get(tt.header); v != "k" && v != "Bearer k" {
						t.Errorf("%s = %q", tt.header, v)
					}
				}
				if isSite(r) {
					return 200, fmt.Sprintf(tt.hit, siteHost)
				}
				return 200, fmt.Sprintf(tt.hit, quoteHost)
			})
			if want := []string{siteHost, quoteHost}; err != nil || !slices.Equal(got, want) {
				t.Errorf("got %v, %v; want %v", got, err, want)
			}
			if got, err := askSource(t, tt.name, tt.keys, func(*http.Request) (int, string) { return 200, tt.empty }); err != nil || len(got) > 0 {
				t.Errorf("no results: got %v, %v", got, err)
			}
			for _, body := range tt.refused {
				// The site: query works, the next is refused: its hosts stay.
				got, err := askSource(t, tt.name, tt.keys, func(r *http.Request) (int, string) {
					if isSite(r) {
						return 200, fmt.Sprintf(tt.hit, siteHost)
					}
					return 200, body
				})
				if err == nil || !slices.Equal(got, []string{siteHost}) {
					t.Errorf("refusal %s: got %v, %v", body, got, err)
				}
			}
			if _, err := askSource(t, tt.name, tt.keys, func(*http.Request) (int, string) { return 429, "" }); statusCode(err) != 429 {
				t.Errorf("429: %v", err)
			}
		})
	}
}

func TestWebSearchPaging(t *testing.T) {
	// Full pages up to the third, which is short.
	page := func(n int, hit string) string {
		var hits []string
		for i := range map[bool]int{true: searchPageSize, false: 1}[n < 2] {
			hits = append(hits, fmt.Sprintf(hit, fmt.Sprintf("p%d-%d.example.com", n, i)))
		}
		return strings.Join(hits, ",")
	}
	for _, tt := range []struct{ name, param, first, second, hit, answer string }{
		{"brave", "offset", "0", "1", `{"url":"https://%s/"}`, `{"query":{"more_results_available":MORE},"web":{"results":[ROWS]}}`},
		{"serply", "start", "0", "10", `{"link":"https://%s/"}`, `{"results":[ROWS]}`},
		{"specstream", "page", "1", "2", `{"url":"https://%s/"}`, `{"data":{"sources":[ROWS]}}`},
		{"mojeek", "s", "1", "11", `{"url":"https://%s/"}`, `{"response":{"status":"OK","results":[ROWS]}}`},
		{"searchapi", "page", "1", "2", `{"link":"https://%s/"}`, `{"search_metadata":{},"organic_results":[ROWS],"pagination":{"next":"NEXT"}}`},
	} {
		var asked []string
		got, err := askSource(t, tt.name, []string{"k"}, func(r *http.Request) (int, string) {
			n := 0
			if isSite(r) {
				n = len(asked)
				asked = append(asked, r.URL.Query().Get(tt.param))
			} else {
				n = 2
			}
			next := map[bool]string{true: "https://next"}[n < 2]
			return 200, strings.NewReplacer("ROWS", page(n, tt.hit), "MORE", fmt.Sprint(n < 2), "NEXT", next).Replace(tt.answer)
		})
		if err != nil || len(got) != 2*searchPageSize+1 || len(asked) != 3 || asked[0] != tt.first || asked[1] != tt.second {
			t.Errorf("%s: %d hosts, asked %v, %v", tt.name, len(got), asked, err)
		}
	}
}

// A result page repeated past the end stops the paging.
func TestResultPagesStopOnRepeat(t *testing.T) {
	calls := 0
	got, err := askSource(t, "baidu", nil, func(*http.Request) (int, string) {
		calls++
		return 200, `<div mu="https://a.example.com/">sub.<em>example.com</em></div>`
	})
	if err != nil || calls != 4 || !slices.Equal(got, []string{"a.example.com", "sub.example.com"}) {
		t.Errorf("got %v after %d requests, %v", got, calls, err)
	}
	if _, err := askSource(t, "yahoo", nil, func(*http.Request) (int, string) { return 307, "" }); err == nil || !strings.Contains(err.Error(), "bot check") {
		t.Errorf("redirect: %v", err)
	}
}

// Serply answers a passing failure with an empty list.
func TestSerplyAsksAgainWhenEmpty(t *testing.T) {
	var calls atomic.Int32
	got, err := askSource(t, "serply", []string{"k"}, func(*http.Request) (int, string) {
		if calls.Add(1) == 1 {
			return 200, `{"results":[]}`
		}
		return 200, `{"results":[{"link":"https://a.example.com/"}]}`
	})
	if err != nil || calls.Load() != 3 || !slices.Equal(got, []string{"a.example.com"}) {
		t.Errorf("got %v after %d requests, %v", got, calls.Load(), err)
	}
}

func TestDuckDuckGo(t *testing.T) {
	got, err := askSource(t, "duckduckgo", nil, func(*http.Request) (int, string) {
		return 202, `{"Abstract":"","Results":[{"FirstURL":"https:\/\/www.example.com\/","Text":"Official site"}],"RelatedTopics":[{"Topics":[{"FirstURL":"https:\/\/dev.example.com"}]}]}`
	})
	if err != nil || !slices.Equal(got, []string{"dev.example.com", "www.example.com"}) {
		t.Errorf("got %v, %v", got, err)
	}
	if _, err := askSource(t, "duckduckgo", nil, func(*http.Request) (int, string) { return 200, `{"error":"rate limit"}` }); err == nil {
		t.Error("a refusal must be an error")
	}
}

func TestSourcegraphHosts(t *testing.T) {
	got, err := askSource(t, "sourcegraph", nil, func(r *http.Request) (int, string) {
		if q := r.URL.Query().Get("q"); !strings.Contains(q, `".example.com"`) || !strings.Contains(q, "count:5000") {
			t.Errorf("q = %s", q)
		}
		return 200, "event: matches\n" +
			`data: [{"type":"content","repository":"github.com/o/r","path":"hosts/c.example.com.yml","lineMatches":[{"line":"url: https://api.example.com/v1"}]}]` +
			"\n\nevent: progress\n" + `data: {"done":true,"skipped":[{"title":"shards timed out","severity":"warn"}]}` + "\n\n"
	})
	if err == nil || !strings.Contains(err.Error(), "partial") || !slices.Equal(got, []string{"api.example.com"}) {
		t.Errorf("got %v, %v", got, err)
	}
}
