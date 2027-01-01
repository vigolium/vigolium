package osint

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func webSearch(t *testing.T, query, engine string, maxPages int, handler http.HandlerFunc) *Result[WebHit] {
	t.Helper()
	pages := NewPageFetcher(5*time.Second, "", false, "")
	pages.client = &http.Client{Transport: everyHost{handler}}
	res, err := WebSearch(context.Background(), pages, []string{query}, []string{engine}, maxPages, nil)
	require.NoError(t, err)
	return res
}

// Result links are unwrapped from the engine's own address, and its other links
// are not results.
func TestWebResults(t *testing.T) {
	for engine, tc := range map[string]struct{ link, want string }{
		"google":     {"/url?q=https://a.example.com/x%3Fy%3D1&sa=U", "https://a.example.com/x?y=1"},
		"bing":       {"https://www.bing.com/ck/a?!&p=1&u=a1aHR0cHM6Ly9jaGF0Z3B0LmNvbS9vdmVydmlldy8&ntb=1", "https://chatgpt.com/overview/"},
		"duckduckgo": {"//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2F&rut=1", "https://example.com/"},
		"yahoo":      {"https://r.search.yahoo.com/_ylt=A/RV=2/RE=1/RO=10/RU=https%3a%2f%2fexample.com%2fdocs/RK=2/RS=x", "https://example.com/docs"},
		"mojeek":     {"https://example.com/#top", "https://example.com/"},
	} {
		body := fmt.Sprintf(`<style>.a{}</style><h2><a href="/settings">Settings</a></h2><li><h2><a href="%s">A <b>title</b></a></h2>
			<p>%s</p></li><li><h2><a href="https://example.org/b">Other</a></h2></li><a href="https://example.net/">no title</a>`,
			tc.link, "A description that is long enough to be told apart from the title of the result it is under.")
		for _, e := range webEngines {
			if e.name != engine {
				continue
			}
			hits, _ := e.results(body)
			require.Len(t, hits, 2, engine)
			assert.Equal(t, tc.want, hits[0].URL, engine)
			assert.Equal(t, "A title", hits[0].Title, engine)
			assert.Contains(t, hits[0].Snippet, "A description", engine)
		}
	}
}

func TestWebSearch(t *testing.T) {
	page := func(links ...string) string {
		out := ""
		for _, l := range links {
			out += `<div><h2><a href="` + l + `">T</a></h2></div>`
		}
		return out
	}
	// Pages are read until one has nothing new.
	var asked []string
	res := webSearch(t, "q", "mojeek", 5, func(w http.ResponseWriter, r *http.Request) {
		s := r.URL.Query().Get("s")
		asked = append(asked, s)
		_, _ = fmt.Fprint(w, map[string]string{"": page("https://a.example/1"), "11": page("https://a.example/2")}[s]+page("https://a.example/1"))
	})
	require.Empty(t, res.Errors)
	assert.Equal(t, []string{"", "11", "21"}, asked)
	assert.Len(t, res.Items, 2)

	// An engine that drops "site:" gives results from elsewhere.
	res = webSearch(t, `"x" site:pastebin.com`, "bing", 1, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, page("https://example.com/", "https://notpastebin.com/a"))
	})
	assert.Empty(t, res.Items)
	require.Len(t, res.Errors, 1)
	assert.Contains(t, res.Errors[0].Error, "ignored the site: filter")
	res = webSearch(t, `"x" site:pastebin.com`, "bing", 1, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, page("https://example.com/", "https://pastebin.com/a"))
	})
	assert.Empty(t, res.Errors)
	assert.Len(t, res.Items, 1)

	// No results is an answer; a bot check is not.
	res = webSearch(t, "q", "bing", 1, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "<p>There are no results for q</p>")
	})
	assert.Empty(t, res.Errors)
	for _, body := range []string{"Our systems have detected unusual traffic from your computer network", "<script>x='no results found'</script>", ""} {
		res = webSearch(t, "q", "google", 1, func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, body) })
		require.Len(t, res.Errors, 1, body)
		assert.Contains(t, res.Errors[0].Error, "bot check")
	}

	// What an engine hides is said.
	res = webSearch(t, "q", "brave", 1, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, page("https://a.example/")+`<a href="/go/v1/0123456789012345678901234567890123456789x"><div class="title">T</div></a>`)
	})
	assert.Len(t, res.Items, 1)
	require.Len(t, res.Errors, 1)
	assert.Contains(t, res.Errors[0].Error, "kept the addresses")
}
