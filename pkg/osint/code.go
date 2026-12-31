package osint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"
)

// CodeSources are the sources CodeSearch asks by default.
var CodeSources = []string{"grepapp", "github"}

// CodeMatch is one file in a public repository that contains the query.
type CodeMatch struct {
	Repo    string `json:"repo"`
	Path    string `json:"path"`
	URL     string `json:"url"`
	Snippet string `json:"snippet"`
	Source  string `json:"source"`
	Query   string `json:"query"`
}

// CodeClient answers CodeSearch. The URLs are overridable for tests.
type CodeClient struct {
	http     *http.Client
	pages    *PageFetcher
	tokens   []string // GitHub
	pageWait time.Duration

	grepappURL, githubURL string
}

// NewCodeClient returns a client for the public services. GitHub's code search
// needs a token; without one that source reports an error.
func NewCodeClient(client *http.Client, pages *PageFetcher, githubTokens []string) *CodeClient {
	return &CodeClient{
		http: client, pages: pages, tokens: githubTokens, pageWait: 2 * time.Second,
		grepappURL: "https://grep.app", githubURL: "https://api.github.com",
	}
}

var errNoGitHubToken = errors.New("needs a token: set GITHUB_TOKEN, or `github` in subfinder's provider-config.yaml")

// CodeSearch looks for each query in public repositories, reading up to maxPages
// result pages per source.
func (c *CodeClient) CodeSearch(ctx context.Context, queries, sources []string, maxPages int) (*Result[CodeMatch], error) {
	selected, unknown := pick(CodeSources, sources)
	if unknown != "" {
		return nil, fmt.Errorf("unknown source %q (want %s)", unknown, strings.Join(CodeSources, ", "))
	}
	var (
		mu   sync.Mutex
		seen = map[string]bool{}
		out  = []CodeMatch{}
	)
	var tasks []task
	for _, s := range selected {
		fetch := c.grepapp
		if s == "github" {
			fetch = c.github
		}
		// One task per source: both services rate limit tightly, so their queries
		// run in turn.
		tasks = append(tasks, task{source: s, run: func(ctx context.Context) error {
			for i, q := range queries {
				if i > 0 && !sleep(ctx, c.pageWait) {
					return ctx.Err()
				}
				if err := fetch(ctx, q, maxPages, func(m CodeMatch) {
					m.Source, m.Query = s, q
					mu.Lock()
					defer mu.Unlock()
					if key := s + "\x00" + q + "\x00" + m.URL; !seen[key] {
						seen[key] = true
						out = append(out, m)
					}
				}); err != nil {
					return err
				}
			}
			return nil
		}})
	}
	errs := runTasks(ctx, tasks, newRedactor(map[string][]string{"github": c.tokens}))
	slices.SortStableFunc(out, func(a, b CodeMatch) int {
		return strings.Compare(a.Query+"\x00"+a.Repo+"\x00"+a.Path+a.Source, b.Query+"\x00"+b.Repo+"\x00"+b.Path+b.Source)
	})
	return &Result[CodeMatch]{Items: out, Sources: taskSources(tasks), Errors: errs}, nil
}

func (c *CodeClient) grepapp(ctx context.Context, query string, maxPages int, emit func(CodeMatch)) error {
	got := 0
	for page := 1; page <= maxPages; page++ {
		if page > 1 && !sleep(ctx, c.pageWait) {
			return ctx.Err()
		}
		u := c.grepappURL + "/api/search?" + url.Values{"q": {query}, "page": {fmt.Sprint(page)}}.Encode()
		body, err := c.pages.Get(ctx, u, jsonDocument)
		if err != nil {
			return err
		}
		var d struct {
			Hits struct {
				Total int `json:"total"`
				Hits  []struct {
					Repo    grepappText `json:"repo"`
					Branch  grepappText `json:"branch"`
					Path    grepappText `json:"path"`
					Content struct {
						Snippet string `json:"snippet"`
					} `json:"content"`
				} `json:"hits"`
			} `json:"hits"`
		}
		if err := json.Unmarshal([]byte(body), &d); err != nil {
			return fmt.Errorf("unexpected answer: %w", err)
		}
		for _, h := range d.Hits.Hits {
			repo, path := string(h.Repo), string(h.Path)
			emit(CodeMatch{
				Repo: repo, Path: path, Snippet: snippetText(h.Content.Snippet),
				URL: (&url.URL{Scheme: "https", Host: "github.com", Path: "/" + repo + "/blob/" + string(h.Branch) + "/" + path}).String(),
			})
		}
		got += len(d.Hits.Hits)
		if len(d.Hits.Hits) == 0 || got >= d.Hits.Total {
			return nil
		}
	}
	return nil
}

// grepappText is a field the API has served both as "x" and as {"raw": "x"}.
type grepappText string

func (t *grepappText) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*t = grepappText(s)
		return nil
	}
	var o struct {
		Raw string `json:"raw"`
	}
	if err := json.Unmarshal(b, &o); err != nil {
		return err
	}
	*t = grepappText(o.Raw)
	return nil
}

// snippetText turns grep.app's highlighted HTML table into plain lines.
func snippetText(s string) string {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(s))
	if err != nil {
		return ""
	}
	var lines []string
	doc.Find("pre").Each(func(_ int, p *goquery.Selection) { lines = append(lines, strings.TrimRight(p.Text(), " \n")) })
	if len(lines) == 0 {
		return strings.TrimSpace(doc.Text())
	}
	return strings.Join(lines, "\n")
}

func (c *CodeClient) github(ctx context.Context, query string, maxPages int, emit func(CodeMatch)) error {
	if len(c.tokens) == 0 {
		return errNoGitHubToken
	}
	const perPage = 100
	for page := 1; page <= maxPages; page++ {
		if page > 1 && !sleep(ctx, c.pageWait) {
			return ctx.Err()
		}
		var d struct {
			Items []struct {
				Path       string `json:"path"`
				HTMLURL    string `json:"html_url"`
				Repository struct {
					FullName string `json:"full_name"`
				} `json:"repository"`
				TextMatches []struct {
					Fragment string `json:"fragment"`
				} `json:"text_matches"`
			} `json:"items"`
		}
		u := c.githubURL + "/search/code?" + url.Values{
			// Quoted, so a domain or key prefix is matched as one string.
			"q": {`"` + strings.ReplaceAll(query, `"`, `\"`) + `"`}, "per_page": {fmt.Sprint(perPage)}, "page": {fmt.Sprint(page)},
		}.Encode()
		if err := getJSON(ctx, c.http, u, map[string]string{
			"Accept": "application/vnd.github.text-match+json", "Authorization": "Bearer " + c.tokens[0],
		}, &d); err != nil {
			return err
		}
		for _, it := range d.Items {
			m := CodeMatch{Repo: it.Repository.FullName, Path: it.Path, URL: it.HTMLURL}
			for i, t := range it.TextMatches {
				if i > 0 {
					m.Snippet += "\n"
				}
				m.Snippet += t.Fragment
			}
			emit(m)
		}
		// GitHub serves at most 1,000 results.
		if len(d.Items) < perPage || page*perPage >= 1000 {
			return nil
		}
	}
	return nil
}

// sleep waits d, or reports false when ctx ends first.
func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}
