package osint

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vigolium/vigolium/pkg/modules/infra/mcp"
)

// CodeSources are the sources CodeSearch asks by default.
var CodeSources = codeSourceNames()

// CodeMatch is one public file, page or package that contains the query. A row
// without a path is a repository, package or image whose name or description
// mentions it.
type CodeMatch struct {
	// Repo is the repository, or what the source has instead: a gist, a package
	// with its version, an image, an extension.
	Repo    string `json:"repo"`
	Path    string `json:"path"`
	URL     string `json:"url"`
	Snippet string `json:"snippet"`
	Source  string `json:"source"`
	Query   string `json:"query"`
}

// collector keeps the first item of each key and shows it to on, when set, one at
// a time.
type collector[T any] struct {
	mu    sync.Mutex
	seen  map[string]bool
	items []T
	on    func(T)
}

func newCollector[T any](on func(T)) *collector[T] {
	return &collector[T]{seen: map[string]bool{}, items: []T{}, on: on}
}

// add reports whether key was new.
func (c *collector[T]) add(key string, item T) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen[key] {
		return false
	}
	c.seen[key] = true
	c.items = append(c.items, item)
	if c.on != nil {
		c.on(item)
	}
	return true
}

// GitHubTokens returns the tokens for GitHub's code search: GITHUB_TOKEN, else
// the github entry of subfinder's config.
func GitHubTokens(cfg *ToolConfig) []string {
	if t := os.Getenv("GITHUB_TOKEN"); t != "" {
		return []string{t}
	}
	return SubfinderKeys(cfg)["github"]
}

// CodeClient answers CodeSearch. The URLs are overridable for tests.
type CodeClient struct {
	http     *http.Client
	tokens   []string // GitHub
	pageWait time.Duration

	grepappURL, githubURL, sourcegraphURL string
}

// NewCodeClient returns a client for the public services. GitHub's code search
// needs a token; without one that source reports an error.
func NewCodeClient(client *http.Client, githubTokens []string) *CodeClient {
	return &CodeClient{
		http: client, tokens: githubTokens, pageWait: 2 * time.Second,
		grepappURL: "https://mcp.grep.app", githubURL: "https://api.github.com", sourcegraphURL: "https://sourcegraph.com",
	}
}

var errNoGitHubToken = errors.New("needs a token: set GITHUB_TOKEN, or `github` in subfinder's provider-config.yaml")

// CodeSearch looks for each query in public code, packages and pages, reading up
// to maxPages result pages per source. Without a token, GitHub's code search is
// asked only when named. onMatch, when set, gets each match as it arrives.
func (c *CodeClient) CodeSearch(ctx context.Context, queries, sources []string, maxPages int, onMatch func(CodeMatch)) (*Result[CodeMatch], error) {
	selected, err := pick(CodeSources, sources)
	if err != nil {
		return nil, err
	}
	var noKey []string
	if len(sources) == 0 && len(c.tokens) == 0 {
		noKey = []string{"github"}
		selected = slices.DeleteFunc(slices.Clone(selected), func(s string) bool { return s == "github" })
	}
	matches := newCollector(onMatch)
	add := func(s, q string, m CodeMatch) {
		m.Source, m.Query = s, q
		matches.add(s+"\x00"+q+"\x00"+m.URL, m)
	}
	keys := &sourceQuery{keys: c.tokens, http: c.http, pace: &pacer{every: c.pageWait}}
	var tasks []task
	for _, s := range selected {
		if i := slices.IndexFunc(openCodeSources, func(o codeSource) bool { return o.name == s }); i >= 0 {
			own := openCodeSources[i]
			tasks = append(tasks, task{source: s, run: func(ctx context.Context) error {
				all := &sourceQuery{http: c.http, pace: &pacer{every: own.every}}
				fetch := own.fetch
				if own.prepare != nil {
					fetch = own.prepare()
				}
				return eachOf(all, textsAtOnce, queries, rateLimited, func(q *sourceQuery, text string) error {
					q.domain = text
					return fetch(ctx, q, maxPages, func(m CodeMatch) { add(s, text, m) })
				})
			}})
			continue
		}
		fetch, pace := c.grepapp, &pacer{every: c.pageWait}
		switch s {
		case "github":
			fetch = func(ctx context.Context, query string, maxPages int, emit func(CodeMatch)) error {
				return c.github(ctx, keys, query, maxPages, emit)
			}
		case "sourcegraph":
			fetch = c.sourcegraph
		}
		// One task per source: both services rate limit tightly, so their queries
		// run in turn.
		tasks = append(tasks, task{source: s, run: func(ctx context.Context) error {
			for _, q := range queries {
				if err := pace.wait(ctx); err != nil {
					return err
				}
				if err := fetch(ctx, q, maxPages, func(m CodeMatch) { add(s, q, m) }); err != nil {
					return err
				}
			}
			return nil
		}})
	}
	errs := runTasks(ctx, max(1, len(tasks)), tasks, newRedactor(map[string][]string{"github": c.tokens}))
	slices.SortStableFunc(matches.items, func(a, b CodeMatch) int {
		return strings.Compare(a.Query+"\x00"+a.Repo+"\x00"+a.Path+a.Source, b.Query+"\x00"+b.Repo+"\x00"+b.Path+b.Source)
	})
	return &Result[CodeMatch]{Items: matches.items, Sources: taskSources(tasks), Errors: errs, NoKey: noKey}, nil
}

// grepapp asks grep.app's public MCP endpoint, the service's interface for
// programs; its website has a bot check. The endpoint returns the best 10 files
// and has no pages.
func (c *CodeClient) grepapp(ctx context.Context, query string, _ int, emit func(CodeMatch)) error {
	call := mcp.BuildToolsCallRequest(1, "searchGitHub", map[string]any{"query": query})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.grepappURL, bytes.NewReader(call))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	body, _, err := do(c.http, req, maxBody)
	if err != nil {
		return err
	}
	res, err := mcp.ParseToolsCallResponse(string(body))
	if err != nil {
		return fmt.Errorf("unexpected answer: %w", err)
	}
	for _, item := range res.Content {
		m, ok := grepappMatch(item.Text)
		switch {
		case res.IsError:
			return errors.New(item.Text)
		case ok:
			emit(m)
		case !strings.HasPrefix(item.Text, "No results"):
			return errors.New("unexpected answer: the result format has changed")
		}
	}
	return nil
}

// grepappMatch reads one result: "Repository:", "Path:" and "URL:" lines, then
// the matching parts, each under a "--- Snippet 1 (Line 7) ---" line.
func grepappMatch(text string) (CodeMatch, bool) {
	var m CodeMatch
	head, snippets, _ := strings.Cut(text, "\nSnippets:\n")
	for line := range strings.SplitSeq(head, "\n") {
		name, value, _ := strings.Cut(line, ": ")
		switch name {
		case "Repository":
			m.Repo = value
		case "Path":
			m.Path = value
		case "URL":
			m.URL = value
		}
	}
	var lines []string
	for line := range strings.SplitSeq(snippets, "\n") {
		if !strings.HasPrefix(line, "--- Snippet ") {
			lines = append(lines, line)
		}
	}
	m.Snippet = strings.TrimSpace(strings.Join(lines, "\n"))
	return m, m.Repo != "" && m.URL != ""
}

// github shares keys, the tokens and the time of the last request, between queries.
func (c *CodeClient) github(ctx context.Context, keys *sourceQuery, query string, maxPages int, emit func(CodeMatch)) error {
	if len(c.tokens) == 0 {
		return errNoGitHubToken
	}
	const perPage = 100
	for page := 1; page <= maxPages; page++ {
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
		if err := keys.withKeys(func(token string) error {
			return keys.getJSON(ctx, u, map[string]string{
				"Accept": "application/vnd.github.text-match+json", "Authorization": "Bearer " + token,
			}, &d)
		}); err != nil {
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

// sourcegraphWait is the time given to one search; plain ones take about 20s.
const sourcegraphWait = 45 * time.Second

// sourcegraph reads sourcegraph.com's public stream API, which has no pages:
// maxPages scales the number of matches asked for.
func (c *CodeClient) sourcegraph(ctx context.Context, query string, maxPages int, emit func(CodeMatch)) error {
	quoted := `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(query) + `"`
	u := c.sourcegraphURL + "/.api/search/stream?" + url.Values{
		"v": {"V3"}, "display": {"-1"},
		"q": {fmt.Sprintf("context:global %s patternType:keyword count:%d timeout:%s", quoted, 100*maxPages, sourcegraphWait)},
	}.Encode()
	ctx, cancel := context.WithTimeout(ctx, sourcegraphWait+15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	// The client's own timeout suits one small answer, not a stream.
	client := *c.http
	client.Timeout = 0
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return statusError{host: req.URL.Host, code: resp.StatusCode}
	}

	var event string
	var problems []string
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), pageMaxBody)
	for sc.Scan() {
		if e, ok := bytes.CutPrefix(sc.Bytes(), []byte("event: ")); ok {
			event = string(e)
			continue
		}
		data, ok := bytes.CutPrefix(sc.Bytes(), []byte("data: "))
		if !ok {
			continue
		}
		switch event {
		case "matches":
			var matches []struct {
				Type        string `json:"type"`
				Repository  string `json:"repository"`
				Path        string `json:"path"`
				Commit      string `json:"commit"`
				LineMatches []struct {
					Line string `json:"line"`
				} `json:"lineMatches"`
			}
			if err := json.Unmarshal(data, &matches); err != nil {
				return fmt.Errorf("unexpected answer: %w", err)
			}
			for _, m := range matches {
				if m.Path == "" {
					continue // a repository whose name matches
				}
				host, repo, _ := strings.Cut(m.Repository, "/")
				var lines []string
				for _, l := range m.LineMatches {
					lines = append(lines, l.Line)
				}
				blob := "/" + repo + "/blob/"
				if host == "gitlab.com" {
					blob = "/" + repo + "/-/blob/"
				}
				emit(CodeMatch{
					Repo: repo, Path: m.Path, Snippet: strings.Join(lines, "\n"),
					URL: (&url.URL{Scheme: "https", Host: host, Path: blob + m.Commit + "/" + m.Path}).String(),
				})
			}
		case "progress":
			var p struct {
				Done    bool `json:"done"`
				Skipped []struct {
					Title    string `json:"title"`
					Severity string `json:"severity"`
				} `json:"skipped"`
			}
			if json.Unmarshal(data, &p) == nil && p.Done {
				for _, s := range p.Skipped {
					if s.Severity == "warn" || s.Severity == "error" {
						problems = append(problems, s.Title)
					}
				}
			}
		case "error":
			var e struct {
				Message string `json:"message"`
			}
			_ = json.Unmarshal(data, &e)
			problems = append(problems, e.Message)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if len(problems) > 0 {
		return errors.New("partial results: " + strings.Join(problems, "; "))
	}
	return nil
}
