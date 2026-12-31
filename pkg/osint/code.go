package osint

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// CodeSources are the sources CodeSearch asks by default.
var CodeSources = []string{"grepapp", "sourcegraph", "github"}

// CodeMatch is one file in a public repository that contains the query.
type CodeMatch struct {
	Repo    string `json:"repo"`
	Path    string `json:"path"`
	URL     string `json:"url"`
	Snippet string `json:"snippet"`
	Source  string `json:"source"`
	Query   string `json:"query"`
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

// CodeSearch looks for each query in public repositories, reading up to maxPages
// result pages per source. Without a token, GitHub is asked only when named.
func (c *CodeClient) CodeSearch(ctx context.Context, queries, sources []string, maxPages int) (*Result[CodeMatch], error) {
	selected, err := pick(CodeSources, sources)
	if err != nil {
		return nil, err
	}
	var noKey []string
	if len(sources) == 0 && len(c.tokens) == 0 {
		noKey = []string{"github"}
		selected = slices.DeleteFunc(slices.Clone(selected), func(s string) bool { return s == "github" })
	}
	var (
		mu   sync.Mutex
		seen = map[string]bool{}
		out  = []CodeMatch{}
	)
	var tasks []task
	for _, s := range selected {
		fetch := c.grepapp
		switch s {
		case "github":
			fetch = c.github
		case "sourcegraph":
			fetch = c.sourcegraph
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
	errs := runTasks(ctx, taskLimit, tasks, newRedactor(map[string][]string{"github": c.tokens}))
	slices.SortStableFunc(out, func(a, b CodeMatch) int {
		return strings.Compare(a.Query+"\x00"+a.Repo+"\x00"+a.Path+a.Source, b.Query+"\x00"+b.Repo+"\x00"+b.Path+b.Source)
	})
	return &Result[CodeMatch]{Items: out, Sources: taskSources(tasks), Errors: errs, NoKey: noKey}, nil
}

// grepapp asks grep.app's public MCP endpoint, the service's interface for
// programs; its website has a bot check. The endpoint returns the best 10 files
// and has no pages.
func (c *CodeClient) grepapp(ctx context.Context, query string, _ int, emit func(CodeMatch)) error {
	call, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "searchGitHub", "arguments": map[string]any{"query": query}},
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.grepappURL, bytes.NewReader(call))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return statusError{host: req.URL.Host, code: resp.StatusCode}
	}
	// The answer is JSON, alone or as the data line of one server-sent event.
	for line := range strings.Lines(string(body)) {
		if data, ok := strings.CutPrefix(line, "data:"); ok {
			body = []byte(data)
			break
		}
	}
	var d struct {
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return fmt.Errorf("unexpected answer: %w", err)
	}
	if d.Error != nil {
		return errors.New(d.Error.Message)
	}
	for _, item := range d.Result.Content {
		if d.Result.IsError {
			return errors.New(item.Text)
		}
		m, ok := grepappMatch(item.Text)
		if !ok && !strings.HasPrefix(item.Text, "No results") {
			return errors.New("unexpected answer: the result format has changed")
		}
		if ok {
			emit(m)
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
		if e, ok := strings.CutPrefix(sc.Text(), "event: "); ok {
			event = e
			continue
		}
		data, ok := strings.CutPrefix(sc.Text(), "data: ")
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
			if err := json.Unmarshal([]byte(data), &matches); err != nil {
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
			if json.Unmarshal([]byte(data), &p) == nil && p.Done {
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
			_ = json.Unmarshal([]byte(data), &e)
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
