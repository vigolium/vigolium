package osint

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// GitHub returns at most 1,000 results per search, so a search with more is
// repeated in another order, per language and with a common word added.
var (
	githubLanguages = []string{"JavaScript", "Python", "Java", "Go", "Ruby", "PHP", "Shell", "CSV", "Markdown", "XML",
		"JSON", "Text", "CSS", "HTML", "Perl", "ActionScript", "Lua", "C", "C++", "C#"}
	githubNoise = []string{"api", "private", "secret", "internal", "corp", "development", "production"}
)

const (
	githubPerPage    = 100
	githubMaxResults = 1000
	// githubMaxRequests bounds the searches for one domain, whatever the
	// deadline and the number of tokens.
	githubMaxRequests = 300
	githubParallel    = 20
	// githubFileTime is kept before the deadline for the files of the last search.
	githubFileTime = 10 * time.Second
)

var errGitHubLimit = errors.New("rate limit reached on every token; more results exist")

// githubToken is one configured token and when it may search again.
type githubToken struct {
	value   string
	asked   time.Time
	resting time.Time
	strikes int // limits in a row that did not say how long to wait
	refused bool
}

// githubTokens has the state of every token by value: all domains draw on the
// same quota. githubMu guards what the tokens hold.
var (
	githubMu     sync.Mutex
	githubTokens = map[string]*githubToken{}
)

func githubTokenOf(value string) *githubToken {
	githubMu.Lock()
	defer githubMu.Unlock()
	if githubTokens[value] == nil {
		githubTokens[value] = &githubToken{value: value}
	}
	return githubTokens[value]
}

// githubSearch is one page of one search.
type githubSearch struct {
	language, noise, order string
	page                   int
}

func (s githubSearch) url(domain string) string {
	terms := `"` + domain + `"`
	if s.noise != "" {
		terms += " " + s.noise
	}
	if s.language != "" {
		terms += " language:" + s.language
	}
	v := url.Values{"q": {terms}, "per_page": {strconv.Itoa(githubPerPage)}, "page": {strconv.Itoa(s.page)}}
	if s.order != "" {
		v.Set("sort", "indexed")
		v.Set("order", s.order)
	}
	return "https://api.github.com/search/code?" + v.Encode()
}

// narrower lists the searches that together reach past the first 1,000 results.
func (s githubSearch) narrower() []githubSearch {
	var out []githubSearch
	if s.order != "" || s.noise != "" {
		return nil
	}
	if s.language == "" {
		for _, l := range githubLanguages {
			out = append(out, githubSearch{language: l, page: 1})
		}
		out = append(out, githubSearch{order: "desc", page: 1}, githubSearch{order: "asc", page: 1})
	}
	for _, n := range githubNoise {
		out = append(out, githubSearch{language: s.language, noise: n, page: 1})
	}
	return out
}

type githubResults struct {
	Total int `json:"total_count"`
	Items []struct {
		SHA         string `json:"sha"`
		HTMLURL     string `json:"html_url"`
		TextMatches []struct {
			Fragment string `json:"fragment"`
		} `json:"text_matches"`
	} `json:"items"`
	Message string `json:"message"`
}

type githubClient struct {
	q      *sourceQuery
	tokens []*githubToken
}

// token waits for a token that may search, the one that was idle the longest, or
// reports that none will before the deadline.
func (c *githubClient) token(ctx context.Context) (*githubToken, error) {
	for {
		t, wait := c.nextToken(time.Now())
		if t == nil {
			return nil, errors.New("GitHub refused every token (HTTP 401)")
		}
		if wait <= 0 {
			return t, nil
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait {
			return nil, errGitHubLimit
		}
		if !sleep(ctx, wait) {
			return nil, ctx.Err()
		}
	}
}

// nextToken picks the token that may search first and how long that takes.
func (c *githubClient) nextToken(now time.Time) (next *githubToken, wait time.Duration) {
	githubMu.Lock()
	defer githubMu.Unlock()
	for _, t := range c.tokens {
		rest := max(0, t.resting.Sub(now))
		if !t.refused && (next == nil || rest < wait || rest == wait && t.asked.Before(next.asked)) {
			next, wait = t, rest
		}
	}
	if next != nil && wait == 0 {
		next.asked = now
	}
	return next, wait
}

// search asks for one page, moving to another token while one is refused or
// out of quota.
func (c *githubClient) search(ctx context.Context, s githubSearch) (githubResults, error) {
	for {
		t, err := c.token(ctx)
		if err != nil {
			return githubResults{}, err
		}
		if err := c.q.pace.wait(ctx); err != nil {
			return githubResults{}, err
		}
		body, h, err := getWithHeader(ctx, c.q.http, s.url(c.q.domain), map[string]string{
			"Accept": "application/vnd.github.text-match+json", "Authorization": "Bearer " + t.value,
		}, maxBody)
		var d githubResults
		jsonErr := json.Unmarshal(body, &d)
		code := statusCode(err)
		limited := code == http.StatusTooManyRequests
		if code == http.StatusForbidden {
			message := strings.ToLower(d.Message)
			limited = h.Get("Retry-After") != "" || h.Get("X-Ratelimit-Remaining") == "0" ||
				strings.Contains(message, "rate limit") || strings.Contains(message, "abuse")
		}
		githubMu.Lock()
		t.rest(h, limited, time.Now())
		t.refused = t.refused || code == http.StatusUnauthorized
		githubMu.Unlock()
		switch {
		case limited, code == http.StatusUnauthorized:
			continue
		case code == http.StatusUnprocessableEntity && strings.HasPrefix(d.Message, "Only the first"):
			return githubResults{}, nil
		case err != nil && d.Message != "":
			return githubResults{}, fmt.Errorf("%w: %s", err, d.Message)
		}
		return d, cmp.Or(err, jsonErr)
	}
}

// rest applies GitHub's rules for its limits: wait Retry-After, else until the
// quota resets, else a minute that doubles each time.
func (t *githubToken) rest(h http.Header, limited bool, now time.Time) {
	if s, err := strconv.Atoi(h.Get("Retry-After")); err == nil && limited {
		t.resting = now.Add(time.Duration(s) * time.Second)
		return
	}
	if reset, err := strconv.ParseInt(h.Get("X-Ratelimit-Reset"), 10, 64); err == nil && h.Get("X-Ratelimit-Remaining") == "0" {
		t.resting = time.Unix(reset+1, 0)
		return
	}
	if !limited {
		t.strikes = 0
		return
	}
	t.resting = now.Add(time.Minute << min(t.strikes, 6))
	t.strikes++
}

// fetchGitHub searches public code for the domain and reads every file found,
// taking turns between the configured tokens. The searches run one after another, broadest first, while the files
// are read alongside, so hosts arrive from the first page on.
func fetchGitHub(ctx context.Context, q *sourceQuery) error {
	c := &githubClient{q: q}
	for _, key := range q.keys {
		for t := range strings.SplitSeq(key, ",") {
			if t = strings.TrimSpace(t); t != "" {
				c.tokens = append(c.tokens, githubTokenOf(t))
			}
		}
	}

	searching := ctx
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		searching, cancel = context.WithDeadline(ctx, deadline.Add(-min(githubFileTime, time.Until(deadline)/4)))
		defer cancel()
	}

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex // emit and fileErr
		fileErr  error
		slots    = make(chan struct{}, githubParallel)
		seen     = map[string]bool{}
		queue    = []githubSearch{{page: 1}}
		requests int
	)
	emitText := func(text string) {
		hosts := hostsIn(decodeEscapes(text), q.domain)
		mu.Lock()
		defer mu.Unlock()
		for _, h := range hosts {
			q.emit(h)
		}
	}
	readFile := func(htmlURL string) {
		raw, ok := strings.CutPrefix(htmlURL, "https://github.com/")
		if !ok {
			return
		}
		body, err := get(ctx, q.http, "https://raw.githubusercontent.com/"+strings.Replace(raw, "/blob/", "/", 1), nil, maxSourceFile)
		if statusCode(err) == http.StatusOK || statusCode(err) == 0 {
			emitText(string(body))
		}
		// A file that is gone, or private, is not a failure.
		if err != nil && statusCode(err) != http.StatusNotFound {
			mu.Lock()
			fileErr = cmp.Or(fileErr, err)
			mu.Unlock()
		}
	}

	var err error
	for ; len(queue) > 0 && err == nil; requests++ {
		if requests == githubMaxRequests {
			err = fmt.Errorf("stopped after %d searches; more results exist", requests)
			break
		}
		s := queue[0]
		queue = queue[1:]
		var d githubResults
		if d, err = c.search(searching, s); err != nil {
			break
		}
		for _, it := range d.Items {
			for _, m := range it.TextMatches {
				emitText(m.Fragment)
			}
			// Copies of a file in other repositories have the same hash.
			if seen[it.HTMLURL] || it.SHA != "" && seen[it.SHA] {
				continue
			}
			seen[it.HTMLURL], seen[it.SHA] = true, true
			// The next search does not wait for the files of this one.
			link := it.HTMLURL // not all of it, which may wait long
			wg.Go(func() {
				slots <- struct{}{}
				defer func() { <-slots }()
				readFile(link)
			})
		}
		// Going round the queue reads the first page of every search before the
		// deeper ones: the first pages differ the most.
		if s.page == 1 && d.Total > githubMaxResults {
			queue = append(queue, s.narrower()...)
		}
		if len(d.Items) > 0 && s.page*githubPerPage < min(d.Total, githubMaxResults) {
			s.page++
			queue = append(queue, s)
		}
	}
	wg.Wait()
	if err != nil && searching.Err() != nil {
		err = fmt.Errorf("the time limit ended the search after %d requests; more results exist", requests)
	}
	return cmp.Or(err, fileErr)
}
