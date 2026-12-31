package osint

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

// nativeSource is a subdomain source implemented in this package. Its keys are
// an entry named after it in provider-config.yaml, or <NAME>_API_KEY.
type nativeSource struct {
	name string
	key  subscraping.KeyRequirement
	// slow sources run only when named or with --all.
	slow bool
	// every is the shortest time between two requests, across all domains.
	every time.Duration
	fetch func(ctx context.Context, q *sourceQuery) error
}

// nativeSources is every nativeSource. It takes precedence over a library
// source of the same name.
var nativeSources = slices.Concat(passiveSources, apiSources, webSources)

func nativeSourceNamed(name string) *nativeSource {
	if i := slices.IndexFunc(nativeSources, func(s nativeSource) bool { return s.name == name }); i >= 0 {
		return &nativeSources[i]
	}
	return nil
}

// sourceQuery is one source asked about one domain.
type sourceQuery struct {
	domain string
	// keys are the source's configured keys; empty only when it can do without.
	keys []string
	http *http.Client
	pace *pacer
	emit func(string)
}

// nativeRun is what the native sources share over all domains of one run.
type nativeRun struct {
	http   *http.Client
	keys   map[string][]string
	pacers map[string]*pacer
}

func newNativeRun(client *http.Client, keys map[string][]string) nativeRun {
	r := nativeRun{http: client, keys: keys, pacers: map[string]*pacer{}}
	for _, s := range nativeSources {
		r.pacers[s.name] = &pacer{every: s.every}
	}
	return r
}

func (r nativeRun) source(s *nativeSource) sourceLookup {
	return func(ctx context.Context, domain string, emit func(string)) error {
		return s.fetch(ctx, &sourceQuery{domain: domain, keys: r.keys[s.name], http: r.http, pace: r.pacers[s.name], emit: emit})
	}
}

// key is the first configured key, or "".
func (q *sourceQuery) key() string {
	if len(q.keys) == 0 {
		return ""
	}
	return q.keys[0]
}

// keyParts splits a "<id>:<secret>" key; ok is false when it has no colon.
func (q *sourceQuery) keyParts() (id, secret string, ok bool) {
	return strings.Cut(q.key(), ":")
}

// get, getJSON and send wait for the source's turn, then ask.
func (q *sourceQuery) get(ctx context.Context, rawURL string, headers map[string]string) ([]byte, error) {
	if err := q.pace.wait(ctx); err != nil {
		return nil, err
	}
	return get(ctx, q.http, rawURL, headers, maxBody)
}

func (q *sourceQuery) getJSON(ctx context.Context, rawURL string, headers map[string]string, out any) error {
	if err := q.pace.wait(ctx); err != nil {
		return err
	}
	return getJSON(ctx, q.http, rawURL, headers, out)
}

func (q *sourceQuery) send(req *http.Request) ([]byte, error) {
	if err := q.pace.wait(req.Context()); err != nil {
		return nil, err
	}
	return do(q.http, req, maxBody)
}

// open is get for an answer that is read as it arrives.
func (q *sourceQuery) open(ctx context.Context, rawURL string) (io.ReadCloser, error) {
	if err := q.pace.wait(ctx); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := q.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, statusError{host: req.URL.Host, code: resp.StatusCode}
	}
	return resp.Body, nil
}

// emitHostsIn reports every name under the domain that appears in text.
func (q *sourceQuery) emitHostsIn(text string) {
	for _, h := range hostsIn(text, q.domain) {
		q.emit(h)
	}
}

// pagesAtOnce is how many pages of one answer are on their way at once.
const pagesAtOnce = 3

// eachPage runs fetch for the pages first to last, a few at once: for answers
// that take longer than the wait between two requests, which stays the same. No
// page is started after one that fails or says it is the end.
func eachPage(q *sourceQuery, first, last int, fetch func(page int) (end bool, err error)) error {
	var pages []int
	for page := first; page <= last; page++ {
		pages = append(pages, page)
	}
	return eachOf(q, pagesAtOnce, pages, anyError, func(_ *sourceQuery, page int) error {
		end, err := fetch(page)
		if err == nil && end {
			return errDone
		}
		return err
	})
}

// pacer spaces a source's requests by at least every.
type pacer struct {
	every time.Duration
	mu    sync.Mutex
	next  time.Time
}

// wait returns when the caller may send its request. A turn after ctx's deadline
// is refused at once and left to others.
func (p *pacer) wait(ctx context.Context) error {
	if p.every <= 0 || ctx.Err() != nil {
		return ctx.Err()
	}
	p.mu.Lock()
	now := time.Now()
	at := p.next
	if at.Before(now) {
		at = now
	}
	if end, ok := ctx.Deadline(); ok && at.After(end) {
		p.mu.Unlock()
		return context.DeadlineExceeded
	}
	p.next = at.Add(p.every)
	p.mu.Unlock()
	sleep(ctx, at.Sub(now))
	return ctx.Err()
}

// escapeResidue is what is left of an escaped character right before a name:
// %2F, %252F, \u002F, \x2F and \n lose their first character to the name.
var escapeResidue = regexp.MustCompile(`^(?:(?:25)*2f|(?:25)*3[ad]|(?:25)*40|u00[0-9a-f]{2}|x[2-7][0-9a-f])`)

// isAlnum reports a byte that can start or end a name.
func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z'
}

func isHostByte(c byte) bool { return isAlnum(c) || c == '.' || c == '-' || c == '_' }

// equalLower reports whether s, its ASCII letters lowercased, is lower.
func equalLower(s, lower string) bool {
	for i := range len(s) {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// hostsIn returns the names under domain that appear in free text such as source
// code or a result page, lowercase, in order of appearance. It looks for the
// domain and reads the rest of the name leftwards from there.
func hostsIn(text, domain string) []string {
	if domain == "" || !isAlnum(domain[len(domain)-1]) {
		return nil
	}
	var (
		out    []string
		seen   map[string]bool
		suffix = "." + domain
	)
	done := 0 // text before it belongs to names already read
	for i := 0; ; i++ {
		dot := strings.IndexByte(text[i:], '.')
		if dot < 0 || i+dot+len(suffix) > len(text) {
			return out
		}
		i += dot
		end := i + len(suffix)
		if !equalLower(text[i:end], suffix) {
			continue
		}
		// Trailing dots and dashes are punctuation; anything else is a longer name.
		next := end
		for next < len(text) && isHostByte(text[next]) && !isAlnum(text[next]) {
			next++
		}
		if next < len(text) && isAlnum(text[next]) {
			continue
		}
		start := i
		for start > done && isHostByte(text[start-1]) {
			start--
		}
		for start < i && (text[start] == '.' || text[start] == '-') {
			start++
		}
		h := strings.ToLower(text[start:end])
		if start > 0 && (text[start-1] == '%' || text[start-1] == '\\') {
			h = escapeResidue.ReplaceAllString(h, "")
			if text[start-1] == '\\' && len(h) > 0 && strings.IndexByte("nrt", h[0]) >= 0 {
				h = h[1:]
			}
		}
		h = strings.TrimLeft(h, ".-")
		if strings.HasSuffix(h, suffix) && !seen[h] {
			if seen == nil {
				seen = map[string]bool{}
			}
			seen[h] = true
			out = append(out, h)
		}
		i, done = next-1, next
	}
}
