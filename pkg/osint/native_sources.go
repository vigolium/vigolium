package osint

import (
	"context"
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

func (r nativeRun) source(s *nativeSource) func(ctx context.Context, domain string, emit func(string)) error {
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

// emitHostsIn reports every name under the domain that appears in text.
func (q *sourceQuery) emitHostsIn(text string) {
	for _, h := range hostsIn(text, q.domain) {
		q.emit(h)
	}
}

// pacer spaces a source's requests by at least every.
type pacer struct {
	every time.Duration
	mu    sync.Mutex
	next  time.Time
}

func (p *pacer) wait(ctx context.Context) error {
	if p.every <= 0 {
		return ctx.Err()
	}
	p.mu.Lock()
	now := time.Now()
	at := p.next
	if at.Before(now) {
		at = now
	}
	p.next = at.Add(p.every)
	p.mu.Unlock()
	if !sleep(ctx, at.Sub(now)) {
		return ctx.Err()
	}
	return ctx.Err()
}

var (
	hostChars = regexp.MustCompile(`(?i)[a-z0-9_][a-z0-9_.-]*`)
	// escapeResidue is what is left of an escaped character right before a name:
	// %2F, %252F, \u002F, \x2F and \n lose their first character to hostChars.
	escapeResidue = regexp.MustCompile(`^(?:(?:25)*2f|(?:25)*3[ad]|(?:25)*40|u00[0-9a-f]{2}|x[2-7][0-9a-f])`)
)

// hostsIn returns the names under domain that appear in free text such as source
// code or a result page, lowercase, in order of appearance.
func hostsIn(text, domain string) []string {
	var out []string
	suffix := "." + domain
	seen := map[string]bool{}
	for _, loc := range hostChars.FindAllStringIndex(text, -1) {
		h := strings.ToLower(strings.TrimRight(text[loc[0]:loc[1]], ".-_"))
		if !strings.HasSuffix(h, suffix) {
			continue
		}
		if loc[0] > 0 && strings.IndexByte(`%\`, text[loc[0]-1]) >= 0 {
			h = escapeResidue.ReplaceAllString(h, "")
			if text[loc[0]-1] == '\\' && len(h) > 0 && strings.IndexByte("nrt", h[0]) >= 0 {
				h = h[1:]
			}
		}
		h = strings.TrimLeft(h, ".-")
		if strings.HasSuffix(h, suffix) && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}
