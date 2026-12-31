package osint

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/passive"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	mapsutil "github.com/projectdiscovery/utils/maps"

	"github.com/vigolium/vigolium/pkg/harvester"
)

// SubdomainOptions configures Subdomains. Zero values fall back to subfinder's
// config.yaml, then to the built-in defaults.
type SubdomainOptions struct {
	Sources []string
	Exclude []string
	// All also runs the sources subfinder leaves out by default as slow.
	All bool
	// Timeout bounds one HTTP request, MaxTime one source's work on one domain.
	Timeout time.Duration
	MaxTime time.Duration
	Proxy   string

	ct   *ctClient    // tests
	http *http.Client // tests; asks the native sources
}

// Host is one subdomain and the sources that reported it.
type Host struct {
	Host    string   `json:"host"`
	Domain  string   `json:"domain"`
	Sources []string `json:"sources"`
}

// subfinderRateLimits are the request limits of the sources that run through
// subfinder's library, which applies none by itself. intelx is asked for its
// results in a loop until they are ready.
var subfinderRateLimits = map[string]struct {
	max uint
	per time.Duration
}{
	"fullhunt":   {60, time.Minute},
	"hudsonrock": {5, time.Second},
	"intelx":     {2, time.Second},
	"pugrecon":   {10, time.Second},
	"virustotal": {4, time.Minute},
}

// deadSources stopped answering. They run only when named or with All.
var deadSources = []string{"rsecloud", "submd", "threatcrowd"}

// subfinderIndex maps each subfinder source name to its description. The
// instances are shared package state, so they are only ever inspected.
var subfinderIndex = sync.OnceValue(func() map[string]subscraping.Source {
	m := make(map[string]subscraping.Source, len(passive.AllSources))
	for _, s := range passive.AllSources {
		m[strings.ToLower(s.Name())] = s
	}
	return m
})

// SubdomainSources lists every source name Subdomains accepts.
func SubdomainSources() []string {
	names := maps.Clone(subfinderIndex())
	names[sourceCRTSh], names[sourceCertSpotter] = nil, nil
	for _, s := range nativeSources {
		names[s.name] = nil
	}
	return slices.Sorted(maps.Keys(names))
}

// UnknownSubdomainSource returns the first name that is not a source, or "".
func UnknownSubdomainSource(names []string) string {
	known := SubdomainSources()
	for _, n := range names {
		if !slices.Contains(known, strings.ToLower(n)) {
			return n
		}
	}
	return ""
}

// SubfinderKeys returns the keys subfinder would use: cfg's, with
// <SOURCE>_API_KEY from the environment taking precedence as it does there.
func SubfinderKeys(cfg *ToolConfig) map[string][]string {
	keys := maps.Clone(cfg.Providers)
	fromEnv := func(name string, need subscraping.KeyRequirement) {
		if need == subscraping.NoKey {
			return
		}
		if v := os.Getenv(strings.ToUpper(name) + "_API_KEY"); v != "" {
			keys[name] = []string{v}
		}
	}
	for name, s := range subfinderIndex() {
		fromEnv(name, s.KeyRequirement())
	}
	for _, s := range nativeSources {
		fromEnv(s.name, s.key)
	}
	return keys
}

// subdomainPlan is which sources run, and through which implementation.
type subdomainPlan struct {
	native    []string // implemented in this package
	subfinder []string
	noKey     []string
}

func planSubdomains(sources, exclude []string, all bool, keys map[string][]string) subdomainPlan {
	lower := func(in []string) []string {
		out := make([]string, len(in))
		for i, s := range in {
			out[i] = strings.ToLower(s)
		}
		return out
	}
	sources, exclude = lower(sources), lower(exclude)

	names := sources
	if len(names) == 0 {
		names = []string{sourceCRTSh, sourceCertSpotter}
		for name, s := range subfinderIndex() {
			if all || (s.IsDefault() && !slices.Contains(deadSources, name)) {
				names = append(names, name)
			}
		}
		for _, s := range nativeSources {
			if all || !s.slow {
				names = append(names, s.name)
			}
		}
	}
	slices.Sort(names)

	var p subdomainPlan
	for _, name := range slices.Compact(names) {
		if slices.Contains(exclude, name) {
			continue
		}
		s, own := subfinderIndex()[name], nativeSourceNamed(name)
		switch {
		case own != nil && own.key == subscraping.RequiredKey && len(keys[name]) == 0:
			p.noKey = append(p.noKey, name)
		case own != nil:
			p.native = append(p.native, name)
		case name == sourceCRTSh, name == sourceCertSpotter && len(keys[name]) == 0:
			p.native = append(p.native, name)
		case s == nil:
			// Unknown names are refused before this by UnknownSubdomainSource.
		case s.KeyRequirement() == subscraping.RequiredKey && len(keys[name]) == 0:
			p.noKey = append(p.noKey, name)
		default:
			p.subfinder = append(p.subfinder, name)
		}
	}
	return p
}

// Subdomains collects the known subdomains of domains from certificate logs and
// passive sources. onHost, when set, is called once per host as it is first
// seen, from one goroutine at a time. A failing source is reported in Errors;
// the returned error is only for a run that could not start.
func Subdomains(ctx context.Context, cfg *ToolConfig, domains []string, o SubdomainOptions, onHost func(Host)) (*Result[Host], error) {
	o = o.withConfig(cfg)
	keys := SubfinderKeys(cfg)
	plan := planSubdomains(o.Sources, o.Exclude, o.All, keys)
	if len(plan.native)+len(plan.subfinder) == 0 {
		return nil, fmt.Errorf("no subdomain source can run: %d selected source(s) have no API key", len(plan.noKey))
	}
	quietProjectDiscovery()

	client := o.http
	if client == nil {
		client = harvester.NewHTTPClient(o.Timeout, o.Proxy)
	}
	ct := o.ct
	if ct == nil {
		ct = newCTClient(harvester.NewHTTPClient(max(o.Timeout, 60*time.Second), o.Proxy))
	}
	c := &hostCollector{seen: map[string]*Host{}, onHost: onHost, redact: newRedactor(keys)}
	lookups := map[string]sourceLookup{}
	native := newNativeRun(client, keys)
	for _, name := range plan.native {
		switch own := nativeSourceNamed(name); {
		case own != nil:
			lookups[name] = native.source(own)
		case name == sourceCRTSh:
			lookups[name] = ct.crtSh
		case name == sourceCertSpotter:
			lookups[name] = ct.certSpotter
		}
	}
	if len(plan.subfinder) > 0 {
		run, err := newSubfinderRun(ctx, plan.subfinder, o)
		if err != nil {
			return nil, err
		}
		defer run.close()
		for _, name := range plan.subfinder {
			lookups[name] = run.source(name, keys[name])
		}
	}
	var wg sync.WaitGroup
	for name, lookup := range lookups {
		q := &sourceQueue{name: name, lookup: lookup, keys: len(keys[name]), domains: domains, maxTime: o.MaxTime, c: c}
		limit, ok := domainLimits[name]
		if !ok {
			limit = domainLimit
		}
		for range min(limit, len(domains)) {
			wg.Go(func() { q.work(ctx) })
		}
	}
	wg.Wait()
	return c.result(plan), nil
}

// domainLimit is how many domains one source is asked about at once. Each source
// goes through the domains on its own, so a slow one holds up no other, and its
// rate limit is shared between the domains.
const domainLimit = 4

// domainLimits is domainLimit for the sources that refuse parallel requests.
// Censys allows one on its free and starter plans.
var domainLimits = map[string]int{sourceCRTSh: 1, "commoncrawl": 1, "censys": 1}

// sourceLookup asks one source about one domain.
type sourceLookup func(ctx context.Context, domain string, emit func(string)) error

// sourceQueue is one source going through the domains.
type sourceQueue struct {
	name    string
	lookup  sourceLookup
	keys    int // number of configured keys
	domains []string
	maxTime time.Duration // for one domain
	c       *hostCollector

	mu       sync.Mutex
	next     int
	badKeys  int   // lookups in a row that ended in a refused key
	finished error // why no more domains are asked about
}

// maxBadKeys is how many refusals of its only key in a row end a source.
const maxBadKeys = 3

func (q *sourceQueue) work(ctx context.Context) {
	for ctx.Err() == nil {
		q.mu.Lock()
		i, finished := q.next, q.finished
		q.next++
		q.mu.Unlock()
		if i >= len(q.domains) {
			return
		}
		domain := q.domains[i]
		if finished != nil {
			q.c.fail(domain, q.name, fmt.Errorf("not asked, the source refused earlier: %w", finished))
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, q.maxTime)
		err := q.lookup(dctx, domain, func(h string) { q.c.add(domain, q.name, h) })
		cancel()
		if err != nil {
			q.c.fail(domain, q.name, err)
		}
		q.note(err)
	}
}

// note ends the queue when asking on is pointless: a refused key stays refused.
func (q *sourceQueue) note(err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if statusCode(err) == http.StatusUnauthorized && q.keys <= 1 {
		q.badKeys++
	} else {
		q.badKeys = 0
	}
	if q.badKeys >= maxBadKeys {
		q.finished = err
	}
}

// subfinderRun is what the library's sources share over all domains of one run:
// the connections and the rate limits.
type subfinderRun struct {
	client  *http.Client
	limiter *passive.RateLimiter
	o       SubdomainOptions
}

func newSubfinderRun(ctx context.Context, sources []string, o SubdomainOptions) (*subfinderRun, error) {
	limiter, err := passive.NewWithProviderConfig(sources, nil, false, false, nil).NewRateLimiter(ctx, 0, rateLimits())
	if err != nil {
		return nil, fmt.Errorf("subfinder rate limits: %w", err)
	}
	r := &subfinderRun{limiter: limiter, o: o}
	s, err := r.session("")
	if err != nil {
		return nil, err
	}
	r.client = s.Client
	return r, nil
}

// session is the library's state for one domain.
func (r *subfinderRun) session(domain string) (*subscraping.Session, error) {
	s, err := subscraping.NewSession(domain, r.o.Proxy, nil, int(r.o.Timeout.Seconds()))
	if err != nil {
		return nil, err
	}
	s.RequestLimiter, s.MaxResponseBodySize = r.limiter, maxBody
	if r.client != nil {
		s.Client = r.client
	}
	return s, nil
}

func (r *subfinderRun) close() {
	r.client.CloseIdleConnections()
	_ = r.limiter.Close()
}

// source runs a source of its own, not the shared one in the index: a source
// keeps its keys and counts. The first error stands for all of them.
func (r *subfinderRun) source(name string, keys []string) sourceLookup {
	src := reflect.New(reflect.TypeOf(subfinderIndex()[name]).Elem()).Interface().(subscraping.Source)
	src.AddApiKeys(slices.Clone(keys))
	return func(ctx context.Context, domain string, emit func(string)) error {
		s, err := r.session(domain)
		if err != nil {
			return err
		}
		// Reading goes on after ctx ends: the source may be blocked on a send.
		for res := range src.Run(context.WithValue(ctx, subscraping.CtxSourceArg, src.Name()), domain, s) {
			switch {
			case res.Type != subscraping.Error:
				emit(res.Value)
			case err == nil:
				err = res.Error
			}
		}
		// Most sources stop without a word when their time is up.
		return cmp.Or(err, ctx.Err())
	}
}

func (o SubdomainOptions) withConfig(cfg *ToolConfig) SubdomainOptions {
	if len(o.Sources) == 0 && !o.All {
		o.Sources = cfg.flagList("sources", "s")
		o.All = cfg.flagBool("all")
	}
	if o.All {
		o.Sources = nil
	}
	if len(o.Exclude) == 0 {
		o.Exclude = cfg.flagList("exclude-sources", "es")
	}
	if o.Proxy == "" {
		o.Proxy = cfg.flagString("proxy")
	}
	o.Timeout = firstPositive(o.Timeout, time.Duration(cfg.flagInt("timeout"))*time.Second, 30*time.Second)
	o.MaxTime = firstPositive(o.MaxTime, time.Duration(cfg.flagInt("max-time"))*time.Minute, 3*time.Minute)
	return o
}

func rateLimits() *subscraping.CustomRateLimit {
	l := &subscraping.CustomRateLimit{
		Custom:         mapsutil.SyncLockMap[string, uint]{Map: map[string]uint{}},
		CustomDuration: mapsutil.SyncLockMap[string, time.Duration]{Map: map[string]time.Duration{}},
	}
	for name, r := range subfinderRateLimits {
		_ = l.Custom.Set(name, r.max)
		_ = l.CustomDuration.Set(name, r.per)
	}
	return l
}

// hostCollector merges what concurrent sources report.
type hostCollector struct {
	mu     sync.Mutex
	seen   map[string]*Host
	errs   []SourceError
	onHost func(Host)
	redact redactor
}

func (c *hostCollector) add(domain, source, raw string) {
	host := normalizeHost(raw)
	if !strings.HasSuffix(host, "."+domain) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if h, ok := c.seen[host]; ok {
		if !slices.Contains(h.Sources, source) {
			h.Sources = append(h.Sources, source)
		}
		return
	}
	// A copy: the name may be a piece of a page of many megabytes.
	host = strings.Clone(host)
	h := &Host{Host: host, Domain: domain, Sources: []string{source}}
	c.seen[host] = h
	if c.onHost != nil {
		c.onHost(*h)
	}
}

// fail records a source's first error for a domain; the paging sources repeat
// the same one per page.
func (c *hostCollector) fail(domain, source string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if slices.ContainsFunc(c.errs, func(e SourceError) bool { return e.Source == source && e.Query == domain }) {
		return
	}
	c.errs = append(c.errs, SourceError{Source: source, Query: domain, Error: c.redact.text(err.Error())})
}

func (c *hostCollector) result(plan subdomainPlan) *Result[Host] {
	res := &Result[Host]{
		Items:   []Host{},
		Sources: slices.Sorted(slices.Values(append(slices.Clone(plan.native), plan.subfinder...))),
		NoKey:   append([]string{}, plan.noKey...),
		Errors:  append([]SourceError{}, c.errs...),
	}
	for _, name := range slices.Sorted(maps.Keys(c.seen)) {
		h := *c.seen[name]
		slices.Sort(h.Sources)
		res.Items = append(res.Items, h)
	}
	sortErrors(res.Errors)
	return res
}

// normalizeHost lowercases a reported name and drops a wildcard label. Text that
// is not a hostname (crt.sh lists email addresses too) becomes "".
func normalizeHost(s string) string {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	s = strings.TrimPrefix(s, "*.")
	label := 0
	for i := range len(s) {
		switch c := s[i]; {
		case c == '.':
			if label == 0 {
				return ""
			}
			label = 0
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			if label++; label > 63 {
				return ""
			}
		default:
			return ""
		}
	}
	if label == 0 {
		return ""
	}
	return s
}
