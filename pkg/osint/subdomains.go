package osint

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"os"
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
	// Timeout bounds one HTTP request, MaxTime one domain.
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

// subfinderRateLimits mirrors the per-source limits subfinder's CLI applies by
// default; its library applies none.
var subfinderRateLimits = map[string]struct {
	max uint
	per time.Duration
}{
	"fullhunt":       {60, time.Minute},
	"github":         {83, time.Minute},
	"hackertarget":   {2, time.Second},
	"hudsonrock":     {5, time.Second},
	"netlas":         {1, time.Second},
	"pugrecon":       {10, time.Second},
	"securitytrails": {2, time.Second},
	"shodan":         {1, time.Second},
	"sitedossier":    {8, time.Minute},
	"urlscan":        {1, time.Second},
	"virustotal":     {4, time.Minute},
	"waybackarchive": {15, time.Minute},
	"whoisxmlapi":    {50, time.Second},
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
	native := newNativeRun(client, keys)
	c := &hostCollector{seen: map[string]*Host{}, onHost: onHost, redact: newRedactor(keys)}
	var agent *subfinderAgent
	if len(plan.subfinder) > 0 {
		var err error
		if agent, err = newSubfinderAgent(ctx, plan.subfinder, keys); err != nil {
			return nil, err
		}
		defer agent.close()
	}
	var wg sync.WaitGroup
	if slices.Contains(plan.native, sourceCRTSh) {
		// crt.sh takes one request at a time, so it goes through the domains on its
		// own instead of holding up the other sources.
		wg.Go(func() {
			for _, domain := range domains {
				if ctx.Err() != nil {
					return
				}
				runCRTSh(ctx, domain, ct, o, c)
			}
		})
	}
	tasks := make([]task, len(domains))
	for i, domain := range domains {
		tasks[i] = task{query: domain, run: func(ctx context.Context) error {
			runDomain(ctx, domain, plan, agent, ct, native, o, c)
			return nil // c has the failures, by source
		}}
	}
	runTasks(ctx, domainLimit, tasks, c.redact)
	wg.Wait()
	return c.result(plan), nil
}

// domainLimit is how many domains are looked up at once. The per-source rate
// limits are shared between them, so a source is not asked any faster.
const domainLimit = 4

// subfinderAgent runs subfinder's sources for a batch of domains, all within one
// set of rate limits.
type subfinderAgent struct {
	*passive.Agent
	limiter *passive.RateLimiter
}

func newSubfinderAgent(ctx context.Context, sources []string, keys map[string][]string) (*subfinderAgent, error) {
	a := passive.NewWithProviderConfig(sources, nil, false, false, keys)
	limiter, err := a.NewRateLimiter(ctx, 0, rateLimits())
	if err != nil {
		return nil, fmt.Errorf("subfinder rate limits: %w", err)
	}
	return &subfinderAgent{Agent: a, limiter: limiter}, nil
}

func (a *subfinderAgent) enumerate(ctx context.Context, domain string, o SubdomainOptions) <-chan subscraping.Result {
	return a.EnumerateSubdomainsWithCtx(ctx, domain, o.Proxy, 0, int(o.Timeout.Seconds()), o.MaxTime,
		passive.WithRateLimiter(a.limiter), passive.WithMaxResponseBodySize(maxBody))
}

func (a *subfinderAgent) close() { _ = a.limiter.Close() }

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

func runCRTSh(ctx context.Context, domain string, ct *ctClient, o SubdomainOptions, c *hostCollector) {
	ctx, cancel := context.WithTimeout(ctx, o.MaxTime)
	defer cancel()
	if err := ct.crtSh(ctx, domain, func(h string) { c.add(domain, sourceCRTSh, h) }); err != nil {
		c.fail(domain, sourceCRTSh, err)
	}
}

// runDomain asks every source but crt.sh about domain.
func runDomain(ctx context.Context, domain string, plan subdomainPlan, agent *subfinderAgent, ct *ctClient, native nativeRun, o SubdomainOptions, c *hostCollector) {
	ctx, cancel := context.WithTimeout(ctx, o.MaxTime)
	defer cancel()

	var wg sync.WaitGroup
	for _, name := range plan.native {
		var fetch func(ctx context.Context, domain string, emit func(string)) error
		switch own := nativeSourceNamed(name); {
		case own != nil:
			fetch = native.source(own)
		case name == sourceCertSpotter:
			fetch = ct.certSpotter
		default:
			continue // crt.sh, see runCRTSh
		}
		wg.Go(func() {
			if err := fetch(ctx, domain, func(h string) { c.add(domain, name, h) }); err != nil {
				c.fail(domain, name, err)
			}
		})
	}
	if agent != nil {
		wg.Go(func() {
			for r := range agent.enumerate(ctx, domain, o) {
				if r.Type == subscraping.Error {
					c.fail(domain, r.Source, r.Error)
					continue
				}
				c.add(domain, r.Source, r.Value)
			}
		})
	}
	wg.Wait()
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
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 {
			return ""
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return ""
			}
		}
	}
	return s
}
