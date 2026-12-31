package osint

import (
	"context"
	"fmt"
	"maps"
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

	ct *ctClient // tests
}

// Host is one subdomain and the sources that reported it.
type Host struct {
	Host    string   `json:"host"`
	Domain  string   `json:"domain"`
	Sources []string `json:"sources"`
}

// SourceError is one source's failure, with any API key removed.
type SourceError struct {
	Source string `json:"source"`
	// Query is the domain, address or search it was asked about.
	Query string `json:"query,omitempty"`
	Error string `json:"error"`
}

// SubdomainResult is the outcome for every domain asked about.
type SubdomainResult struct {
	Hosts []Host
	// Ran are the sources that sent a query; NoKey those that need a key and
	// have none.
	Ran    []string
	NoKey  []string
	Errors []SourceError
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
	for name, s := range subfinderIndex() {
		if s.KeyRequirement() == subscraping.NoKey {
			continue
		}
		if v := os.Getenv(strings.ToUpper(name) + "_API_KEY"); v != "" {
			keys[name] = []string{v}
		}
	}
	return keys
}

// subdomainPlan is which sources run, and through which implementation.
type subdomainPlan struct {
	native    []string // this package's keyless certificate-log clients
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
			if all || s.IsDefault() {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)

	var p subdomainPlan
	for _, name := range slices.Compact(names) {
		if slices.Contains(exclude, name) {
			continue
		}
		s := subfinderIndex()[name]
		switch {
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
func Subdomains(ctx context.Context, cfg *ToolConfig, domains []string, o SubdomainOptions, onHost func(Host)) (*SubdomainResult, error) {
	o = o.withConfig(cfg)
	keys := SubfinderKeys(cfg)
	plan := planSubdomains(o.Sources, o.Exclude, o.All, keys)
	if len(plan.native)+len(plan.subfinder) == 0 {
		return nil, fmt.Errorf("no subdomain source can run: %d selected source(s) have no API key", len(plan.noKey))
	}
	quietProjectDiscovery()

	ct := o.ct
	if ct == nil {
		ct = newCTClient(harvester.NewHTTPClient(max(o.Timeout, 60*time.Second), o.Proxy))
	}
	c := &hostCollector{seen: map[string]*Host{}, onHost: onHost, redact: newRedactor(keys)}
	for _, domain := range domains {
		if ctx.Err() != nil {
			break
		}
		runDomain(ctx, domain, plan, keys, ct, o, c)
	}
	return c.result(plan), nil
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
	if o.Timeout <= 0 {
		o.Timeout = time.Duration(cfg.flagInt("timeout")) * time.Second
	}
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Second
	}
	if o.MaxTime <= 0 {
		o.MaxTime = time.Duration(cfg.flagInt("max-time")) * time.Minute
	}
	if o.MaxTime <= 0 {
		o.MaxTime = 3 * time.Minute
	}
	return o
}

func runDomain(ctx context.Context, domain string, plan subdomainPlan, keys map[string][]string, ct *ctClient, o SubdomainOptions, c *hostCollector) {
	ctx, cancel := context.WithTimeout(ctx, o.MaxTime)
	defer cancel()

	var wg sync.WaitGroup
	for _, name := range plan.native {
		fetch := ct.crtSh
		if name == sourceCertSpotter {
			fetch = ct.certSpotter
		}
		wg.Go(func() {
			if err := fetch(ctx, domain, func(h string) { c.add(domain, name, h) }); err != nil {
				c.fail(domain, name, err)
			}
		})
	}
	if len(plan.subfinder) > 0 {
		wg.Go(func() {
			agent := passive.NewWithProviderConfig(plan.subfinder, nil, false, false, keys)
			results := agent.EnumerateSubdomainsWithCtx(ctx, domain, o.Proxy, 0, int(o.Timeout.Seconds()), o.MaxTime,
				passive.WithCustomRateLimit(rateLimits()), passive.WithMaxResponseBodySize(ctMaxBody))
			for r := range results {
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

func (c *hostCollector) result(plan subdomainPlan) *SubdomainResult {
	res := &SubdomainResult{
		Hosts:  []Host{},
		Ran:    slices.Sorted(slices.Values(append(slices.Clone(plan.native), plan.subfinder...))),
		NoKey:  append([]string{}, plan.noKey...),
		Errors: append([]SourceError{}, c.errs...),
	}
	for _, name := range slices.Sorted(maps.Keys(c.seen)) {
		h := *c.seen[name]
		slices.Sort(h.Sources)
		res.Hosts = append(res.Hosts, h)
	}
	slices.SortFunc(res.Errors, func(a, b SourceError) int {
		return strings.Compare(a.Source+"\x00"+a.Query, b.Source+"\x00"+b.Query)
	})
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
