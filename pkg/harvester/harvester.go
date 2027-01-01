package harvester

import (
	"context"
	"hash/maphash"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/sourcegraph/conc"
	"github.com/vigolium/vigolium/pkg/utils"
	"go.uber.org/zap"
)

// Built-in bounds, applied whenever an Options field is zero. They mirror the
// defaults in internal/config (external_harvester.*).
const (
	DefaultPerShape    = 3
	DefaultMaxURLs     = 5000
	DefaultCDXPageSize = 10000
	DefaultCDXMaxRows  = 200000
)

// LimitCDXMaxRows is the phase limit code a source reports when an archive
// index query stops at its row cap. It is the same string as
// database.LimitCDXMaxRows (drift-tested); it is restated here so this package
// does not import the database layer.
const LimitCDXMaxRows = "cdx_max_rows"

// LimitMaxURLs is the limit code of an OnlyDomain harvest that stopped asking
// about a domain because Options.MaxURLs of its URLs were kept.
const LimitMaxURLs = "max_urls"

// Options bounds what a harvest keeps. Zero means the built-in default; a
// negative value disables that bound.
type Options struct {
	// PerShape is how many URLs are kept per shape (host + pathshape template
	// + sorted query names).
	PerShape int
	// MaxURLs is how many URLs are kept per harvested domain, after shaping.
	MaxURLs int
	// CDXPageSize is the rows requested per Wayback CDX resumeKey page.
	CDXPageSize int
	// CDXMaxRows caps the Wayback CDX index rows read per domain.
	CDXMaxRows int
	// CCCollections is how many Common Crawl index collections are searched,
	// newest first. Zero keeps the default (the newest of each recent year); a
	// negative value searches every collection back to 2008.
	CCCollections int
	// OnlyDomain drops URLs outside the domain asked about and its subdomains,
	// before any cap: archived redirects and urlscan also name the page that led
	// to the domain, or that it led to. A scan leaves this to its own scope.
	OnlyDomain bool
	// Exhaustive trades time for coverage. Sources read past the bounds that keep
	// a scan's harvest phase short, and stylesheets and PDFs are kept: not worth a
	// scan's request, but part of what is known about the domain.
	Exhaustive bool
	// Filter limits the sources that can apply it. Leave those that know nothing
	// about captures (CanFilter) out of a harvest whose filter is Active.
	Filter CaptureFilter
}

// resolve turns the zero/negative convention into concrete bounds, where 0
// means "unbounded".
func (o Options) resolve() Options {
	pick := func(v, def int) int {
		switch {
		case v == 0:
			return def
		case v < 0:
			return 0
		}
		return v
	}
	return Options{
		PerShape:    pick(o.PerShape, DefaultPerShape),
		MaxURLs:     pick(o.MaxURLs, DefaultMaxURLs),
		CDXPageSize: pick(o.CDXPageSize, DefaultCDXPageSize),
		CDXMaxRows:  pick(o.CDXMaxRows, DefaultCDXMaxRows),
		// Passed through: its zero is a selection rule, not a bound.
		CCCollections: o.CCCollections,
		OnlyDomain:    o.OnlyDomain,
		Exhaustive:    o.Exhaustive,
		Filter:        o.Filter,
	}
}

// cdxTunable is implemented by sources that read a paged CDX index and accept
// the harvest's page size and row cap.
type cdxTunable interface {
	setCDXBounds(pageSize, maxRows int)
}

// exhaustiveSource is implemented by sources that read more under
// Options.Exhaustive.
type exhaustiveSource interface {
	setExhaustive(bool)
}

// SourceError is one source's failure for one domain.
type SourceError struct {
	Source string `json:"source"`
	Domain string `json:"domain"`
	Error  string `json:"error"`
}

// maxSourceErrors bounds Stats.SourceErrors; Stats.Errors keeps the full count.
const maxSourceErrors = 50

// Stats describes what one Harvest run received and what it kept. Raw counts
// every URL the sources reported; each later field is a disjoint reason a URL
// was not emitted, so Raw = Invalid + Static + Duplicate + OverShape +
// OverDomainCap + Kept.
type Stats struct {
	Raw           int
	Invalid       int
	Static        int
	Duplicate     int
	OverShape     int
	OverDomainCap int
	Kept          int
	Errors        int
	// SourceErrors are the distinct failures behind Errors. A source listed here
	// may still have contributed URLs before it failed.
	SourceErrors []SourceError
	// Limits are the phase limit codes sources reported (sorted, unique).
	Limits []string
}

// Harvester orchestrates multiple sources to collect URLs for target domains.
type Harvester struct {
	sources []Source
	timeout time.Duration
	opts    Options // resolved

	mu    sync.Mutex
	stats Stats
}

// New creates a new Harvester with the given sources and timeout, using the
// default shaping bounds (see WithOptions).
func New(sources []Source, timeout time.Duration) *Harvester {
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	h := &Harvester{
		sources: sources,
		timeout: timeout,
	}
	return h.WithOptions(Options{})
}

// WithOptions sets the shaping and CDX bounds and hands the CDX ones to every
// source that pages a CDX index. It returns h for chaining.
func (h *Harvester) WithOptions(o Options) *Harvester {
	h.opts = o.resolve()
	for _, s := range h.sources {
		if t, ok := s.(cdxTunable); ok {
			t.setCDXBounds(h.opts.CDXPageSize, h.opts.CDXMaxRows)
		}
		if f, ok := s.(filterableSource); ok {
			f.setFilter(h.opts.Filter)
		}
		if e, ok := s.(exhaustiveSource); ok {
			e.setExhaustive(h.opts.Exhaustive)
		}
		if cc, ok := s.(*CommonCrawlSource); ok {
			cc.collections = h.opts.CCCollections
		}
	}
	return h
}

// Stats returns the counts of the most recent Harvest. It is complete once the
// channel Harvest returned has been closed.
func (h *Harvester) Stats() Stats {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.stats
	s.Limits = slices.Clone(s.Limits)
	s.SourceErrors = slices.Clone(s.SourceErrors)
	return s
}

// domainResult is a Result tagged with the domain whose query produced it, so
// the per-domain cap counts subdomain URLs against the domain that was asked
// for.
type domainResult struct {
	Result
	domain string
	link   link
}

// link is a harvested URL after normalizeURL.
type link struct {
	u      *url.URL
	text   string // the normalized form; empty when dropped
	reason dropReason
}

func (o Options) normalize(raw string) link {
	u, reason := normalizeURL(raw)
	if reason == dropStatic && o.Exhaustive && documentExtensions[utils.GetExtensionOfPath(u.Path)] {
		reason = dropNone
	}
	if reason != dropNone {
		return link{reason: reason}
	}
	return link{u: u, text: u.String()}
}

// Harvest collects URLs from all sources for the given domains.
//
// Every URL is normalized (normalizeURL), deduplicated, then sampled: at most
// PerShape URLs per shape and MaxURLs per domain are kept. Kept URLs are
// streamed, in normalized form, to the returned channel, which is closed when
// all sources have finished or the timeout expires; Stats then reports raw vs
// kept counts and any limit a source hit.
//
// The channel must be read to its end unless ctx is cancelled.
func (h *Harvester) Harvest(parent context.Context, domains []string) <-chan string {
	out := make(chan string, 1024)

	go func() {
		defer close(out)

		ctx, cancel := context.WithTimeout(parent, h.timeout)
		defer cancel()

		// With OnlyDomain, a URL can only count against a domain of the group its
		// host is in, so a group whose domains are all full needs no more answers.
		scopes := map[string]*scope{}
		if h.opts.OnlyDomain {
			for _, g := range groupDomains(domains) {
				sc := &scope{open: 1 + len(g.below)}
				sc.ctx, sc.cancel = context.WithCancel(ctx)
				defer sc.cancel()
				for _, d := range g.names() {
					scopes[d] = sc
				}
			}
		}

		// Merge results from all sources across all domains
		merged := make(chan []domainResult, 64)
		var wg conc.WaitGroup
		for _, src := range h.sources {
			a := &asker{h: h, src: src, parent: parent, ctx: ctx, merged: merged, scope: func(d string) context.Context {
				if sc := scopes[d]; sc != nil {
					return sc.ctx
				}
				return ctx
			}}
			wg.Go(func() { a.run(domains) })
		}

		// Close merged channel when all sources are done
		go func() {
			defer close(merged)
			wg.Wait()
		}()

		sh := newShaper(h.opts)
		sh.scopes = scopes
		defer func() {
			h.mu.Lock()
			h.stats = sh.stats
			h.mu.Unlock()

			st := sh.stats
			zap.L().Info("Harvester completed",
				zap.Int("raw_urls", st.Raw),
				zap.Int("kept_urls", st.Kept),
				zap.Int("duplicate", st.Duplicate),
				zap.Int("static_dropped", st.Static),
				zap.Int("invalid", st.Invalid),
				zap.Int("over_per_shape", st.OverShape),
				zap.Int("over_max_urls", st.OverDomainCap),
				zap.Strings("limits", st.Limits),
				zap.Int("errors", st.Errors),
				zap.Int("sources", len(h.sources)),
				zap.Int("domains", len(domains)))
		}()

		for batch := range merged {
			for _, r := range batch {
				if r.Error != nil {
					sh.noteError(r)
					zap.L().Debug("Harvester source error",
						zap.String("source", r.Source),
						zap.Error(r.Error))
					continue
				}
				if r.Limit != "" {
					sh.noteLimit(r.Limit)
					zap.L().Warn("Harvester source stopped at a limit",
						zap.String("source", r.Source),
						zap.String("domain", r.domain),
						zap.String("limit", r.Limit))
					continue
				}

				kept, ok := sh.admitLink(r.domain, r.link)
				if !ok {
					continue
				}

				select {
				case <-parent.Done():
					return
				case out <- kept:
				}
			}
		}
	}()

	return out
}

// scope is what the domains of one group share: open counts those that can still
// take URLs.
type scope struct {
	ctx    context.Context
	cancel context.CancelFunc
	open   int
}

// key is a 128-bit hash. Millions of URLs are remembered; their text is not
// needed again.
type key [2]uint64

var keySeeds = [2]maphash.Seed{maphash.MakeSeed(), maphash.MakeSeed()}

func keyOf(s string) key {
	return key{maphash.String(keySeeds[0], s), maphash.String(keySeeds[1], s)}
}

// shaper applies normalization, dedup and sampling to a stream of harvested
// URLs. It is single-goroutine state owned by one Harvest run.
type shaper struct {
	opts      Options // resolved: 0 = unbounded
	seen      map[key]struct{}
	perShape  map[key]int32
	perDomain map[string]int
	// scopes has every asked domain of an OnlyDomain harvest.
	scopes map[string]*scope
	stats  Stats
}

func newShaper(opts Options) *shaper {
	return &shaper{
		opts:      opts,
		seen:      make(map[key]struct{}),
		perShape:  make(map[key]int32),
		perDomain: make(map[string]int),
	}
}

// admit decides whether one harvested URL is kept, returning its normalized
// form when it is. The order — normalize, dedup, per-shape, per-domain — means
// the domain cap counts shaped survivors only, and a URL refused by the domain
// cap does not use up one of its shape's samples.
func (s *shaper) admit(domain, raw string) (string, bool) {
	return s.admitLink(domain, s.opts.normalize(raw))
}

func (s *shaper) admitLink(domain string, l link) (string, bool) {
	s.stats.Raw++

	switch l.reason {
	case dropInvalid:
		s.stats.Invalid++
		return "", false
	case dropStatic:
		s.stats.Static++
		return "", false
	}

	if !s.opts.Filter.keepsURL(l.text) {
		return "", false
	}
	if s.opts.OnlyDomain && !underDomain(l.u.Hostname(), domain) {
		s.stats.Invalid++
		return "", false
	}

	id := keyOf(l.text)
	if _, dup := s.seen[id]; dup {
		s.stats.Duplicate++
		return "", false
	}
	s.seen[id] = struct{}{}

	var shape key
	if s.opts.PerShape > 0 {
		shape = keyOf(shapeKey(l.u))
		if int(s.perShape[shape]) >= s.opts.PerShape {
			s.stats.OverShape++
			return "", false
		}
	}
	if s.opts.MaxURLs > 0 && !s.charge(domain, l.u.Hostname()) {
		s.stats.OverDomainCap++
		return "", false
	}
	if s.opts.PerShape > 0 {
		s.perShape[shape]++
	}
	s.stats.Kept++
	return l.text, true
}

// charge counts a URL against the domain asked about, or with OnlyDomain against
// the asked domain closest to its host that has room, whichever query brought it.
func (s *shaper) charge(domain, host string) bool {
	if len(s.scopes) == 0 {
		if s.perDomain[domain] >= s.opts.MaxURLs {
			return false
		}
		s.perDomain[domain]++
		return true
	}
	for d := cleanHost(host); d != ""; d = parentName(d) {
		sc := s.scopes[d]
		if sc == nil || s.perDomain[d] >= s.opts.MaxURLs {
			continue
		}
		if s.perDomain[d]++; s.perDomain[d] == s.opts.MaxURLs {
			sc.open--
		}
		return true
	}
	if sc := s.scopes[domain]; sc != nil && sc.open == 0 {
		sc.cancel()
		s.noteLimit(LimitMaxURLs)
	}
	return false
}

func (s *shaper) noteError(r domainResult) {
	s.stats.Errors++
	e := SourceError{Source: r.Source, Domain: r.domain, Error: r.Error.Error()}
	if len(s.stats.SourceErrors) < maxSourceErrors && !slices.Contains(s.stats.SourceErrors, e) {
		s.stats.SourceErrors = append(s.stats.SourceErrors, e)
	}
}

func (s *shaper) noteLimit(code string) {
	if !slices.Contains(s.stats.Limits, code) {
		s.stats.Limits = append(s.stats.Limits, code)
		slices.Sort(s.stats.Limits)
	}
}

// Resolved returns the bounds a harvest with these options runs under: the
// zero/negative convention applied (0 in the result means unbounded).
func (o Options) Resolved() Options { return o.resolve() }
