package harvester

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sourcegraph/conc"
)

const (
	// lanes is how many domains an exhaustive harvest asks one source
	// about at a time.
	lanes = 4
	// maxUnreachable is how many domains in a row may fail to connect to a source
	// before the others are not tried.
	maxUnreachable = 3
	// batchSize is how many results are handed to the shaper at once.
	batchSize = 64
)

// group is a domain and the other asked domains below it.
type group struct {
	domain string
	below  []string
}

// unless returns the domains a query did not cover, for one that covers all of
// them or none.
func (g group) unless(complete bool) []string {
	if complete {
		return nil
	}
	return g.below
}

func (g group) names() []string { return append([]string{g.domain}, g.below...) }

// groupDomains puts every domain below another one of the list in the group of
// the topmost, in the order of the list.
func groupDomains(domains []string) []group {
	known := make(map[string]bool, len(domains))
	for _, d := range domains {
		known[d] = true
	}
	at := map[string]int{}
	var groups []group
	for _, d := range domains {
		top := d
		for p := parentName(d); p != ""; p = parentName(p) {
			if known[p] {
				top = p
			}
		}
		i, ok := at[top]
		if !ok {
			i = len(groups)
			at[top] = i
			groups = append(groups, group{domain: top})
		}
		if d != top {
			groups[i].below = append(groups[i].below, d)
		}
	}
	return groups
}

func parentName(host string) string {
	_, parent, _ := strings.Cut(host, ".")
	return parent
}

// wildcardSource is implemented by sources whose query for a domain also answers
// for the names below it.
type wildcardSource interface {
	// index is the query of Run for g.domain. uncovered are those of g.below that
	// need a query of their own, because the answer did not hold everything. mine,
	// which may be nil, is what Run does after the query, for the rest of g.
	index(ctx context.Context, g group, results chan<- Result) (uncovered []string, mine func())
}

// runGroup is Run for a wildcardSource.
func runGroup(ctx context.Context, s wildcardSource, domain string) <-chan Result {
	return stream(func(results chan<- Result) {
		if _, mine := s.index(ctx, group{domain: domain}, results); mine != nil {
			mine()
		}
	})
}

// stream returns the channel fn writes to, and closes it when fn is done.
func stream(fn func(chan<- Result)) <-chan Result {
	results := make(chan Result, 4*batchSize)
	go func() {
		defer close(results)
		fn(results)
	}()
	return results
}

// asker runs one source for every domain of a harvest.
type asker struct {
	h      *Harvester
	src    Source
	parent context.Context // the caller's, without the harvest's time limit
	ctx    context.Context
	merged chan<- []domainResult
	// scope is the context of a domain, which ends when it needs no more URLs.
	scope func(domain string) context.Context
	lanes chan struct{} // nil: no bound
	wg    conc.WaitGroup

	mu          sync.Mutex
	unfinished  []string
	unreachable int
}

func (a *asker) run(domains []string) {
	if a.h.opts.Exhaustive {
		a.lanes = make(chan struct{}, lanes)
	}
	a.start(domains)
	a.wg.Wait()
	slices.Sort(a.unfinished)
	a.unfinished = slices.Compact(a.unfinished)
	if n := len(a.unfinished); n > 0 {
		msg := fmt.Sprintf("stopped by the time limit of %s; results are partial", a.h.timeout)
		if n > 1 {
			msg += fmt.Sprintf(" for this and %d more domain(s)", n-1)
		}
		a.send([]domainResult{{Result: Result{Source: a.src.Name(), Error: errors.New(msg)}, domain: a.unfinished[0]}})
	}
}

// start asks about domains, those below another one together with it if the
// source and the options allow.
func (a *asker) start(domains []string) {
	if _, ok := a.src.(wildcardSource); ok && a.h.opts.OnlyDomain {
		for _, g := range groupDomains(domains) {
			a.wg.Go(func() { a.ask(g) })
		}
		return
	}
	for _, d := range domains {
		a.wg.Go(func() { a.ask(group{domain: d}) })
	}
}

func (a *asker) ask(g group) {
	if a.lanes != nil {
		a.lanes <- struct{}{}
	}
	release := sync.OnceFunc(func() {
		if a.lanes != nil {
			<-a.lanes
		}
	})
	defer release()
	ctx := a.scope(g.domain)
	a.mu.Lock()
	down := a.lanes != nil && a.unreachable >= maxUnreachable
	a.mu.Unlock()
	if down && ctx.Err() == nil {
		var failed []domainResult
		for _, d := range g.names() {
			failed = append(failed, domainResult{Result: Result{Source: a.src.Name(),
				Error: fmt.Errorf("not asked: no connection for the last %d domains", maxUnreachable)}, domain: d})
		}
		a.send(failed)
		return
	}

	if w, ok := a.src.(wildcardSource); ok {
		a.forward(ctx, g.domain, stream(func(results chan<- Result) {
			uncovered, mine := w.index(ctx, g, results)
			release()
			if ctx.Err() == nil {
				a.start(uncovered)
			}
			if mine != nil && ctx.Err() == nil {
				mine()
			}
		}))
	} else if ctx.Err() == nil {
		a.forward(ctx, g.domain, a.src.Run(ctx, g.domain))
	}
	if errors.Is(a.ctx.Err(), context.DeadlineExceeded) && a.parent.Err() == nil {
		a.mu.Lock()
		a.unfinished = append(a.unfinished, g.names()...)
		a.mu.Unlock()
	}
}

// forward normalizes what a source sends and hands it on in batches, never
// holding a result back while the source is quiet. It reads to the end, so what
// arrived before a time limit counts.
func (a *asker) forward(ctx context.Context, domain string, ch <-chan Result) {
	var (
		batch  []domainResult
		last   domainResult
		dialed = true
	)
	for r := range ch {
		if r.Error != nil {
			if ctx.Err() != nil {
				continue // the end of ctx, not a failure of the source
			}
			var op *net.OpError
			dialed = !errors.As(r.Error, &op) || (op.Op != "dial" && op.Op != "proxyconnect")
		}
		d := domainResult{Result: r, domain: domain}
		if r.URL != "" {
			// Archives list the captures of one URL one after the other.
			if r.URL == last.URL {
				d.link = last.link
			} else {
				d.link = a.h.opts.normalize(r.URL)
			}
			last = d
		}
		if batch == nil {
			batch = make([]domainResult, 0, min(batchSize, len(ch)+1))
		}
		if batch = append(batch, d); len(batch) >= batchSize || len(ch) == 0 {
			a.send(batch)
			batch = nil
		}
	}
	a.send(batch)
	a.mu.Lock()
	defer a.mu.Unlock()
	if dialed {
		a.unreachable = 0
	} else {
		a.unreachable++
	}
}

func (a *asker) send(batch []domainResult) {
	if len(batch) == 0 {
		return
	}
	select {
	case <-a.parent.Done():
	case a.merged <- batch:
	}
}

// pacer lets n requests start in any period, the first n at once. A nil pacer
// does not wait.
type pacer struct {
	n      int
	period time.Duration

	mu     sync.Mutex
	starts []time.Time // of the last n requests, oldest first
	hold   time.Time
	urgent int
}

// wait returns when the next request may start. One that is not urgent lets
// every urgent one go first.
func (p *pacer) wait(ctx context.Context, urgent bool) error {
	if p == nil {
		return ctx.Err()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if urgent {
		p.urgent++
		defer func() { p.urgent-- }()
	}
	for {
		now := time.Now()
		d := p.hold.Sub(now)
		if len(p.starts) == p.n {
			d = max(d, p.starts[0].Add(p.period).Sub(now))
		}
		if d <= 0 && !urgent && p.urgent > 0 {
			d = 50 * time.Millisecond
		}
		if d <= 0 {
			if len(p.starts) == p.n {
				p.starts = slices.Delete(p.starts, 0, 1)
			}
			p.starts = append(p.starts, now)
			return nil
		}
		p.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
		p.mu.Lock()
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

// pause lets no request start for d.
func (p *pacer) pause(d time.Duration) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if until := time.Now().Add(d); until.After(p.hold) {
		p.hold = until
	}
}
