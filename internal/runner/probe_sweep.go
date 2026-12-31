package runner

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vigolium/vigolium/pkg/core"
	"github.com/vigolium/vigolium/pkg/core/network"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/edgenet"
	"github.com/vigolium/vigolium/pkg/http"
	"github.com/vigolium/vigolium/pkg/http/proxyenv"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/portsweep"
	"github.com/vigolium/vigolium/pkg/terminal"
	"github.com/vigolium/vigolium/pkg/tlsprobe"
	"github.com/vigolium/vigolium/pkg/work"
	"go.uber.org/zap"
)

const (
	// probeRetryPause is the least time between a target's failure and its next
	// attempt, the backoff an inline retry would have slept. It also outlasts
	// the dialer's memory of a refused connect (network.refusedDialTTL).
	probeRetryPause = 1100 * time.Millisecond
	// probeObservationBatch is how many host observations wait in memory before
	// they are written.
	probeObservationBatch = 1024
)

// probeSweep is the probe phase's input: it prepares each target (DNS, then the
// scheme of a schemeless one) and hands it to the executor as soon as it is
// ready, so the first request does not wait for the last name to resolve. A
// target that failed in a way worth asking again comes back once every other
// one has been sent (RetryLater).
//
// It also keeps what the sweep learns about its hosts: the DNS answer, and under
// --tls-probe the certificate, read off the connection the request itself
// opened.
type probeSweep struct {
	r        *Runner
	ctx      context.Context // the phase's
	prep     context.Context // the preparation's, ended by finish
	stopPrep context.CancelFunc
	scanUUID string
	tlsProbe bool
	proxied  bool
	retries  int
	ports    *portsweep.PortMemo
	targets  probeTargets
	start    time.Time

	ready chan preparedTarget // closed when all targets are prepared
	done  chan struct{}       // closed with ready

	// Read by the one goroutine that calls Next.
	preparedAll bool

	mu sync.Mutex
	// open counts items handed out and not finished; wake is signalled when it
	// falls or a retry is queued.
	open     int
	wake     chan struct{}
	retry    []probeRetry
	deferred int64
	// asides are targets added while the sweep runs (Also), also how many.
	asides []string
	also   int
	aside  sync.WaitGroup

	// What the preparation found, for the phase's header lines.
	schemes              map[sweepOutcome]int
	guessed, https       int
	dead                 []database.TargetIssue // not requested, or requested and silent
	skipped              int                    // of dead, never requested
	endpoints            map[hostPort]*probeEndpoint
	looked, resolved     int // endpoints
	stored, tlsCompleted int
	unsaved              map[hostPort]*database.HostObservationInput
	prepared             time.Duration
}

type probeEndpoint struct {
	https   bool
	hasTLS  bool
	looked  bool   // its name was looked up
	failure string // transport error class of the last request to it, if it got no answer
}

type preparedTarget struct {
	url  string
	open bool // its port accepted the scheme probe's connect
}

type probeRetry struct {
	item *work.WorkItem
	at   time.Time
}

func (r *Runner) newProbeSweep(ctx context.Context, scanUUID string, concurrency int, list probeTargets) *probeSweep {
	s := &probeSweep{
		r: r, ctx: ctx, scanUUID: scanUUID, targets: list,
		tlsProbe:  r.options.TLSProbe,
		proxied:   proxyenv.FromEnvironment(r.options.ProxyURL).Any(),
		retries:   max(r.options.Retries, 1),
		ports:     portsweep.NewPortMemo(),
		start:     time.Now(),
		ready:     make(chan preparedTarget),
		done:      make(chan struct{}),
		wake:      make(chan struct{}, 1),
		schemes:   make(map[sweepOutcome]int),
		endpoints: make(map[hostPort]*probeEndpoint, len(list.urls)),
		unsaved:   make(map[hostPort]*database.HostObservationInput),
	}
	s.prep, s.stopPrep = context.WithCancel(ctx)
	go func() {
		defer close(s.done)
		defer close(s.ready)
		// As wide as the requests, since a port silent to a TLS handshake holds
		// a worker for seconds; lookups and connects wait at their own bounds.
		sweepFanOutWorkers(s.prep, max(sweepFanOutWidth(concurrency), concurrency), list.urls, s.prepare)
		s.mu.Lock()
		s.prepared = time.Since(s.start)
		s.mu.Unlock()
	}()
	return s
}

// prepare resolves one target and hands it on, unless nothing is there to
// request.
func (s *probeSweep) prepare(target string) {
	host, _, https := hostPortScheme(target)
	if host == "" {
		s.offer(preparedTarget{url: target}) // the source says what is wrong with it
		return
	}
	a, aaaa, cname := sweepLookup(s.prep, host)
	if s.prep.Err() != nil {
		return
	}

	send := target
	outcome := sweepOpen
	_, guessed := s.targets.guessed[target]
	switch {
	case guessed:
		res := sweepScheme{outcome: sweepUnresolved}
		if name, port, rest, ok := splitSweepTarget(target); ok && len(a)+len(aaaa) > 0 {
			res = resolveSchemeAt(s.prep, name, port, rest, a, aaaa, s.ports)
		}
		outcome = res.outcome
		if outcome == sweepOpen {
			send = res.url
			_, _, https = hostPortScheme(send)
		}
	// The dialer asks its own resolver, and has the last word on a name the
	// system one does not know. Through a proxy the proxy resolves.
	case len(a)+len(aaaa) == 0 && !s.proxied && !warmDialerDNS(s.prep, host):
		outcome = sweepUnresolved
	}

	if s.prep.Err() != nil {
		return
	}

	s.mu.Lock()
	if guessed {
		s.guessed++
		if outcome == sweepOpen && https {
			s.https++
		}
	}
	if outcome != sweepOpen {
		s.schemes[outcome]++
		s.skipped++
		s.dead = append(s.dead, outcome.issue(target))
	}
	s.mu.Unlock()

	if outcome != sweepOpen {
		if !guessed { // the endpoint was named, so "no address" is a fact about it
			s.observeDNS(target, nil, nil, cname, http.TransportErrDNS)
		}
		return
	}
	s.observeDNS(send, a, aaaa, cname, "")
	if !s.proxied && len(a)+len(aaaa) > 0 {
		// Answered from its cache when the request is paced and dialed, where a
		// lookup would run outside the bound on lookups in flight.
		warmDialerDNS(s.prep, host)
	}
	s.offer(preparedTarget{url: send, open: guessed})
}

// warmDialerDNS makes the scan's dialer resolve host within the sweep's share of
// lookups, and reports whether it has an address.
func warmDialerDNS(ctx context.Context, host string) bool {
	dialer := network.CurrentDialer()
	if dialer == nil || net.ParseIP(host) != nil {
		return true
	}
	found := false
	database.WithSweepLookup(ctx, func() {
		data, err := dialer.GetDNSData(host)
		found = err == nil && data != nil && len(data.A)+len(data.AAAA) > 0
	})
	return found
}

func (s *probeSweep) offer(target preparedTarget) {
	select {
	case s.ready <- target:
	case <-s.prep.Done():
	}
}

// Next implements source.InputSource.
func (s *probeSweep) Next(ctx context.Context) (*work.WorkItem, error) {
	for !s.preparedAll {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case target, ok := <-s.ready:
			if !ok {
				s.preparedAll = true
				continue
			}
			rr, err := httpmsg.GetRawRequestFromURL(target.url)
			if err != nil {
				zap.L().Warn("targets: could not build request from target",
					zap.String("target", target.url), zap.Error(err))
				continue
			}
			item := s.item(rr, target.url, 0)
			item.PortAnswers = target.open
			return item, nil
		}
	}

	for {
		s.mu.Lock()
		var pause <-chan time.Time
		switch {
		case len(s.asides) > 0:
			target := s.asides[0]
			s.asides = s.asides[1:]
			s.mu.Unlock()
			rr, err := httpmsg.GetRawRequestFromURL(target)
			if err != nil {
				zap.L().Warn("Probe: could not build request", zap.String("target", target), zap.Error(err))
				continue
			}
			return s.item(rr, target, 0), nil
		case len(s.retry) > 0:
			next := s.retry[0]
			wait := time.Until(next.at)
			if wait <= 0 {
				s.retry = s.retry[1:]
				s.mu.Unlock()
				return s.item(next.item.Request, next.item.Target, next.item.Attempt+1), nil
			}
			pause = time.After(wait)
		case s.open == 0:
			s.mu.Unlock()
			return nil, io.EOF
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.wake:
		case <-pause:
		}
	}
}

func (s *probeSweep) item(rr *httpmsg.HttpRequestResponse, target string, attempt int) *work.WorkItem {
	s.mu.Lock()
	s.open++
	s.mu.Unlock()
	item := work.NewWithCallback(rr, nil, func() {
		s.mu.Lock()
		s.open--
		s.mu.Unlock()
		s.signal()
	})
	item.Target, item.Attempt = target, attempt
	return item
}

// Also adds target to the sweep if listening says its port accepts a connect. It
// is sent once every target of the list has been, ahead of the retries. Call it
// while an item is still open, so that the source has not ended.
func (s *probeSweep) Also(target string, listening func(context.Context) bool) {
	s.mu.Lock()
	s.open++
	s.mu.Unlock()
	s.aside.Add(1)
	go func() {
		defer s.aside.Done()
		accepted := listening(s.prep)
		if accepted {
			if host, _, _ := hostPortScheme(target); host != "" {
				a, aaaa, cname := sweepLookup(s.prep, host) // cached: its http side was sent
				s.observeDNS(target, a, aaaa, cname, "")
			}
		}
		s.mu.Lock()
		s.open--
		if accepted {
			s.asides = append(s.asides, target)
			s.also++
		}
		s.mu.Unlock()
		s.signal()
	}()
}

// requested lists an URL per endpoint the sweep sent a request to. Call after
// finish.
func (s *probeSweep) requested() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.endpoints))
	for ep, known := range s.endpoints {
		if known.looked {
			scheme := "http"
			if known.https {
				scheme = "https"
			}
			out = append(out, endpointURL(scheme, ep.host, ep.port, ""))
		}
	}
	slices.Sort(out)
	return out
}

func (s *probeSweep) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Close implements source.InputSource.
func (s *probeSweep) Close() error { return nil }

// Count is how many targets there are, before any is found to have nothing to
// request.
func (s *probeSweep) Count() int64 { return int64(len(s.targets.urls)) }

// RetryLater is the executor's ExecutorConfig.RetryLater. Asking at the end
// costs no worker a backoff, puts the live hosts' answers first, and gives a
// connect the dialer's whole timeout when nothing else is waiting for its slot.
func (s *probeSweep) RetryLater(item *work.WorkItem, _ error) bool {
	if item.Attempt >= s.retries {
		return false
	}
	s.mu.Lock()
	s.retry = append(s.retry, probeRetry{item: item, at: time.Now().Add(probeRetryPause)})
	s.deferred++
	s.mu.Unlock()
	s.signal()
	return true
}

// Unanswered is the executor's ExecutorConfig.OnUnanswered.
func (s *probeSweep) Unanswered(item *work.WorkItem, reason string, err error) {
	if reason != core.DropFetchError || err == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	class := http.ClassifyTransportError(err)
	s.dead = append(s.dead, database.TargetIssue{Target: item.Target, Code: class, Detail: err.Error()})
	if ep, ok := endpointOf(item.Target); ok {
		if known := s.endpoints[ep]; known != nil {
			known.failure = class
		}
	}
}

func endpointOf(target string) (hostPort, bool) {
	host, port, _ := hostPortScheme(target)
	n, err := strconv.Atoi(port)
	return hostPort{host, n}, err == nil && host != "" && n > 0
}

// observeDNS keeps the DNS answer of an endpoint, and why it is not going to be
// requested, if it is not. Complete means the lookup ran to an answer, not that
// the answer was positive.
func (s *probeSweep) observeDNS(target string, a, aaaa, cname []string, failure string) {
	ep, ok := endpointOf(target)
	if !ok {
		return
	}
	_, _, https := hostPortScheme(target)
	s.mu.Lock()
	known := s.endpoints[ep]
	if known == nil {
		known = &probeEndpoint{}
		s.endpoints[ep] = known
	}
	if !known.looked { // a redirect can have led here before the target came up
		known.looked, known.failure = true, failure
		s.looked++
		if len(a)+len(aaaa) > 0 {
			s.resolved++
		}
		obs := s.observation(ep)
		obs.A, obs.AAAA, obs.CNAME = a, aaaa, cname
		if edge := edgenet.OfHost(a, aaaa, cname); edge.Name != "" {
			obs.CDNName, obs.CDNType = edge.Name, edge.Kind
		}
	}
	known.https = known.https || https
	full := len(s.unsaved) >= probeObservationBatch
	s.mu.Unlock()
	if full {
		s.save()
	}
}

// observation is the unsaved observation of ep. Caller holds mu.
func (s *probeSweep) observation(ep hostPort) *database.HostObservationInput {
	obs := s.unsaved[ep]
	if obs == nil {
		obs = &database.HostObservationInput{Hostname: ep.host, Port: ep.port}
		s.unsaved[ep] = obs
	}
	return obs
}

// ObserveTLS is the requester's TLS observer: the handshake of a connection the
// sweep opened, for a target or for a redirect hop.
func (s *probeSweep) ObserveTLS(host string, port int, state tls.ConnectionState) {
	s.keepTLS(hostPort{strings.ToLower(host), port}, tlsprobe.Observe(host, port, state))
}

func (s *probeSweep) keepTLS(ep hostPort, info *tlsprobe.Info) {
	if info == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	known := s.endpoints[ep]
	if known == nil {
		known = &probeEndpoint{https: true}
		s.endpoints[ep] = known
	}
	if known.hasTLS {
		return
	}
	known.hasTLS = true
	if info.ProbeStatus {
		s.tlsCompleted++
	}
	s.observation(ep).TLS = info
}

// save writes the observations collected so far.
func (s *probeSweep) save() {
	s.mu.Lock()
	batch := make([]database.HostObservationInput, 0, len(s.unsaved))
	for ep, obs := range s.unsaved {
		// The last write of an endpoint decides the column, so a certificate
		// written after its DNS answer has to say so again.
		obs.Complete = s.endpoints[ep].looked
		batch = append(batch, *obs)
	}
	clear(s.unsaved)
	s.mu.Unlock()
	if s.r.persistHostObservations(s.ctx, s.scanUUID, batch, "Probe: failed to persist host observations") {
		s.mu.Lock()
		s.stored += len(batch)
		s.mu.Unlock()
	}
}

// finish ends the preparation (a run that stopped early leaves it waiting to
// hand a target over), completes the TLS facts and stores
// what is not stored yet. Call it after the executor has returned.
func (s *probeSweep) finish(concurrency int) {
	s.stopPrep()
	<-s.done
	s.aside.Wait()
	if s.tlsProbe {
		s.completeTLS(concurrency)
		if s.r.options.ProbeHTTP2 {
			s.completeHTTP2(concurrency)
		}
	}
	s.save()
}

// completeTLS answers --tls-probe for the https targets whose request did not:
// "this endpoint does not speak TLS" is an answer a sweep wants. A connect
// that failed is that answer already. Anything else (a server that refused the
// request's handshake, a proxied or pooled connection) gets a handshake of its
// own.
func (s *probeSweep) completeTLS(concurrency int) {
	var ask []hostPort
	s.mu.Lock()
	failed := map[hostPort]string{}
	for ep, known := range s.endpoints {
		if !known.https || known.hasTLS {
			continue
		}
		switch known.failure {
		case http.TransportErrDNS:
			failed[ep] = "no such host"
		case http.TransportErrRefused:
			failed[ep] = "connection refused"
		case http.TransportErrTimeout:
			failed[ep] = "timed out"
		default:
			ask = append(ask, ep)
		}
	}
	s.mu.Unlock()
	for ep, reason := range failed {
		s.keepTLS(ep, tlsprobe.ObserveFailure(ep.host, ep.port, reason))
	}
	sweepFanOutWorkers(s.ctx, min(sweepFanOutWidth(concurrency), probeSchemeConnectWorkers), ask, func(ep hostPort) {
		s.keepTLS(ep, tlsprobe.Probe(s.ctx, ep.host, ep.port, tlsprobe.DefaultTimeout))
	})
}

// completeHTTP2 is --http2: the request's own handshake offers only HTTP/1.1, so
// every https endpoint that completed it is asked again which protocol it would
// pick.
func (s *probeSweep) completeHTTP2(concurrency int) {
	var ask []hostPort
	s.mu.Lock()
	for ep, known := range s.endpoints {
		if known.hasTLS && known.failure == "" {
			ask = append(ask, ep)
		}
	}
	s.mu.Unlock()
	sweepFanOutWorkers(s.ctx, concurrency, ask, func(ep hostPort) {
		had := tlsprobe.Cached(ep.host, ep.port)
		if had == nil || !had.ProbeStatus || had.ALPN != "" {
			return
		}
		if info := tlsprobe.ProbeALPN(s.ctx, had, ep.host, ep.port, tlsprobe.DefaultTimeout); info != had {
			s.mu.Lock()
			s.observation(ep).TLS = info
			s.mu.Unlock()
		}
	})
}

// printDetails prints what the preparation found. Call after finish.
func (s *probeSweep) printDetails() {
	s.mu.Lock()
	defer s.mu.Unlock()
	took := " in " + terminal.HiPurple(fmtDuration(s.prepared))
	if s.guessed > 0 {
		s.r.printSchemeDetail(s.guessed, s.https, s.schemes, took)
	} else if n := s.schemes[sweepUnresolved]; n > 0 {
		s.r.printPhaseDetail(terminal.Gray(fmt.Sprintf("%d target(s) did not resolve (skipped, not requested)", n)))
	}
	if s.looked == 0 {
		return
	}
	detail := fmt.Sprintf("DNS: resolved %s of %s hostname(s)",
		terminal.Orange(fmt.Sprintf("%d", s.resolved)),
		terminal.HiTeal(fmt.Sprintf("%d", s.looked)))
	if s.ctx.Err() != nil {
		detail += terminal.Gray(" (stopped early)")
	}
	if s.tlsProbe {
		detail += fmt.Sprintf(" | TLS: %s handshake(s) completed", terminal.Orange(fmt.Sprintf("%d", s.tlsCompleted)))
	}
	if s.stored > 0 {
		detail += fmt.Sprintf(" | stored %s endpoint observation(s)", terminal.Orange(fmt.Sprintf("%d", s.stored)))
	}
	s.r.printPhaseDetail(detail + took)
}

// issue words an outcome that skipped the request as a target issue.
func (o sweepOutcome) issue(target string) database.TargetIssue {
	switch o {
	case sweepFiltered:
		return database.TargetIssue{Target: target, Code: http.TransportErrTimeout, Detail: "no port answered a connect"}
	case sweepUnresolved:
		return database.TargetIssue{Target: target, Code: http.TransportErrDNS, Detail: "no address"}
	}
	return database.TargetIssue{Target: target, Code: http.TransportErrRefused, Detail: "no open port"}
}
