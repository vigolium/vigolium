package runner

import (
	"context"
	"fmt"
	nethttp "net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vigolium/vigolium/pkg/core/egress"
	"github.com/vigolium/vigolium/pkg/core/network"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/edgenet"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/portsweep"
	"github.com/vigolium/vigolium/pkg/terminal"
	"github.com/vigolium/vigolium/pkg/tlsprobe"
	"go.uber.org/zap"
)

// The probe's --ports: every listed port of every target host is asked with a
// TCP connect, and each one that accepts becomes a sweep target of its own.
//
// The order is what makes it cheap. A connect comes first and the HTTP request
// only follows on an open port, so a closed port costs one round trip. The sweep
// request itself is what confirms that a port speaks HTTP: an SSH port answers
// nothing usable and leaves no record. Connects are asked once per address and
// port, whatever number of names share the address, and go round the hosts port
// by port rather than host by host.

const (
	// probePortConnectTimeout bounds one connect. It leaves room for the
	// system's first retransmit, sent after a second.
	probePortConnectTimeout = portsweep.DefaultDialTimeoutMs * time.Millisecond
	// probePortTLSTimeout bounds the handshake that tells TLS from plain HTTP on
	// an open port. A plain server may wait for a line end the handshake never
	// sends (Go's does), so this is what each of those costs.
	probePortTLSTimeout = 2 * time.Second
	// probeTarpitMinOpen is how many open ports a host needs before the
	// honeypot check asks about it. Below that, one page on every open port is
	// what an ordinary server with a few listeners looks like.
	probeTarpitMinOpen = 8
)

// probeTargets is a target list to sweep.
type probeTargets struct {
	urls []string
	// guessed holds the urls whose scheme is an assumption, for the sweep to
	// settle.
	guessed map[string]struct{}
	// dead is what was asked already and has nothing to request: a target with
	// no open port, a host none of whose ports is open.
	dead []database.TargetIssue
}

// probeSweepTargets is the list the sweep starts from: the targets as given or,
// under --ports, the open ports of every host.
func (r *Runner) probeSweepTargets(ctx context.Context, infra *phaseInfra, concurrency int, extras *probeExtras) (probeTargets, error) {
	if strings.TrimSpace(r.options.ProbePorts) == "" {
		if r.options.ProbeBothSchemes {
			extras.pairTargets(r.options.Targets, r.options.TargetsSchemeAssumed)
		}
		return probeTargets{urls: r.options.Targets, guessed: r.options.TargetsSchemeAssumed}, nil
	}
	specs, err := portsweep.ParsePorts(r.options.ProbePorts)
	if err != nil {
		return probeTargets{}, fmt.Errorf("--ports: %w", err)
	}
	return r.expandProbePorts(ctx, infra, concurrency, specs, extras), nil
}

// portHost is one host --ports asks about.
type portHost struct {
	name string
	// rest is the path a target typed without a scheme or port carried.
	rest string
	addr string // "" when it did not resolve or scope refuses it
}

type addrPort struct {
	addr string
	port int
}

// expandProbePorts returns one target per open port of every host in the target
// list. A target typed with a scheme or a port is kept as typed beside them.
func (r *Runner) expandProbePorts(ctx context.Context, infra *phaseInfra, concurrency int, specs []portsweep.PortSpec, extras *probeExtras) probeTargets {
	started := time.Now()
	typed, hosts := r.splitPortTargets()

	// Scope first: a connect reaches a host as much as a request does.
	scope := infra.scopeMatcher
	refusedPorts := 0
	specs = slices.DeleteFunc(slices.Clone(specs), func(s portsweep.PortSpec) bool {
		refused := !scope.PortInScope(s.Port)
		if refused {
			refusedPorts++
		}
		return refused
	})
	var unresolved, refused atomic.Int64
	sweepFanOut(ctx, concurrency, hosts, func(h *portHost) {
		if rule, _ := scope.RejectTarget(h.name, 0, ""); rule != "" {
			refused.Add(1)
			return
		}
		a, aaaa, _ := sweepLookup(ctx, h.name)
		addrs := append(slices.Clone(a), aaaa...)
		if len(addrs) == 0 {
			unresolved.Add(1)
			return
		}
		if !scopeAdmitsAddr(scope, h.name, addrs[0]) {
			refused.Add(1)
			return
		}
		h.addr = addrs[0]
	})

	// Half of what a request limit leaves goes to finding ports, the rest is for
	// the pages behind them.
	defer r.requestBudget.LimitPhase("port connects", 0.5)()
	overHostLimit := 0
	if perHost := int(r.options.MaxRequestsPerHost); perHost > 0 {
		if keep := max(1, perHost/2); keep < len(specs) {
			specs, overHostLimit = specs[:keep], len(specs)-keep
		}
	}
	gate := r.probeConnectGate(infra)
	ask := portConnects(hosts, specs)
	open, silent, notAsked := connectPorts(ctx, gate, ask)
	tarpits := r.dropTarpits(ctx, gate, concurrency, hosts, specs, open)

	// Endpoints, port by port so that one host's do not reach the executor
	// together.
	type endpoint struct {
		host   *portHost
		port   int
		scheme string
	}
	var endpoints []*endpoint
	for _, spec := range specs {
		for _, h := range hosts {
			if h.addr != "" && open[addrPort{h.addr, spec.Port}] {
				endpoints = append(endpoints, &endpoint{h, spec.Port, spec.Scheme})
			}
		}
	}
	sweepFanOut(ctx, concurrency, endpoints, func(e *endpoint) {
		if e.scheme == "" {
			e.scheme = portScheme(ctx, gate, e.host.name, e.port)
		}
	})

	out := probeTargets{}
	seen := map[string]bool{}
	// http://h:81 and http://h:81/ are one page.
	known := func(target string) bool { return seen[strings.TrimSuffix(target, "/")] }
	add := func(target string) {
		if !known(target) {
			seen[strings.TrimSuffix(target, "/")] = true
			out.urls = append(out.urls, target)
		}
	}
	reached := map[*portHost]bool{}
	for i, t := range r.resolveTypedTargets(ctx, typed) {
		if t == "" {
			out.dead = append(out.dead, sweepClosed.issue(typed[i]))
			continue
		}
		add(t)
	}
	plainHTTP := map[*portHost]string{}
	for _, e := range endpoints {
		if e.scheme == "http" && e.port == 80 {
			plainHTTP[e.host] = endpointURL("http", e.host.name, 80, e.host.rest)
		}
	}
	for _, e := range endpoints {
		reached[e.host] = true
		target := endpointURL(e.scheme, e.host.name, e.port, e.host.rest)
		// Both default ports are open: ask 443 only if 80 does not lead there.
		if first := plainHTTP[e.host]; first != "" && e.scheme == "https" && e.port == 443 && !known(target) {
			extras.pair(first, target, true)
			continue
		}
		add(target)
	}
	for _, h := range hosts {
		if !reached[h] {
			outcome := sweepClosed
			if h.addr == "" {
				outcome = sweepUnresolved
			}
			out.dead = append(out.dead, outcome.issue(h.name))
		}
	}

	detail := fmt.Sprintf("Ports: %s open on %s of %s host(s), %d port(s) asked per host",
		terminal.Orange(strconv.Itoa(len(endpoints))), terminal.HiTeal(strconv.Itoa(len(reached))),
		terminal.HiTeal(strconv.Itoa(len(hosts))), len(specs))
	for _, n := range []struct {
		n    int
		what string
	}{
		{silent, "unanswered connect(s)"},
		{int(unresolved.Load()), "host(s) did not resolve"},
		{int(refused.Load()), "host(s) refused by scope"},
		{refusedPorts, "port(s) refused by scope"},
		{tarpits, "host(s) with one page on every port, kept on their default ports only"},
		{overHostLimit, "port(s) left out for --max-requests-per-host"},
		{notAsked, "connect(s) not made (cancelled or over the request budget)"},
	} {
		if n.n > 0 {
			detail += terminal.Gray(fmt.Sprintf(" | %d %s", n.n, n.what))
		}
	}
	r.printPhaseDetail(detail + " in " + terminal.HiPurple(fmtDuration(time.Since(started))))
	return out
}

// splitPortTargets separates the targets kept as typed (they name a scheme or a
// port) from the distinct hosts whose ports are asked, which is every target's.
func (r *Runner) splitPortTargets() (typed []string, hosts []*portHost) {
	byName := map[string]*portHost{}
	for _, t := range r.options.Targets {
		name, port, rest, ok := splitSweepTarget(t)
		if !ok {
			continue
		}
		_, assumed := r.options.TargetsSchemeAssumed[t]
		bare := assumed && port == ""
		if !bare {
			typed, rest = append(typed, t), ""
		}
		name = strings.ToLower(name)
		h := byName[name]
		if h == nil {
			h = &portHost{name: name}
			byName[name] = h
			hosts = append(hosts, h)
		}
		if h.rest == "" {
			h.rest = rest
		}
	}
	return typed, hosts
}

// resolveTypedTargets settles the scheme of every host:port typed without one,
// in place; a target with a scheme stays as it is. "" means nothing is
// listening there.
func (r *Runner) resolveTypedTargets(ctx context.Context, typed []string) []string {
	out := slices.Clone(typed)
	var ask []int
	for i, t := range typed {
		if _, assumed := r.options.TargetsSchemeAssumed[t]; assumed {
			ask = append(ask, i)
		}
	}
	sweepFanOutWorkers(ctx, probeSchemeConnectWorkers, ask, func(i int) {
		host, port, rest, _ := splitSweepTarget(typed[i])
		out[i] = resolveSweepScheme(ctx, host, port, rest).url
	})
	return out
}

// portConnects lists every connect --ports needs: each address once per port,
// all addresses for one port before the next.
func portConnects(hosts []*portHost, specs []portsweep.PortSpec) []addrPort {
	var addrs []string
	seen := map[string]bool{}
	for _, h := range hosts {
		if h.addr != "" && !seen[h.addr] {
			seen[h.addr] = true
			addrs = append(addrs, h.addr)
		}
	}
	out := make([]addrPort, 0, len(addrs)*len(specs))
	for _, spec := range specs {
		for _, a := range addrs {
			out = append(out, addrPort{a, spec.Port})
		}
	}
	return out
}

// connectPorts asks each endpoint with one connect, at most
// probeSchemeConnectWorkers pending at once (see there: more unanswered ones
// make live hosts look dead). Every connect passes the egress gate, so the rate
// limit, the request budget and the per-host slots hold; its outcome is not
// reported to the dead-host breaker, since a closed port says nothing about the
// host's other ports.
//
// Once an address has answered anything its round trip is known, and its later
// connects wait for one retransmit rather than the full bound.
func connectPorts(ctx context.Context, gate *egress.Gate, ask []addrPort) (open map[addrPort]bool, silent, notAsked int) {
	var mu sync.Mutex
	open = make(map[addrPort]bool)
	asked := 0
	rtt := map[string]time.Duration{}
	sweepFanOutWorkers(ctx, probeSchemeConnectWorkers, ask, func(ep addrPort) {
		release, err := gate.AcquireHost(ctx, ep.addr, ep.port, egress.LaneNormal)
		if err != nil {
			return
		}
		defer release(egress.Outcome{Neutral: true})
		mu.Lock()
		timeout := connectTimeout(rtt[ep.addr])
		mu.Unlock()
		// The process-wide bound on unanswered connects, shared with the sweep.
		slot, err := network.SweepConnects.Acquire(ctx, 1)
		if err != nil {
			return
		}
		defer slot.Release()
		started := time.Now()
		accepted, unanswered := portsweep.Connect(ctx, ep.addr, ep.port, timeout)
		took := time.Since(started)
		mu.Lock()
		defer mu.Unlock()
		asked++
		switch {
		case unanswered:
			silent++
			return
		case accepted:
			open[ep] = true
		}
		rtt[ep.addr] = max(rtt[ep.addr], took)
	})
	return open, silent, len(ask) - asked
}

// connectTimeout is the bound on a connect to an address whose round trip is
// rtt (0: not known yet): past the first retransmit by two round trips.
func connectTimeout(rtt time.Duration) time.Duration {
	if rtt == 0 {
		return probePortConnectTimeout
	}
	return min(time.Second+2*rtt+50*time.Millisecond, probePortConnectTimeout)
}

// portScheme is the transport an open port speaks: the default ports by
// number, any other by a TLS handshake.
func portScheme(ctx context.Context, gate *egress.Gate, host string, port int) string {
	switch port {
	case 80:
		return "http"
	case 443:
		return "https"
	}
	release, err := gate.AcquireHost(ctx, host, port, egress.LaneNormal)
	if err != nil {
		return "http"
	}
	defer release(egress.Outcome{Neutral: true})
	if info := tlsprobe.Probe(ctx, host, port, probePortTLSTimeout); info != nil && info.ProbeStatus {
		return "https"
	}
	return "http"
}

// dropTarpits removes from open the ports of an address that accepts everything
// and answers every port alike, except its default ports (its lowest open port
// when neither is open), so the host itself stays in the sweep. An address in
// front of a CDN or web firewall is not asked: one answer on each of its ports
// is how an edge works.
func (r *Runner) dropTarpits(ctx context.Context, gate *egress.Gate, concurrency int, hosts []*portHost, specs []portsweep.PortSpec, open map[addrPort]bool) (dropped int) {
	type suspect struct {
		host  *portHost
		ports []int
	}
	var suspects []suspect
	seen := map[string]bool{}
	for _, h := range hosts {
		if h.addr == "" || seen[h.addr] {
			continue
		}
		seen[h.addr] = true
		var ports []int
		for _, s := range specs {
			if open[addrPort{h.addr, s.Port}] {
				ports = append(ports, s.Port)
			}
		}
		if len(ports) < probeTarpitMinOpen {
			continue
		}
		if ip, err := netip.ParseAddr(h.addr); err == nil && edgenet.OfAddr(ip).Fronted() {
			continue
		}
		suspects = append(suspects, suspect{h, ports})
	}
	if len(suspects) == 0 {
		return 0
	}
	opts := portsweep.Options{
		ProxyURL: r.options.ProxyURL,
		WrapTransport: func(next nethttp.RoundTripper) nethttp.RoundTripper {
			return gate.RoundTripper(next, egress.LaneNormal)
		},
	}
	if r.settings != nil {
		opts.HoneypotRatio = r.settings.ScanningStrategy.PortSweep.HoneypotRatio
	}
	var mu sync.Mutex
	sweepFanOutWorkers(ctx, concurrency, suspects, func(s suspect) {
		if !portsweep.Tarpit(ctx, s.host.name, s.ports, len(specs), opts) {
			return
		}
		zap.L().Info("Probe: one page on every port, keeping the default ports only",
			zap.String("host", s.host.name), zap.Int("open", len(s.ports)), zap.Int("asked", len(specs)))
		hasDefault := slices.Contains(s.ports, 80) || slices.Contains(s.ports, 443)
		lowest := slices.Min(s.ports)
		mu.Lock()
		defer mu.Unlock()
		dropped++
		for _, p := range s.ports {
			if p == 80 || p == 443 || (!hasDefault && p == lowest) {
				continue
			}
			delete(open, addrPort{s.host.addr, p})
		}
	})
	return dropped
}

// endpointURL renders one endpoint as a target, leaving a default port off so
// that it reads as the operator would type it.
func endpointURL(scheme, host string, port int, rest string) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != httpmsg.GetDefaultPort(scheme) {
		host += ":" + strconv.Itoa(port)
	}
	return scheme + "://" + host + rest
}
