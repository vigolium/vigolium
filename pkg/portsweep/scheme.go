package portsweep

import (
	"context"
	"net"
	"strconv"
	"time"

	"github.com/vigolium/vigolium/pkg/core/network"
	"github.com/vigolium/vigolium/pkg/tlsprobe"
)

// SchemeConnectTimeout bounds the "is this port open" question for a target
// whose scheme is not known.
//
// It is deliberately far shorter than an HTTP timeout, because the two answer
// different questions. A filtered port runs the full read timeout before a
// request can conclude anything — 21s per dead host on the default --timeout.
// Whether a TCP connect completes is answered in one round trip or not at all,
// so the bound can be tight without shortening the read for a host that is
// simply slow to render.
const SchemeConnectTimeout = network.SweepConnectTimeout

const (
	// schemeStagger is how long the second default port waits for an answer from
	// the first. A port that answers or refuses does so well within it, so only
	// a host that is slow or silent on the first port gets two connects.
	schemeStagger = 500 * time.Millisecond
	// schemeHeadStart is how long the first port keeps its precedence once the
	// second has accepted: past its SYN's first retransmission (at 1s), so one
	// lost packet does not change which scheme a host is contacted over.
	schemeHeadStart = 1500 * time.Millisecond
)

// SchemeTLSTimeout bounds the "does this port speak TLS" handshake, asked only
// for an explicit non-standard port (see ResolveScheme). Slightly longer than a
// bare connect because it is a connect plus a handshake.
const SchemeTLSTimeout = 5 * time.Second

// SchemeOptions tunes ResolveScheme for its caller.
type SchemeOptions struct {
	// PreferTLS flips the order ports are tried in when the target names no
	// port: 443 before 80. The host sweep keeps http first (a host answering
	// today keeps a byte-identical record, and the http -> https hop is itself
	// a signal); a captured raw request whose Host header carries no port was
	// almost always sent over TLS, so scan-request asks for https first.
	PreferTLS bool
	// Addrs are the host's addresses, already resolved: the connects go to
	// them, in order, rather than to the name. Empty dials the name (a caller
	// with no resolver). A lookup inside the connect would count DNS time
	// against the 3s connect bound, and under a burst of lookups a slow answer
	// reads as a port that never answered.
	Addrs []string
	// Known, when set, answers a default port from what earlier targets on the
	// same addresses found, and learns from this one. A sweep shares one.
	Known *PortMemo
}

// SchemeResolution is the transport ResolveScheme settled on for one target.
type SchemeResolution struct {
	// URL is the target rewritten with a concrete scheme (and the explicit port,
	// when it had one). Empty when Reachable is false.
	URL string
	// Reachable is false when no candidate port accepted a TCP connect, so the
	// caller can skip the request entirely instead of paying the read timeout.
	Reachable bool
	// Scheme is "http" or "https" when Reachable.
	Scheme string
	// Probed reports that network traffic decided the scheme (a connect, or a
	// connect plus a TLS handshake). False when the port alone decided it
	// (an explicit :80 or :443), which costs nothing.
	Probed bool
	// TimedOut reports that nothing accepted a connect AND at least one connect
	// ran out its timeout rather than being refused: a filtered port, which a
	// summary counts apart from a closed one.
	TimedOut bool
}

// ResolveScheme decides which scheme a target whose scheme is unknown should be
// contacted over, and whether it is worth contacting at all. It is the one
// implementation behind the host sweep's schemeless targets and scan-request's
// raw requests that carry no scheme signal.
//
// Every question is answered with a TCP connect (and, in one case, a TLS
// handshake), which is cheaper than a request and carries its own short
// timeout. What it replaces is a guess — schemeless meant http (the sweep) or
// https (scan-request), full stop — that reported every host speaking the other
// transport as dead.
//
// host is the bare hostname or IP, port the explicit port ("" when the target
// named none) and rest the escaped path and query carried onto the rewritten URL.
//
// The rules, and why each is the way round it is:
//
//   - No explicit port: 80 if it accepts, else 443 (443 first under
//     PreferTLS); see raceDefaultPorts. A connect on 443 is taken as TLS and
//     one on 80 as plaintext.
//   - Explicit :443: https, no probe. The port is the operator saying TLS.
//   - Explicit :80: http, no probe. Same, in the other direction. A closed
//     :80 still reaches the request and fails there.
//   - Any other explicit port: a connect cannot tell plaintext from TLS, so
//     ask with a handshake. This is the case a connect alone gets wrong — a
//     TLS service on :8443 accepts the connection and then rejects a plaintext
//     request, and an http dev server on :3000 accepts it and then fails the
//     handshake.
//
// The default port is left OFF the rewritten URL: writing it back would turn
// `example.com` into `http://example.com:80/`, the same endpoint under a
// different record URL.
func ResolveScheme(ctx context.Context, host, port, rest string, opts SchemeOptions) SchemeResolution {
	build := func(scheme, authority string, probed bool) SchemeResolution {
		return SchemeResolution{URL: scheme + "://" + authority + rest, Reachable: true, Scheme: scheme, Probed: probed}
	}
	authority := host
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		authority = "[" + host + "]" // IPv6 literal
	}

	if port == "" {
		order := []struct {
			port   int
			scheme string
		}{{80, "http"}, {443, "https"}}
		if opts.PreferTLS {
			order[0], order[1] = order[1], order[0]
		}
		won, timedOut := raceDefaultPorts(ctx, host, opts, order[0].port, order[1].port)
		if won < 0 {
			return SchemeResolution{TimedOut: timedOut}
		}
		return build(order[won].scheme, authority, true)
	}

	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return SchemeResolution{}
	}
	switch p {
	case 443:
		return build("https", authority, false)
	case 80:
		return build("http", authority, false)
	}

	explicit := net.JoinHostPort(host, port)
	conn, outcome := schemeDial(ctx, host, opts.Addrs, p)
	if outcome != dialOpen {
		return SchemeResolution{TimedOut: outcome == dialTimedOut}
	}
	if info := tlsprobe.ProbeConn(ctx, conn, host, p, SchemeTLSTimeout); info.ProbeStatus {
		return build("https", explicit, true)
	}
	return build("http", explicit, true)
}

// raceDefaultPorts connects to a host's two default ports and says which one to
// use: 0 for first, 1 for second, -1 for neither (timedOut then says whether a
// connect went unanswered). first wins whenever it accepts, except that a host
// already accepting on second is not held for longer than schemeHeadStart by a
// first port that stays silent.
func raceDefaultPorts(ctx context.Context, host string, opts SchemeOptions, first, second int) (won int, timedOut bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type answer struct {
		index   int
		outcome dialOutcome
	}
	answers := make(chan answer, 2)
	dial := func(index, port int) {
		outcome, known := dialClosed, false
		if opts.Known != nil {
			outcome, known = opts.Known.lookup(host, opts.Addrs, port)
		}
		if !known {
			var conn net.Conn
			if conn, outcome = schemeDial(ctx, host, opts.Addrs, port); conn != nil {
				_ = conn.Close()
			}
			if opts.Known != nil && ctx.Err() == nil {
				opts.Known.note(host, opts.Addrs, port, outcome)
			}
		}
		answers <- answer{index, outcome}
	}

	start := time.Now()
	go dial(0, first)
	stagger := time.NewTimer(schemeStagger)
	defer stagger.Stop()
	var headStart <-chan time.Time

	secondStarted, secondOpen, pending := false, false, 1
	startSecond := func() {
		if !secondStarted {
			secondStarted = true
			pending++
			go dial(1, second)
		}
	}
	for pending > 0 {
		select {
		case <-stagger.C:
			startSecond()
		case <-headStart:
			return 1, false
		case a := <-answers:
			pending--
			timedOut = timedOut || a.outcome == dialTimedOut
			switch {
			case a.outcome == dialOpen && a.index == 0:
				return 0, false
			case a.outcome == dialOpen:
				secondOpen = true
				headStart = time.After(max(schemeHeadStart-time.Since(start), 0))
			case a.index == 0:
				startSecond()
			}
		}
	}
	if secondOpen {
		return 1, false
	}
	return -1, timedOut
}

// schemeDial connects to port on addrs (or on host when there are none) and
// says which answer it got (see dialTCP), with the connection when a port
// accepted. The first address that accepts wins; each gets SchemeConnectTimeout
// on its own context, so cancellation propagates and the dialer does not arm a
// second timer for the same bound. The caller decides how many addresses are
// worth a connect.
//
// Each connect waits its turn at network.SweepConnects before its timeout
// starts.
func schemeDial(ctx context.Context, host string, addrs []string, port int) (net.Conn, dialOutcome) {
	if len(addrs) == 0 {
		addrs = []string{host}
	}
	outcome := dialClosed
	for _, addr := range addrs {
		slot, err := network.SweepConnects.Acquire(ctx, 1)
		if err != nil {
			return nil, dialClosed
		}
		dialCtx, cancel := context.WithTimeout(ctx, SchemeConnectTimeout)
		conn, got := dialTCPConn(dialCtx, schemeDialContext, addr, port)
		cancel()
		slot.Release()
		switch {
		case got == dialOpen:
			return conn, dialOpen
		// A cancelled sweep is a stopped sweep, not a silent port.
		case got == dialTimedOut && ctx.Err() == nil:
			outcome = dialTimedOut
		}
	}
	return nil, outcome
}

// schemeDialContext is the connect-probe dial, shared by every resolution and
// swapped by tests for a filtered port. Deliberately a plain net.Dialer rather
// than the scan-wide fastdialer: the question is per-endpoint and asked before
// any requester is used, and fastdialer's value here (DNS caching, deny lists)
// is either applied upstream (scope admission ran first) or not needed for a
// single connect. No Timeout on the dialer: schemeDial bounds each connect on
// its context.
var schemeDialContext = (&net.Dialer{}).DialContext
