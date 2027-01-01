package runner

import (
	"context"
	"net/url"
	"strings"

	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/portsweep"
)

// sweepOutcome is what the scheme stage learned about one target. Every
// outcome but sweepOpen skips the HTTP request instead of paying its read
// timeout; the summary counts the three apart.
type sweepOutcome int

const (
	// sweepOpen: a port accepted a connect.
	sweepOpen sweepOutcome = iota
	// sweepClosed: every connect was refused.
	sweepClosed
	// sweepFiltered: nothing accepted and at least one connect timed out.
	sweepFiltered
	// sweepUnresolved: the name has no address, so nothing was connected to.
	sweepUnresolved
)

// sweepScheme is the resolved transport for one schemeless sweep target.
type sweepScheme struct {
	// url is the target rewritten with a concrete scheme and port. Empty
	// unless the outcome is sweepOpen.
	url     string
	outcome sweepOutcome
}

// splitSweepTarget breaks a normalized target URL into the parts the resolver
// needs: host, explicit port (empty when the URL carries none) and the path and
// query to carry over.
//
// Its input is always an absolute URL, because every entry point normalizes
// before a phase sees it. Which of those URLs had a scheme the operator
// actually typed is not recoverable from the string — that is what
// Options.TargetsSchemeAssumed records, and what the caller filters on.
func splitSweepTarget(raw string) (host, port, pathAndRest string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return "", "", "", false
	}
	rest := u.EscapedPath()
	if u.RawQuery != "" {
		rest += "?" + u.RawQuery
	}
	return u.Hostname(), u.Port(), rest, true
}

// resolveSweepScheme decides which scheme a schemeless target should be probed
// over, and whether it is worth probing at all.
//
// The sweep's contract is one HTTP request per target, and this keeps it: every
// question is answered with a TCP connect (and, for an explicit non-standard
// port, a TLS handshake), which is cheaper than a request and carries its own
// short timeout. What it replaces is a guess — schemeless meant http, full stop
// — that reported every https-only host in a target list as dead. Downstream
// that is not merely a bad rank: a host nothing answered for mints no
// engagement at all, so the host was silently dropped from the run.
//
// The rules live in portsweep.ResolveScheme, shared with scan-request's scheme
// probe so the two cannot disagree. The sweep keeps http first for a target
// with no port: every host that answers today produces a byte-identical record,
// and the `http -> 301 -> https` hop an https-first guess would skip past is a
// signal some consumers read in its own right.
//
// The name is resolved first, through the process's shared DNS cache
// (database.ResolveHostnameNow, which bounds and retries lookups and answers an
// IP literal as itself), and the connects go to its first address of each
// family (portsweep.SchemeOptions.Addrs). The DNS prefetch stage reads the same
// answer back, so each name is looked up once.
func resolveSweepScheme(ctx context.Context, host, port, rest string) sweepScheme {
	a, aaaa, _ := sweepLookup(ctx, host)
	return resolveSchemeAt(ctx, host, port, rest, a, aaaa, nil)
}

// resolveSchemeAt is resolveSweepScheme for a name already looked up. known,
// when set, is what the sweep has learned about ports so far.
func resolveSchemeAt(ctx context.Context, host, port, rest string, a, aaaa []string, known *portsweep.PortMemo) sweepScheme {
	var addrs []string
	if len(a) > 0 {
		addrs = append(addrs, a[0])
	}
	if len(aaaa) > 0 {
		addrs = append(addrs, aaaa[0])
	}
	if len(addrs) == 0 {
		return sweepScheme{outcome: sweepUnresolved}
	}
	res := portsweep.ResolveScheme(ctx, host, port, rest, portsweep.SchemeOptions{Addrs: addrs, Known: known})
	switch {
	case res.Reachable:
		return sweepScheme{url: res.URL, outcome: sweepOpen}
	case res.TimedOut:
		return sweepScheme{outcome: sweepFiltered}
	}
	return sweepScheme{outcome: sweepClosed}
}

// sweepLookup is the lookup resolveSweepScheme makes, swapped by tests.
var sweepLookup = database.ResolveHostnameNow

// applyResolvedSchemes rewrites the target list with the schemes the prefetch
// stage resolved, dropping the endpoints nothing answered on.
//
// Dropping rather than letting them fail in the requester is the point of the
// exercise: an unreachable target's HTTP attempt costs a full read timeout, and
// the connect already proved there is nothing there. The caller adds the
// dropped count back into the phase's "attempted" total so the summary still
// reports them as tried-and-silent rather than as never-submitted.
//
// Targets with an explicit scheme, and any the resolver had no opinion about,
// pass through untouched.
func applyResolvedSchemes(targets []string, resolved map[string]sweepScheme) (out []string, dropped int) {
	out = make([]string, 0, len(targets))
	for _, t := range targets {
		r, ok := resolved[t]
		if !ok {
			out = append(out, t)
			continue
		}
		if r.outcome != sweepOpen {
			dropped++
			continue
		}
		out = append(out, r.url)
	}
	return out, dropped
}
