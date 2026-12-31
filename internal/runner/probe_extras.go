package runner

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/core"
	"github.com/vigolium/vigolium/pkg/core/egress"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/input/source"
	"github.com/vigolium/vigolium/pkg/modules"
	"github.com/vigolium/vigolium/pkg/reconsig"
	"github.com/vigolium/vigolium/pkg/terminal"
	"github.com/vigolium/vigolium/pkg/work"
	"go.uber.org/zap"
)

// What the sweep's own answers make worth asking next: the other scheme of a
// host whose http page did not lead to https (--both-schemes), and in-scope
// names its certificates and policies mention (--probe-names). Both wait for the
// first round, because its answers are what decide them.

// probeNamesMax caps the names --probe-names asks in one run.
const probeNamesMax = 500

// schemePair is a host asked over http first, whose https side is asked only if
// the http answer did not lead there.
type schemePair struct {
	https string
	// open means a connect already found 443 listening.
	open    bool
	covered bool
}

// probeExtras collects, while the sweep runs, what its follow-ups need. Observe
// is called from the executor's workers.
type probeExtras struct {
	mu    sync.Mutex
	pairs map[string]*schemePair // by pairKey of the http target
	order []string
	csp   map[hostPort]*cspCollector
	// landed is every origin a redirect ended on, which the target list may not
	// name.
	landed []string
	known  map[string]bool
	// policies keeps csp's keys in the order they were first seen.
	policies []hostPort
}

func newProbeExtras() *probeExtras {
	return &probeExtras{pairs: map[string]*schemePair{}, csp: map[hostPort]*cspCollector{}, known: map[string]bool{}}
}

// pairKey identifies a plain-http target by host and path. "" for a target that
// is not http on port 80.
func pairKey(target string) string {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "http" || (u.Port() != "" && u.Port() != "80") {
		return ""
	}
	return strings.ToLower(u.Hostname()) + " " + u.RequestURI()
}

// pair defers httpsURL until the answer to httpURL is known.
func (x *probeExtras) pair(httpURL, httpsURL string, open bool) {
	key := pairKey(httpURL)
	if key == "" {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.pairs[key] == nil {
		x.pairs[key] = &schemePair{https: httpsURL, open: open}
		x.order = append(x.order, key)
	}
}

// pairResolved pairs every target typed without a scheme or a port that the
// scheme stage found on port 80, unless its https side is in the list already.
func (x *probeExtras) pairResolved(targets []string, resolved map[string]sweepScheme) {
	listed := make(map[string]bool, len(targets))
	for _, t := range targets {
		listed[strings.TrimSuffix(strings.ToLower(t), "/")] = true
	}
	for _, t := range targets {
		res, ok := resolved[t]
		if !ok || res.outcome != sweepOpen {
			continue
		}
		host, port, rest, ok := splitSweepTarget(t)
		if !ok || port != "" || !strings.HasPrefix(res.url, "http://") {
			continue
		}
		https := endpointURL("https", host, 443, rest)
		if !listed[strings.TrimSuffix(strings.ToLower(https), "/")] {
			x.pair(res.url, https, false)
		}
	}
}

// Observe folds one answer in. rr is the final response of the redirect chain.
func (x *probeExtras) Observe(item *work.WorkItem, rr *httpmsg.HttpRequestResponse) {
	if item == nil || item.Request == nil || rr == nil || rr.Service() == nil {
		return
	}
	final := rr.Service()
	host := strings.ToLower(final.Host())
	policy := policyHosts(rr.Response())

	x.mu.Lock()
	defer x.mu.Unlock()
	if len(policy) > 0 {
		ep := hostPort{host, final.Port()}
		c := x.csp[ep]
		if c == nil {
			c = &cspCollector{}
			x.csp[ep] = c
			x.policies = append(x.policies, ep)
		}
		c.add(policy)
	}
	if target := item.Request.Service(); target != nil &&
		(final.Port() != target.Port() || !strings.EqualFold(host, target.Host())) {
		if origin := endpointURL(final.Protocol(), host, final.Port(), ""); !x.known[origin] {
			x.known[origin] = true
			x.landed = append(x.landed, origin)
		}
	}
	if final.Protocol() != "https" || len(x.pairs) == 0 {
		return
	}
	if p := x.pairs[pairKey(item.Request.Target())]; p != nil {
		p.covered = p.covered || sameSite(host, item.Request.Service().Host())
	}
}

// sameSite reports whether two hosts are one site for the purpose of "http led
// to https": the same host, or the same registrable domain.
func sameSite(a, b string) bool {
	if strings.EqualFold(a, b) {
		return true
	}
	apex := reconsig.RegistrableDomain(a)
	return apex != "" && apex == reconsig.RegistrableDomain(b)
}

// uncovered returns the https targets whose http side did not lead to https.
// It empties the list: each is asked once.
func (x *probeExtras) uncovered() (open, unknown []string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, key := range x.order {
		p := x.pairs[key]
		switch {
		case p.covered:
		case p.open:
			open = append(open, p.https)
		default:
			unknown = append(unknown, p.https)
		}
	}
	x.pairs, x.order = map[string]*schemePair{}, nil
	return open, unknown
}

// takeLanded returns the origins redirects ended on since the last call.
func (x *probeExtras) takeLanded() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := x.landed
	x.landed = nil
	return out
}

// observations is the policies as host facts.
func (x *probeExtras) observations(complete bool) []database.HostObservationInput {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := make([]database.HostObservationInput, 0, len(x.policies))
	for _, ep := range x.policies {
		out = append(out, database.HostObservationInput{Hostname: ep.host, Port: ep.port, Complete: complete,
			HostFacts: database.HostFacts{CSP: x.csp[ep].hosts()}})
	}
	return out
}

// policyNames lists the exact hostnames the policies name.
func (x *probeExtras) policyNames() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	var out []string
	for _, ep := range x.policies {
		out = append(out, x.csp[ep].hosts().FQDNs...)
	}
	return out
}

// probeRound is what a follow-up round needs of the sweep it follows: the same
// executor settings, modules and pace.
type probeRound struct {
	infra       *phaseInfra
	cfg         core.ExecutorConfig
	passive     []modules.PassiveModule
	concurrency int
}

// probeFollowUpResult is what the follow-up rounds add to the sweep's counts.
type probeFollowUpResult struct {
	answered, attempted int64
	added               int
}

// runProbeFollowUps asks what the sweep's answers left open, then stores the
// policies as host facts. swept is the first round's target list.
func (r *Runner) runProbeFollowUps(ctx context.Context, round probeRound, swept []string, extras *probeExtras) (probeFollowUpResult, error) {
	var res probeFollowUpResult
	run := func(targets []string) error {
		answered, attempted, err := r.runProbeRound(ctx, round, targets)
		res.answered, res.attempted, res.added = res.answered+answered, res.attempted+attempted, res.added+len(targets)
		return err
	}

	// A page is stored under the origin it came from. Where a redirect left the
	// target list, that origin has no host facts yet.
	noted := map[sweepEndpoint]bool{}
	for _, ep := range distinctSweepEndpoints(swept) {
		noted[ep] = true
	}
	noteLanded := func() {
		var fresh []string
		for _, origin := range extras.takeLanded() {
			for _, ep := range distinctSweepEndpoints([]string{origin}) {
				if !noted[ep] {
					noted[ep] = true
					fresh = append(fresh, origin)
				}
			}
		}
		if len(fresh) > 0 && ctx.Err() == nil {
			r.prefetchProbeTargets(ctx, round.concurrency, round.infra.scanUUID, fresh, r.options.TLSProbe)
			swept = append(swept[:len(swept):len(swept)], fresh...)
		}
	}

	started := time.Now()
	open, unknown := extras.uncovered()
	if len(open)+len(unknown) > 0 && ctx.Err() == nil {
		asked := len(open) + len(unknown)
		open = append(open, r.listeningTargets(ctx, round.infra, unknown)...)
		if err := run(open); err != nil {
			return res, err
		}
		for _, ep := range distinctSweepEndpoints(open) {
			noted[ep] = true
		}
		swept = append(swept[:len(swept):len(swept)], open...)
		r.printPhaseDetail(fmt.Sprintf("Both schemes: %s of %s host(s) whose http page did not lead to https serve it too in %s",
			terminal.Orange(strconv.Itoa(len(open))), terminal.HiTeal(strconv.Itoa(asked)), terminal.HiPurple(fmtDuration(time.Since(started)))))
	}
	noteLanded()
	if r.options.ProbeNames && ctx.Err() == nil {
		if err := r.probeMentionedNames(ctx, round.infra, swept, extras, run); err != nil {
			return res, err
		}
		noteLanded()
	}
	r.persistHostObservations(ctx, round.infra.scanUUID, extras.observations(ctx.Err() == nil), "Probe: failed to persist policy hosts")
	return res, nil
}

// runProbeRound sweeps targets the way the first round did, on a writer of its
// own: the first round's was flushed when it ended.
func (r *Runner) runProbeRound(ctx context.Context, round probeRound, targets []string) (answered, attempted int64, err error) {
	if len(targets) == 0 {
		return 0, 0, nil
	}
	r.prefetchProbeTargets(ctx, round.concurrency, round.infra.scanUUID, targets, r.options.TLSProbe)
	cfg := round.cfg
	if r.repository != nil {
		cfg.RecordWriter = r.newScanRecordWriter()
	}
	executor := core.NewExecutor(cfg, source.NewTargetSource(targets, nil), nil, round.passive)
	_, err = executor.Execute(ctx)
	r.currentPhase.Load().noteExecution(executor.Report())
	r.shutdownWriters("probe", cfg.RecordWriter)
	if err != nil {
		return 0, 0, err
	}
	if r.repository != nil && executor.Processed() > 0 {
		if err := r.repository.IncrementProcessedCount(ctx, round.infra.scanUUID, executor.Processed()); err != nil {
			zap.L().Warn("Probe: failed to increment processed count", zap.Error(err))
		}
	}
	return executor.Responded(), executor.Processed(), nil
}

// listeningTargets keeps the targets whose port accepts a connect, under the
// bounds connectPorts keeps.
func (r *Runner) listeningTargets(ctx context.Context, infra *phaseInfra, targets []string) []string {
	at := make([]addrPort, len(targets))
	var ask []addrPort
	seen := map[addrPort]bool{}
	for i, t := range targets {
		host, port, _ := hostPortScheme(t)
		n, _ := strconv.Atoi(port)
		addr := probeAddr(ctx, infra.scopeMatcher, host)
		if addr == "" || !infra.scopeMatcher.PortInScope(n) {
			continue
		}
		at[i] = addrPort{addr, n}
		if !seen[at[i]] {
			seen[at[i]] = true
			ask = append(ask, at[i])
		}
	}
	open, _, _ := connectPorts(ctx, r.probeConnectGate(infra), ask)
	var out []string
	for i, t := range targets {
		if open[at[i]] {
			out = append(out, t)
		}
	}
	return out
}

// probeAddr is the address a connect to host goes to, or "" when it has none
// that scope admits.
func probeAddr(ctx context.Context, scope *config.ScopeMatcher, host string) string {
	a, aaaa, _ := sweepLookup(ctx, host)
	for _, list := range [][]string{a, aaaa} {
		if len(list) > 0 {
			if scopeAdmitsAddr(scope, host, list[0]) {
				return list[0]
			}
			return ""
		}
	}
	return ""
}

// scopeAdmitsAddr applies the send-time address rules (private and metadata
// addresses, scope.cidr) to a connect, which no send guard sees.
func scopeAdmitsAddr(scope *config.ScopeMatcher, host, addr string) bool {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	rule, _ := scope.RejectAddress(host, 0, "", []netip.Addr{ip})
	return rule == ""
}

// probeMentionedNames sweeps, once, the in-scope names that certificates and
// policies mentioned and the target list did not. What those answers mention is
// stored but not followed.
func (r *Runner) probeMentionedNames(ctx context.Context, infra *phaseInfra, swept []string, extras *probeExtras, run func([]string) error) error {
	started := time.Now()
	have := map[string]bool{}
	var apexes []string
	for _, t := range append(r.options.Targets[:len(r.options.Targets):len(r.options.Targets)], swept...) {
		if host, _, _ := hostPortScheme(t); host != "" && !have[host] {
			have[host] = true
			apexes = append(apexes, host)
		}
	}
	// The stored facts, not the handshake cache: that one holds 8192 entries.
	facts := database.NewStoredHostFacts(ctx, r.repository, r.options.ProjectUUID, infra.scanUUID)
	var mentioned []string
	for _, ep := range distinctSweepEndpoints(swept) {
		if !ep.https {
			continue
		}
		if info := facts.Facts(ep.host, ep.port).TLS; info != nil {
			mentioned = append(mentioned, info.SubjectAN...)
		}
	}
	mentioned = append(mentioned, extras.policyNames()...)

	names, outside := admitNames(infra.scopeMatcher, mentioned, have, apexes)
	over := max(0, len(names)-probeNamesMax)
	names = names[:len(names)-over]
	targets := r.resolveNames(ctx, infra, names)
	if err := run(targets); err != nil {
		return err
	}
	detail := fmt.Sprintf("Names: %s of %s in-scope name(s) from certificates and policies serve a page port",
		terminal.Orange(strconv.Itoa(len(targets))), terminal.HiTeal(strconv.Itoa(len(names))))
	if outside > 0 {
		detail += terminal.Gray(fmt.Sprintf(" | %d out of scope, not contacted", outside))
	}
	if over > 0 {
		detail += terminal.Gray(fmt.Sprintf(" | %d over the cap of %d, not contacted", over, probeNamesMax))
	}
	r.printPhaseDetail(detail + " in " + terminal.HiPurple(fmtDuration(time.Since(started))))
	return nil
}

// admitNames reduces mentioned names to the distinct ones scope admits and the
// sweep has not asked, in the order they were mentioned. Wildcards and
// addresses are not names to ask. A scope that names no host admits every one;
// a certificate shared across customers must not widen the sweep then, so a
// name also has to share a registrable domain with a target.
func admitNames(scope *config.ScopeMatcher, mentioned []string, have map[string]bool, targets []string) (names []string, outside int) {
	var apexes map[string]bool
	if !scope.RestrictsHosts() {
		apexes = map[string]bool{}
		for _, t := range targets {
			apexes[reconsig.RegistrableDomain(t)] = true
		}
		delete(apexes, "")
	}
	seen := map[string]bool{}
	for _, raw := range mentioned {
		name := exactHostname(raw)
		if name == "" || seen[name] || have[name] {
			continue
		}
		seen[name] = true
		rule, _ := scope.RejectTarget(name, 0, "")
		if rule != "" || (apexes != nil && !apexes[reconsig.RegistrableDomain(name)]) {
			outside++
			continue
		}
		names = append(names, name)
	}
	return names, outside
}

// resolveNames turns names into targets: https where 443 listens, else http
// where 80 does. https first, unlike the target list, because these names come
// from certificates and policies.
func (r *Runner) resolveNames(ctx context.Context, infra *phaseInfra, names []string) []string {
	addrs := make([]string, len(names))
	idx := make([]int, len(names))
	for i := range names {
		idx[i] = i
	}
	sweepFanOut(ctx, probeSchemeConnectWorkers, idx, func(i int) {
		addrs[i] = probeAddr(ctx, infra.scopeMatcher, names[i])
	})
	gate := r.probeConnectGate(infra)
	open := map[addrPort]bool{}
	for _, port := range []int{443, 80} {
		if !infra.scopeMatcher.PortInScope(port) {
			continue
		}
		var ask []addrPort
		seen := map[string]bool{}
		for _, a := range addrs {
			if a != "" && !seen[a] && !open[addrPort{a, 443}] {
				seen[a] = true
				ask = append(ask, addrPort{a, port})
			}
		}
		found, _, _ := connectPorts(ctx, gate, ask)
		for ep := range found {
			open[ep] = true
		}
	}
	var out []string
	for i, name := range names {
		switch {
		case addrs[i] == "":
		case open[addrPort{addrs[i], 443}]:
			out = append(out, "https://"+name)
		case open[addrPort{addrs[i], 80}]:
			out = append(out, "http://"+name)
		}
	}
	return out
}

// probeConnectGate is the egress gate for the probe's bare connects, counted
// into the phase's requests.
func (r *Runner) probeConnectGate(infra *phaseInfra) *egress.Gate {
	sent := &atomic.Int64{}
	r.currentPhase.Load().addCounter(sent.Load)
	return infra.svc.EgressGate().WithPhaseCounter(sent)
}
