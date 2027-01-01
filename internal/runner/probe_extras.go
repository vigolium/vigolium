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
	"github.com/vigolium/vigolium/pkg/core/network"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/modules"
	"github.com/vigolium/vigolium/pkg/portsweep"
	"github.com/vigolium/vigolium/pkg/reconsig"
	"github.com/vigolium/vigolium/pkg/terminal"
	"github.com/vigolium/vigolium/pkg/work"
	"go.uber.org/zap"
)

// What the sweep's own answers make worth asking next: the other scheme of a
// host whose http page did not lead to https (--both-schemes), and in-scope
// names its certificates and policies mention (--probe-names). The scheme is
// asked in the sweep itself, as soon as the http answer is in; the names wait for
// the whole round.

// probeNamesMax caps the names --probe-names asks in one run.
const probeNamesMax = 500

// schemePair is the https side of a target asked over http first.
type schemePair struct {
	https string
	// open means a connect already found 443 listening.
	open bool
}

// probeExtras collects, while the sweep runs, what its follow-ups need. Observe
// is called from the executor's workers.
type probeExtras struct {
	mu    sync.Mutex
	pairs map[string]*schemePair // by pairKey of the http target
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
		x.pairs[key] = &schemePair{httpsURL, open}
	}
}

// pairTargets pairs every target typed without a scheme or a port, unless its
// https side is in the list already. One whose port 80 turns out closed is sent
// over https in the first place, and its pair is never looked at.
func (x *probeExtras) pairTargets(targets []string, guessed map[string]struct{}) {
	if len(guessed) == 0 {
		return
	}
	listed := make(map[string]bool, len(targets))
	for _, t := range targets {
		if _, assumed := guessed[t]; !assumed {
			listed[strings.TrimSuffix(strings.ToLower(t), "/")] = true
		}
	}
	for _, t := range targets {
		host, port, rest, ok := splitSweepTarget(t)
		if _, assumed := guessed[t]; !assumed || !ok || port != "" {
			continue
		}
		https := database.EndpointOrigin("https", host, 443) + rest
		if !listed[strings.TrimSuffix(strings.ToLower(https), "/")] {
			x.pair(t, https, false)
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
		if origin := database.EndpointOrigin(final.Protocol(), host, final.Port()); !x.known[origin] {
			x.known[origin] = true
			x.landed = append(x.landed, origin)
		}
	}
	if final.Protocol() == "https" && sameSite(host, item.Request.Service().Host()) {
		delete(x.pairs, pairKey(item.Request.Target()))
	}
}

// takePair returns the https side still to ask once target has its answer, or
// has turned out to give none. Each is returned once.
func (x *probeExtras) takePair(target string) (schemePair, bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	key := pairKey(target)
	p := x.pairs[key]
	if key == "" || p == nil {
		return schemePair{}, false
	}
	delete(x.pairs, key)
	return *p, true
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

// probeTally is what one or more rounds asked and got.
type probeTally struct {
	targets             []string // what was requested
	answered, attempted int64
	total               int
	dead                []database.TargetIssue
}

// runProbeFollowUps asks what the sweep's answers left open, then stores the
// policies as host facts. swept is what the sweep requested.
func (r *Runner) runProbeFollowUps(ctx context.Context, round probeRound, swept []string, extras *probeExtras) (probeTally, error) {
	var more probeTally

	// A page is stored under the origin it came from. Where a redirect left the
	// target list, that origin has no host facts yet.
	noted := map[sweepEndpoint]bool{}
	note := func(targets []string) (fresh []string) {
		for _, t := range targets {
			if ep, ok := sweepEndpointOf(t); ok && !noted[ep] {
				noted[ep] = true
				fresh = append(fresh, t)
			}
		}
		return fresh
	}
	noteLanded := func() {
		if fresh := note(extras.takeLanded()); len(fresh) > 0 && ctx.Err() == nil {
			r.prefetchProbeTargets(ctx, round.concurrency, round.infra.scanUUID, fresh, r.options.TLSProbe)
			swept = append(swept[:len(swept):len(swept)], fresh...)
		}
	}
	note(swept)
	noteLanded()
	if r.options.ProbeNames && ctx.Err() == nil {
		err := r.probeMentionedNames(ctx, round.infra, swept, extras, func(targets []string) (err error) {
			note(targets)
			more, err = r.runProbeRound(ctx, round, probeTargets{urls: targets}, extras)
			return err
		})
		if err != nil {
			return more, err
		}
		noteLanded()
	}
	r.persistHostObservations(ctx, round.infra.scanUUID, extras.observations(ctx.Err() == nil), "Probe: failed to persist policy hosts")
	return more, nil
}

// runProbeRound sweeps one target list, on a writer of its own so that the
// round's rows are stored when it returns. An https side extras holds is asked
// in the same round, as soon as its http answer is in.
func (r *Runner) runProbeRound(ctx context.Context, round probeRound, list probeTargets, extras *probeExtras) (probeTally, error) {
	tally := probeTally{total: len(list.urls) + len(list.dead), attempted: int64(len(list.dead)), dead: list.dead}
	if len(list.urls) == 0 {
		return tally, nil
	}
	sweep := r.newProbeSweep(ctx, round.infra.scanUUID, round.concurrency, list)
	if r.options.TLSProbe {
		round.infra.httpRequester.SetTLSObserver(sweep.ObserveTLS)
		defer round.infra.httpRequester.SetTLSObserver(nil)
	}
	gate := sync.OnceValue(func() *egress.Gate { return r.probeConnectGate(round.infra) })
	otherScheme := func(target string) {
		if pair, ok := extras.takePair(target); ok {
			sweep.Also(pair.https, func(ctx context.Context) bool {
				return pair.open || r.listening(ctx, round.infra, gate(), sweep.ports, pair.https)
			})
		}
	}

	cfg := round.cfg
	if r.repository != nil {
		cfg.RecordWriter = r.newScanRecordWriter()
	}
	cfg.RetryLater = sweep.RetryLater
	cfg.OnUnanswered = func(item *work.WorkItem, reason string, err error) {
		sweep.Unanswered(item, reason, err)
		if reason == core.DropFetchError {
			otherScheme(item.Target)
		}
	}
	cfg.OnResponse = func(item *work.WorkItem, rr *httpmsg.HttpRequestResponse) {
		round.cfg.OnResponse(item, rr)
		extras.Observe(item, rr)
		otherScheme(item.Target)
	}
	executor := core.NewExecutor(cfg, sweep, nil, round.passive)
	_, err := executor.Execute(ctx)
	r.currentPhase.Load().noteExecution(executor.Report())
	r.shutdownWriters("probe", cfg.RecordWriter)
	sweep.finish(round.concurrency)
	sweep.printDetails()
	if err != nil {
		return tally, err
	}

	// An item put off and sent again was processed twice.
	processed := executor.Processed() - sweep.deferred
	if r.repository != nil && processed > 0 {
		if err := r.repository.IncrementProcessedCount(ctx, round.infra.scanUUID, processed); err != nil {
			zap.L().Warn("Probe: failed to increment processed count", zap.Error(err))
		}
	}
	tally.targets = sweep.requested()
	tally.answered = executor.Responded()
	tally.attempted += processed + int64(sweep.skipped())
	tally.total += sweep.also
	tally.dead = append(tally.dead[:len(tally.dead):len(tally.dead)], sweep.dead...)
	return tally, nil
}

// listening reports whether target's port accepts a connect, under the bounds
// connectPorts keeps. ports is asked first, and again once it is this connect's
// turn: many names share an address, and the first of them settle it.
func (r *Runner) listening(ctx context.Context, infra *phaseInfra, gate *egress.Gate, ports *portsweep.PortMemo, target string) bool {
	ep, ok := sweepEndpointOf(target)
	if !ok || !infra.scopeMatcher.PortInScope(ep.port) {
		return false
	}
	addr, _ := probeAddr(ctx, infra.scopeMatcher, ep.host)
	if addr == "" {
		return false
	}
	if open, known := ports.Accepts(addr, ep.port); known {
		return open
	}
	release, err := gate.AcquireHost(ctx, addr, ep.port, egress.LaneNormal)
	if err != nil {
		return false
	}
	defer release(egress.Outcome{Neutral: true})
	slot, err := network.SweepConnects.Acquire(ctx, 1)
	if err != nil {
		return false
	}
	defer slot.Release()
	if open, known := ports.Accepts(addr, ep.port); known {
		return open
	}
	return ports.Connect(ctx, addr, ep.port, probePortConnectTimeout)
}

// probeAddr is the address a connect to host goes to: "" when it has none
// (resolved is false) or when scope refuses it.
func probeAddr(ctx context.Context, scope *config.ScopeMatcher, host string) (addr string, resolved bool) {
	a, aaaa, _ := sweepLookup(ctx, host)
	for _, list := range [][]string{a, aaaa} {
		if len(list) > 0 {
			if scopeAdmitsAddr(scope, host, list[0]) {
				return list[0], true
			}
			return "", true
		}
	}
	return "", false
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
		addrs[i], _ = probeAddr(ctx, infra.scopeMatcher, names[i])
	})
	gate := r.probeConnectGate(infra)
	open := map[hostPort]bool{}
	for _, port := range []int{443, 80} {
		if !infra.scopeMatcher.PortInScope(port) {
			continue
		}
		var ask []hostPort
		seen := map[string]bool{}
		for _, a := range addrs {
			if a != "" && !seen[a] && !open[hostPort{a, 443}] {
				seen[a] = true
				ask = append(ask, hostPort{a, port})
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
		case open[hostPort{addrs[i], 443}]:
			out = append(out, "https://"+name)
		case open[hostPort{addrs[i], 80}]:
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
