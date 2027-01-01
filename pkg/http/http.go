package http

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/rawhttp"
	"github.com/projectdiscovery/retryablehttp-go"
	httpUtils "github.com/projectdiscovery/utils/http"
	"github.com/vigolium/vigolium/internal/redact"
	"github.com/vigolium/vigolium/pkg/authentication"
	"github.com/vigolium/vigolium/pkg/core/egress"
	"github.com/vigolium/vigolium/pkg/core/hosterrors"
	"github.com/vigolium/vigolium/pkg/core/network"
	"github.com/vigolium/vigolium/pkg/core/ratelimit"
	"github.com/vigolium/vigolium/pkg/core/services"
	"github.com/vigolium/vigolium/pkg/deparos/waf"
	"github.com/vigolium/vigolium/pkg/http/proxyenv"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/proxytarget"
	"github.com/vigolium/vigolium/pkg/requesttransform"
	"github.com/vigolium/vigolium/pkg/types"
	"go.uber.org/zap"
	"golang.org/x/net/publicsuffix"
)

const (
	MaxBodyRead = int64(30 * 1024 * 1024) // 30MB
	// SweepMaxBodyRead is MaxBodyRead on the sweep profile. A sweep reads
	// hundreds of front pages at once, so the cap times the workers is what a
	// list of hosts that serve large files can make it hold.
	SweepMaxBodyRead = int64(4 * 1024 * 1024)
	// responseHeaderTimeoutFloor is the minimum transport ResponseHeaderTimeout.
	// It sits comfortably above the slowest time-based probe (time-blind SQLi
	// sleeps ~6s) so those responses are never aborted at the transport layer, and
	// it never drops below the configured request timeout (see respHeaderTimeout).
	responseHeaderTimeoutFloor = 30 * time.Second

	// TransportProfileSweep is the many-hosts-one-request-each connection
	// profile. See types.Options.TransportProfile for why the two profiles
	// cannot be collapsed into one.
	TransportProfileSweep = "sweep"
)

// Options per-request
type Options struct {
	NoRedirects           bool
	RawRequest            bool
	IgnoreTimeoutTracking bool
	NoClustering          bool
	DisableCompression    bool // skip Accept-Encoding header so Go auto-decompresses
	// NoRetry sends the request exactly once whatever --retries says. Timing
	// probes use it (modkit.SendTimed): a retried sleep payload doubles the
	// server-side delay and the measured attempt is not the one that slept.
	NoRetry bool
	// DeferRetry sends the request exactly once and leaves the retry to the
	// caller: a failure --retries would have sent again comes back as a
	// *RetryLaterError. A host sweep uses it to ask such hosts again at the end
	// instead of holding a worker through the backoff.
	DeferRetry bool
	// RetryTimeouts lets a request that was written and then timed out be
	// retried. Off by default: a written request that timed out may
	// have been processed, and re-sending a payload or a write duplicates it.
	// Preflight and probe baselines — plain GETs whose only job is to learn
	// whether the host answers — set it.
	RetryTimeouts bool
	// PreserveConnection keeps a stored "Connection: close" on the wire. By
	// default the net/http path drops it: a captured record carrying
	// it made every probe built from it pay a fresh TCP+TLS handshake.
	PreserveConnection bool
	// ExpectThrottle is for probes that provoke a 429 on purpose (rate-limit
	// bypass checks): the 429 comes straight back with no transparent retry
	// and does not pause the host.
	ExpectThrottle bool
	// RawRequestTarget, when non-empty, is written verbatim as the HTTP
	// request-line target (request-URI) while the TCP/TLS connection still goes
	// to the request's real host. It enables routing-based SSRF / "Cracking the
	// lens" request-line attacks — e.g. connecting to a victim proxy but writing
	// an absolute-form target "http://127.0.0.1:8080/", a userinfo trick
	// "@collab.net/", or a protocol-relative "//collab.net/". Implies
	// RawRequest: it is routed through the rawhttp client. RawBytes, which
	// carries its own request line, takes precedence if both are set.
	RawRequestTarget string
	// RawBytes, when non-empty, is written to the connection verbatim as the
	// ENTIRE request — request line, headers and body — with no framing
	// normalization whatsoever. It exists for attacks whose payload IS the
	// framing, where any rewrite destroys the test: request smuggling (CL.TE /
	// TE.CL / TE.TE) needs Content-Length and Transfer-Encoding to DISAGREE, and
	// needs duplicate or oddly-cased Transfer-Encoding headers to reach the wire.
	//
	// Neither of those can travel any other path. net/http computes framing from
	// req.ContentLength and req.TransferEncoding and ignores the corresponding
	// headers: a manually set "Transfer-Encoding: chunked" is dropped outright and
	// "Content-Length: 4" is overwritten with the real body length. Even rawhttp's
	// normal path re-derives Content-Length (AutomaticContentLength) and carries
	// headers in an http.Header map, which canonicalizes key case and so cannot
	// express "Transfer-Encoding" and "Transfer-encoding" as two distinct headers.
	// Only these verbatim bytes preserve all of it.
	//
	// Implies RawRequest (rawhttp is the only client that can send them) and
	// disables clustering: the cache keys on the parsed request, which by
	// construction no longer describes what goes out.
	//
	// The caller owns correctness — nothing validates or repairs these bytes.
	// They must be a complete HTTP/1.1 message with CRLF line endings.
	RawBytes []byte
	// clusterScope partitions the response cache by the sending requester's
	// credential identity.
	//
	// It is needed because computeClusterKey hashes the RAW request bytes, while
	// the credential surface — customHeaders and the cookie jar — is applied later
	// in doRequest, AFTER the key exists. When credentials arrive via -H or a
	// carried browser session rather than in the captured bytes, an authenticated
	// request and its credential-stripped twin hash identically, and whichever ran
	// first serves the other from cache inside the 500ms TTL. For an
	// authorization-differential module that collision IS the measurement: it
	// reads authenticated == unauthenticated.
	//
	// Unexported and stamped by ExecuteContext — callers construct Options with
	// exported fields only, so it is "" for the primary requester and non-empty
	// only on a credential-stripped view.
	clusterScope string
}

// Requester executes HTTP requests with rate limiting and host error tracking
type Requester struct {
	client        *retryablehttp.Client
	clientNoRedir *retryablehttp.Client
	// rawClient never follows redirects: a raw request is exactly one
	// round trip, so the response belongs to the bytes that were sent and no
	// header ever travels to a Location host.
	rawClient *rawhttp.Client
	// rawClients picks the raw client per request: direct, or one per
	// proxy, since rawhttp dials through the proxy its client was built with.
	rawClients *rawClientSet
	services   *services.Services
	// guard is the send-time scope check (send_guard.go), shared by every
	// clone; a no-op while Services.SendScope is nil.
	guard         *sendGuard
	customHeaders map[string]string
	clusterer     *RequestClusterer
	// clusterScope partitions the shared response cache by credential identity.
	// Empty on the primary requester; set on credential-stripped views.
	clusterScope string
	// defaultCtx, when non-nil, is the context the context-less Execute attaches
	// to outgoing requests. Set per scan task via WithContext so cancellation
	// reaches modules that call Execute (not ExecuteContext). nil → Background.
	defaultCtx context.Context
	// abandonFlag, when non-nil and set, marks the owning module call as abandoned:
	// Execute then refuses to start any NEW request. See WithCall.
	abandonFlag *atomic.Bool
	// sendCounter, when non-nil, is incremented once per wire attempt this view
	// sends (retries included; request-cache hits excluded). See WithCall.
	sendCounter *atomic.Int64
	// carried holds browser-harvested per-host sessions (cookies + optional
	// pinned User-Agent) carried forward from the spidering phase. It is a
	// pointer to an atomic-published store so WithContext's shallow copy shares
	// one instance. Always non-nil after NewRequester.
	carried *carriedSessionStore
	// carriedAnonymous makes applyCarriedSession skip the credential part of a
	// carried session (its cookies and harvested Authorization) and apply only
	// the pinned User-Agent. Set by CloneWithoutCredentials: the view keeps the
	// shared store, so a later SetCarriedSessions on the parent is still seen,
	// but an anonymous probe never rides the harvested browser login. Copied by
	// every shallow clone, so a view derived from an anonymous view stays
	// anonymous.
	carriedAnonymous bool
	// blockNotifier fires a one-time-per-host callback when a response is
	// classified as a WAF/CDN block (captcha / bot-detection / challenge page),
	// so the scan can warn the operator that traffic is being filtered. Pointer
	// field so WithContext's shallow copy shares one instance (and never copies
	// its mutex). Always non-nil after NewRequester; inert until SetBlockNotifier
	// installs a sink.
	blockNotifier *blockNotifier
	// respObserver forwards server-error responses (5xx) to an installed sink so a
	// consumer (the executor) can corroborate a leaked database error surfaced by
	// ANY module's probe, not just the module that sent it. Pointer field so
	// WithContext's shallow copy shares one instance. Always non-nil after
	// NewRequester; inert until SetResponseObserver installs a sink.
	respObserver *responseObserver
	// edgePacer pre-arms the host limiter's pacing the first time a host is seen
	// behind a CDN/WAF edge, so the active phase paces from its first request
	// instead of bursting into the edge and arming a rate-based WAF (see
	// maybePaceEdge). Pointer field so WithContext's shallow copy shares one
	// instance (and its once-per-host dedup). Always non-nil after NewRequester.
	edgePacer *edgePacer
	// poolStats accumulates connection-pool telemetry (reuse ratio, TLS handshakes)
	// via httptrace. Pointer field so WithContext copies and anonymous views share
	// one scan-wide instance. Always non-nil after NewRequester.
	poolStats *poolStats
	// connects, set on the sweep profile, is what each send waits at before its
	// connect (network.ConnectGate), ahead of the request timeout.
	connects *network.ConnectGate
	// tlsObserver reports the sweep transport's handshakes (SetTLSObserver).
	tlsObserver *tlsObserver
	// maxBody caps how much of a response body is read.
	maxBody int64
	// truncateBody ends a longer body at the cap instead of draining it. Set on
	// the sweep profile, whose connections are not reused.
	truncateBody bool
	// sent counts requests that actually reached the network on this requester
	// (and every WithContext clone of it — pointer field, one instance per scan).
	// It is the numerator of the machine event stream's phase.progress: a
	// consumer watching a 15-minute crawl learns it is moving from this slope and
	// nothing else. Incremented on the executeDirectly path only, so a clusterer
	// cache hit — which sends nothing — correctly does not count. Counts wire
	// attempts: a retry and a followed redirect hop each add one.
	sent *atomic.Int64
	// gate admits every wire attempt (rate token, host slot, quarantine). It is
	// the Services' gate (Services.EgressGate), shared by every clone.
	gate *egress.Gate
	// lane is the host-slot lane this requester's traffic uses. LaneNormal for
	// scan traffic; WithLane(egress.LanePriority) for traffic the scan waits on.
	lane egress.Lane
	// retries is how many times a request that failed at the transport level is
	// re-sent (--retries). Retries run in executeDirectly through the gate, not
	// inside retryablehttp, so each one pays a token and none holds the host slot
	// through its backoff.
	retries int
	// retryBackoff overrides egress.DefaultBackoff (tests).
	retryBackoff func(attempt int) time.Duration
	// live is the scan-time owner of the session credentials this requester
	// sends (nil: none, or a session without a check block). A pointer, so
	// WithContext / WithLane / WithAdditionalHeaders views share it, as they
	// share carried. Its headers are applied after customHeaders, every
	// response is fed back to it (Observe), and a request waits (Wait) while
	// it re-logs in. CloneWithoutCredentials drops it: a credential-stripped
	// view must never sample, or trigger a re-login from, its own 401s.
	live *authentication.LiveSession
	// offline, when non-nil, is returned by every Execute before anything is
	// admitted or dialed, and counted in refused. See NewOfflineRequester.
	offline error
	refused *atomic.Int64
	// baseline is the record's unmodified request (WithBaseline). When the
	// breaker admits one of this requester's sends as its half-open recovery
	// probe, the baseline is sent instead of the payload.
	baseline *httpmsg.HttpRequestResponse
	// callStats counts per-call transport outcomes a module's negative result
	// depends on. A fresh one is attached per module call by
	// WithCall; the root requester carries a scan-wide one.
	callStats *CallStats
	// hostFilter, when set, refuses requests to hosts it rejects
	// (WithHostFilter).
	hostFilter func(host string) bool
	// preserved are the header keys whose module-set value wins over the
	// session's and -H's on every request of this view (WithPreservedHeaders).
	// The executor sets them per task for an insertion point that lives in a
	// header (httpmsg.HeaderOwner). preservedScope is their response-cache
	// partition suffix, built once with them.
	preserved      []string
	preservedScope string
}

// WithLiveSession returns a shallow clone that sends live's credentials and
// reports its responses to live (see Requester.live). A nil live returns a
// clone without one.
func (r *Requester) WithLiveSession(live *authentication.LiveSession) *Requester {
	if r == nil {
		return nil
	}
	clone := *r
	clone.live = live
	return &clone
}

// WithSessionCredentials is WithAdditionalHeaders for a live session: a view
// that adds headers AND sends live's current credentials, in its own cookie
// jar and response-cache partition even when headers is empty (every header
// the session owns may have been pinned by an explicit -H). A nil live is
// exactly WithAdditionalHeaders.
func (r *Requester) WithSessionCredentials(headers []string, live *authentication.LiveSession) (*Requester, error) {
	view, err := r.WithAdditionalHeaders(headers)
	if err != nil || live == nil {
		return view, err
	}
	if view == r {
		if view, err = r.cloneSharingTransport(); err != nil {
			return nil, err
		}
		view.clusterScope = primarySessionClusterScope
	}
	view.live = live
	return view, nil
}

// LiveSession is the live session this requester sends, or nil.
func (r *Requester) LiveSession() *authentication.LiveSession {
	if r == nil {
		return nil
	}
	return r.live
}

// edgePacer fingerprints the CDN/WAF edge fronting a host from ordinary (non-block)
// responses and, the first time a host is seen, pre-arms the host limiter's pacing so
// the active phase never bursts into the edge and arms a rate-based WAF. Each host is
// claimed on its first response, so the header fingerprint runs at most once per host
// — a non-edge host never re-runs it for the rest of the scan. The seen set is a
// sync.Map for lock-free reads on the already-claimed hot path (every response to a
// WAF-fronted host). The operator notice is emitted by the limiter's own
// SetPreArmNotifier, fired once per host across every requester that shares the
// limiter, so this only owns the per-requester dedup.
type edgePacer struct {
	seen sync.Map // key: lowercased host → struct{}; present once fingerprinted
}

// claim records key as fingerprinted, returning true only for the caller that first
// claimed it (lock-free via LoadOrStore), so each host is fingerprinted exactly once
// under concurrency.
func (p *edgePacer) claim(key string) bool {
	_, loaded := p.seen.LoadOrStore(key, struct{}{})
	return !loaded
}

// BlockNotice describes a WAF/CDN block observed on scan traffic. It is passed
// to the sink registered via SetBlockNotifier, once per host.
type BlockNotice struct {
	Host    string // host the block was observed on
	WAFType string // detected WAF/CDN vendor (e.g. "cloudflare", "akamai", "generic")
	Status  int    // HTTP status code of the blocking response
	// Kind is waf.KindVendor, waf.KindRefused (the generic rule alone: no
	// vendor named) or waf.KindChallenge (a vendor challenge on a 2xx).
	Kind string
	// Transport is the sender that saw it: BlockTransportRequester,
	// BlockTransportDiscovery or BlockTransportSpider.
	Transport string
}

// Block transports (BlockNotice.Transport): which of the scan's senders
// classified the block. Every one reports through the same notifier, so a host
// is announced once whichever sender meets the block first.
const (
	BlockTransportRequester = "requester"
	BlockTransportDiscovery = "discovery"
	BlockTransportSpider    = "spider"
)

// blockNotifier detects WAF/CDN block responses on the requester's traffic and
// invokes sink exactly once per host. A single warning per host is enough: it
// tells the operator that host is filtering traffic and the scan against it is
// likely to be throttled or blocked, without one line per blocked request.
type blockNotifier struct {
	sink func(BlockNotice) // installed once at scan setup, before concurrency starts
	mu   sync.Mutex
	seen map[string]struct{} // hosts already warned about (lowercased)
	// counts is every classified block per host (lowercased) → *atomic.Int64,
	// sink or not, so a phase can tell it was blocked (BlockCounts).
	counts sync.Map
}

// reportBlock invokes the sink exactly once per host for a precomputed WAF/CDN block
// classification (nil = not a block → no-op). It is a no-op without a sink, so the
// per-response cost is a single nil check until SetBlockNotifier is called. A host is
// only marked "seen" once a block is confirmed, so an ordinary application 403 does
// not suppress a later genuine WAF block on the same host. Callers that already
// classified the response (the hot path shares one result with the limiter feedback)
// call this directly.
func (n *blockNotifier) reportBlock(host string, block *waf.BlockResult, status int, transport string) {
	if n == nil || host == "" || block == nil {
		return
	}
	key := strings.ToLower(host)
	c, ok := n.counts.Load(key)
	if !ok {
		c, _ = n.counts.LoadOrStore(key, new(atomic.Int64))
	}
	c.(*atomic.Int64).Add(1)
	if n.sink == nil {
		return
	}

	// Claim the host under lock so concurrent workers on the same host emit exactly
	// one warning; the sink runs outside the lock.
	n.mu.Lock()
	if _, dup := n.seen[key]; dup {
		n.mu.Unlock()
		return
	}
	n.seen[key] = struct{}{}
	n.mu.Unlock()

	n.sink(BlockNotice{
		Host:      host,
		WAFType:   block.WAFType,
		Status:    status,
		Kind:      block.Kind(),
		Transport: transport,
	})
}

// carriedSessionStore holds per-host CarriedSessions. Sessions are written once
// (after spidering, before scanning concurrency starts) and read on every
// outgoing request, so the map is published via an atomic.Pointer: reads on the
// hot path are a single lock-free load, and the common no-spider case (nil map)
// short-circuits without touching a lock. It is a pointer field on Requester so
// WithContext's shallow copy shares one store (and never copies the atomic).
type carriedSessionStore struct {
	m atomic.Pointer[map[string]httpmsg.CarriedSession]
}

func (s *carriedSessionStore) set(sessions map[string]httpmsg.CarriedSession) {
	s.m.Store(&sessions)
}

func (s *carriedSessionStore) load() map[string]httpmsg.CarriedSession {
	if p := s.m.Load(); p != nil {
		return *p
	}
	return nil
}

// SetCarriedSessions installs browser-harvested per-host sessions on the
// requester. Keys are normalized to bare lowercase hostnames; a request is
// matched against them by host so a session only ever reaches the host it was
// harvested from. Cookies are merged into (never over) a request's existing
// Cookie header, and a non-empty UserAgent is pinned — both applied before the
// operator's -H custom headers so an explicit -H Cookie/User-Agent still wins.
// Safe to call once during scan setup; a nil/empty map is a no-op.
func (r *Requester) SetCarriedSessions(sessions map[string]httpmsg.CarriedSession) {
	if r == nil || r.carried == nil || len(sessions) == 0 {
		return
	}
	normalized := make(map[string]httpmsg.CarriedSession, len(sessions))
	for host, sess := range sessions {
		key := httpmsg.NormalizeHost(host)
		if key == "" {
			continue
		}
		normalized[key] = sess
	}
	r.carried.set(normalized)
}

// ObservedResponse is the payload handed to a response observer for a server-error
// response. RequestRaw and Body are the observer's to read synchronously; a sink
// that retains them must copy (the underlying buffers are reused after Execute).
type ObservedResponse struct {
	Host        string
	URL         string
	ContentType string
	Status      int
	RequestRaw  []byte
	Body        []byte
}

// responseObserver forwards 5xx responses to an installed sink. A 5xx is the
// classic surface on which an application leaks a database error in response to a
// malformed probe, so gating on it keeps the per-response cost a single status
// comparison until an error actually occurs.
type responseObserver struct {
	// sink is accessed concurrently: installed/cleared from scan setup/teardown
	// (SetResponseObserver) while request goroutines — including scan goroutines
	// that outlive a per-module timeout — read it in report. Hold it in an
	// atomic.Pointer so those accesses are race-free. responseObserver is only ever
	// held via *responseObserver (shared across WithContext clones), so the atomic
	// is never copied.
	sink atomic.Pointer[func(ObservedResponse)]
}

// report hands a server-error response to the sink. Gated on status >= 500 so the
// common 2xx/3xx/4xx hot path pays only one integer comparison. The Body is the
// already-buffered response body (no extra I/O); the sink runs synchronously on the
// request goroutine, so it must be cheap and must copy anything it retains.
func (o *responseObserver) report(host, urlStr string, reqRaw []byte, resp *httpUtils.ResponseChain, status int) {
	if o == nil || status < 500 || resp == nil {
		return
	}
	sink := o.sink.Load()
	if sink == nil {
		return
	}
	httpResp := resp.Response()
	if httpResp == nil {
		return
	}
	var body []byte
	if b := resp.Body(); b != nil {
		body = b.Bytes()
	}
	if len(body) == 0 {
		return
	}
	(*sink)(ObservedResponse{
		Host:        host,
		URL:         urlStr,
		ContentType: httpResp.Header.Get("Content-Type"),
		Status:      status,
		RequestRaw:  reqRaw,
		Body:        body,
	})
}

// SetResponseObserver installs a sink invoked for every server-error (5xx) response
// on this requester's traffic, so the executor can corroborate a leaked database
// error from ANY module's probe rather than only the module that sent it. The sink
// runs synchronously on the request goroutine — it must be
// cheap and non-blocking, and must copy any request/response bytes it retains. Call
// during scan setup; a nil sink clears the observer. The installed sink is shared by
// every WithContext clone of this requester.
func (r *Requester) SetResponseObserver(sink func(ObservedResponse)) {
	if r == nil || r.respObserver == nil {
		return
	}
	if sink == nil {
		r.respObserver.sink.Store(nil)
		return
	}
	r.respObserver.sink.Store(&sink)
}

// RequestsSent returns how many requests this requester (and every clone
// sharing its counter) has put on the wire. Safe on a nil Requester and from any
// goroutine; the counter is monotonic for the life of the scan.
func (r *Requester) RequestsSent() int64 {
	if r == nil || r.sent == nil {
		return 0
	}
	return r.sent.Load()
}

// BlockCounts returns how many responses per host (lowercased, as the requester
// keys its host feedback) were classified as WAF/CDN blocks so far, across every
// clone sharing this requester's notifier. A snapshot; nil when none.
func (r *Requester) BlockCounts() map[string]int64 {
	if r == nil || r.blockNotifier == nil {
		return nil
	}
	var out map[string]int64
	r.blockNotifier.counts.Range(func(k, v any) bool {
		if out == nil {
			out = make(map[string]int64)
		}
		out[k.(string)] = v.(*atomic.Int64).Load()
		return true
	})
	return out
}

// ReportBlock records a block another of the scan's senders classified — the
// discovery transport, the browser crawl — on this requester's notifier: it
// counts toward BlockCounts (so the phase reads edge_blocked) and fires the
// once-per-host sink exactly as a block on the requester's own traffic does.
// nil block is a no-op.
func (r *Requester) ReportBlock(host string, block *waf.BlockResult, status int, transport string) {
	if r == nil || r.blockNotifier == nil {
		return
	}
	r.blockNotifier.reportBlock(host, block, status, transport)
}

// SetBlockNotifier installs a sink invoked once per host the first time a
// response on that host is classified as a WAF/CDN block (captcha, bot-detection,
// or challenge page). It lets the scan warn the operator that traffic is being
// filtered and results against that host may be incomplete. The sink runs on the
// request goroutine, so it must be cheap and non-blocking. Call once during scan
// setup, before scanning concurrency starts; a nil sink is a no-op. The
// installed sink is shared by every WithContext clone of this requester.
func (r *Requester) SetBlockNotifier(sink func(BlockNotice)) {
	if r == nil || r.blockNotifier == nil || sink == nil {
		return
	}
	r.blockNotifier.sink = sink
}

// WithContext returns a shallow copy of the Requester whose context-less Execute
// uses ctx for cancellation. The copy shares the underlying HTTP clients, rate
// limiter, clusterer, and headers — only the default context differs — so it is
// cheap to create per scan task. The executor hands each active-module task a
// context-bound requester so a per-module timeout or scan shutdown aborts the
// module's in-flight requests even when the module calls Execute directly.
// A nil ctx returns the receiver unchanged.
func (r *Requester) WithContext(ctx context.Context) *Requester {
	if ctx == nil {
		return r
	}
	clone := *r
	clone.defaultCtx = ctx
	return &clone
}

// ErrMethodDenied is returned by Execute for a request whose method (or
// method-override header value) the scan's traffic policy does not allow
// (scope.methods). Nothing is sent, nothing is retried, and the
// breaker never sees it.
var ErrMethodDenied = errors.New("request refused: method not allowed by the scan's traffic policy (scope.methods)")

// methodDenied reports whether policy refuses input: its method, or a
// method-override header naming a disallowed method.
func methodDenied(policy *types.TrafficPolicy, input *httpmsg.HttpRequestResponse, opts Options) bool {
	if policy == nil || len(policy.AllowedMethods) == 0 || input == nil {
		return false
	}
	method := ""
	if len(opts.RawBytes) > 0 {
		if i := bytes.IndexByte(opts.RawBytes, ' '); i > 0 {
			method = string(opts.RawBytes[:i])
		}
	} else if req := input.Request(); req != nil {
		method = req.Method()
	}
	if method != "" && !policy.AllowsMethod(method) {
		return true
	}
	if req := input.Request(); req != nil {
		for _, h := range types.MethodOverrideHeaders {
			if v := strings.TrimSpace(req.Header(h)); v != "" && !policy.AllowsMethod(v) {
				return true
			}
		}
	}
	return false
}

// trafficPolicy is the scan's traffic policy, nil when unrestricted.
func (r *Requester) trafficPolicy() *types.TrafficPolicy {
	if r == nil || r.services == nil || r.services.Options == nil {
		return nil
	}
	return r.services.Options.TrafficPolicy
}

// ErrHostOutOfScope is returned by a WithHostFilter view for a request to a
// host the filter refuses. Nothing is sent.
var ErrHostOutOfScope = errors.New("request refused: host is outside the scan scope")

// WithHostFilter returns a shallow clone that refuses requests whose target
// host allow rejects (ErrHostOutOfScope). JS extension HTTP is sent through
// such a view so an extension cannot reach hosts outside the scan's scope.
// A nil allow returns r unchanged.
func (r *Requester) WithHostFilter(allow func(host string) bool) *Requester {
	if r == nil || allow == nil {
		return r
	}
	clone := *r
	clone.hostFilter = allow
	return &clone
}

// ErrRequestAbandoned is returned by Execute when the calling module has already
// been abandoned by the executor (its per-module timeout fired, or the phase was
// cancelled), so any result it produces will be discarded.
var ErrRequestAbandoned = errors.New("request abandoned: module call already timed out")

// WithCall returns the per-module-call clone: its own outcome counters
// (CallStats, read by the executor after the module returns), the call's
// abandon flag and its wire-attempt counter. Either may be nil.
//
// flag, once set, makes Execute refuse to START new requests; requests
// already in flight are untouched. A per-module timeout does not stop the
// module: the executor's watchdog discards the result, but the module's
// goroutine keeps running and would keep issuing fresh requests against the
// phase-bound requester — on a real scan, 725+ timed-out modules still
// hammering the target, competing for the same per-host concurrency as live
// work, to produce findings that are thrown away by definition.
//
// The signal is separate from WithContext, and only gates request INITIATION,
// for one specific reason: the request clusterer dedups concurrent identical
// requests through a singleflight group, so one in-flight request is shared by
// every module that asked for it. Attaching a per-module deadline to the
// outgoing request would let the first caller's timeout cancel a request other
// modules are legitimately waiting on. Gating initiation instead stops the
// abandoned module's future load without severing anyone's shared socket.
//
// A flag rather than a context: this is only ever read as a boolean — never
// selected on, never attached to a request — and it is set once per module
// dispatch, the hottest fan-out loop in the scan. A context.WithCancel child
// there would allocate a context plus a CancelFunc and take the shared phase
// context's children-map lock twice per call, serializing hundreds of concurrent
// dispatches on one mutex to carry a single bit.
//
// counter gets one per wire attempt the clone sends (each retry is an attempt;
// a request served from the request cache sends nothing and is not counted):
// the executor attributes requests to modules with it, tests assert request
// budgets with it.
func (r *Requester) WithCall(flag *atomic.Bool, counter *atomic.Int64) *Requester {
	clone := *r
	clone.abandonFlag = flag
	clone.sendCounter = counter
	clone.callStats = &CallStats{}
	return &clone
}

// WithBaseline returns a shallow clone that probes a recovering host with rr
// (the record's unmodified request) instead of whatever payload arrives at
// the half-open breaker. The executor sets it on the per-item clone.
// A nil rr returns r unchanged.
func (r *Requester) WithBaseline(rr *httpmsg.HttpRequestResponse) *Requester {
	if r == nil || rr == nil || rr.Request() == nil {
		return r
	}
	clone := *r
	clone.baseline = rr
	return &clone
}

// CallStats counts outcomes on one module call's requests that make a
// negative result unreliable: Throttled — a response the module
// received was the server throttling (429, or 503 with Retry-After) after the
// transparent retries; Abandoned — a request refused because the call had
// timed out; Refused — a request the gate refused (quarantine, offline,
// method policy) before sending; BudgetRefused — a request the request budget
// refused before sending.
type CallStats struct {
	Throttled atomic.Int64
	Abandoned atomic.Int64
	Refused   atomic.Int64
	// TransportErrors counts requests of this call that failed transiently
	// (DNS, refused, timeout, TLS, reset, unresponsive host). The executor
	// settles run-once host probes on it.
	TransportErrors atomic.Int64
	// BudgetRefused counts requests of this call the request budget refused
	// (--max-requests-per-host, or a phase's share of --max-requests) before
	// sending. Kept apart from Refused: a budget refusal must not release
	// run-once host claims, it only makes the call's negative inconclusive.
	BudgetRefused atomic.Int64
	// Distress counts attempts of this call the host answered with a 429, a 503
	// or a WAF block, or not at all, including those a retry then recovered. A
	// module that runs its own probes side by side stops doing so on the first.
	Distress atomic.Int64
}

// noteCallError counts a transient send failure on this requester's stats.
func (r *Requester) noteCallError(err error) {
	if r != nil && r.callStats != nil && IsTransientTransportError(err) {
		r.callStats.TransportErrors.Add(1)
	}
}

// CallStats returns this requester's outcome counters: per module call on a
// WithCall clone, scan-wide on the root. Never nil for a requester
// built by NewRequester; nil-safe on a nil receiver (returns nil).
func (r *Requester) CallStats() *CallStats {
	if r == nil {
		return nil
	}
	return r.callStats
}

func (r *Requester) noteStat(f func(*CallStats)) {
	if r != nil && r.callStats != nil {
		f(r.callStats)
	}
}

// abandoned reports whether the owning module call has been given up on.
func (r *Requester) abandoned() bool {
	return r.abandonFlag != nil && r.abandonFlag.Load()
}

// targetTLSConfig is the TLS stance for traffic aimed at a scan target —
// hardcoded for pentesting (insecure, max compat), with sni as ServerName when
// the operator pinned one.
//
// This permissiveness is SCOPED TO SCANNER/TARGET TRAFFIC: scan targets
// routinely present self-signed, expired, or wrong-host certs, and a scanner
// that refused them would be useless. It deliberately does NOT apply to
// vigolium's own infrastructure calls — OSINT harvesting (pkg/harvester),
// cloud storage, AI providers, tool downloads, webhooks — which verify certs
// using Go's secure defaults. Keep that split: don't copy InsecureSkipVerify
// into non-target/infra HTTP clients.
//
// Every client that talks to a target builds its config here, so the stance is
// stated once rather than mirrored by comment: the scan transport and the
// auxiliary login transport (LoginTransport) are the two callers today.
func targetTLSConfig(sni string) *tls.Config {
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		Renegotiation:      tls.RenegotiateOnceAsClient,
		MinVersion:         tls.VersionTLS10,
		// Resume sessions across the scan's connections (pool refills,
		// proxied CONNECT tunnels, the login transport) instead of paying a
		// full handshake for each.
		ClientSessionCache: network.TLSSessionCache(),
	}
	if sni != "" {
		cfg.ServerName = sni
	}
	return cfg
}

// applyExplicitProxy installs the resolved proxy on t (proxyenv: --proxy for
// every request, else the environment's proxy by scheme with NO_PROXY
// honoured). It never uses ProxyFromEnvironment, whose resolver bypasses the
// proxy for localhost: a localhost target still has to be observable in the
// operator's proxy log unless NO_PROXY names it. An unparseable URL is warned
// about and left unset, so a typo degrades to a direct connection rather than
// failing the client's construction. client names the caller in that warning.
func applyExplicitProxy(t *http.Transport, cliProxy, client string) {
	choice := proxyenv.FromEnvironment(cliProxy)
	if err := choice.Err(); err != nil {
		zap.L().Warn("Invalid proxy URL", zap.String("client", client), zap.Error(err))
	}
	t.Proxy = choice.Func()
}

// targetRoundTripper returns the RoundTripper a target-facing client sends
// through: t itself when it connects directly, else t wrapped in
// proxytarget.Transport. A scan request whose Host header differs from its URL
// (a Host-header-injection probe, a record whose Host lacks the port) would
// otherwise reach an HTTP proxy addressed to the Host header's authority, and
// the proxy would forward it there instead of to the target. A direct
// transport stays a bare *http.Transport, so retryablehttp's inspection of it
// (keep-alive detection) is unchanged.
func targetRoundTripper(t *http.Transport) http.RoundTripper {
	if t == nil || t.Proxy == nil {
		return t
	}
	return proxytarget.Wrap(t)
}

// defaultRequestTimeout is the fallback when a caller leaves Options.Timeout
// unset. It matches retryablehttp.DefaultOptionsSpraying's own value, which is
// what such a caller silently received before the timeout was threaded through —
// so "said nothing" keeps behaving exactly as it did, and only an explicit value
// changes anything.
const defaultRequestTimeout = 30 * time.Second

// effectiveRequestTimeout resolves the one timeout used for the standard client,
// the retry wrapper and the raw client. A zero or negative value means "not
// configured" and takes the default rather than becoming an unbounded client:
// http.Client{Timeout: 0} never gives up, which for a scanner is a hang, not a
// generous deadline.
func effectiveRequestTimeout(configured time.Duration) time.Duration {
	if configured <= 0 {
		return defaultRequestTimeout
	}
	return configured
}

// NewRequester creates a new Requester with all HTTP clients initialized
func NewRequester(options *types.Options, services *services.Services) (*Requester, error) {
	dialer := network.CurrentDialer()
	if dialer == nil {
		return nil, errors.New("network.Dialer not initialized")
	}

	timeout := effectiveRequestTimeout(options.Timeout)

	tlsConfig := targetTLSConfig(options.SNI)

	// Size the idle-connection pool to the per-host concurrency cap. A scanner
	// fans out many requests at the same host, so the transport must keep at
	// least MaxPerHost keep-alive connections warm — otherwise every request past
	// MaxIdleConnsPerHost closes its connection on return and the next one pays a
	// fresh TCP+TLS handshake (~50-150ms). The old hardcoded 10 throttled reuse
	// badly: MaxPerHost defaults to types.DefaultMaxPerHost (40), so 30 of every
	// 40 connections churned.
	//
	// Sized from the per-host limiter's CEILING, not MaxPerHost: the limiter can
	// ramp a healthy host above MaxPerHost, and a pool sized to the starting value
	// would recreate the very churn described above at exactly the concurrency the
	// ramp unlocked. Read from the limiter that already resolved it rather than
	// re-deriving it here — two independent derivations drift silently. With no
	// limiter (or one that can't ramp) this is MaxPerHost.
	// Floor at 10 and cap at 256 so a pathological --max-per-host can't pin an
	// unbounded idle pool of file descriptors.
	peakPerHost := options.MaxPerHost
	if services != nil && services.HostLimiter != nil {
		peakPerHost = max(peakPerHost, services.HostLimiter.CeilingPerHost())
	}
	maxIdlePerHost := min(max(peakPerHost, 10), 256)
	// The global idle pool scales with the per-host cap so multi-host scans keep
	// enough warm connections across hosts. maxIdlePerHost >= 10 keeps this at
	// 100 or more.
	maxIdleConns := maxIdlePerHost * 10

	// ResponseHeaderTimeout is the transport-level cap on waiting for response
	// headers. The old hard-coded 5s aborted deliberately-delayed responses (e.g.
	// time-based blind SQLi probes that sleep ~6s) as transport-level false
	// negatives. Floor it well above any time-based probe (and never below the
	// configured request timeout) so those probes complete; the request/context
	// timeout — not this transport backstop — governs a genuinely stalled server.
	// The floor also guards against a degenerate/misconfigured tiny options.Timeout
	// making the transport reject every response instantly.
	respHeaderTimeout := max(timeout, responseHeaderTimeoutFloor)

	// Sweep profile: many hosts, one request each. Every pooling assumption
	// above inverts here (see types.Options.TransportProfile).
	//
	// Keep-alives go off because the pool can almost never be hit — the next
	// request is to a different host — while each idle socket still holds a file
	// descriptor for IdleConnTimeout. Across thousands of hosts that is the
	// difference between a bounded fd count and "dial: too many open files".
	// Sending Connection: close also makes the SERVER the active closer, so
	// TIME_WAIT accumulates on their side rather than burning through this
	// box's ~28k ephemeral ports.
	//
	// The MaxIdleConns* values computed above are therefore left as they are and
	// simply go unused: DisableKeepAlives makes Go refuse every connection at
	// tryPutIdleConn, so no idle-pool sizing is reachable. Tuning them for this
	// profile would be configuring a pool that cannot be populated. The cost
	// accepted here is that a same-host redirect hop or a retry re-handshakes;
	// that is the trade the fd bound is bought with.
	//
	// The response-header timeout drops to the request timeout with no floor.
	// The floor exists to protect deliberately-delayed responses from
	// time-based probes; a sweep sends no such probe, and the hosts that accept
	// a connection and then say nothing are exactly what makes a large sweep
	// take hours. Here the tail IS the run time.
	sweep := strings.EqualFold(options.TransportProfile, TransportProfileSweep)
	if sweep {
		respHeaderTimeout = timeout
	}

	// Built before the transport so the dial hooks below can close over it: it is
	// the transport's own dialers, not httptrace, that see every real connection
	// (see poolStats.connDialed for why that distinction matters).
	poolStats := newPoolStats()

	dial, dialTLS := dialer.Dial, network.DialTLSFor(dialer, options.TLSImpersonate)
	var connects *network.ConnectGate
	maxBody := MaxBodyRead
	tlsSink := &tlsObserver{}
	if sweep {
		connects = network.SweepConnects
		maxBody = SweepMaxBodyRead
		dial, dialTLS = connects.Dial(dial), connects.Dial(tlsSink.wrap(dialTLS))
	}

	// Transport factory
	makeTransport := func() *http.Transport {
		t := &http.Transport{
			// NOTE: ForceAttemptHTTP2 is currently inert. Setting a custom
			// DialTLSContext makes Go skip its own TLS+ALPN handling, so the
			// transport never negotiates h2 and never populates TLSNextProto —
			// regardless of this flag. This is deliberate: the scanner operates over
			// HTTP/1.1 so request smuggling, header-ordering, raw-request, and
			// timing modules keep a 1:1 request↔connection mapping that h2
			// multiplexing would break. To ever enable h2, the custom
			// DialTLSContext below must be removed and ALPN wired via the shared
			// tlsConfig (NextProtos) / http2.ConfigureTransport.
			ForceAttemptHTTP2: options.ForceAttemptHTTP2 && !sweep,
			// Wrapped so every real connection establishment is tallied — httptrace
			// cannot see them reliably (see poolStats.connDialed).
			DialContext:            poolStats.countDials(dial),
			DialTLSContext:         poolStats.countDials(dialTLS),
			TLSClientConfig:        tlsConfig,
			DisableKeepAlives:      sweep,
			MaxIdleConns:           maxIdleConns,
			MaxIdleConnsPerHost:    maxIdlePerHost,
			IdleConnTimeout:        90 * time.Second,
			ResponseHeaderTimeout:  respHeaderTimeout,
			MaxResponseHeaderBytes: 48 * 1024,
			ReadBufferSize:         16 * 1024,
			// Only requests that carry an explicit "Expect: 100-continue" header
			// wait on this; every other request is unaffected. Left at the zero
			// value, Go documents the opposite of what a caller setting that
			// header wants — "no timeout and causes the body to be sent
			// immediately, without waiting for the server to approve" — which
			// silently discards the one benefit of advertising a huge body:
			// letting an edge refuse it off the Content-Length before it is
			// uploaded. The multi-MiB probes (node2shell) are the only senders.
			ExpectContinueTimeout: 1 * time.Second,
		}
		applyExplicitProxy(t, options.ProxyURL, "scanner")
		return t
	}

	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		return nil, errors.Wrap(err, "could not create cookiejar")
	}

	retryOpts := scanRetryOptions()
	// MUST be carried over from options: NewWithHTTPClient hands these options to
	// retryablehttp.NewClient, which overwrites the supplied http.Client's Timeout
	// with its own whenever retryOpts.Timeout > 0. DefaultOptionsSpraying carries
	// 30s, so leaving it alone silently discarded the Timeout set on both clients
	// below — --timeout was a no-op on this path and every request ran on 30s,
	// double the flag's own 15s default, in both directions (a short timeout was
	// ignored, a long one was truncated). DefaultOptionsSpraying also sets
	// NoAdjustTimeout, so this value is used as-is rather than scaled to 30%.
	retryOpts.Timeout = timeout

	maxRedir := options.MaxRedirects
	if maxRedir == 0 {
		maxRedir = 10
	}

	// Resolved ONCE for the standard client. The raw path never follows a
	// redirect whatever the mode: rawhttp re-sends every header to the
	// Location host and follows one hop even at MaxRedirects 0, and the modules
	// that use it (smuggling, request-line attacks, open-redirect probes) need
	// the 3xx itself.
	redirectMode := ResolveRedirectMode(options)

	// Single shared transport — connection pooling is a transport-level concern.
	// Redirect policy is a client-level concern configured via CheckRedirect.
	// Sharing the transport means connections are reused across both client variants.
	sharedTransport := targetRoundTripper(makeTransport())

	// One gate for every clone of this requester (see Services.EgressGate), and
	// the attempt counter, both needed by the redirect policy below.
	gate := services.EgressGate()
	sent := &atomic.Int64{}
	// The send-time scope check, judged on every request and every hop.
	guard := newSendGuard(services, dnsResolver(func(host string) (a, aaaa []string, err error) {
		data, err := dialer.GetDNSData(host)
		if err != nil || data == nil {
			return nil, nil, err
		}
		return data.A, data.AAAA, nil
	}))

	// Client with redirects
	client := newScanRetryClient(&http.Client{
		Transport:     sharedTransport,
		Timeout:       timeout,
		Jar:           jar,
		CheckRedirect: gateRedirects(makeScopedRedirectFunc(redirectMode, maxRedir, guard, operatorHopHeaders(options.Headers)), gate, sent),
	}, retryOpts)

	// Client without redirects
	clientNoRedir := newScanRetryClient(&http.Client{
		Transport:     sharedTransport,
		Timeout:       timeout,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, retryOpts)

	// retryablehttp's HTTP/2 fallback client is built from its own defaults and
	// ignored --proxy; both retry clients share one replacement that does not.
	h2Fallback := newHTTP2FallbackTransport(poolStats.countDials(dialer.Dial), tlsConfig, options.ProxyURL, respHeaderTimeout)
	h2FallbackRT := targetRoundTripper(h2Fallback)
	pinHTTP2Fallback(client, h2FallbackRT)
	pinHTTP2Fallback(clientNoRedir, h2FallbackRT)

	// Raw HTTP clients. rawhttp.DefaultOptions is a shared package-level
	// *Options; copy it by value so per-requester tuning stays local. The old
	// `rawOpts := rawhttp.DefaultOptions` aliased the global pointer, so every
	// field write below mutated the shared default — racing when requesters were
	// constructed concurrently, and leaking the no-redirect tuning back onto the
	// redirect client (both pointed at the same struct).
	rawOpts := *rawhttp.DefaultOptions
	rawOpts.Timeout = timeout
	rawOpts.FollowRedirects = false
	rawOpts.MaxRedirects = 0
	proxyChoice := proxyenv.FromEnvironment(options.ProxyURL)
	rawClients := newRawClientSet(rawOpts, dialer, proxyChoice)
	rawClient := rawClients.direct

	r := &Requester{
		client:        client,
		clientNoRedir: clientNoRedir,
		rawClient:     rawClient,
		rawClients:    rawClients,
		services:      services,
		guard:         guard,
		customHeaders: parseHeaders(options.Headers),
		carried:       &carriedSessionStore{},
		blockNotifier: &blockNotifier{seen: make(map[string]struct{})},
		respObserver:  &responseObserver{},
		edgePacer:     &edgePacer{},
		poolStats:     poolStats,
		connects:      connects,
		maxBody:       maxBody,
		truncateBody:  sweep,
		tlsObserver:   tlsSink,
		sent:          sent,
		gate:          gate,
		retries:       max(options.Retries, 0),
		callStats:     &CallStats{},
	}

	// Keep the edge-pacer's once-per-host dedup in sync with the limiter's entry
	// lifetime: when an idle host is evicted, drop it from the dedup so a fresh,
	// full-rate entry created later is re-fingerprinted and re-armed rather than
	// pinned at full rate by the stale (monotonic) claim.
	if services != nil && services.HostLimiter != nil {
		ep := r.edgePacer
		// The subscription lives for the limiter's (scan's) lifetime. Anonymous views
		// (CloneWithoutCredentials) share this edgePacer rather than registering their
		// own, so the number of subscriptions stays bounded to the real setup-time
		// requesters (main + per-session).
		services.HostLimiter.AddEvictNotifier(func(host string) {
			ep.seen.Delete(strings.ToLower(host))
		})
	}

	if options.ClusterRequests {
		// Size the dedup LRU to scan concurrency so a wide active-module fan-out
		// doesn't evict still-fresh entries before their TTL elapses.
		r.clusterer = NewRequestClustererWithSize(ClustererSizeForConcurrency(options.Concurrency))
	}

	return r, nil
}

// applyCarriedSession merges the browser-harvested session for the request's
// host into the outgoing request: a pinned User-Agent (only when one was
// carried) and the harvested cookies merged into any existing Cookie header.
// A no-op when no session was harvested or none matches this host. On a
// credential-free view (carriedAnonymous) only the User-Agent pin applies.
func (r *Requester) applyCarriedSession(req *retryablehttp.Request) {
	if r.carried == nil {
		return
	}
	// Fast-out before deriving the host key: most scans don't --spider, so the
	// map is nil and this costs a single lock-free load on the request hot path.
	sessions := r.carried.load()
	if len(sessions) == 0 {
		return
	}
	// req.Hostname() is already port-stripped, so the lookup key only needs
	// case-folding to match the NormalizeHost-normalized map keys.
	sess, ok := sessions[strings.ToLower(req.Hostname())]
	if !ok {
		return
	}
	if sess.UserAgent != "" {
		req.Header.Set("User-Agent", sess.UserAgent)
	}
	// The pinned User-Agent is identity, not a credential, so an anonymous view
	// keeps it (its probe differs from the parent's only by credentials). The
	// cookies and token below are the harvested login and never reach it.
	if r.carriedAnonymous {
		return
	}
	// Evaluated per request, not attached wholesale: the harvested jar carries
	// Domain/Path/Secure/Expires, so a cookie scoped to /admin, to the exact host,
	// or to https is only sent where a browser would send it. A session harvested
	// without those attributes falls back to its flat header (see CookieHeaderFor),
	// so nothing regresses for an older harvest.
	if carriedCookies := sess.CookieHeaderFor(req.URL.URL, time.Now()); carriedCookies != "" {
		req.Header.Set("Cookie", httpmsg.MergeCookieHeaders(req.Header.Get("Cookie"), carriedCookies))
	}
	// Fill a harvested token-session credential only when the request carries no
	// Authorization of its own — so a replayed authenticated request keeps its own
	// token, and (since this runs before -H) an explicit -H Authorization still wins.
	// Bearer tokens are origin-scoped (scheme+host+port), unlike cookies, so attach
	// the token only when the request's origin matches the one it was harvested from —
	// a token minted for https://host:3000 must never leak to http://host:8080 on the
	// same hostname. An empty Origin (older harvest) falls back to the hostname-only
	// scoping already applied by the map lookup above.
	if sess.AuthorizationHeader != "" && req.Header.Get("Authorization") == "" &&
		(sess.Origin == "" || httpmsg.OriginMatchesURL(sess.Origin, req.URL.URL)) {
		req.Header.Set("Authorization", sess.AuthorizationHeader)
	}
}

// parseHeaders parses header strings in "Name: Value" format.
func parseHeaders(headers []string) map[string]string {
	result := make(map[string]string)
	for _, h := range headers {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) == 2 {
			result[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	return result
}

// CloneWithoutCredentials returns a lightweight anonymous VIEW over the same
// scan-scoped requester: it shares the transport (connection pool), rate limiter,
// response observer, block notifier, edge-pacing dedup, and request clusterer, and
// isolates only the credential surface — a fresh cookie jar, credential-stripped
// headers, no live session, and no carried browser session credentials (the
// harvested cookies and Authorization; the carried User-Agent pin still applies).
// Authorization-differential modules must not reuse the primary requester's
// cookie jar/custom auth headers/carried session: deleting Authorization from one
// raw request is otherwise undone by doRequest, which reapplies r.customHeaders
// and the carried session immediately before sending.
//
// Sharing rather than rebuilding (the previous NewRequester clone) matters on a
// large corpus: each old clone minted its own http.Transport + four HTTP clients +
// jar with no idle-connection reclamation, so probe traffic fragmented the pool
// (extra TCP/TLS handshakes) and — because it also got a fresh response observer /
// block state — was invisible to the executor's scan-wide 5xx corroboration and
// edge pacing. The view fixes both: probes reuse the warm pool and stay observed.
// The clusterer is shared, but NOT because the raw-request hash is sufficient on
// its own — it is not; see Options.clusterScope. Isolation comes from the scope
// stamped below, so the shared clusterer only ever coalesces requests that really
// are equivalent.
func (r *Requester) CloneWithoutCredentials() (*Requester, error) {
	view, err := r.cloneSharingTransport()
	if err != nil {
		return nil, err
	}
	view.customHeaders = stripCredentialHeaderMap(r.customHeaders)
	view.live = nil
	// The carried store stays shared (sessions are installed on the parent after
	// spidering, possibly after this view exists); the flag keeps its cookies and
	// harvested Authorization off this view's requests.
	view.carriedAnonymous = true
	// A CONSTANT, not a per-clone id: modules call CloneWithoutCredentials inside
	// ScanPerRequest, i.e. once per record, so a unique-per-clone scope would give
	// every probe its own partition and silently switch clustering off for that
	// whole traffic class. Every view of one requester has the same credential
	// surface (same stripped headers, empty jar), so they are interchangeable and
	// must keep coalescing with each other — only the split from the
	// credential-bearing parent is required, and one clusterer never spans two
	// parents (CloneForScan mints a fresh one per scan).
	view.clusterScope = anonymousClusterScope
	return view, nil
}

// anonymousClusterScope labels the response-cache partition shared by every
// credential-stripped view. The primary requester's scope stays "", so the
// common path adds nothing to the cache key.
const anonymousClusterScope = "anon"

// primarySessionClusterScope labels the response-cache partition used by the
// authenticated view WithAdditionalHeaders returns. Like anonymousClusterScope
// it is a CONSTANT rather than a per-view id: every view built from the same
// session headers has the same credential surface and must keep coalescing with
// its siblings, while staying split from the unauthenticated parent.
const primarySessionClusterScope = "primary-session"

// WithAdditionalHeaders returns a view of r that adds headers to every request.
// It shares r's transport (connection pool), rate limiter, request counter,
// response observer, block notifier, edge pacer and carried sessions, and gets
// its own cookie jar and response-cache partition so authenticated responses
// never coalesce with the anonymous parent's.
//
// It exists for `session.use_in_discovery: false`, which keeps the primary
// session's credentials off the discovery/spidering requester but is documented
// to authenticate the assessment. Adding the headers to the shared requester
// would leak them back into discovery; building a second requester from scratch
// would fragment the connection pool and hide the authenticated traffic from the
// scan-wide 5xx corroboration and edge pacing (see CloneWithoutCredentials).
//
// Carried browser sessions are shared through the same pointer the parent holds,
// so a session installed on the parent AFTER this view is created (spidering
// installs them at the end of its phase, before assessment runs) still applies
// here.
//
// headers are "Name: Value" strings, as on the command line. An added header
// replaces a parent header of the same name case-insensitively, so the session's
// Authorization wins over a stale one inherited from the parent rather than the
// two racing on map iteration order. An empty list returns r unchanged.
func (r *Requester) WithAdditionalHeaders(headers []string) (*Requester, error) {
	if r == nil {
		return nil, errors.New("cannot derive a view of a nil requester")
	}
	added := parseHeaders(headers)
	if len(added) == 0 {
		return r, nil
	}
	view, err := r.cloneSharingTransport()
	if err != nil {
		return nil, err
	}

	addedNames := make(map[string]struct{}, len(added))
	for name := range added {
		addedNames[strings.ToLower(name)] = struct{}{}
	}
	merged := make(map[string]string, len(r.customHeaders)+len(added))
	for name, value := range r.customHeaders {
		// An added header outranks the parent's, so drop the parent entry the
		// added one supersedes instead of leaving both in the map: doRequest
		// Sets every entry and the canonical key would collide.
		if _, overridden := addedNames[strings.ToLower(name)]; overridden {
			continue
		}
		merged[name] = value
	}
	for name, value := range added {
		merged[name] = value
	}
	view.customHeaders = merged
	view.clusterScope = primarySessionClusterScope
	return view, nil
}

// CloneForScan returns a per-scan requester that SHARES the expensive
// transport (connection pool), dialer, and host rate limiter with r, but gives
// the scan its OWN behavioral state that concurrent scans would otherwise
// corrupt on a single shared requester: a fresh cookie jar, a fresh response
// observer (the 5xx corroboration sink — installed per-Execute, so on a shared
// requester the last writer wins and the first to finish clears it for the
// rest), and a fresh request clusterer (keyed on the request hash — sharing it
// would serve one scan's response to another scan's byte-identical request).
//
// The server holds one shared requester and runs multiple lightweight scans
// (scan-url / scan-request) concurrently; this isolates their evidence and
// cookies. The edge-pacer and block-notifier stay shared: they dedup per host
// across the whole process, and giving each scan its own edge-pacer would
// register a new (never-removed) evict subscription on the shared limiter and
// leak subscriptions over the server's lifetime.
func (r *Requester) CloneForScan() (*Requester, error) {
	scoped, err := r.cloneSharingTransport()
	if err != nil {
		return nil, err
	}
	scoped.respObserver = &responseObserver{}
	if r.services.Options.ClusterRequests {
		scoped.clusterer = NewRequestClustererWithSize(ClustererSizeForConcurrency(r.services.Options.Concurrency))
	} else {
		scoped.clusterer = nil
	}
	return scoped, nil
}

// cloneSharingTransport returns a shallow copy of r that SHARES the transport
// (connection pool), dialer, and rate limiter, with a fresh cookie jar on its two
// retry clients so cookies are isolated while pooling is preserved. Callers then
// override only the behavioral state they need to isolate (credential headers,
// response observer, clusterer). Errors if r has no runtime options.
func (r *Requester) cloneSharingTransport() (*Requester, error) {
	if r == nil || r.services == nil || r.services.Options == nil {
		return nil, errors.New("cannot clone requester without runtime options")
	}

	// Fresh cookie jar wrapping the SAME shared transport, so the clone's cookies
	// never mix with the parent jar while connection pooling is preserved.
	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		return nil, errors.Wrap(err, "could not create cookiejar")
	}

	retryOpts := scanRetryOptions()

	clone := *r
	clone.client = cloneRetryClientWithJar(r.client, jar, retryOpts)
	clone.clientNoRedir = cloneRetryClientWithJar(r.clientNoRedir, jar, retryOpts)
	return &clone, nil
}

// cloneRetryClientWithJar rebuilds a retryablehttp client that shares src's
// transport, timeout, and redirect policy (all carried on the copied *http.Client)
// but swaps in a fresh cookie jar, so an anonymous view keeps connection pooling
// while isolating cookies.
func cloneRetryClientWithJar(src *retryablehttp.Client, jar http.CookieJar, opts retryablehttp.Options) *retryablehttp.Client {
	base := *src.HTTPClient // shares Transport + CheckRedirect, keeps Timeout
	base.Jar = jar
	// NewWithHTTPClient overwrites base.Timeout with opts.Timeout whenever the
	// latter is positive, so carrying it across here is what makes the "keeps
	// Timeout" above true. Done at this single seam rather than at each caller:
	// this is the only function that can drop it, so it cannot be forgotten.
	opts.Timeout = base.Timeout
	clone := newScanRetryClient(&base, opts)
	// NewWithHTTPClient builds a fresh HTTP/2 fallback client from retryablehttp's
	// defaults; carry src's proxy-aware one across instead.
	if src.HTTPClient2 != nil {
		pinHTTP2Fallback(clone, src.HTTPClient2.Transport)
	}
	return clone
}

// stripCredentialHeaderMap returns a copy of the header map with credential-bearing
// entries (per redact.IsSensitiveHeader) removed.
func stripCredentialHeaderMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for name, value := range in {
		if redact.IsSensitiveHeader(name) {
			continue
		}
		out[name] = value
	}
	return out
}

// Execute sends HTTP request with rate limiting, host error tracking,
// and optional request clustering to deduplicate concurrent identical requests.
// It uses the context bound via WithContext (if any) so callers that never touch
// ExecuteContext still honour scan/module cancellation; otherwise it is
// equivalent to the non-cancellable legacy behaviour.
func (r *Requester) Execute(input *httpmsg.HttpRequestResponse, opts Options) (*httpUtils.ResponseChain, time.Duration, error) {
	ctx := r.defaultCtx
	if ctx == nil {
		ctx = context.Background()
	}
	return r.ExecuteContext(ctx, input, opts)
}

// ExecuteContext is the cancellable variant of Execute: ctx is attached to the
// outgoing HTTP request, so cancelling it (scan shutdown or a per-module/active
// timeout) aborts the in-flight request and its retry loop instead of leaving
// the goroutine to drain on its own. A context.Background() ctx is equivalent to
// the legacy non-cancellable Execute.
func (r *Requester) ExecuteContext(ctx context.Context, input *httpmsg.HttpRequestResponse, opts Options) (*httpUtils.ResponseChain, time.Duration, error) {
	resp, d, err := r.executeContext(ctx, input, opts)
	r.noteCallError(err) // per-call transient-failure count
	return resp, d, err
}

func (r *Requester) executeContext(ctx context.Context, input *httpmsg.HttpRequestResponse, opts Options) (*httpUtils.ResponseChain, time.Duration, error) {
	// Refuse new work for a module the executor has already given up on. Checked
	// before the clusterer so an abandoned caller neither starts a request nor
	// joins a singleflight group it would only abandon again.
	if r.abandoned() {
		r.noteStat(func(c *CallStats) { c.Abandoned.Add(1) })
		return nil, 0, ErrRequestAbandoned
	}
	if r.offline != nil {
		r.refused.Add(1)
		r.noteStat(func(c *CallStats) { c.Refused.Add(1) })
		return nil, 0, r.offline
	}
	// The destination this request will be dialed at (see dialTarget): the
	// Service, or the URL an absolute-form request line names.
	dest := dialTargetOf(input)
	if r.hostFilter != nil && dest.host != "" && !r.hostFilter(dest.host) {
		r.noteStat(func(c *CallStats) { c.Refused.Add(1) })
		return nil, 0, ErrHostOutOfScope
	}
	// Send-time scope: host, port, explicit path exclusions, address rules.
	// Before the clusterer, so a refused request neither sends nor joins a
	// group that does.
	if dest.host != "" {
		if err := r.guard.check(dest.host, dest.port, dest.path, true); err != nil {
			r.noteStat(func(c *CallStats) { c.Refused.Add(1) })
			return nil, 0, err
		}
	}
	// Traffic policy chokepoint. The priority lane (login, re-login,
	// reachability preflight) is exempt: it is the operator's own session
	// setup, not scan traffic.
	if r.lane != egress.LanePriority && methodDenied(r.trafficPolicy(), input, opts) {
		r.noteStat(func(c *CallStats) { c.Refused.Add(1) })
		return nil, 0, ErrMethodDenied
	}
	// Verbatim bytes bypass the parsed request entirely, so the cluster key --
	// computed from that request -- no longer describes what goes on the wire.
	// Two probes that differ only in framing would collide and be served each
	// other's cached response, which for a framing attack IS the measurement.
	if len(opts.RawBytes) > 0 {
		opts.RawRequest = true
		opts.NoClustering = true
	}
	// RawRequestTarget is likewise meaningless off the rawhttp path; ignoring
	// it there would be a silent no-op, so it implies RawRequest.
	if opts.RawRequestTarget != "" {
		opts.RawRequest = true
	}
	if r.clusterer != nil && !opts.NoClustering {
		// Stamp this requester's cache partition onto the options copy the
		// clusterer keys on. Callers never set this field.
		// Preserved headers change what goes on the wire for the same raw
		// bytes (the module's value instead of the session's), so they get
		// their own cache partition.
		opts.clusterScope = r.clusterScope + r.preservedScope
		return r.clusterer.Execute(input, opts, func(in *httpmsg.HttpRequestResponse, o Options) (*httpUtils.ResponseChain, time.Duration, error) {
			return r.executeDirectly(ctx, in, o)
		})
	}
	return r.executeDirectly(ctx, input, opts)
}

// CloseIdleConnections returns this requester's idle keep-alive connections to
// the OS. Safe to call more than once and on a nil receiver.
//
// Call it from the component that OWNS the requester, once its work has
// drained — never from a WithContext/credential view, which shares the same
// transport and would pull the sockets out from under the owner. It does not
// touch the process-global fastdialer (that is reference-counted by
// network.Init/Close) and does not close the raw clients, whose Close would
// close a fastdialer they may have only borrowed.
//
// Without this, a finished scan left up to MaxIdleConns sockets pinned for
// IdleConnTimeout (90s). One scan recovers on its own; a server process running
// scans back to back, or a host sweep that touched thousands of origins,
// accumulates them.
func (r *Requester) CloseIdleConnections() {
	if r == nil {
		return
	}
	for _, c := range []*retryablehttp.Client{r.client, r.clientNoRedir} {
		if c == nil || c.HTTPClient == nil {
			continue
		}
		// http.Client forwards to its transport, bare or proxytarget-wrapped.
		c.HTTPClient.CloseIdleConnections()
	}
}

// Clusterer returns the request clusterer (nil if clustering is disabled).
func (r *Requester) Clusterer() *RequestClusterer {
	return r.clusterer
}

// executeDirectly sends one logical request through the egress gate, retrying
// transport failures. ctx is propagated to the outgoing request for cancellation.
//
// Each wire attempt is a separate gate admission (egress.Gate.Do): a rate token,
// a host slot, the quarantine check and Admit, then the send, then the slot
// back and the outcome to the breaker. The backoff before a retry is slept
// WITHOUT the slot, so a retry takes its own token and never holds the slot
// through a 1–10s backoff sleep.
//
// Only the standard client retries. A raw request (framing attacks, request-line
// tricks) is exactly one round trip by design — the response must belong to the
// bytes that were sent.
func (r *Requester) executeDirectly(ctx context.Context, input *httpmsg.HttpRequestResponse, opts Options) (*httpUtils.ResponseChain, time.Duration, error) {
	host := ""
	hostPort := ""
	if dest := dialTargetOf(input); dest.host != "" {
		host = dest.host
		hostPort = net.JoinHostPort(host, strconv.Itoa(dest.port))
	}

	// wrote is set by the per-attempt WroteRequest trace hook, so the retry
	// decision knows whether the failed attempt reached the server.
	// Do calls send and then Retryable sequentially on this goroutine, so the
	// flag always describes the attempt being judged.
	var wrote atomic.Bool
	method := ""
	if req := input.Request(); req != nil {
		method = req.Method()
	}
	policy := egress.RetryPolicy{
		Retryable: func(ctx context.Context, err error) bool {
			return safeToRetry(ctx, err, wrote.Load(), method, opts.RetryTimeouts)
		},
		Backoff:       r.retryBackoff,
		IgnoreTimeout: opts.IgnoreTimeoutTracking,
	}
	if !opts.RawRequest && !opts.NoRetry && !opts.DeferRetry {
		policy.MaxRetries = r.retries
	}

	// A session re-login in progress parks the request here, BEFORE the gate:
	// a parked request must not hold the host slot the re-login needs.
	if err := r.live.Wait(ctx); err != nil {
		return nil, 0, err
	}

	var (
		resp    *httpUtils.ResponseChain
		elapsed time.Duration
		creds   *authentication.Credentials
	)
	// probeBaseline is the record's own request when it differs from this
	// one: if the breaker hands this call its recovery probe, the baseline
	// goes out instead. Never for raw requests, whose bytes are the
	// test (smuggling, request-line attacks).
	var probeBaseline *httpmsg.HttpRequestResponse
	if r.baseline != nil && !opts.RawRequest && input.Request() != nil &&
		!bytes.Equal(r.baseline.Request().Raw(), input.Request().Raw()) {
		probeBaseline = r.baseline
	}
	for throttleRetry := 0; ; throttleRetry++ {
		probedBaseline := false
		attempts, err := r.gate.Do(ctx, hostPort, r.lane, policy, func(_ int, isProbe bool) error {
			sendCtx := ctx
			if r.connects != nil && !opts.RawRequest && !network.PortAnswers(ctx) {
				slot, err := r.connects.Acquire(ctx, dialAddrs(host))
				if err != nil {
					return err
				}
				defer slot.Release()
				sendCtx = network.WithConnectSlot(ctx, slot)
			}
			if isProbe && probeBaseline != nil {
				probedBaseline = true
				probeBaseline = nil // once per call
				return r.sendBaselineProbe(ctx, host, opts)
			}
			// The clock starts HERE — after the rate token and the host slot, right
			// before the send. Queue time is vigolium's own saturation, not the
			// target's latency. It covers this attempt only (redirect hops and body
			// capture included): an earlier failed attempt and its backoff say
			// nothing about how fast the host answered the request that succeeded.
			start := time.Now()
			// Counted before the send, not after a successful one: a request that
			// timed out or was refused still hit the network, and a progress counter
			// that only moves on success reads as a stalled scan against a failing
			// host — the exact case a consumer most needs to see moving.
			r.sent.Add(1)
			if r.sendCounter != nil {
				r.sendCounter.Add(1)
			}
			// Read per attempt, so a retry after a re-login sends the new
			// credentials and its response is attributed to their generation.
			creds = r.live.Credentials()
			wrote.Store(false)
			attemptCtx := sendCtx
			if !opts.RawRequest {
				attemptCtx = r.poolStats.traceContext(sendCtx, func(httptrace.WroteRequestInfo) { wrote.Store(true) })
			}
			var sendErr error
			resp, sendErr = r.doRequest(attemptCtx, input, opts, creds)
			elapsed = time.Since(start)
			if sendErr != nil && ctx.Err() == nil {
				// Feed transport failures (timeout/reset/refused) to the adaptive
				// limiter so it can back the host off; a no-op in static mode.
				// Skipped when OUR context ended (shutdown, module abandon,
				// phase deadline): that says nothing about the host.
				r.reportHostFeedback(host, ratelimit.FeedbackOutcome{Err: sendErr})
			}
			return sendErr
		})
		if probedBaseline {
			// The probe went to the baseline. Success closed the breaker: send
			// the real request through a fresh admission. Failure means the
			// host really is down — not that it dislikes this payload.
			if err != nil {
				r.noteStat(func(c *CallStats) { c.Refused.Add(1) })
				return nil, 0, hosterrors.ErrUnresponsiveHost
			}
			throttleRetry--
			continue
		}
		if err != nil {
			if attempts > 1 && ctx.Err() == nil {
				// The message retryablehttp gives a retried failure, which logs and
				// the text fallback of transport-error classification recognise.
				err = fmt.Errorf("%s giving up after %d attempts: %w", requestLabel(input), attempts, err)
			}
			// elapsed is the last attempt's send-to-failure time (0 when the gate
			// refused before sending). Timing probes read it on error: a request
			// that timed out after waiting is the expected outcome of a
			// catastrophic-backtracking or sleep payload.
			if errors.Is(err, hosterrors.ErrUnresponsiveHost) {
				r.noteStat(func(c *CallStats) { c.Refused.Add(1) })
			}
			if errors.Is(err, egress.ErrBudgetExhausted) {
				r.noteStat(func(c *CallStats) { c.BudgetRefused.Add(1) })
			}
			if opts.DeferRetry && attempts > 0 && policy.Retryable(ctx, err) && (r.retries > 0 || network.IsShortConnect(err)) {
				err = &RetryLaterError{Err: err}
			}
			return nil, elapsed, err
		}

		// Classify a WAF/CDN block once (cheap status pre-gate; only reads the body on a
		// block-status response) and feed that single result to both consumers: the
		// adaptive limiter (arms/backs-off WAF-auto-arm throttling) and the once-per-host
		// operator warning. Sharing the result avoids re-running ClassifyResponse per block.
		status := responseChainStatus(resp)
		block := classifyWAFBlock(resp)
		retryAfter := responseRetryAfter(resp)
		outcome := ratelimit.FeedbackOutcome{Status: status, WAFBlocked: block != nil, RetryAfter: retryAfter, ExpectedThrottle: opts.ExpectThrottle}
		r.reportHostFeedback(host, outcome)
		throttled := outcome.Throttled()
		// A server throttle is retried transparently: the limiter has
		// just paused the host, so the next gate admission waits the window out.
		// Raw requests are one round trip by contract; a Retry-After past 30s is
		// longer than a module call should silently stall.
		if throttled && !opts.RawRequest && retryAfter <= maxThrottleRetryAfter &&
			throttleRetry < maxThrottleRetries && !r.persistentlyThrottled(host) && ctx.Err() == nil {
			resp.Close()
			resp = nil
			if err := r.waitThrottleWithoutLimiter(ctx, retryAfter); err != nil {
				return nil, 0, err
			}
			continue
		}
		if throttled {
			r.noteStat(func(c *CallStats) { c.Throttled.Add(1) })
		}
		r.blockNotifier.reportBlock(host, block, status, BlockTransportRequester)
		// Proactively pace a host the first time it is seen behind a CDN/WAF edge, so a
		// later phase's burst never arms a rate-based WAF. Runs on every phase's traffic
		// through this shared requester (heuristics/discovery hit each host before the
		// active phase), so the pre-arm lands ahead of the active-module fan-out.
		r.maybePaceEdge(host, resp, block != nil)
		// Feed the session's logged-out detector. Status and Location are O(1);
		// the body is only read on the sampled responses (inside Observe).
		if r.live != nil && creds != nil {
			var hdr http.Header
			if hr := resp.Response(); hr != nil {
				hdr = hr.Header
			}
			r.live.Observe(creds.Gen, status, hdr, resp.BodyBytes())
		}
		// Forward server errors to the corroboration observer. Gate on 5xx here (not
		// just inside report) so the URL string is materialized only for server errors,
		// never on the 2xx/3xx/4xx hot path. No-op without an installed sink.
		if status >= 500 && r.respObserver.sink.Load() != nil {
			urlStr := ""
			if u, err := input.URL(); err == nil && u != nil {
				urlStr = u.String()
			}
			r.respObserver.report(host, urlStr, input.Request().Raw(), resp, status)
		}
		return resp, elapsed, nil
	}
}

// sendBaselineProbe sends the record's baseline as the breaker's recovery
// probe and reports its outcome to the limiter; the response is discarded.
func (r *Requester) sendBaselineProbe(ctx context.Context, host string, opts Options) error {
	r.sent.Add(1)
	probeOpts := Options{NoRedirects: opts.NoRedirects, DisableCompression: opts.DisableCompression}
	resp, err := r.doRequest(r.poolStats.traceContext(ctx, nil), r.baseline, probeOpts, r.live.Credentials())
	if err != nil {
		if ctx.Err() == nil {
			r.reportHostFeedback(host, ratelimit.FeedbackOutcome{Err: err})
		}
		return err
	}
	r.reportHostFeedback(host, ratelimit.FeedbackOutcome{Status: responseChainStatus(resp), WAFBlocked: classifyWAFBlock(resp) != nil})
	resp.Close()
	return nil
}

// HostConcurrency is how many requests the host limiter currently lets run
// against host at once: its live verdict where hosts are paced individually,
// else the configured per-host cap. 0 without a limiter. A module that fans its
// own probes out sizes itself with it instead of queueing on the limiter.
func (r *Requester) HostConcurrency(host string) int {
	if r == nil || r.services == nil || r.services.HostLimiter == nil {
		return 0
	}
	if limit, _ := r.services.HostLimiter.CurrentLimit(host); limit > 0 {
		return limit
	}
	return r.services.HostLimiter.CeilingPerHost()
}

// persistentlyThrottled reports a host that has answered several throttles
// in a row: retrying transparently would only multiply its 429s.
func (r *Requester) persistentlyThrottled(host string) bool {
	if r.services == nil || r.services.HostLimiter == nil {
		return false
	}
	return r.services.HostLimiter.ThrottleStreak(host) > maxThrottleRetries+1
}

// Transparent throttle retry bounds.
const (
	maxThrottleRetries    = 2
	maxThrottleRetryAfter = 30 * time.Second
)

// waitThrottleWithoutLimiter sleeps out a throttle window when no host
// limiter is installed to pause the host for us (a bare requester): the
// Retry-After, else 1s. With a limiter it returns at once — the next gate
// admission waits on the limiter's pause.
func (r *Requester) waitThrottleWithoutLimiter(ctx context.Context, retryAfter time.Duration) error {
	if r.services != nil && r.services.HostLimiter != nil {
		return nil
	}
	d := max(retryAfter, time.Second)
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// responseRetryAfter parses the response's Retry-After (delta-seconds or an
// HTTP-date); 0 when absent or unparseable.
func responseRetryAfter(resp *httpUtils.ResponseChain) time.Duration {
	if resp == nil {
		return 0
	}
	hr := resp.Response()
	if hr == nil {
		return 0
	}
	d, _ := httpmsg.ParseRetryAfter(hr.Header.Get("Retry-After"), time.Now())
	return d
}

// RetryLaterError is a failure the caller may send again (Options.DeferRetry).
type RetryLaterError struct{ Err error }

func (e *RetryLaterError) Error() string { return e.Err.Error() }
func (e *RetryLaterError) Unwrap() error { return e.Err }

// dialAddrs is how many addresses a dial of host connects to at once, as far as
// the dialer's cache knows.
func dialAddrs(host string) int {
	dialer := network.CurrentDialer()
	if dialer == nil || net.ParseIP(host) != nil {
		return 1
	}
	data, err := dialer.GetDNSDataFromCache(host)
	if err != nil || data == nil {
		return 1
	}
	return len(data.A) + len(data.AAAA)
}

// SetTLSObserver installs sink to receive the TLS state of every connection this
// requester opens to a target with Go's own handshake; nil removes it. Only the
// sweep transport reports: it opens one connection per request, so each request
// has a handshake to report.
func (r *Requester) SetTLSObserver(sink func(host string, port int, state tls.ConnectionState)) {
	if r == nil || r.tlsObserver == nil {
		return
	}
	if sink == nil {
		r.tlsObserver.Store(nil)
		return
	}
	r.tlsObserver.Store(&sink)
}

// tlsObserver is SetTLSObserver's sink, shared by every clone of a requester.
type tlsObserver struct {
	atomic.Pointer[func(host string, port int, state tls.ConnectionState)]
}

func (o *tlsObserver) wrap(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		sink := o.Load()
		if err != nil || sink == nil {
			return conn, err
		}
		if tconn, ok := conn.(*tls.Conn); ok {
			if host, port, err := net.SplitHostPort(addr); err == nil {
				if n, err := strconv.Atoi(port); err == nil {
					(*sink)(host, n, tconn.ConnectionState())
				}
			}
		}
		return conn, nil
	}
}

// requestLabel is "METHOD url" for error messages.
func requestLabel(input *httpmsg.HttpRequestResponse) string {
	method := ""
	if req := input.Request(); req != nil {
		method = req.Method()
	}
	if u, err := input.URL(); err == nil && u != nil {
		return strings.TrimSpace(method + " " + u.String())
	}
	return method
}

// requestBuildError is a request that could not be built from its raw form (an
// unparseable URL, say). Nothing reached the wire and every attempt fails the
// same way, so it is never retried: a retry would cost a full backoff per
// malformed probe (path-normalization sends dozens).
type requestBuildError struct{ err error }

func (e *requestBuildError) Error() string { return "failed to build request: " + e.err.Error() }
func (e *requestBuildError) Unwrap() error { return e.err }

// retryableTransportError is retryablehttp's retry decision
// (CheckRecoverableErrors): any transport error (a client timeout included),
// except on a cancelled ctx, a redirect-limit or bad-scheme error, an untrusted
// certificate, a permanent network error, or a request that could not be built
// (requestBuildError). A gate refusal (quarantine, slot timeout) never reaches
// it: Do stops on those itself.
func retryableTransportError(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	var buildErr *requestBuildError
	if errors.As(err, &buildErr) {
		return false
	}
	// CheckRecoverableErrors type-asserts *url.Error directly, so hand it the
	// url.Error inside whatever wrapping doRequest added.
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr
	}
	ok, _ := retryablehttp.CheckRecoverableErrors(ctx, nil, err)
	return ok
}

// safeToRetry is the retry decision for one failed attempt. The
// base rule (retryableTransportError) still has to allow it; on top of that:
//
//   - nothing was written (dial, DNS, TLS, connection refused): the server
//     never saw the request, so any method may be re-sent;
//   - written and then timed out: never, unless retryTimeouts — the server may
//     be processing it (a sleep payload, a slow write), and a second copy
//     doubles the effect;
//   - written and then reset / EOF / anything else: only GET, HEAD and
//     OPTIONS, whose repetition is harmless.
func safeToRetry(ctx context.Context, err error, wrote bool, method string, retryTimeouts bool) bool {
	if !retryableTransportError(ctx, err) {
		return false
	}
	if !wrote {
		return true
	}
	if ClassifyTransportError(err) == TransportErrTimeout {
		return retryTimeouts
	}
	return httpmsg.IsSafeMethod(method)
}

// scanRetryOptions are the retryablehttp options every scan client uses. Its
// own retry loop is OFF (RetryMax 0): executeDirectly retries through the
// egress gate instead. The returned options still need Timeout set.
func scanRetryOptions() retryablehttp.Options {
	opts := retryablehttp.DefaultOptionsSpraying
	opts.RetryMax = 0
	opts.RetryWaitMax = 10 * time.Second
	return opts
}

// newScanRetryClient wraps hc in a retryablehttp client with opts, and makes a
// failed attempt return its own error rather than retryablehttp's "giving up
// after 1 attempts" wrapper, which with retries off described nothing and hid
// the *url.Error from the retry decision.
//
// It also decides KillIdleConn from the transport underneath. retryablehttp
// derives that switch only when the client's Transport is a bare
// *http.Transport; behind proxytarget.Wrap (every --proxy scan) it kept
// DefaultOptionsSpraying's true and dropped the whole idle pool every 100
// requests, so a proxied scan re-dialed and re-handshook continuously.
func newScanRetryClient(hc *http.Client, opts retryablehttp.Options) *retryablehttp.Client {
	opts.KillIdleConn = killIdleConns(hc.Transport)
	c := retryablehttp.NewWithHTTPClient(hc, opts)
	c.ErrorHandler = retryablehttp.PassthroughErrorHandler
	return c
}

// killIdleConns is retryablehttp's own KillIdleConn rule (a transport that never
// pools gains nothing from keeping idle connections), applied through the
// proxytarget wrapper it cannot see past. An unrecognised RoundTripper keeps its
// pool: periodically closing a pool that is reused is the costly mistake.
func killIdleConns(rt http.RoundTripper) bool {
	t, ok := proxytarget.Base(rt)
	if !ok {
		return false
	}
	return t.DisableKeepAlives || t.MaxConnsPerHost < 0
}

// gateRedirects wraps a redirect policy so every hop it follows takes a rate
// token and counts as a wire attempt. The original request's host slot is held
// through the hops (usually the same host; a cross-host hop holding the first
// host's slot is accepted). A hop the policy refuses costs nothing.
func gateRedirects(policy func(*http.Request, []*http.Request) error, gate *egress.Gate, sent *atomic.Int64) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if err := policy(req, via); err != nil {
			return err
		}
		if err := gate.Token(req.Context(), req.URL.Hostname()); err != nil {
			return err
		}
		sent.Add(1)
		return nil
	}
}

// WithLane returns a shallow clone whose traffic uses lane's host slots. A
// login, re-login or reachability preflight runs on egress.LanePriority so it
// never queues behind the module requests that are waiting for it.
func (r *Requester) WithLane(lane egress.Lane) *Requester {
	if r == nil || r.lane == lane {
		return r
	}
	clone := *r
	clone.lane = lane
	return &clone
}

// Gate returns the egress gate this requester sends through (nil-safe: a nil
// requester returns a nil gate, which admits everything).
func (r *Requester) Gate() *egress.Gate {
	if r == nil {
		return nil
	}
	return r.gate
}

// AcquireDial admits one connection a module opens itself (a TLS handshake for
// certificate or cipher probing) through the scan's egress gate: a rate token,
// a host slot, the quarantine check, one counted attempt. Call the returned
// release when the connection is closed. The outcome is not reported to the
// breaker: a probe that offers a cipher the server refuses says nothing about
// whether the host is alive.
//
// It waits on the requester's task context (WithContext), so a module timeout
// or scan shutdown unblocks it. Nil-safe: on a nil requester it admits
// immediately.
func (r *Requester) AcquireDial(host string, port int) (func(), error) {
	if r == nil || r.gate == nil {
		return func() {}, nil
	}
	ctx := r.defaultCtx
	if ctx == nil {
		ctx = context.Background()
	}
	release, err := r.gate.AcquireHost(ctx, host, port, r.lane)
	if err != nil {
		return nil, err
	}
	return func() { release(egress.Outcome{Neutral: true}) }, nil
}

// classifyWAFBlock returns the WAF/CDN block classification for resp, or nil if it is
// not a block. It short-circuits on a cheap status pre-gate (waf.IsCandidateStatusCode)
// so most of the hot path never reads the body or runs the classifier; only a
// candidate-status response pays the ClassifyResponse cost. Uses the same accessors as the
// notifier (never FullResponse). This is the single classification both the limiter
// feedback and the operator warning share.
func classifyWAFBlock(resp *httpUtils.ResponseChain) *waf.BlockResult {
	if resp == nil {
		return nil
	}
	httpResp := resp.Response()
	if httpResp == nil || !waf.IsCandidateStatusCode(httpResp.StatusCode) {
		return nil
	}
	var body []byte
	if b := resp.Body(); b != nil {
		body = b.Bytes()
	}
	return waf.ClassifyResponse(httpResp.StatusCode, httpResp.Header, body)
}

// reportHostFeedback forwards a per-request outcome to the adaptive host
// limiter. No-op without a limiter/host; in static mode Feedback only pauses
// on a throttle. It runs only on the executeDirectly path, so a clusterer cache
// hit (no network request) correctly produces no feedback.
func (r *Requester) reportHostFeedback(host string, o ratelimit.FeedbackOutcome) {
	if o.Err != nil || o.WAFBlocked || o.Status == 429 || o.Status == 503 {
		r.noteStat(func(c *CallStats) { c.Distress.Add(1) })
	}
	if host == "" || r.services.HostLimiter == nil {
		return
	}
	r.services.HostLimiter.Feedback(host, o)
}

// maybePaceEdge pre-arms the host limiter's pacing the first time host is seen behind
// a CDN/WAF edge, so a later phase paces that host from its first request instead of
// bursting into the edge and arming a rate-based WAF. It runs at most once per host:
// an edge-fronted host is claimed and short-circuits thereafter; a block response
// (blocked=true) claims the host too — reactive arming (Feedback + blockNotifier)
// already handles it, so we stop re-fingerprinting and fire no pacing notice. Cheap
// on the hot path: a nil/static-mode check, then a map lookup, then a handful of
// header checks only until the host is claimed.
func (r *Requester) maybePaceEdge(host string, resp *httpUtils.ResponseChain, blocked bool) {
	if r.edgePacer == nil || host == "" || resp == nil {
		return
	}
	if r.services.HostLimiter == nil || !r.services.HostLimiter.PreArmable() {
		return
	}
	// Claim the host on its first response (lock-free once claimed): every later
	// response for it short-circuits here, so a non-edge host never re-runs the header
	// fingerprint for the rest of the scan. Edge headers ride every response, so the
	// first one is representative — no need to re-check.
	if !r.edgePacer.claim(strings.ToLower(host)) {
		return
	}
	// A block response is already arming this host reactively (Feedback + the block
	// notifier); the claim above stops us re-fingerprinting, and no pacing notice is due.
	if blocked {
		return
	}
	httpResp := resp.Response()
	if httpResp == nil {
		return
	}
	// The limiter arms the host once and fires the operator notice via its own
	// SetPreArmNotifier, so the notice is emitted exactly once per host even when a
	// different requester (auth prep, a second phase) first tripped the pre-arm.
	if vendor := waf.EdgeFront(httpResp.Header); vendor != "" {
		r.services.HostLimiter.PreArm(host, vendor)
	}
}

// responseChainStatus returns the HTTP status code from a response chain, or 0
// when unavailable.
func responseChainStatus(resp *httpUtils.ResponseChain) int {
	if resp == nil {
		return 0
	}
	if r := resp.Response(); r != nil {
		return r.StatusCode
	}
	return 0
}

// defaultHeaderTemplate is the canonical-keyed form of DefaultBrowserHeaders,
// precomputed once at package init. doRequest merges it into each outgoing
// request via direct map access, avoiding the per-entry strings.EqualFold checks
// and the CanonicalHeaderKey work that http.Header.Get/Set would otherwise pay
// on every request. User-Agent is excluded because its authoritative value is
// resolved per request via DefaultUserAgent() (preset/random/literal override).
// Each value is a single-element slice (cap 1) so any later Header.Add
// reallocates rather than mutating the shared template.
var defaultHeaderTemplate = func() http.Header {
	h := make(http.Header, len(httpmsg.DefaultBrowserHeaders))
	for name, value := range httpmsg.DefaultBrowserHeaders {
		if strings.EqualFold(name, "User-Agent") {
			continue
		}
		h[http.CanonicalHeaderKey(name)] = []string{value}
	}
	return h
}()

func (r *Requester) doRequest(ctx context.Context, input *httpmsg.HttpRequestResponse, opts Options, creds *authentication.Credentials) (*httpUtils.ResponseChain, error) {
	// ctx already carries the attempt's ClientTrace (poolStats.traceContext);
	// a raw request bypasses net/http and is not traced.
	start := time.Now()
	req, err := input.BuildRetryableRequestWithContext(ctx)
	if err != nil {
		return nil, &requestBuildError{err: err}
	}

	// Module-owned header values, read before anything below overwrites them;
	// restored after the session credentials are applied.
	preserved := snapshotPreserved(req.Header, r.preserved)

	// Apply default browser headers (only those not already set on the request).
	// Template keys are canonical, so direct map access skips per-entry
	// canonicalization and EqualFold.
	for canonKey, vals := range defaultHeaderTemplate {
		if opts.DisableCompression && canonKey == "Accept-Encoding" {
			continue
		}
		if existing := req.Header[canonKey]; len(existing) == 0 || existing[0] == "" {
			req.Header[canonKey] = vals
		}
	}
	// User-Agent is resolved via DefaultUserAgent() so a configured global
	// override (http.user_agent) wins over the built-in Chrome string.
	if existing := req.Header["User-Agent"]; len(existing) == 0 || existing[0] == "" {
		req.Header.Set("User-Agent", httpmsg.DefaultUserAgent())
	}

	// Apply a browser-harvested session for this request's host (cookies + an
	// optional pinned User-Agent) so content-discovery and dynamic-assessment
	// inherit the WAF/bot-cleared session the spidering browser established.
	// Applied BEFORE custom headers so an explicit -H Cookie/User-Agent still
	// wins; cookies are merged into (never over) any Cookie already on the
	// request, and the session only applies to the exact host it was harvested
	// from.
	r.applyCarriedSession(req)

	// Apply custom headers (after defaults to allow override)
	for name, value := range r.customHeaders {
		req.Header.Set(name, value)
	}
	// The live session's current credentials win over the copies frozen into
	// customHeaders at setup. They never include a header the operator set
	// explicitly with -H (the LiveSession was built with those names pinned),
	// so an explicit -H still wins.
	if creds != nil {
		for name, value := range creds.Headers {
			req.Header.Set(name, value)
		}
	}
	preserved.restore(req.Header)
	// The declared request transform signs the FINAL bytes, after every header
	// above is merged. Framing attacks send exact bytes and are left alone.
	if len(opts.RawBytes) == 0 {
		if err := applyRequestTransform(requesttransform.Active(), req); err != nil {
			return nil, &requestBuildError{err: err}
		}
	}

	if r.services.Options.Debug {
		zap.L().Debug("HTTP Request", zap.String("url", req.String()))
		rawReq, err := req.Dump()
		if err == nil {
			zap.L().Debug("HTTP Request Raw", zap.ByteString("raw", rawReq))
		}
	}

	var resp *http.Response
	if opts.RawRequest {
		// Every raw send goes through DoRawWithOptions on a copy of the raw
		// client's options, whose FollowRedirects is off: a raw probe is
		// exactly one round trip, so the response belongs to the bytes sent.
		rawClient := r.rawClient
		if r.rawClients != nil {
			rawClient = r.rawClients.forURL(req.URL.URL)
		}
		rawOpts := *rawClient.Options
		var body io.Reader = req.Body
		target := ""
		switch {
		case len(opts.RawBytes) > 0:
			// Framing-attack path: hand rawhttp the exact bytes and switch off
			// every automatic header it would otherwise synthesize. With
			// CustomRawBytes set rawhttp writes the buffer to the connection and
			// derives nothing, so a deliberately wrong Content-Length and a
			// duplicate/odd-cased Transfer-Encoding both reach the server intact.
			rawOpts.CustomRawBytes = opts.RawBytes
			rawOpts.AutomaticHostHeader = false
			rawOpts.AutomaticContentLength = false
			body = nil
		case opts.RawRequestTarget != "":
			// Routing-based SSRF / request-line attacks ("Cracking the lens"):
			// connect to the real host (req.URL) but emit an attacker-chosen,
			// literal request target on the wire — rawhttp sends the uripath arg
			// verbatim. AutomaticHostHeader is off so the request's own Host
			// header (carried in req.Header by BuildRetryableRequest) is sent
			// as-is instead of being overwritten with the connection host; the
			// Host/target mismatch is the whole point of these attacks.
			rawOpts.AutomaticHostHeader = false
			target = opts.RawRequestTarget
		}
		// req embeds *urlutil.URL (retryablehttp.Request), so req.String() is
		// the request URL rawhttp dials.
		resp, err = rawClient.DoRawWithOptions(req.Method, req.String(), target, req.Header, body, &rawOpts)
	} else {
		if !opts.PreserveConnection {
			dropConnectionClose(req.Header)
		}
		if opts.NoRedirects {
			resp, err = r.clientNoRedir.Do(req)
		} else {
			resp, err = r.client.Do(req)
		}
		err = nameClientTimeout(ctx, err)
	}

	if err != nil {
		if resp != nil && resp.Body != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		return nil, err
	}

	if opts.RawRequest {
		stripRawhttpDecodedEncoding(resp)
	}

	if r.services.Options.DumpTraffic {
		dumpTraffic(req.Request, resp, time.Since(start))
	}

	maxBody := r.maxBody
	if maxBody <= 0 {
		maxBody = MaxBodyRead
	}
	if r.truncateBody && resp.Body != nil {
		// Nothing past the cap is wanted, and there is no connection to drain
		// for reuse.
		resp.Body = &cappedBody{Reader: io.LimitReader(resp.Body, maxBody+1), Closer: resp.Body}
	}
	respChain := httpUtils.NewResponseChain(resp, maxBody)
	// Fill ONCE, at the response the chain starts on — the FINAL response, i.e.
	// the one this request actually ended up at.
	//
	// Never loop `for respChain.Has() { Fill(); if !Previous() break }`:
	// Previous() rewinds the chain in place and Fill() reuses the same two
	// pooled buffers, so such a loop walks to the OLDEST hop and returns the
	// chain sitting there — every caller would get the first 301 instead of the
	// page behind it.
	//
	// Callers that want the intermediate hops walk them deliberately via
	// RedirectChainHops, which documents that it consumes the chain.
	if err := respChain.Fill(); err != nil {
		// NewResponseChain checks two buffers out of projectdiscovery's
		// global, fixed-size pool (default 10000). On this error path the
		// chain is never handed to the caller, so nothing downstream will
		// Close() it — we must release the buffers here or they leak. Because
		// the pool's getBuffer() acquires with context.Background() (a
		// non-cancellable wait), enough accumulated leaks exhaust the pool and
		// every subsequent request blocks forever, deadlocking the whole scan.
		respChain.Close()
		return nil, errors.Wrap(err, "could not generate response chain")
	}
	return respChain, nil
}

// cappedBody is a response body that ends early.
type cappedBody struct {
	io.Reader
	io.Closer
}

// dropConnectionClose removes a Connection header whose only token is
// "close", so the pooled connection is reused. Any other value
// (Upgrade, keep-alive, a hop-by-hop list) is left alone. Raw requests never
// come through here: their bytes are the test.
func dropConnectionClose(h http.Header) {
	vals := h["Connection"]
	if len(vals) != 1 || !strings.EqualFold(strings.TrimSpace(vals[0]), "close") {
		return
	}
	delete(h, "Connection")
}

// stripRawhttpDecodedEncoding removes the content-coding and framing headers
// from a rawhttp response whose body rawhttp already gunzipped.
// rawhttp decodes exactly when strings.Join(Header["Content-Encoding"], " ")
// is "gzip" (its util.go headerValue, an exact-key lookup) but keeps the
// header, so responsechain.Fill decoded the plaintext a second time and the
// failed second decode swallowed the first buffer chunk. Same fix as the
// request cache (clustering.go).
func stripRawhttpDecodedEncoding(resp *http.Response) {
	if resp == nil || resp.Header == nil {
		return
	}
	if strings.Join(resp.Header["Content-Encoding"], " ") != "gzip" {
		return
	}
	delete(resp.Header, "Content-Encoding")
	resp.Header.Del("Content-Length")
	resp.Header.Del("Transfer-Encoding")
	resp.ContentLength = -1
}

const (
	dumpMaxBody    = 4096
	dumpColorReset = "\033[0m"
	dumpColorCyan  = "\033[36m"
	dumpColorGreen = "\033[32m"
)

// DumpExchange prints one exchange in --dump-traffic's format for a sender
// outside the Requester (replay): reqDump is the request as sent, resp's body
// is dumped and left readable. err stands in for a missing response.
func DumpExchange(method, fullURL string, reqDump []byte, resp *http.Response, err error, elapsed time.Duration) {
	var respDump []byte
	if resp != nil {
		respDump, _ = httputil.DumpResponse(resp, true)
	} else if err != nil {
		respDump = []byte(err.Error())
	}
	printDump(method, fullURL, reqDump, respDump, resp, elapsed)
}

// dumpTraffic prints an HTTP request/response pair to stderr in a Burp-style format.
func dumpTraffic(req *http.Request, resp *http.Response, elapsed time.Duration) {
	var reqDump, respDump []byte

	if req != nil {
		reqDump, _ = httputil.DumpRequestOut(req, true)
	}
	if resp != nil {
		respDump, _ = httputil.DumpResponse(resp, true)
	}

	method := ""
	fullURL := ""
	if req != nil {
		method = req.Method
		fullURL = req.URL.String()
	}
	printDump(method, fullURL, reqDump, respDump, resp, elapsed)
}

func printDump(method, fullURL string, reqDump, respDump []byte, resp *http.Response, elapsed time.Duration) {
	status := ""
	if resp != nil {
		status = resp.Status
	}

	// Truncate response dump if too long
	respBody := string(respDump)
	if len(respDump) > dumpMaxBody {
		respBody = string(respDump[:dumpMaxBody]) + fmt.Sprintf("\n... (%d bytes truncated)", len(respDump)-dumpMaxBody)
	}

	fmt.Fprintf(os.Stderr,
		"\n%s╔══════════════════════════════════════════════════════════════╗%s\n"+
			"%s║ >> %-57s║%s\n"+
			"%s╚══════════════════════════════════════════════════════════════╝%s\n"+
			"%s\n"+
			"%s╔══════════════════════════════════════════════════════════════╗%s\n"+
			"%s║ << %-57s║%s\n"+
			"%s╚══════════════════════════════════════════════════════════════╝%s\n"+
			"%s\n",
		dumpColorCyan, dumpColorReset,
		dumpColorCyan, fmt.Sprintf("%s %s", method, fullURL), dumpColorReset,
		dumpColorCyan, dumpColorReset,
		string(reqDump),
		dumpColorGreen, dumpColorReset,
		dumpColorGreen, fmt.Sprintf("%s  (%.3fs)", status, elapsed.Seconds()), dumpColorReset,
		dumpColorGreen, dumpColorReset,
		respBody,
	)
}
