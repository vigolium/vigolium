package http

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"go.uber.org/zap"

	"github.com/vigolium/vigolium/pkg/core/services"
	"github.com/vigolium/vigolium/pkg/httpmsg"
)

// ScopeRefusal is the requester's send-time scope refusal: the destination,
// the scope rule that refused it and the pattern behind the rule. Nothing was
// sent. errors.Is(err, ErrHostOutOfScope) holds for it.
type ScopeRefusal struct {
	Host    string
	Port    int
	Rule    string
	Pattern string
}

func (e *ScopeRefusal) Error() string {
	dest := e.Host
	if e.Port > 0 {
		dest = net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	}
	if e.Pattern != "" {
		return fmt.Sprintf("request refused: %s is outside the scan scope (%s %s)", dest, e.Rule, e.Pattern)
	}
	return fmt.Sprintf("request refused: %s is outside the scan scope (%s)", dest, e.Rule)
}

// Is makes a ScopeRefusal match ErrHostOutOfScope.
func (e *ScopeRefusal) Is(target error) bool { return target == ErrHostOutOfScope }

// sendGuard is the requester's send-time scope check, shared by every clone of
// one requester: the request path (executeContext, every transport: the
// standard clients, the HTTP/2 fallback and the raw clients) and every
// redirect hop the standard client follows (makeScopedRedirectFunc).
//
// It judges a destination on the scope Services.SendScope holds: the host
// rule (RejectHost) and the destination rules (RejectAddress: port, explicit
// path exclusions, scope.cidr.exclude, and the private-address and
// instance-metadata blocks) over the addresses the host resolves to.
//
// Names are resolved through resolve, the same dialer the transports dial
// with, whose cache then serves the dial. Each name is resolved once per
// requester: a scan touches a bounded set of hosts, and re-resolving per
// request would double DNS on the hot path. A name that does not resolve is
// judged on its host and port alone; the send then fails on its own.
//
// The OAST client and the authentication login transport do not send through
// a Requester and are not judged here: a login flow may legitimately visit an
// identity provider the scan scope does not name.
type sendGuard struct {
	svc     *services.Services
	resolve func(host string) []netip.Addr
	addrs   sync.Map // lowercased hostname -> []netip.Addr
}

// newSendGuard builds the guard over svc's SendScope, resolving names with
// resolve (nil: names are never resolved). Nil-safe on use.
func newSendGuard(svc *services.Services, resolve func(host string) []netip.Addr) *sendGuard {
	return &sendGuard{svc: svc, resolve: resolve}
}

// check refuses a request for path to host:port with a *ScopeRefusal, or
// returns nil. hostRule false skips the host rule (a redirect hop under a mode
// that already decided which hosts it follows); the destination rules always
// apply. path "" skips the path exclusions.
func (g *sendGuard) check(host string, port int, path string, hostRule bool) error {
	if g == nil || host == "" {
		return nil
	}
	scope := g.svc.SendScopeOf()
	if scope == nil {
		return nil
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if hostRule {
		if rule, pattern := scope.RejectHost(host); rule != "" {
			return &ScopeRefusal{Host: host, Port: port, Rule: rule, Pattern: pattern}
		}
	}
	if rule, pattern := scope.RejectAddress(host, port, path, g.addresses(host)); rule != "" {
		return &ScopeRefusal{Host: host, Port: port, Rule: rule, Pattern: pattern}
	}
	return nil
}

// hostAdmits is the host rule as a predicate, or nil when no scope is
// installed (the in-scope redirect mode then falls back to same-apex).
func (g *sendGuard) hostAdmits() func(host string) bool {
	if g == nil {
		return nil
	}
	scope := g.svc.SendScopeOf()
	if scope == nil {
		return nil
	}
	return func(host string) bool {
		rule, _ := scope.RejectHost(strings.ToLower(strings.Trim(host, "[]")))
		return rule == ""
	}
}

// checkURL is check for a request to u.
func (g *sendGuard) checkURL(u *url.URL, hostRule bool) error {
	if g == nil || u == nil {
		return nil
	}
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = httpmsg.GetDefaultPort(strings.ToLower(u.Scheme))
	}
	return g.check(u.Hostname(), port, u.EscapedPath(), hostRule)
}

// dialTarget is the destination a request will be dialed at, as the host
// filter, the send guard and the egress gate must judge it.
//
// For the usual origin-form request line that is the request's Service, and
// path is the request-target as written. An absolute-form request line
// ("GET http://host/path HTTP/1.1") is dialed at the URL it names — the Service
// is ignored for it — so that URL is the destination: judging the Service
// there let a request whose line and Host header disagree be scope-checked,
// slotted and budgeted as one host and sent to another. Its path is reduced to
// origin form so the path rules see "/path?query", not a whole URL.
type dialTarget struct {
	host string
	port int
	path string
}

func dialTargetOf(input *httpmsg.HttpRequestResponse) dialTarget {
	var t dialTarget
	if input == nil {
		return t
	}
	if svc := input.Service(); svc != nil {
		t.host, t.port = svc.Host(), svc.Port()
	}
	req := input.Request()
	if req == nil {
		return t
	}
	t.path = req.Path()
	if !httpmsg.IsAbsoluteFormTarget(t.path) {
		return t
	}
	t.path = originFormOf(t.path)
	u, err := input.URL()
	if err != nil || u == nil || u.URL == nil || u.Hostname() == "" {
		// Unparseable: the send fails to build and nothing leaves the process.
		return t
	}
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = httpmsg.GetDefaultPort(strings.ToLower(u.Scheme))
	}
	// When the line and the Service name the same destination, keep the
	// Service's own spelling so limiter and breaker keys do not change.
	if !strings.EqualFold(u.Hostname(), t.host) || port != t.port {
		t.host, t.port = u.Hostname(), port
	}
	return t
}

// originFormOf is the origin-form ("/path?query") of an absolute-form
// request-target: everything after the authority, "/" when there is nothing.
func originFormOf(target string) string {
	i := strings.Index(target, "://")
	if i < 0 {
		return target
	}
	rest := target[i+3:]
	j := strings.IndexAny(rest, "/?#")
	switch {
	case j < 0:
		return "/"
	case rest[j] == '/':
		return rest[j:]
	default:
		return "/" + rest[j:]
	}
}

// addresses is host's resolved addresses, cached; an IP literal is judged
// as itself by RejectAddress and is not resolved.
func (g *sendGuard) addresses(host string) []netip.Addr {
	if g.resolve == nil {
		return nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if v, ok := g.addrs.Load(host); ok {
		return v.([]netip.Addr)
	}
	addrs := g.resolve(host)
	g.addrs.Store(host, addrs)
	return addrs
}

// dnsResolver adapts a dialer's GetDNSData to the guard's resolver.
func dnsResolver(lookup func(host string) (a, aaaa []string, err error)) func(string) []netip.Addr {
	return func(host string) []netip.Addr {
		a, aaaa, err := lookup(host)
		if err != nil {
			zap.L().Debug("Send scope: name did not resolve; judged on host and port", zap.String("host", host), zap.Error(err))
			return nil
		}
		out := make([]netip.Addr, 0, len(a)+len(aaaa))
		for _, s := range append(append([]string(nil), a...), aaaa...) {
			if ip, err := netip.ParseAddr(s); err == nil {
				out = append(out, ip.Unmap())
			}
		}
		return out
	}
}
