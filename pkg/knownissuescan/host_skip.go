package knownissuescan

import (
	"errors"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	nuclei "github.com/projectdiscovery/nuclei/v3/lib"
	nucleiOutput "github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/projectdiscovery/utils/errkit"
	"go.uber.org/zap"
)

const (
	// maxHostFailures is how many requests in a row a host must fail before the
	// rest of its templates are skipped.
	maxHostFailures = 30
	// minHostFailureSpan is how long that streak must also last, so a quick
	// restart (30 refused connections take a second) does not end a host's scan.
	minHostFailureSpan = 10 * time.Second
)

// hostSkip decides when nuclei gives up on a host. It replaces nuclei's own
// host-error cache, which skips a live target silently in two ways: one
// "permanent" error (an unresolvable name, a refused port) is final, and it is
// charged to the target even when a template or a redirect contacted some other
// host.
//
// Outcomes come from the output writer's Request hook, called exactly once per
// request sent, with its URL. The cache interface's own reports are ignored:
// they repeat the same failure at template level, name the target rather than
// the host that failed, and report success for a template that sent nothing.
type hostSkip struct {
	now func() time.Time

	mu      sync.Mutex
	streaks map[string]*failureStreak // by host:port; absent while healthy
}

type failureStreak struct {
	count  int
	since  time.Time
	warned bool
	last   error
}

func newHostSkip() *hostSkip {
	return &hostSkip{now: time.Now, streaks: map[string]*failureStreak{}}
}

// install wires h into an engine whose templates have not been loaded yet:
// loading copies the executer options into every template.
func (h *hostSkip) install(ne *nuclei.NucleiEngine) {
	opts := ne.GetExecuterOptions()
	opts.HostErrorsCache = hostSkipCache{h}
	opts.Output = hostSkipWriter{Writer: opts.Output, hosts: h}
}

// record takes the outcome of one request to rawURL.
func (h *hostSkip) record(rawURL string, err error) {
	host := hostPortOf(rawURL)
	if host == "" {
		return
	}
	if err == nil {
		h.answered(host)
		return
	}
	// After a redirect the error carries the URL that failed. The host that sent
	// the redirect did answer.
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if failed := hostPortOf(urlErr.URL); failed != "" && failed != host {
			h.answered(host)
			host = failed
		}
	}
	if isHostFailure(err) {
		h.failed(host, err)
	}
}

func (h *hostSkip) answered(host string) {
	h.mu.Lock()
	delete(h.streaks, host)
	h.mu.Unlock()
}

func (h *hostSkip) failed(host string, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.streaks[host]
	if s == nil {
		s = &failureStreak{since: h.now()}
		h.streaks[host] = s
	}
	s.count++
	s.last = err
}

// skip reports whether host is to be skipped, and warns the first time it is.
func (h *hostSkip) skip(host string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.streaks[host]
	if s == nil || s.count < maxHostFailures || h.now().Sub(s.since) < minHostFailureSpan {
		return false
	}
	if !s.warned {
		s.warned = true
		zap.L().Warn("KnownIssueScan: host stopped answering; skipping its remaining templates, results for it are incomplete",
			zap.String("host", host),
			zap.Int("failed_requests_in_a_row", s.count),
			zap.NamedError("last_error", s.last))
	}
	return true
}

// isHostFailure reports whether err says the host did not answer. Protocol and
// template errors do not count: something answered, or nothing was sent.
func isHostFailure(err error) bool {
	switch errkit.GetErrorKind(err) {
	case errkit.ErrKindNetworkTemporary, errkit.ErrKindNetworkPermanent:
		return true
	case errkit.ErrKindDeadline:
		return false // the scan was stopped
	}
	msg := err.Error()
	for _, m := range hostFailureMessages {
		if strings.Contains(msg, m) {
			return true
		}
	}
	return false
}

// hostFailureMessages are the failures nuclei's dialer and transport report
// without a kind (the list nuclei's own host-error cache matches).
var hostFailureMessages = []string{
	"connection refused", "connection reset by peer", "i/o timeout", "timeout awaiting response headers",
	"no address found for host", "could not resolve host", "could not connect to any address found for host",
}

// hostPortOf returns the host:port of an http(s) URL in the form nuclei keys
// its targets by (MetaInput.Address), or "" when there is none.
func hostPortOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		}
	}
	return strings.ToLower(net.JoinHostPort(u.Hostname(), port))
}

// hostSkipWriter passes everything to nuclei's writer and notes the outcome of
// each HTTP request on the way.
type hostSkipWriter struct {
	nucleiOutput.Writer
	hosts *hostSkip
}

func (w hostSkipWriter) Request(templateID, rawURL, requestType string, err error) {
	if requestType == "http" {
		w.hosts.record(rawURL, err)
	}
	w.Writer.Request(templateID, rawURL, requestType, err)
}

// hostSkipCache answers nuclei's "is this host to be skipped?".
type hostSkipCache struct{ hosts *hostSkip }

var _ hosterrorscache.CacheInterface = hostSkipCache{}

func (c hostSkipCache) Check(_ string, ctx *contextargs.Context) bool {
	return c.hosts.skip(strings.ToLower(ctx.MetaInput.Address()))
}

func (hostSkipCache) SetVerbose(bool)                                        {}
func (hostSkipCache) Close()                                                 {}
func (hostSkipCache) Remove(*contextargs.Context)                            {}
func (hostSkipCache) MarkFailed(string, *contextargs.Context, error)         {}
func (hostSkipCache) MarkFailedOrRemove(string, *contextargs.Context, error) {}
func (hostSkipCache) IsPermanentErr(*contextargs.Context, error) bool        { return false }
