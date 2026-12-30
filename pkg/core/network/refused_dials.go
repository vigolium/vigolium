package network

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/fastdialer/fastdialer/utils"
)

// refusedDialTTL is how long fastdialer may answer dials of an address from the
// failure of its first dial. Long enough for a burst of requests to a dead host
// to share one failure, short enough that a target coming back up is dialed
// again. Leaving a dead host alone is the host-error breaker's job.
const refusedDialTTL = time.Second

// maxRefusedDials bounds the tracked addresses, at fastdialer's own cache size.
var maxRefusedDials = fastdialer.MaxDialCacheSize

// errRefusedDialExpired makes fastdialer discard a cached dial state.
var errRefusedDialExpired = errors.New("cached dial failure expired")

// refusedDials expires the dial failures fastdialer caches. fastdialer keeps the
// error of the first dial to an address and returns it to every later dial, for
// the life of the process, so a target that was down once stayed unreachable
// after it came back.
//
// It has no option to expire them (added in v0.6.9, which also links an LLM SDK
// into the binary), but it asks OnValidateTarget about a cached address before
// using it, and on an error resolves and dials the address anew. So validate
// refuses an address once when its recorded failure is due. The second call, for
// the new dial, passes. The network policy is checked separately, before
// validate, on both.
//
// An address fastdialer has evicted from its cache since the failure is not
// asked about twice, so that one dial fails with an address-not-allowed error.
// That takes more than maxRefusedDials other addresses in between.
type refusedDials struct {
	mu    sync.Mutex
	since map[string]time.Time // host:port -> first failure not yet expired
}

// install hooks r into opts.
func (r *refusedDials) install(opts *fastdialer.Options) {
	opts.OnDialResult = r.record
	opts.OnValidateTarget = r.validate
}

// record is fastdialer's OnDialResult. A cached failure is reported on every dial
// it answers, so the first time is kept: refreshing it would keep a busy address
// from ever expiring.
func (r *refusedDials) record(_ context.Context, host, port string, err error) {
	key := net.JoinHostPort(host, port)
	r.mu.Lock()
	defer r.mu.Unlock()
	if !errors.Is(err, utils.ErrPortClosedOrFiltered) {
		if err == nil {
			delete(r.since, key)
		}
		return
	}
	if _, ok := r.since[key]; ok {
		return
	}
	if r.since == nil || len(r.since) >= maxRefusedDials {
		r.since = make(map[string]time.Time) // still-failing addresses record again
	}
	r.since[key] = time.Now()
}

// validate is fastdialer's OnValidateTarget.
func (r *refusedDials) validate(host, _, port string) error {
	key := net.JoinHostPort(host, port)
	r.mu.Lock()
	defer r.mu.Unlock()
	if at, ok := r.since[key]; ok && time.Since(at) >= refusedDialTTL {
		delete(r.since, key)
		return errRefusedDialExpired
	}
	return nil
}
