package runner

import (
	neturl "net/url"
	"sync"
	"sync/atomic"

	"github.com/sourcegraph/conc/pool"
	"github.com/vigolium/vigolium/pkg/core/network"
	"github.com/vigolium/vigolium/pkg/http/proxyenv"
)

const (
	// maxProbesPerHost caps how many URLs of one host:port are probed at once.
	maxProbesPerHost = 20
	// maxProbeConcurrency caps how many targets are probed at once over all
	// hosts. A host that never answers holds its place for the whole timeout,
	// twice with the retry, so a list with many dead hosts takes (dead hosts /
	// this) × that long. The global rate limit still paces the sends, so live
	// hosts, which answer at once, see no more traffic than before.
	maxProbeConcurrency = 256
	// probeFDShare is the share of the open-file limit probes may use (1/4):
	// a dial that fails for lack of a descriptor would report a live target
	// as unreachable.
	probeFDShare = 4
)

// probeConcurrency is how many of targets may be probed at once: up to
// maxProbeConcurrency, less under a low open-file limit. When a target is
// reached through a proxy its probes all connect to that one proxy, so the
// per-host cap applies.
func probeConcurrency(cliProxy string, targets []string) int {
	if choice := proxyenv.FromEnvironment(cliProxy); choice.Any() {
		for _, target := range targets {
			if u, err := neturl.Parse(target); err == nil && choice.For(u) != nil {
				return maxProbesPerHost
			}
		}
	}
	return probeConcurrencyFor(network.OpenFileLimit())
}

func probeConcurrencyFor(fdLimit uint64, known bool) int {
	if !known || fdLimit/probeFDShare >= maxProbeConcurrency {
		return maxProbeConcurrency
	}
	return max(int(fdLimit/probeFDShare), maxProbesPerHost)
}

// forEachTarget calls fn once for every target URL and returns when all calls
// have. At most width calls run at once, and at most maxProbesPerHost of them
// for one host:port, so a wide fan-out over many hosts never becomes a burst at
// the host a list names many times.
func forEachTarget(targets []string, width int, fn func(target string)) {
	type hostQueue struct {
		mu   sync.Mutex
		rest []string
	}
	var hosts []*hostQueue
	byHost := make(map[string]*hostQueue)
	for _, target := range targets {
		key := breakerKeyForTarget(target)
		q := byHost[key]
		if q == nil {
			q = &hostQueue{}
			byHost[key] = q
			hosts = append(hosts, q)
		}
		q.rest = append(q.rest, target)
	}

	// Each entry of ready is the right to run one call for that host. A host
	// gets at most maxProbesPerHost entries, and an entry goes back only when
	// its call is done. Entries are dealt round by round, so one host's many
	// URLs do not hold up the others.
	slots := 0
	for _, q := range hosts {
		slots += min(len(q.rest), maxProbesPerHost)
	}
	if slots == 0 {
		return
	}
	ready := make(chan *hostQueue, slots)
	for round := range maxProbesPerHost {
		for _, q := range hosts {
			if len(q.rest) > round {
				ready <- q
			}
		}
	}

	var left atomic.Int64
	left.Store(int64(len(targets)))
	run := func(q *hostQueue) {
		q.mu.Lock()
		if len(q.rest) == 0 {
			q.mu.Unlock()
			return
		}
		target := q.rest[0]
		q.rest = q.rest[1:]
		q.mu.Unlock()
		// Deferred so a panicking call cannot leave the other workers waiting.
		defer func() {
			ready <- q // never blocks: this entry was just taken out
			if left.Add(-1) == 0 {
				close(ready)
			}
		}()
		fn(target)
	}
	p := pool.New()
	for range min(max(width, 1), slots) {
		p.Go(func() {
			for q := range ready {
				run(q)
			}
		})
	}
	p.Wait()
}
