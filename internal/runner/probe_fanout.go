package runner

import (
	"context"
	neturl "net/url"
	"slices"
	"sync"

	"github.com/sourcegraph/conc/pool"
	"github.com/vigolium/vigolium/pkg/diagnostics"
	"github.com/vigolium/vigolium/pkg/http/proxyenv"
)

const (
	// maxProbesPerServer caps how many targets the preflight and the heuristics
	// check probe at once on one server, by resolved address, so names or URLs
	// that share a machine never add up to more.
	maxProbesPerServer = 20
	// maxProbes caps how many targets are probed at once over all servers. A
	// host that never answers holds its place for the whole timeout, twice with
	// the retry, so a list with many dead hosts takes (dead hosts / this) x that
	// long.
	maxProbes = 128
	// wideProbeFDLimit is the open-file limit below which only
	// maxProbesPerServer targets are probed at once in all. A dial that fails
	// for lack of a descriptor would report a live target as unreachable, and
	// idle connections to live hosts can take most of a low limit.
	wideProbeFDLimit = 4096
)

func probeWidth(fdLimit uint64, known bool) int {
	if known && fdLimit < wideProbeFDLimit {
		return maxProbesPerServer
	}
	return maxProbes
}

// probeServerFunc names the server a target's probe connects to, or reports
// false when it is not known.
type probeServerFunc func(ctx context.Context, target string) (server string, ok bool)

// probeServer is the probeServerFunc of a scan that uses cliProxy: the proxy
// for a proxied target, else the first address the target's host resolves to.
func probeServer(cliProxy string) probeServerFunc {
	choice := proxyenv.FromEnvironment(cliProxy)
	return func(ctx context.Context, target string) (string, bool) {
		u, err := neturl.Parse(target)
		if err != nil || u.Hostname() == "" {
			return "", false
		}
		if choice.For(u) != nil {
			return "proxy", true
		}
		return lookupServer(ctx, u.Hostname())
	}
}

// lookupServer names host's server by its lowest address: servers rotate the
// order of their answers.
func lookupServer(ctx context.Context, host string) (string, bool) {
	addrs := lookupAddrs(ctx, host)
	if len(addrs) == 0 {
		return "", false
	}
	return slices.Min(addrs), true
}

// forEachTarget calls fn once for every target and returns when all calls have:
// at most probeWidth at once, and at most perServer of them for one server, for
// targets whose server is not known, or looking a name up.
func forEachTarget(ctx context.Context, targets []string, perServer int, serverOf probeServerFunc, fn func(target string)) {
	var mu sync.Mutex
	servers := make(map[string]chan struct{})
	slotsOf := func(server string) chan struct{} {
		mu.Lock()
		defer mu.Unlock()
		if servers[server] == nil {
			servers[server] = make(chan struct{}, perServer)
		}
		return servers[server]
	}
	lookups := make(chan struct{}, perServer)

	p := pool.New().WithMaxGoroutines(probeWidth(diagnostics.OpenFileLimit()))
	for _, target := range targets {
		p.Go(func() {
			lookups <- struct{}{}
			release := sync.OnceFunc(func() { <-lookups })
			defer release()
			// Without an address the lookup slot is kept: the probe looks the
			// name up again.
			if server, ok := serverOf(ctx, target); ok {
				release()
				slots := slotsOf(server)
				slots <- struct{}{}
				defer func() { <-slots }()
			}
			fn(target)
		})
	}
	p.Wait()
}
