package runner

import (
	"context"
	"net/netip"
	"strings"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"golang.org/x/time/rate"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/core/egress"
	"github.com/vigolium/vigolium/pkg/core/network"
	"github.com/vigolium/vigolium/pkg/edgenet"
	"github.com/vigolium/vigolium/pkg/http/proxyenv"
	"github.com/vigolium/vigolium/pkg/types"
)

const (
	// maxScanRate is the requests per second over all servers when the default
	// rate applies per server.
	maxScanRate = 500
	// serverLookupWait is how long an attempt or a probe waits for its host's
	// addresses before it is paced as one whose server is not known.
	serverLookupWait = time.Second
	// maxResolvedHosts is how many host names keep their addresses.
	maxResolvedHosts = 10000
	// cdnServer stands for every address of a known CDN or web firewall
	// network: sites behind one share its rate, whichever addresses they got.
	cdnServer = "cdn"
)

// totalRateLimit is the requests per second over the whole scan when opts'
// rate applies per server, and 0 when the scan has one limit for all servers.
// Behind a proxy there is one server, the proxy.
func totalRateLimit(opts *types.Options) int {
	perServer := effectiveRateLimit(opts)
	if perServer == 0 || !opts.RateLimitPerServer || proxyenv.FromEnvironment(opts.ProxyURL).Any() {
		return 0
	}
	total := config.ActiveRateCeiling().IntRate(maxScanRate)
	if total <= perServer {
		return 0
	}
	return total
}

// buildScanRateLimiters returns the limiter over all of the scan's requests
// and, when the rate applies per server, the limits of the single servers.
func buildScanRateLimiters(opts *types.Options) (*rate.Limiter, *egress.ServerRates) {
	perServer := effectiveRateLimit(opts)
	total := totalRateLimit(opts)
	if total == 0 {
		return buildScanRateLimiter(perServer), nil
	}
	return rate.NewLimiter(rate.Limit(total), perServer), egress.NewServerRates(perServer, newServerAddrs())
}

// newServerAddrs returns a function that names the addresses a connection to
// host may go to, or none when they are not known.
func newServerAddrs() func(ctx context.Context, host string) []string {
	resolved, _ := lru.New[string, []string](maxResolvedHosts) // errs only on a size below 1
	return func(ctx context.Context, host string) []string {
		host = strings.ToLower(strings.Trim(host, "[]"))
		if ip, err := netip.ParseAddr(host); err == nil {
			return []string{serverOfIP(ip)}
		}
		if host == "" {
			return nil
		}
		if addrs, ok := resolved.Get(host); ok {
			return addrs
		}
		var addrs []string
		for _, a := range lookupAddrs(ctx, host) {
			if ip, err := netip.ParseAddr(a); err == nil {
				addrs = append(addrs, serverOfIP(ip))
			}
		}
		if len(addrs) > 0 {
			resolved.Add(host, addrs)
		}
		return addrs
	}
}

// lookupAddrs resolves host through the scan's dialer, which keeps the answer
// for the connection that follows. It gives up after serverLookupWait.
func lookupAddrs(ctx context.Context, host string) []string {
	dialer := network.CurrentDialer()
	if dialer == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, serverLookupWait)
	defer cancel()
	found := make(chan []string, 1)
	go func() {
		var addrs []string
		if data, err := dialer.GetDNSData(host); err == nil && data != nil {
			addrs = append(append(addrs, data.A...), data.AAAA...)
		}
		found <- addrs
	}()
	select {
	case addrs := <-found:
		return addrs
	case <-ctx.Done():
		return nil
	}
}

func serverOfIP(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.IsUnspecified() { // connects to this machine
		if ip.Is4() {
			return "127.0.0.1"
		}
		return "::1"
	}
	if edgenet.OfAddr(ip).Fronted() {
		return cdnServer
	}
	return ip.String()
}
