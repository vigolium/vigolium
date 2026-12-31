package osint

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// MaxPortTargets bounds how many addresses one PortTargets call expands to: the
// service is asked once per address.
const MaxPortTargets = 65536

const (
	internetDBURL      = "https://internetdb.shodan.io/"
	internetDBWorkers  = 16
	internetDBAttempts = 5
)

// HostPorts is what Shodan's InternetDB knows about one address.
type HostPorts struct {
	IP        string   `json:"ip"`
	Ports     []int    `json:"ports"`
	Hostnames []string `json:"hostnames"`
	CPEs      []string `json:"cpes"`
	Vulns     []string `json:"vulns"`
	Tags      []string `json:"tags"`
}

// PortTargets expands addresses and CIDR ranges into addresses, in order and
// without duplicates.
func PortTargets(in []string) ([]netip.Addr, error) {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, s := range in {
		p, ok := parseRange(s)
		if !ok {
			return nil, fmt.Errorf("%q is not an IP address or CIDR range", s)
		}
		for a := p.Addr(); a.IsValid() && p.Contains(a); a = a.Next() {
			if seen[a] {
				continue
			}
			if len(out) == MaxPortTargets {
				return nil, fmt.Errorf("more than %d addresses; pass smaller ranges", MaxPortTargets)
			}
			seen[a] = true
			out = append(out, a)
		}
	}
	return out, nil
}

// parseRange reads an address, as a range of one, or a CIDR range.
func parseRange(s string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap().WithZone("")
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(s)
	return p.Masked(), err == nil
}

// InternetDB looks addresses up in Shodan's InternetDB, a free keyless service
// for non-commercial use. It sends nothing to the addresses.
type InternetDB struct {
	client    *http.Client
	baseURL   string
	retryWait time.Duration
}

// NewInternetDB returns a client for the public service.
func NewInternetDB(client *http.Client) *InternetDB {
	return &InternetDB{client: client, baseURL: internetDBURL, retryWait: 2 * time.Second}
}

// Lookup asks about each address. Those InternetDB has no data for are left out
// of the result. onHost, when set, is called per host from one goroutine at a
// time.
func (d *InternetDB) Lookup(ctx context.Context, addrs []netip.Addr, onHost func(HostPorts)) *Result[HostPorts] {
	var mu sync.Mutex
	return lookupEach(ctx, "internetdb", internetDBWorkers, addrStrings(addrs), func(ctx context.Context, i int) ([]HostPorts, error) {
		var h HostPorts
		err := getJSONRetry(ctx, d.client, d.baseURL+addrs[i].String(), nil, &h, retryPolicy{attempts: internetDBAttempts, limitWait: d.retryWait})
		if statusCode(err) == http.StatusNotFound {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if onHost != nil {
			mu.Lock()
			defer mu.Unlock()
			onHost(h)
		}
		return []HostPorts{h}, nil
	})
}

func addrStrings(addrs []netip.Addr) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}
