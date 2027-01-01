// Package edgenet says whose network answers for a host: a CDN, a web firewall
// or a hosting cloud, from the host's addresses and CNAME chain. The published
// provider ranges are part of the binary (projectdiscovery/cdncheck), so a
// lookup sends nothing.
//
// It is the one owner of those tables. The per-server rate limiter, the host
// facts a sweep stores and `recon cdn` all read them here, so they cannot
// disagree about what is an edge, and one process builds the tables once.
package edgenet

import (
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/projectdiscovery/cdncheck"
)

// Kinds of network a provider's address can be in.
const (
	KindCDN = "cdn"
	KindWAF = "waf"
	// KindCloud is hosting: the address can be the site's own server.
	KindCloud = "cloud"
)

// Provider is the network an address or a CNAME belongs to. The zero value
// means no known provider.
type Provider struct {
	Name string
	Kind string
}

// Fronted reports whether the provider answers in front of the site, so that
// the site itself is elsewhere.
func (p Provider) Fronted() bool { return p.Kind == KindCDN || p.Kind == KindWAF }

// client builds the tables, which takes about 50 ms, on first use.
var client = sync.OnceValues(func() (*cdncheck.Client, error) { return cdncheck.NewWithOpts(1, nil) })

// Load builds the tables if they are not built yet and reports a failure to.
// Lookups on tables that failed to build answer "no known provider".
func Load() error {
	_, err := client()
	return err
}

// OfAddr is the provider whose published ranges hold ip. A CDN or web firewall
// wins over a cloud whose ranges overlap it.
func OfAddr(ip netip.Addr) Provider {
	ip = ip.Unmap()
	// No provider publishes a private range, and a scan of a lab need not pay
	// for the tables.
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return Provider{}
	}
	c, err := client()
	if err != nil {
		return Provider{}
	}
	ok, name, kind, err := c.Check(net.IP(ip.AsSlice()))
	if err != nil || !ok {
		return Provider{}
	}
	return Provider{Name: name, Kind: kind}
}

// ofCNAME is the provider that owns a CNAME target such as
// d111.cloudfront.net. It answers for edges whose address ranges are not
// published (Akamai serves from addresses inside ISPs).
func ofCNAME(name string) Provider {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if !strings.Contains(name, ".") {
		return Provider{}
	}
	c, err := client()
	if err != nil {
		return Provider{}
	}
	ok, provider, _, err := c.CheckSuffix(name)
	if err != nil || !ok {
		return Provider{}
	}
	// The suffix table calls every entry a firewall, and files all of
	// amazonaws.com (load balancers, buckets, instances) beside cloudfront.net.
	if provider == "amazon" {
		if strings.HasSuffix(name, ".cloudfront.net") {
			return Provider{Name: "cloudfront", Kind: KindCDN}
		}
		return Provider{}
	}
	switch {
	case provider == "cloudflare", provider == "incapsula", strings.Contains(provider, "waf"):
		return Provider{Name: provider, Kind: KindWAF}
	}
	return Provider{Name: provider, Kind: KindCDN}
}

// OfHost is the provider in front of a host, from its DNS answer: the first
// address inside a CDN or web firewall, else a CNAME that names one, else the
// hosting cloud of an address.
func OfHost(a, aaaa, cname []string) Provider {
	var cloud Provider
	for _, list := range [][]string{a, aaaa} {
		for _, raw := range list {
			ip, err := netip.ParseAddr(raw)
			if err != nil {
				continue
			}
			p := OfAddr(ip)
			if p.Fronted() {
				return p
			}
			if cloud.Name == "" {
				cloud = p
			}
		}
	}
	for _, name := range cname {
		if p := ofCNAME(name); p.Name != "" {
			return p
		}
	}
	return cloud
}
