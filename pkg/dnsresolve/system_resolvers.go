package dnsresolve

import "net"

// adapterServers turns the DNS addresses a network adapter lists into resolver
// host:port strings, keeping their order. It drops duplicates, unspecified and
// link-local addresses (a link-local resolver needs a zone this command does
// not carry), and the deprecated IPv6 site-local placeholders
// (fec0:0:0:ffff::1 to ::3) Windows lists when no IPv6 DNS is configured.
func adapterServers(ips []net.IP) []string {
	seen := map[string]bool{}
	var out []string
	for _, ip := range ips {
		if ip == nil || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
			continue
		}
		if ip.To4() == nil && len(ip) == net.IPv6len && ip[0] == 0xfe && ip[1]&0xc0 == 0xc0 {
			continue
		}
		server := net.JoinHostPort(ip.String(), "53")
		if seen[server] {
			continue
		}
		seen[server] = true
		out = append(out, server)
	}
	return out
}
