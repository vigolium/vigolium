//go:build !windows

package dnsresolve

import (
	"errors"
	"net"

	"github.com/miekg/dns"
)

// systemResolvers returns the resolvers /etc/resolv.conf names, as host:port.
func systemResolvers() ([]string, error) {
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(cfg.Servers) == 0 {
		return nil, errors.New("no system resolver found in /etc/resolv.conf; pass --resolver host[:port]")
	}
	servers := make([]string, 0, len(cfg.Servers))
	for _, s := range cfg.Servers {
		servers = append(servers, net.JoinHostPort(s, cfg.Port))
	}
	return servers, nil
}
