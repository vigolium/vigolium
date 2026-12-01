package dnsresolve

import (
	"net"
	"reflect"
	"testing"
)

func TestAdapterServers(t *testing.T) {
	ips := func(in ...string) []net.IP {
		out := make([]net.IP, 0, len(in))
		for _, s := range in {
			if s == "nil" {
				out = append(out, nil)
				continue
			}
			out = append(out, net.ParseIP(s))
		}
		return out
	}
	tests := []struct {
		name string
		in   []net.IP
		want []string
	}{
		{"v4 and v6 kept in order", ips("192.0.2.1", "2001:db8::1"), []string{"192.0.2.1:53", "[2001:db8::1]:53"}},
		{"duplicate dropped", ips("192.0.2.1", "192.0.2.1"), []string{"192.0.2.1:53"}},
		{"link-local v6 dropped", ips("fe80::1", "192.0.2.1"), []string{"192.0.2.1:53"}},
		{"site-local placeholders dropped", ips("fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3"), nil},
		{"unspecified and nil dropped", ips("0.0.0.0", "::", "nil"), nil},
		{"loopback kept (a local resolver)", ips("127.0.0.1"), []string{"127.0.0.1:53"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := adapterServers(tt.in)
			if len(got) == 0 && len(tt.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("adapterServers() = %v, want %v", got, tt.want)
			}
		})
	}
}
