package edgenet

import (
	"net/netip"
	"testing"
)

func TestOfHost(t *testing.T) {
	for _, tc := range []struct {
		name           string
		a, aaaa, cname []string
		want           Provider
	}{
		{"cloudflare address", []string{"104.16.0.1"}, nil, nil, Provider{"cloudflare", KindWAF}},
		{"cloudflare v6", nil, []string{"2606:4700::1111"}, nil, Provider{"cloudflare", KindWAF}},
		{"akamai is known by its CNAME", []string{"192.0.2.1"}, nil, []string{"www.acme.test.edgekey.net."}, Provider{"akamai", KindCDN}},
		{"cloudfront CNAME", nil, nil, []string{"d111.CloudFront.net"}, Provider{"cloudfront", KindCDN}},
		{"a load balancer is not an edge", nil, nil, []string{"lb-1.us-east-1.elb.amazonaws.com"}, Provider{}},
		{"private", []string{"10.0.0.1", "127.0.0.1"}, nil, nil, Provider{}},
		{"garbage", []string{"x"}, nil, []string{"localhost", ""}, Provider{}},
	} {
		if got := OfHost(tc.a, tc.aaaa, tc.cname); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestOfAddrMapped(t *testing.T) {
	if p := OfAddr(netip.MustParseAddr("::ffff:104.16.0.1")); !p.Fronted() {
		t.Errorf("4-in-6 address: %+v", p)
	}
}
