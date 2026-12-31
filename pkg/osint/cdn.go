package osint

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"

	"github.com/projectdiscovery/cdncheck"
)

// EdgeAddr says whose network an address is in.
type EdgeAddr struct {
	// Query is the hostname, range or address it was given as.
	Query string `json:"query"`
	IP    string `json:"ip"`
	// Kind is cdn, waf, cloud (hosting: the address can be the origin) or none.
	Kind     string `json:"kind"`
	Provider string `json:"provider,omitempty"`
}

// Fronted reports whether a CDN or web firewall answers on the address, so that
// the site itself is elsewhere.
func (e EdgeAddr) Fronted() bool { return e.Kind == "cdn" || e.Kind == "waf" }

// Edges classifies addresses, CIDR ranges and hostnames by the published ranges
// of CDN, web firewall and cloud providers, which are built in. Hostnames are
// resolved in public DNS.
func Edges(ctx context.Context, client *http.Client, inputs []string) (*Result[EdgeAddr], error) {
	return edges(ctx, newDoHClient(client), inputs)
}

func edges(ctx context.Context, doh *dohClient, inputs []string) (*Result[EdgeAddr], error) {
	check, err := cdncheck.NewWithOpts(1, nil)
	if err != nil {
		return nil, err
	}
	found, err := doh.addresses(ctx, inputs)
	if err != nil {
		return nil, err
	}
	res := &Result[EdgeAddr]{Items: []EdgeAddr{}, Sources: append(found.Sources, "cdncheck"), Errors: found.Errors}
	for _, a := range found.Items {
		e := EdgeAddr{Query: a.host, IP: a.addr.String(), Kind: "none"}
		if e.Query == "" {
			e.Query = a.input
		}
		ok, provider, kind, err := check.Check(a.addr.AsSlice())
		if err != nil {
			res.Errors = append(res.Errors, SourceError{Source: "cdncheck", Query: e.IP, Error: err.Error()})
			continue
		}
		if ok {
			e.Kind, e.Provider = kind, provider
		}
		res.Items = append(res.Items, e)
	}
	return res, nil
}

// inputAddr is one address behind an input. host is set when it was resolved.
type inputAddr struct {
	input, host string
	addr        netip.Addr
}

// addresses turns addresses, CIDR ranges and hostnames into addresses, in input
// order. Sources is empty when no name had to be resolved.
func (c *dohClient) addresses(ctx context.Context, inputs []string) (*Result[inputAddr], error) {
	var names []string
	total := 0
	for _, in := range inputs {
		if p, ok := parseRange(in); ok {
			if size := p.Addr().BitLen() - p.Bits(); size > 16 {
				total = MaxPortTargets + 1
			} else {
				total += 1 << size
			}
			if total > MaxPortTargets {
				return nil, fmt.Errorf("more than %d addresses; pass smaller ranges", MaxPortTargets)
			}
			continue
		}
		if normalizeHost(in) == "" {
			return nil, fmt.Errorf("%q is not an address, CIDR range or hostname", in)
		}
		names = append(names, in)
	}
	res := &Result[inputAddr]{Errors: []SourceError{}}
	resolved := map[string][]inputAddr{}
	if len(names) > 0 {
		r := lookupEach(ctx, "doh", dohLimit, names, func(ctx context.Context, i int) ([]inputAddr, error) {
			var out []inputAddr
			for _, rrtype := range []string{"A", "AAAA"} {
				ans, err := c.lookup(ctx, normalizeHost(names[i]), rrtype)
				if err != nil {
					return out, err
				}
				for _, rec := range ans.Records {
					if a, err := netip.ParseAddr(rec); err == nil {
						out = append(out, inputAddr{names[i], normalizeHost(names[i]), a.Unmap()})
					}
				}
			}
			return out, nil
		})
		res.Sources, res.Errors = r.Sources, r.Errors
		for _, a := range r.Items {
			resolved[a.input] = append(resolved[a.input], a)
		}
	}
	for _, in := range inputs {
		p, ok := parseRange(in)
		if !ok {
			res.Items = append(res.Items, resolved[in]...)
			continue
		}
		for a := p.Addr(); a.IsValid() && p.Contains(a); a = a.Next() {
			res.Items = append(res.Items, inputAddr{input: in, addr: a})
		}
	}
	return res, nil
}
