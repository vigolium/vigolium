package osint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// MaxPortTargets bounds how many addresses one PortTargets call expands to: the
// service is asked once per address.
const MaxPortTargets = 65536

const (
	internetDBURL      = "https://internetdb.shodan.io/"
	internetDBWorkers  = 4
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
	add := func(a netip.Addr) error {
		if seen[a] {
			return nil
		}
		if len(out) == MaxPortTargets {
			return fmt.Errorf("more than %d addresses; pass smaller ranges", MaxPortTargets)
		}
		seen[a] = true
		out = append(out, a)
		return nil
	}
	for _, s := range in {
		if a, err := netip.ParseAddr(s); err == nil {
			if err := add(a.Unmap()); err != nil {
				return nil, err
			}
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address or CIDR range", s)
		}
		p = p.Masked()
		for a := p.Addr(); a.IsValid() && p.Contains(a); a = a.Next() {
			if err := add(a); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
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
func (d *InternetDB) Lookup(ctx context.Context, addrs []netip.Addr, onHost func(HostPorts)) ([]HostPorts, []SourceError) {
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		found = make([]*HostPorts, len(addrs))
		errs  = make([]error, len(addrs))
		next  = make(chan int)
	)
	for range internetDBWorkers {
		wg.Go(func() {
			for i := range next {
				h, err := d.one(ctx, addrs[i])
				found[i], errs[i] = h, err
				if h != nil && onHost != nil {
					mu.Lock()
					onHost(*h)
					mu.Unlock()
				}
			}
		})
	}
	for i := range addrs {
		next <- i
	}
	close(next)
	wg.Wait()

	hosts, failures := []HostPorts{}, []SourceError{}
	for i := range addrs {
		if found[i] != nil {
			hosts = append(hosts, *found[i])
		}
		if errs[i] != nil {
			failures = append(failures, SourceError{Source: "internetdb", Query: addrs[i].String(), Error: errs[i].Error()})
		}
	}
	return hosts, failures
}

func (d *InternetDB) one(ctx context.Context, a netip.Addr) (*HostPorts, error) {
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h, wait, err := d.try(ctx, a)
		if wait == 0 {
			return h, err
		}
		if attempt == internetDBAttempts {
			return nil, errors.New("rate limited by InternetDB")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait * time.Duration(attempt)):
		}
	}
}

// try sends one request. A non-zero wait means it was rate limited.
func (d *InternetDB) try(ctx context.Context, a netip.Addr) (*HostPorts, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.baseURL+a.String(), nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
		h := &HostPorts{}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(h); err != nil {
			return nil, 0, err
		}
		return h, 0, nil
	case http.StatusNotFound:
		return nil, 0, nil
	case http.StatusTooManyRequests:
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 && s <= 60 {
			return nil, time.Duration(s) * time.Second, nil
		}
		return nil, d.retryWait, nil
	default:
		return nil, 0, statusError{req.URL.Host, resp.StatusCode}
	}
}
