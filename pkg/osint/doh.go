package osint

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
)

const (
	dnsOK       = 0
	dnsNXDomain = 3
)

// dnsAnswer is one DNS answer. Records are the data of the asked type only,
// without final dots and TXT quoting.
type dnsAnswer struct {
	Status  int
	Records []string
}

// dohClient resolves names through public DNS-over-HTTPS resolvers, so no
// packet leaves this machine for the target's nameservers. Answers are cached.
type dohClient struct {
	http *http.Client
	// urls are tried in order: the next one answers when a resolver fails.
	urls []string

	mu    sync.Mutex
	cache map[string]dnsAnswer
	sem   chan struct{}
}

func newDoHClient(client *http.Client) *dohClient {
	return &dohClient{
		http: client, urls: []string{"https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"},
		cache: map[string]dnsAnswer{}, sem: make(chan struct{}, 16),
	}
}

var dnsTypeCodes = map[string]int{"NS": 2, "PTR": 12, "MX": 15, "TXT": 16, "CAA": 257}

// lookup asks for one record type. An error means no resolver gave a verdict; a
// name or record that does not exist is an answer.
func (c *dohClient) lookup(ctx context.Context, name, rrtype string) (dnsAnswer, error) {
	key := rrtype + " " + strings.ToLower(name)
	c.mu.Lock()
	a, ok := c.cache[key]
	c.mu.Unlock()
	if ok {
		return a, nil
	}
	c.sem <- struct{}{}
	defer func() { <-c.sem }()

	var lastErr error
	for _, base := range c.urls {
		var d struct {
			Status int
			Answer []struct {
				Type int    `json:"type"`
				Data string `json:"data"`
			}
		}
		err := getJSON(ctx, c.http, base+"?"+url.Values{"name": {name}, "type": {rrtype}}.Encode(),
			map[string]string{"Accept": "application/dns-json"}, &d)
		if err == nil && d.Status != dnsOK && d.Status != dnsNXDomain {
			err = fmt.Errorf("DNS status %d for %s %s", d.Status, rrtype, name)
		}
		if err != nil {
			lastErr = err
			continue
		}
		a := dnsAnswer{Status: d.Status}
		for _, r := range d.Answer {
			// A CNAME on the way to the answer is listed too.
			if r.Type == dnsTypeCodes[rrtype] {
				a.Records = append(a.Records, cleanRecord(r.Data))
			}
		}
		c.mu.Lock()
		c.cache[key] = a
		c.mu.Unlock()
		return a, nil
	}
	return dnsAnswer{}, lastErr
}

// cleanRecord drops the final dot, or joins the quoted pieces of a TXT record:
// resolvers differ in whether they quote.
func cleanRecord(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return strings.ReplaceAll(strings.ReplaceAll(s[1:len(s)-1], `" "`, ""), `\"`, `"`)
	}
	return strings.TrimSuffix(s, ".")
}

// reverseName is the name a PTR lookup asks for.
func reverseName(a netip.Addr) string {
	a = a.Unmap()
	raw := a.AsSlice()
	var sb strings.Builder
	for i := len(raw) - 1; i >= 0; i-- {
		if a.Is4() {
			fmt.Fprintf(&sb, "%d.", raw[i])
		} else {
			fmt.Fprintf(&sb, "%x.%x.", raw[i]&0xf, raw[i]>>4)
		}
	}
	if a.Is4() {
		return sb.String() + "in-addr.arpa"
	}
	return sb.String() + "ip6.arpa"
}

// PTRRecord is a hostname an address points back to.
type PTRRecord struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
}

// ReverseDNS looks up the PTR records of addrs. onHit, when set, is called per
// record from one goroutine at a time.
func ReverseDNS(ctx context.Context, client *http.Client, addrs []netip.Addr, onHit func(PTRRecord)) *Result[PTRRecord] {
	return newDoHClient(client).reverse(ctx, addrs, onHit)
}

func (c *dohClient) reverse(ctx context.Context, addrs []netip.Addr, onHit func(PTRRecord)) *Result[PTRRecord] {
	found := make([][]PTRRecord, len(addrs))
	var mu sync.Mutex
	tasks := make([]task, len(addrs))
	for i, a := range addrs {
		tasks[i] = task{"doh", a.String(), func(ctx context.Context) error {
			ans, err := c.lookup(ctx, reverseName(a), "PTR")
			if err != nil {
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			for _, h := range ans.Records {
				r := PTRRecord{IP: a.String(), Hostname: strings.ToLower(h)}
				found[i] = append(found[i], r)
				if onHit != nil {
					onHit(r)
				}
			}
			return nil
		}}
	}
	res := &Result[PTRRecord]{Items: []PTRRecord{}, Sources: []string{"doh"}, Errors: runTasks(ctx, tasks, newRedactor(nil))}
	for _, f := range found {
		res.Items = append(res.Items, f...)
	}
	return res
}
