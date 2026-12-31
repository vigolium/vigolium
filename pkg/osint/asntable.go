package osint

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vigolium/vigolium/internal/paths"
)

const (
	// iptoasn.com's table is in the public domain (PDDL).
	asnTableURL  = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
	asnTableFile = "ip2asn-combined.tsv.gz"
	// asnTableMaxAge is when the cached table is downloaded again.
	asnTableMaxAge  = 7 * 24 * time.Hour
	asnTableTimeout = 5 * time.Minute
)

// asnRange is a run of addresses one AS announces.
type asnRange struct {
	from, to netip.Addr
	asn      string
	country  string
	org      string
}

// asnTable maps addresses to the AS announcing them, from a table downloaded
// once and kept in the user's cache directory. The table is about 11 MB.
type asnTable struct {
	http *http.Client
	url  string
	path string // "" keeps no copy

	mu     sync.Mutex
	ranges []asnRange // by from
}

func newASNTable(client *http.Client) *asnTable {
	// The client's timeout is for one small answer.
	c := *client
	c.Timeout = max(c.Timeout, asnTableTimeout)
	path := paths.UserCacheDir("vigolium")
	if path != "" {
		path = filepath.Join(path, asnTableFile)
	}
	return &asnTable{http: &c, url: asnTableURL, path: path}
}

// load reads the table on first use, downloading it when there is no copy or
// only an old one. An old copy still serves when the download fails.
func (t *asnTable) load(ctx context.Context) ([]asnRange, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ranges != nil {
		return t.ranges, nil
	}
	var cached []asnRange
	if info, err := os.Stat(t.path); err == nil {
		if raw, err := os.ReadFile(t.path); err == nil {
			cached, _ = parseASNTable(bytes.NewReader(raw))
		}
		if cached != nil && time.Since(info.ModTime()) < asnTableMaxAge {
			t.ranges = cached
			return cached, nil
		}
	}
	raw, err := get(ctx, t.http, t.url, nil, maxBody)
	if err == nil {
		// A cut-off download fails gzip's checksum, so it is never kept.
		if t.ranges, err = parseASNTable(bytes.NewReader(raw)); err == nil {
			t.save(raw)
			return t.ranges, nil
		}
	}
	if cached != nil {
		t.ranges = cached
		return cached, nil
	}
	return nil, fmt.Errorf("download the AS table: %w", err)
}

// save keeps a copy; without one the next run downloads again.
func (t *asnTable) save(raw []byte) {
	if t.path == "" || os.MkdirAll(filepath.Dir(t.path), 0o755) != nil {
		return
	}
	f, err := os.CreateTemp(filepath.Dir(t.path), asnTableFile+".*")
	if err != nil {
		return
	}
	_, werr := f.Write(raw)
	if errors.Join(werr, f.Close()) != nil || os.Rename(f.Name(), t.path) != nil {
		_ = os.Remove(f.Name())
	}
}

// parseASNTable reads "first <tab> last <tab> AS number <tab> country <tab>
// description" lines, leaving out ranges nobody announces.
func parseASNTable(r io.Reader) ([]asnRange, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	var out []asnRange
	// Few distinct AS lines cover many ranges: keep each string once.
	intern := map[string]string{}
	keep := func(s string) string {
		if v, ok := intern[s]; ok {
			return v
		}
		s = strings.Clone(s)
		intern[s] = s
		return s
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		f := strings.SplitN(sc.Text(), "\t", 5)
		if len(f) < 5 || f[2] == "0" {
			continue
		}
		from, errFrom := netip.ParseAddr(f[0])
		to, errTo := netip.ParseAddr(f[1])
		if _, err := strconv.ParseUint(f[2], 10, 32); err != nil || errFrom != nil || errTo != nil {
			continue
		}
		out = append(out, asnRange{from: from, to: to, asn: keep("AS" + f[2]), country: keep(f[3]), org: keep(f[4])})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("the AS table is empty")
	}
	slices.SortFunc(out, func(a, b asnRange) int { return a.from.Compare(b.from) })
	return out, nil
}

// find returns the range a is in.
func find(ranges []asnRange, a netip.Addr) (asnRange, bool) {
	i, found := slices.BinarySearchFunc(ranges, a, func(r asnRange, a netip.Addr) int { return r.from.Compare(a) })
	if !found {
		i--
	}
	if i < 0 || a.Compare(ranges[i].to) > 0 {
		return asnRange{}, false
	}
	return ranges[i], true
}

// search emits the ranges of every AS whose description contains name.
func (t *asnTable) search(ctx context.Context, name string, emit func(Network)) error {
	ranges, err := t.load(ctx)
	if err != nil {
		return err
	}
	name = strings.ToLower(name)
	matched := map[string]bool{}
	for _, r := range ranges {
		ok, known := matched[r.org]
		if !known {
			ok = strings.Contains(strings.ToLower(r.org), name)
			matched[r.org] = ok
		}
		if !ok {
			continue
		}
		for _, p := range rangePrefixes(r.from, r.to) {
			emit(Network{CIDR: p.String(), ASN: r.asn, Org: r.org, Country: r.country})
		}
	}
	return nil
}

// rangePrefixes covers from..to with the fewest CIDR ranges.
func rangePrefixes(from, to netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for from.IsValid() && from.Compare(to) <= 0 {
		var p netip.Prefix
		for bits := 0; bits <= from.BitLen(); bits++ {
			p = netip.PrefixFrom(from, bits)
			if p.Masked().Addr() == from && lastAddr(p).Compare(to) <= 0 {
				break
			}
		}
		out = append(out, p)
		from = lastAddr(p).Next()
	}
	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// AddressCluster is the part of a set of addresses that one AS announces.
type AddressCluster struct {
	ASN     string `json:"asn,omitempty"` // "" when nobody announces them
	Org     string `json:"org,omitempty"`
	Country string `json:"country,omitempty"`
	Count   int    `json:"count"` // addresses
	// Hosts are the names given that resolve into the cluster.
	Hosts []string `json:"hosts"`
	IPs   []string `json:"ips"`
}

// Cluster groups addresses, CIDR ranges and hostnames by the AS announcing them,
// the largest group first. Hostnames are resolved in public DNS.
func Cluster(ctx context.Context, client *http.Client, inputs []string) (*Result[AddressCluster], error) {
	return cluster(ctx, newDoHClient(client), newASNTable(client), inputs)
}

func cluster(ctx context.Context, doh *dohClient, table *asnTable, inputs []string) (*Result[AddressCluster], error) {
	found, err := doh.addresses(ctx, inputs)
	if err != nil {
		return nil, err
	}
	res := &Result[AddressCluster]{Items: []AddressCluster{}, Sources: append(found.Sources, "iptoasn"), Errors: found.Errors}
	ranges, err := table.load(ctx)
	if err != nil {
		res.Errors = append(res.Errors, SourceError{Source: "iptoasn", Error: newRedactor(nil).text(err.Error())})
		return res, nil
	}
	groups := map[string]*AddressCluster{}
	seen := map[netip.Addr]bool{}
	hosts := map[string]bool{}
	for _, a := range found.Items {
		r, _ := find(ranges, a.addr)
		g := groups[r.asn]
		if g == nil {
			g = &AddressCluster{ASN: r.asn, Org: r.org, Country: r.country, Hosts: []string{}, IPs: []string{}}
			groups[r.asn] = g
		}
		if key := r.asn + " " + a.host; a.host != "" && !hosts[key] {
			hosts[key] = true
			g.Hosts = append(g.Hosts, a.host)
		}
		if !seen[a.addr] {
			seen[a.addr] = true
			g.IPs = append(g.IPs, a.addr.String())
			g.Count++
		}
	}
	for _, g := range groups {
		res.Items = append(res.Items, *g)
	}
	slices.SortFunc(res.Items, func(a, b AddressCluster) int {
		return cmp.Or(b.Count-a.Count, strings.Compare(a.ASN, b.ASN))
	})
	return res, nil
}
