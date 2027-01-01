package portsweep

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// PortSpec is one port of a port list. Scheme is "http" or "https" when the
// list named one, else empty: the port has to be asked.
type PortSpec struct {
	Port   int
	Scheme string
}

// PresetWeb is the named preset a port list accepts beside numbers: 80, 443 and
// the alternate web ports the port sweep already uses (DefaultPorts).
const PresetWeb = "web"

// ParsePorts reads a port list: comma-separated ports and ranges, each with an
// optional scheme that applies to that entry only, and the preset "web".
//
//	80,443,8000-8010,https:8443
//	web,http:9090
//
// The order is kept and a port named twice is listed once; a later entry that
// names a scheme settles an earlier one that did not. An entry that is not a
// port is an error, so that a typo cannot narrow a sweep in silence.
func ParsePorts(list string) ([]PortSpec, error) {
	var out []PortSpec
	at := map[int]int{}
	add := func(port int, scheme string) {
		if i, dup := at[port]; dup {
			if scheme != "" {
				out[i].Scheme = scheme
			}
			return
		}
		at[port] = len(out)
		out = append(out, PortSpec{Port: port, Scheme: scheme})
	}
	for _, entry := range strings.Split(list, ",") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" {
			continue
		}
		if entry == PresetWeb {
			add(80, "")
			add(443, "")
			for _, p := range DefaultPorts {
				add(p, "")
			}
			continue
		}
		ports, scheme := entry, ""
		if before, after, ok := strings.Cut(entry, ":"); ok {
			if before != "http" && before != "https" {
				return nil, fmt.Errorf("invalid port %q: the scheme must be http or https", entry)
			}
			scheme, ports = before, after
		}
		from, to, isRange := strings.Cut(ports, "-")
		lo, err := parsePort(from)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q: %w", entry, err)
		}
		hi := lo
		if isRange {
			if hi, err = parsePort(to); err != nil {
				return nil, fmt.Errorf("invalid port range %q: %w", entry, err)
			}
			if hi < lo {
				return nil, fmt.Errorf("invalid port range %q: it ends before it starts", entry)
			}
		}
		for p := lo; p <= hi; p++ {
			add(p, scheme)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no port in %q", list)
	}
	return out, nil
}

func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("want a number from 1 to 65535, a range, http:PORT, https:PORT or %q", PresetWeb)
	}
	return n, nil
}

// Connect asks whether addr accepts a TCP connect on port. silent tells a
// connect nothing answered in time from one that was refused.
func Connect(ctx context.Context, addr string, port int, timeout time.Duration) (open, silent bool) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	got := dialTCP(ctx, schemeDialContext, addr, port)
	return got == dialOpen, got == dialTimedOut
}

// TarpitSample is how many of a host's open ports Tarpit reads.
const TarpitSample = 5

// Tarpit runs the sweep's honeypot check on a host whose open ports are already
// known: out of probed ports, open accepted a connect. It is asked only when
// enough of them are open to be suspicious (HoneypotRatio), and then reads a
// spread of TarpitSample ports rather than all of them.
func Tarpit(ctx context.Context, host string, open []int, probed int, opts Options) bool {
	opts = opts.normalize()
	if opts.HoneypotRatio < 0 || len(open) < 3 || float64(len(open)) < opts.HoneypotRatio*float64(probed) {
		return false
	}
	sample := open
	if len(open) > TarpitSample {
		sorted := slices.Sorted(slices.Values(open))
		sample = make([]int, 0, TarpitSample)
		for i := range TarpitSample {
			sample = append(sample, sorted[i*(len(sorted)-1)/(TarpitSample-1)])
		}
	}
	client := newConfirmClient(opts)
	answers := make(chan *PortResult, len(sample))
	for _, port := range sample {
		go func() {
			if pr, ok := confirmHTTP(ctx, client, host, port); ok {
				answers <- &pr
				return
			}
			answers <- nil
		}()
	}
	var confirmed []PortResult
	for range sample {
		if pr := <-answers; pr != nil {
			confirmed = append(confirmed, *pr)
		}
	}
	return isHoneypot(probed, len(open), confirmed, opts.HoneypotRatio)
}

// newConfirmClient is the client the HTTP confirm step uses; see Sweep.
func newConfirmClient(opts Options) *http.Client {
	transport := http.RoundTripper(confirmTransport(opts))
	if opts.WrapTransport != nil {
		transport = opts.WrapTransport(transport)
	}
	return &http.Client{
		Timeout:       opts.HTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     transport,
	}
}
