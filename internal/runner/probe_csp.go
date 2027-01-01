package runner

import (
	"bytes"
	"html"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/reconsig"
)

const (
	// cspBodyHead bounds the part of a page searched for a policy in a <meta>
	// tag, which belongs in <head>.
	cspBodyHead = 64 << 10
	// cspMaxHosts caps the hosts kept per endpoint.
	cspMaxHosts = 200
)

var metaPolicyRe = regexp.MustCompile(`(?is)<meta\s[^>]*http-equiv\s*=\s*["']?content-security-policy[^>]*>`)
var metaContentRe = regexp.MustCompile(`(?is)\scontent\s*=\s*(?:"([^"]*)"|'([^']*)')`)

// policyHosts lists the host sources of a response's Content-Security-Policy:
// lowercased hostnames, a wildcard kept as "*.example.com".
func policyHosts(resp *httpmsg.HttpResponse) []string {
	if resp == nil {
		return nil
	}
	var out []string
	for _, h := range resp.Headers() {
		if strings.EqualFold(h.Name, "Content-Security-Policy") || strings.EqualFold(h.Name, "Content-Security-Policy-Report-Only") {
			out = appendPolicyHosts(out, h.Value)
		}
	}
	head := resp.Body()
	head = head[:min(len(head), cspBodyHead)]
	// The plain search first: the expression is only worth running on a page
	// that has the words, which few do.
	if bytes.Contains(head, []byte("ecurity-")) && bytes.Contains(bytes.ToLower(head), []byte("content-security-policy")) {
		for _, tag := range metaPolicyRe.FindAll(head, 4) {
			if m := metaContentRe.FindSubmatch(tag); m != nil {
				out = appendPolicyHosts(out, html.UnescapeString(string(append(m[1], m[2]...))))
			}
		}
	}
	return out
}

func appendPolicyHosts(out []string, policy string) []string {
	for _, directive := range strings.Split(policy, ";") {
		fields := strings.Fields(directive)
		for i, src := range fields {
			// The first word names the directive; 'self', nonces and hashes are quoted.
			if i == 0 || strings.HasPrefix(src, "'") {
				continue
			}
			if host := sourceHost(src); host != "" {
				out = append(out, host)
			}
		}
	}
	return out
}

// sourceHost is the host of one CSP source expression, or "" for a scheme, a
// lone wildcard or anything that is not a hostname.
func sourceHost(src string) string {
	src = strings.ToLower(src)
	if _, after, ok := strings.Cut(src, "://"); ok {
		src = after
	}
	src, _, _ = strings.Cut(src, "/")
	src, _, _ = strings.Cut(src, "?")
	src, _, _ = strings.Cut(src, ":")
	if name := exactHostname(strings.TrimPrefix(src, "*.")); name == "" {
		return ""
	}
	return strings.TrimSuffix(src, ".")
}

// exactHostname is raw as a lowercase hostname, or "" when it is a wildcard, an
// address, a single label or not a hostname at all.
func exactHostname(raw string) string {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if len(name) > 253 || !strings.Contains(name, ".") {
		return ""
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return ""
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return ""
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return ""
			}
		}
	}
	return name
}

// cspCollector is the distinct hosts one endpoint's policies named.
type cspCollector struct{ seen []string }

func (c *cspCollector) add(hosts []string) {
	for _, h := range hosts {
		if len(c.seen) < cspMaxHosts && !slices.Contains(c.seen, h) {
			c.seen = append(c.seen, h)
		}
	}
}

func (c *cspCollector) hosts() *database.CSPHosts {
	out := &database.CSPHosts{}
	for _, h := range c.seen {
		name := strings.TrimPrefix(h, "*.")
		if name == h {
			out.FQDNs = append(out.FQDNs, h)
		}
		if apex := reconsig.RegistrableDomain(name); apex != "" && !slices.Contains(out.Domains, apex) {
			out.Domains = append(out.Domains, apex)
		}
	}
	slices.Sort(out.FQDNs)
	slices.Sort(out.Domains)
	return out
}
