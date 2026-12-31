package osint

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const rdapBootstrapURL = "https://data.iana.org/rdap/dns.json"

// registration is a domain's public registration data. Registrant is usually
// withheld.
type registration struct {
	Registrar, Registrant string
}

// rdapClient reads domain registrations from the registries' RDAP services.
type rdapClient struct {
	http         *http.Client
	bootstrapURL string
	retryWait    time.Duration

	once    sync.Once
	servers map[string]string // TLD to base URL
	err     error
}

func newRDAPClient(client *http.Client) *rdapClient {
	return &rdapClient{http: client, bootstrapURL: rdapBootstrapURL, retryWait: 2 * time.Second}
}

func (c *rdapClient) bootstrap(ctx context.Context) error {
	c.once.Do(func() {
		var d struct {
			Services [][][]string `json:"services"`
		}
		if c.err = getJSON(ctx, c.http, c.bootstrapURL, nil, &d); c.err != nil {
			return
		}
		c.servers = map[string]string{}
		for _, s := range d.Services {
			if len(s) < 2 || len(s[1]) == 0 {
				continue
			}
			base := s[1][0]
			if i := slices.IndexFunc(s[1], func(u string) bool { return strings.HasPrefix(u, "https://") }); i >= 0 {
				base = s[1][i]
			}
			for _, tld := range s[0] {
				c.servers[strings.ToLower(tld)] = strings.TrimSuffix(base, "/")
			}
		}
	})
	return c.err
}

// lookup returns nil without an error for a domain its registry does not know or
// a TLD that has no RDAP service.
func (c *rdapClient) lookup(ctx context.Context, domain string) (*registration, error) {
	if err := c.bootstrap(ctx); err != nil {
		return nil, err
	}
	base := c.servers[domain[strings.LastIndex(domain, ".")+1:]]
	if base == "" {
		return nil, nil
	}
	var d struct {
		Entities []struct {
			Roles []string        `json:"roles"`
			VCard json.RawMessage `json:"vcardArray"`
		} `json:"entities"`
	}
	for attempt := 1; ; attempt++ {
		err := getJSON(ctx, c.http, base+"/domain/"+domain, map[string]string{"Accept": "application/rdap+json"}, &d)
		var se statusError
		if errors.As(err, &se) {
			if se.code == http.StatusNotFound {
				return nil, nil
			}
			if se.code == http.StatusTooManyRequests && attempt < 3 && sleep(ctx, time.Duration(attempt)*c.retryWait) {
				continue
			}
		}
		if err != nil {
			return nil, err
		}
		break
	}
	r := &registration{}
	for _, e := range d.Entities {
		if slices.Contains(e.Roles, "registrar") {
			r.Registrar = vcardName(e.VCard)
		}
		if slices.Contains(e.Roles, "registrant") {
			r.Registrant = vcardName(e.VCard)
		}
	}
	return r, nil
}

// vcardName reads the organization, else the full name, from a jCard:
// ["vcard", [["fn", {}, "text", "Example Inc."], …]].
func vcardName(raw json.RawMessage) string {
	var card []json.RawMessage
	var props [][]any
	if json.Unmarshal(raw, &card) != nil || len(card) < 2 || json.Unmarshal(card[1], &props) != nil {
		return ""
	}
	byName := map[string]string{}
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		name, _ := p[0].(string)
		if v, ok := p[3].(string); ok && byName[name] == "" {
			byName[name] = strings.TrimSpace(v)
		}
	}
	v := byName["org"]
	if v == "" {
		v = byName["fn"]
	}
	// What registries put there when the owner is withheld.
	low := strings.ToLower(v)
	for _, w := range []string{"redacted", "privacy", "proxy", "withheld", "not disclosed", "whoisguard"} {
		if strings.Contains(low, w) {
			return ""
		}
	}
	return v
}
