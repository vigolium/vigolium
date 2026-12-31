package osint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"golang.org/x/net/publicsuffix"
)

// TenantSources are the identity providers Tenants asks.
var TenantSources = []string{"auth0", "microsoft", "okta"}

// Tenant is an account a domain appears to have at an identity provider.
type Tenant struct {
	Domain   string `json:"domain"`
	Provider string `json:"provider"`
	// Tenant is Microsoft's tenant id, or the provider hostname.
	Tenant string `json:"tenant"`
	// Type is Microsoft's: managed (Microsoft checks passwords) or federated.
	Type   string `json:"type,omitempty"`
	Brand  string `json:"brand,omitempty"`
	Region string `json:"region,omitempty"`
	// SignIn is the host a federated domain's users are sent to.
	SignIn string `json:"sign_in,omitempty"`
	// Confidence is confirmed, or name-match: a tenant with the domain's name
	// exists, but anyone could have registered it.
	Confidence string `json:"confidence"`
}

const (
	tenantConfirmed = "confirmed"
	tenantNameMatch = "name-match"
)

type tenantClient struct {
	http         *http.Client
	microsoftURL string
	// hostURL is the address of a tenant hostname; tests replace it.
	hostURL func(host string) string
}

// Tenants finds the identity-provider tenants of each domain. It asks the
// providers, never the domain.
func Tenants(ctx context.Context, client *http.Client, domains, sources []string) (*Result[Tenant], error) {
	c := &tenantClient{http: client, microsoftURL: "https://login.microsoftonline.com", hostURL: func(h string) string { return "https://" + h }}
	return c.tenants(ctx, domains, sources)
}

func (c *tenantClient) tenants(ctx context.Context, domains, sources []string) (*Result[Tenant], error) {
	selected, unknown := pick(TenantSources, sources)
	if unknown != "" {
		return nil, fmt.Errorf("unknown source %q (want %s)", unknown, strings.Join(TenantSources, ", "))
	}
	var (
		mu    sync.Mutex
		items = []Tenant{}
		tasks []task
	)
	emit := func(t Tenant) {
		mu.Lock()
		defer mu.Unlock()
		items = append(items, t)
	}
	for _, d := range domains {
		label := d
		if apex, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
			label = apex
		}
		label, _, _ = strings.Cut(label, ".")
		for _, s := range selected {
			tasks = append(tasks, task{s, d, func(ctx context.Context) error {
				switch s {
				case "microsoft":
					return c.microsoft(ctx, d, emit)
				case "okta":
					return c.byName(ctx, d, s, []string{label + ".okta.com"}, emit)
				default:
					var hosts []string
					for _, region := range []string{"", ".us", ".eu", ".au", ".jp"} {
						hosts = append(hosts, label+region+".auth0.com")
					}
					return c.byName(ctx, d, s, hosts, emit)
				}
			}})
		}
	}
	errs := runTasks(ctx, tasks, newRedactor(nil))
	return &Result[Tenant]{Items: mergeTenants(items), Sources: taskSources(tasks), Errors: errs}, nil
}

// mergeTenants sorts tenants and folds a guessed host into the same host learned
// from Microsoft.
func mergeTenants(in []Tenant) []Tenant {
	slices.SortFunc(in, func(a, b Tenant) int {
		return strings.Compare(a.Domain+"\x00"+a.Provider+"\x00"+a.Tenant+"\x00"+a.Confidence, b.Domain+"\x00"+b.Provider+"\x00"+b.Tenant+"\x00"+b.Confidence)
	})
	// "confirmed" sorts before "name-match", so the first of a pair is kept.
	return slices.CompactFunc(in, func(a, b Tenant) bool {
		return a.Domain == b.Domain && a.Provider == b.Provider && a.Tenant == b.Tenant
	})
}

type oidcConfig struct {
	Issuer string `json:"issuer"`
	Region string `json:"tenant_region_scope"`
	Error  string `json:"error"`
}

func (c *tenantClient) oidc(ctx context.Context, base string) (oidcConfig, int, error) {
	var cfg oidcConfig
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/.well-known/openid-configuration", nil)
	if err != nil {
		return cfg, 0, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return cfg, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return cfg, 0, err
	}
	// Refusals are not always JSON; the status decides then.
	_ = json.Unmarshal(raw, &cfg)
	return cfg, resp.StatusCode, nil
}

func (c *tenantClient) microsoft(ctx context.Context, domain string, emit func(Tenant)) error {
	var realm struct {
		NameSpaceType       string
		AuthURL             string
		FederationBrandName string
	}
	if err := getJSON(ctx, c.http, c.microsoftURL+"/getuserrealm.srf?"+url.Values{"login": {"user@" + domain}, "json": {"1"}}.Encode(), nil, &realm); err != nil {
		return err
	}
	if realm.NameSpaceType == "" || strings.EqualFold(realm.NameSpaceType, "Unknown") {
		return nil
	}
	t := Tenant{Domain: domain, Provider: "microsoft", Type: strings.ToLower(realm.NameSpaceType), Brand: realm.FederationBrandName, Confidence: tenantConfirmed}
	if u, err := url.Parse(realm.AuthURL); err == nil {
		t.SignIn = strings.ToLower(u.Hostname())
	}
	for suffix, provider := range map[string]string{".okta.com": "okta", ".oktapreview.com": "okta", ".okta-emea.com": "okta", ".auth0.com": "auth0"} {
		if strings.HasSuffix(t.SignIn, suffix) {
			emit(Tenant{Domain: domain, Provider: provider, Tenant: t.SignIn, Confidence: tenantConfirmed})
		}
	}
	cfg, status, err := c.oidc(ctx, c.microsoftURL+"/"+url.PathEscape(domain)+"/v2.0")
	switch {
	case err != nil:
	case status == http.StatusOK:
		if u, perr := url.Parse(cfg.Issuer); perr == nil {
			t.Tenant, _, _ = strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
		}
		t.Region = cfg.Region
	case cfg.Error != "invalid_tenant":
		err = statusError{"login.microsoftonline.com", status}
	}
	emit(t)
	return err
}

// byName checks whether tenants with the domain's name exist.
func (c *tenantClient) byName(ctx context.Context, domain, provider string, hosts []string, emit func(Tenant)) error {
	var errs []error
	for _, h := range hosts {
		cfg, status, err := c.oidc(ctx, c.hostURL(h))
		switch {
		case err != nil:
			errs = append(errs, err)
		case status == http.StatusOK:
			// A tenant answers with its own name; a catch-all page does not.
			if u, perr := url.Parse(cfg.Issuer); perr == nil && strings.EqualFold(u.Hostname(), h) {
				emit(Tenant{Domain: domain, Provider: provider, Tenant: h, Confidence: tenantNameMatch})
			}
		case status == http.StatusForbidden, status == http.StatusNotFound:
			// How Okta and Auth0 say there is no such tenant.
		default:
			errs = append(errs, statusError{h, status})
		}
	}
	return errors.Join(errs...)
}
