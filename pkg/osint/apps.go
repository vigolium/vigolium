package osint

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

const assetLinksURL = "https://digitalassetlinks.googleapis.com/v1/statements:list"

// LinkedApp is an Android app, or another site, that a site vouches for in its
// Digital Asset Links.
type LinkedApp struct {
	Site     string `json:"site"`
	Platform string `json:"platform"` // android or web
	App      string `json:"app"`
	// Relations are what the site lets it do: handle_all_urls opens the site's
	// links in the app, get_login_creds shares saved logins.
	Relations []string `json:"relations"`
	// Fingerprints are the SHA-256 of the app's signing keys. The same key on two
	// apps suggests one developer.
	Fingerprints []string `json:"fingerprints"`
}

// LinkedApps asks Google which apps and sites each host vouches for. Google
// reads the host's /.well-known/assetlinks.json to answer.
func LinkedApps(ctx context.Context, client *http.Client, hosts []string) *Result[LinkedApp] {
	return linkedApps(ctx, client, assetLinksURL, hosts)
}

func linkedApps(ctx context.Context, client *http.Client, api string, hosts []string) *Result[LinkedApp] {
	// example.com and www.example.com can publish different files.
	var sites []string
	for _, h := range hosts {
		sites = addUnique(sites, h)
		if apex, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil && apex == h {
			sites = addUnique(sites, "www."+h)
		}
	}
	found := make([][]LinkedApp, len(sites))
	tasks := make([]task, len(sites))
	for i, s := range sites {
		tasks[i] = task{"assetlinks", s, func(ctx context.Context) (err error) {
			found[i], err = siteApps(ctx, client, api, s)
			return err
		}}
	}
	res := &Result[LinkedApp]{Items: []LinkedApp{}, Sources: []string{"assetlinks"}, Errors: runTasks(ctx, tasks, newRedactor(nil))}
	for _, f := range found {
		res.Items = append(res.Items, f...)
	}
	return res
}

func siteApps(ctx context.Context, client *http.Client, api, site string) ([]LinkedApp, error) {
	var d struct {
		Statements []struct {
			Relation string `json:"relation"`
			Target   struct {
				Web struct {
					Site string `json:"site"`
				} `json:"web"`
				AndroidApp struct {
					PackageName string `json:"packageName"`
					Certificate struct {
						SHA256 string `json:"sha256Fingerprint"`
					} `json:"certificate"`
				} `json:"androidApp"`
			} `json:"target"`
		} `json:"statements"`
		ErrorCode   []string `json:"errorCode"`
		DebugString string   `json:"debugString"`
	}
	if err := getJSON(ctx, client, api+"?"+url.Values{"source.web.site": {"https://" + site}}.Encode(), nil, &d); err != nil {
		return nil, err
	}
	// One statement per relation and signing key.
	var apps []LinkedApp
	for _, st := range d.Statements {
		platform, name := "android", st.Target.AndroidApp.PackageName
		if name == "" {
			u, err := url.Parse(st.Target.Web.Site)
			if err != nil {
				continue
			}
			platform, name = "web", strings.TrimSuffix(u.Hostname(), ".")
			// A site lists itself to share logins with its own app.
			if name == "" || name == site {
				continue
			}
		}
		i := slices.IndexFunc(apps, func(a LinkedApp) bool { return a.Platform == platform && a.App == name })
		if i < 0 {
			i = len(apps)
			apps = append(apps, LinkedApp{Site: site, Platform: platform, App: name, Relations: []string{}, Fingerprints: []string{}})
		}
		apps[i].Relations = addUnique(apps[i].Relations, st.Relation[strings.LastIndex(st.Relation, ".")+1:])
		apps[i].Fingerprints = addUnique(apps[i].Fingerprints, st.Target.AndroidApp.Certificate.SHA256)
	}
	if len(apps) > 0 || len(d.ErrorCode) == 0 || strings.Contains(d.DebugString, "404 Not Found") {
		return apps, nil
	}
	return nil, errors.New("Google could not read the site's asset links: " + fmt.Sprint(strings.Join(d.ErrorCode, ", ")))
}
