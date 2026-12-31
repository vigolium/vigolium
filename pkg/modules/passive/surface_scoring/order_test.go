package surface_scoring

import (
	"slices"
	"testing"

	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/modules/modkit"
	"github.com/vigolium/vigolium/pkg/needleset"
)

func findArchetype(t *testing.T, name string) archetype {
	t.Helper()
	for _, a := range archetypes {
		if a.name == name {
			return a
		}
	}
	t.Fatalf("no archetype %q", name)
	return archetype{}
}

// sweepTiers is the order a host sweep is read in, best first. Every page of a
// tier must score above every page of the tiers after it; inside a tier the order
// is free. A new archetype goes into the tier a person would open it in.
var sweepTiers = [][]string{
	{ // open the door: an unprotected tool, a leak, a debug page
		"jenkins-open", "elasticsearch-open", "actuator", "django-debug", "django-debug-404", "java-stacktrace",
		"laravel-ignition", "werkzeug-debugger", "git-config", "dirlist-sensitive", "s3-listing-dump",
		"vpn-globalprotect", "vpn-citrix", "phpmyadmin-login", "jenkins-login", "openapi-json",
		"phpinfo", "server-status", "metrics", "swagger-ui", "graphiql", "graphql-playground", "redoc",
		"grafana-login", "idrac",
	},
	{ // a way in: a login, an upload, a gateway, a product's edge
		"app-login", "file-upload", "basic-auth-401", "sso-redirect", "api-401", "vpn-ivanti-redirect",
		"prometheus-open", "k8s-api-403", "dirlist-plain", "s3-listing", "printer-hp", "camera-hikvision",
		"tomcat-manager-links", "s3-no-such-bucket", "spa-admin",
	},
	{ // ordinary pages
		"blog-wordpress", "staging-host", "marketing", "spa-shell", "json-api", "blog-about-jenkins", "docs-many-products",
		"spring-whitelabel",
	},
	{ // nothing here
		"maintenance-200", "maintenance", "nginx-default", "apache-default", "iis-default", "soft-404", "parked", "parked-sedo",
		"cf-522", "cf-challenge", "waf-block", "empty-200", "plain-403", "plain-404", "plain-502", "image", "plain-redirect",
	},
}

// scanTiers is the order a full scan's records are assessed in: what takes input
// comes before what does not.
var scanTiers = [][]string{
	{"scan-upload", "scan-post-json", "scan-get-param-json", "scan-post-login", "scan-post-204"},
	{"scan-get-param"},
	{"blog-wordpress", "marketing", "spa-shell", "json-api"},
	{"scan-get-page"},
	{"maintenance-200", "nginx-default", "soft-404", "plain-404", "waf-block", "image"},
}

func TestArchetypeOrder(t *testing.T) {
	for name, tiers := range map[string][][]string{"sweep": sweepTiers, "scan": scanTiers} {
		t.Run(name, func(t *testing.T) {
			floor, floorName := maxScore+1, ""
			for _, tier := range tiers {
				low, lowName := maxScore+1, ""
				for _, page := range tier {
					score, reasons := IngestScore(findArchetype(t, page).item(t))
					if score >= floor {
						t.Errorf("%s scores %d %v, not below %s (%d)", page, score, reasons, floorName, floor)
					}
					if score < low {
						low, lowName = score, page
					}
				}
				floor, floorName = low, lowName
			}
		})
	}
	// Open beats walled off, for the same product.
	order := []string{"jenkins-open", "jenkins-login", "jenkins-403"}
	for i := 1; i < len(order); i++ {
		a, _ := IngestScore(findArchetype(t, order[i-1]).item(t))
		b, _ := IngestScore(findArchetype(t, order[i]).item(t))
		if a <= b {
			t.Errorf("%s (%d) must outrank %s (%d)", order[i-1], a, order[i], b)
		}
	}
}

// TestArchetypeKinds: every page is recognized as what it is, and an ordinary
// page as none of it.
func TestArchetypeKinds(t *testing.T) {
	want := map[string]Signal{
		"jenkins-open": SignalConsole | SignalOpenConsole, "jenkins-login": SignalConsole | SignalAuthSurface,
		"jenkins-403": SignalConsole, "grafana-login": SignalConsole | SignalAuthSurface,
		"phpmyadmin-login": SignalConsole | SignalAuthSurface, "prometheus-open": SignalConsole,
		"elasticsearch-open": SignalConsole | SignalOpenConsole, "k8s-api-403": SignalConsole,
		"tomcat-manager-links": SignalConsole | SignalDefaultPage,
		"vpn-globalprotect":    SignalRemoteAccess, "vpn-fortinet": SignalRemoteAccess, "vpn-citrix": SignalRemoteAccess,
		"vpn-ivanti-redirect": SignalRemoteAccess, "printer-hp": SignalDevice, "camera-hikvision": SignalDevice, "idrac": SignalDevice,
		"django-debug": SignalDebugError, "django-debug-404": SignalDebugError, "java-stacktrace": SignalDebugError,
		"laravel-ignition": SignalDebugError, "werkzeug-debugger": SignalDebugError,
		"phpinfo": SignalDiagnostics, "actuator": SignalDiagnostics, "server-status": SignalDiagnostics, "metrics": SignalDiagnostics,
		"dirlist-sensitive": SignalDirListing | SignalSensitiveListing, "dirlist-plain": SignalDirListing,
		"s3-listing": SignalDirListing, "s3-listing-dump": SignalDirListing | SignalSensitiveListing,
		"s3-no-such-bucket": SignalUnclaimed, "git-config": SignalSensitiveFile,
		"swagger-ui": SignalAPIDocs, "openapi-json": SignalAPIDocs, "redoc": SignalAPIDocs, "graphiql": SignalAPIDocs, "graphql-playground": SignalAPIDocs,
		"spring-whitelabel": SignalFrameworkError,
		"parked":            SignalParked, "parked-sedo": SignalParked,
		"nginx-default": SignalDefaultPage, "apache-default": SignalDefaultPage, "iis-default": SignalDefaultPage,
		"waf-block": SignalEdgeBlock, "cf-challenge": SignalEdgeBlock, "cf-522": SignalEdgeBlock,
		"maintenance": SignalMaintenance, "maintenance-200": SignalMaintenance,
		"soft-404": SignalNotFound, "plain-404": SignalNotFound, "plain-403": SignalErrorPage, "plain-502": SignalErrorPage,
		"empty-200": SignalEmpty, "static-js": SignalStaticAsset, "image": SignalStaticAsset,
	}
	const kinds = findings | SignalOpenConsole | SignalSensitiveListing | SignalEdgeBlock | SignalParked |
		SignalDefaultPage | SignalMaintenance
	seen := 0
	for _, a := range archetypes {
		got := RecordSignals(a.item(t), nil)
		w, special := want[a.name]
		if special {
			seen++
		}
		if got&w != w {
			t.Errorf("%s = %v, missing %v", a.name, got.Reasons(), w.Reasons())
		}
		if extra := got & kinds &^ w; extra != 0 {
			t.Errorf("%s is also taken for %v", a.name, extra.Reasons())
		}
	}
	if seen != len(want) {
		t.Errorf("%d archetypes named here do not exist", len(want)-seen)
	}
}

// TestPagesAboutProductsAreOrdinary: writing about a thing is not being it.
func TestPagesAboutProductsAreOrdinary(t *testing.T) {
	const kinds = findings | SignalOpenConsole | SignalAdminHint | anySink
	for _, a := range []archetype{
		{name: "tutorial", body: page("How to install Grafana on Ubuntu - Acme Docs", navLinks+"<h1>Grafana</h1><p>Open the grafana login page at /login. Prometheus, Kibana and Jenkins work too.</p>")},
		{name: "swagger article", body: page("Documenting APIs with Swagger UI", navLinks+"<p>Swagger UI renders an OpenAPI document. GraphiQL and Redoc are alternatives.</p>")},
		{name: "trace tutorial", body: page("Reading a Python traceback", navLinks+"<pre>Traceback (most recent call last):\n  File \"a.py\", line 1, in x</pre>")},
		{name: "django help", body: page("Django settings explained", navLinks+"<p>You're seeing this error because you have DEBUG = True</p>")},
		{name: "cinema", body: page("Coming Soon - Rex Cinema", navLinks+"<p>New films coming soon.</p>")},
		{name: "matomo user", body: page("Acme Shoes", navLinks+`<script src="//stats.acme.example/matomo.js"></script>`)},
		{name: "job ad", body: page("Jenkins administrator wanted", navLinks+"<p>You will manage Jenkins and Kubernetes.</p>")},
		{name: "index of", body: page("Index of economic freedom", navLinks+"<p>Index of economic freedom 2026</p>")},
		{name: "vpn vendor", body: page("Best SSL VPN providers of 2026", navLinks+"<p>GlobalProtect Portal, OpenVPN and Citrix Gateway compared.</p>")},
	} {
		if got := RecordSignals(a.item(t), nil) & kinds; got != 0 {
			t.Errorf("%s is taken for %v", a.name, got.Reasons())
		}
	}
}

// TestStackTraceNeedles: the needle gate in front of modkit.BodyHasStackTrace
// must let every language's trace through.
func TestStackTraceNeedles(t *testing.T) {
	traces := map[string]string{
		"java":   "\tat com.example.Svc.run(Svc.java:42)\n\tat com.example.Main.go(Main.java:7)\n",
		"node":   "    at Object.<anonymous> (/app/server.js:15:3)\n    at Module._compile (/app/loader.mjs:1:1)\n",
		"ts":     "    at run (/app/server.ts:15:3)\n    at main (/app/loader.cjs:1:1)\n",
		"dotnet": "   at App.Svc.Run() in C:/src/Svc.cs:line 42\n   at App.Main() in C:/src/Main.cs: line 7\n",
		"ruby":   "/app/controller.rb:42:in `index'\n\tfrom /app/router.rb:7:in `dispatch'\n",
		"php":    "#0 /app/index.php(42): Handler->run()\n#1 /app/boot.php(7): Kernel->handle()\n",
		"python": "Traceback (most recent call last):\n  File \"/app/views.py\", line 42, in handler\n",
		"go":     "goroutine 1 [running]:\nmain.handler(0x0)\n\t/app/server.go:42 +0x1a3\n",
	}
	languages := map[string]bool{}
	for name, trace := range traces {
		if !modkit.BodyHasStackTrace(trace) {
			t.Errorf("%s: the fixture is not a stack trace", name)
		}
		hits := make(needleset.Hits, pages.set.Words())
		pages.set.Scan([]byte(trace), hits)
		if !hits.Any(pages.stack) {
			t.Errorf("%s: no needle in the trace, so the detector would never run", name)
		}
		for _, p := range modkit.StackTracePatterns {
			if p.Regexp.MatchString(trace) {
				languages[p.Technology] = true
			}
		}
	}
	for _, p := range modkit.StackTracePatterns {
		if !languages[p.Technology] {
			t.Errorf("no fixture here for %s traces", p.Technology)
		}
	}
}

// TestScoreIsReproducible: the same bytes give the same score and reasons.
func TestScoreIsReproducible(t *testing.T) {
	for _, a := range archetypes {
		items := []*httpmsg.HttpRequestResponse{a.item(t), a.item(t)}
		s1, r1 := IngestScore(items[0])
		s2, r2 := IngestScore(items[1])
		s3, _ := IngestScore(items[0])
		if s1 != s2 || s1 != s3 || !slices.Equal(r1, r2) || s1 < 0 || s1 > maxScore {
			t.Errorf("%s: %d %v, then %d %v, then %d", a.name, s1, r1, s2, r2, s3)
		}
	}
}

func TestAdminHints(t *testing.T) {
	for title, want := range map[string]bool{
		"acme admin": true, "admin login": true, "control panel | acme": true, "acme - admin panel": true, "administration": true,
		"business administration degrees": false, "business administration": false, "jenkins administrator wanted": false,
		"how to become an admin of your own life": false, "badminton club": false, "": false,
	} {
		if got := titleNamesAdmin(title); got != want {
			t.Errorf("titleNamesAdmin(%q) = %v, want %v", title, got, want)
		}
	}
	for rawURL, want := range map[string]bool{
		"https://admin.acme.example/": true, "https://acme-staging.example.com/": true, "https://dev01.acme.example/": true,
		"https://www.acme.example/admin/": true, "https://www.acme.example/app/internal/x": true,
		"https://test.com/": false, "https://www.acme.example/administrivia": false, "https://10.0.0.1/": false,
		"https://localhost/": false, "https://contest.acme.example/": false,
	} {
		if got := RecordSignals(buildItem(t, rawURL, 200, nil, "x"), nil)&SignalAdminHint != 0; got != want {
			t.Errorf("admin hint for %s = %v, want %v", rawURL, got, want)
		}
	}
}
