package surface_scoring

import (
	"bytes"
	"html"
	"strings"

	"github.com/vigolium/vigolium/pkg/deparos/waf"
	"github.com/vigolium/vigolium/pkg/modules/infra/apidocsig"
	"github.com/vigolium/vigolium/pkg/modules/infra/dashboardsig"
	"github.com/vigolium/vigolium/pkg/needleset"
)

// This file is what a page is recognized by. Every literal below, the product
// catalog's, the API documentation tables' and the WAF table's compile into one
// needleset, so a body is read once however long these tables grow.

// titleMatch is how a titleRule's phrases are compared with the title's parts.
type titleMatch int

const (
	// partStarts: a part of the title starts with the phrase, at a word end.
	partStarts titleMatch = iota
	// partIs: a part of the title is the phrase. For phrases that also open
	// ordinary headlines ("maintenance", "coming soon").
	partIs
	// partIsProduct: a part of the title is the name beside UI words only
	// (dashboardsig.PartIsProduct). For brand names, which open headlines too.
	partIsProduct
)

// titleRules recognize a page by its <title>. Phrases are lowercase.
var titleRules = []struct {
	signal  Signal
	match   titleMatch
	phrases []string
}{
	{SignalRemoteAccess, partStarts, []string{
		"globalprotect portal", "netscaler gateway", "netscaler aaa", "citrix gateway",
		"citrix access gateway", "ivanti connect secure", "pulse connect secure",
		"ssl vpn service", "ssl-vpn", "sslvpn", "rd web access", "remote desktop web",
		"vmware horizon", "omnissa horizon", "openvpn access server", "outlook web app",
		"big-ip logout page", "check point mobile", "sophos user portal",
	}},
	{SignalRemoteAccess, partIsProduct, []string{"openvpn", "guacamole", "sonicwall", "fortigate", "big-ip"}},
	{SignalDevice, partStarts, []string{
		"hp laserjet", "hp officejet", "hp color laserjet", "idrac", "integrated dell remote",
		"routeros", //nolint:misspell // MikroTik RouterOS
		"hp ilo", "hpe ilo", "ilo 4", "ilo 5", "ilo 6", "synology diskstation", "synology router", "web image monitor",
		"brother mfc", "brother hl", "epsonnet", "command center rx", "axis network camera", "axis video server",
	}},
	{SignalDevice, partIsProduct, []string{
		"synology", "diskstation", "qnap", "unifi", "unifi network", "unifi os", "edgeos", "airos",
		"pfsense", "opnsense", "hikvision", "dahua", "netgear", "draytek",
	}},
	{SignalConsole, partStarts, []string{
		"vmware esxi", "vmware vsphere", "vsphere client", "proxmox virtual environment", "cpanel login",
		"whm login", "haproxy statistics", "statistics report for haproxy", "weblogic server administration",
		"websphere integrated solutions", "jboss management", "wildfly management", "spark master at",
		"spark worker at", "roundcube webmail",
	}},
	{SignalConsole, partIsProduct, []string{
		"webmin", "activemq", "solr", "zabbix", "nagios", "nagios core", "nagios xi", "cacti", "pgadmin", "pgadmin 4",
		"mongo express", "rundeck", "teamcity", "harbor", "awx", "ansible tower", "splunk", "graylog",
	}},
	{SignalDiagnostics, partStarts, []string{"apache status", "opcache status", "error log for /", "trace viewer"}},
	{SignalMaintenance, partIs, []string{
		"maintenance", "maintenance mode", "under maintenance", "site under maintenance",
		"site maintenance", "down for maintenance", "scheduled maintenance", "under construction",
		"site under construction", "coming soon", "we'll be back soon", "we'll be right back",
		"be right back", "launching soon", "temporarily unavailable", "site temporarily unavailable",
		"service unavailable", "503 service unavailable",
	}},
	{SignalNotFound, partIs, []string{
		"404", "error 404", "404 error", "http 404", "404 not found", "404 page not found", "page not found",
		"not found", "file not found", "the page cannot be found", "page cannot be found",
		"oops! page not found", "nothing found",
	}},
	{SignalDefaultPage, partStarts, []string{
		"welcome to nginx", "test page for", "apache2 ubuntu default page", "apache2 debian default page",
		"apache2 default page", "apache http server test page", "http server test page", "iis windows",
		"iis7", "iis8", "internet information services", "microsoft internet information services",
		"welcome to openresty", "welcome to tengine", "welcome to centos", "caddy works", "it works",
		"default web site page", "default plesk page", "domain default page", "web server's default page",
		"default parallels plesk", "apache is functioning normally", "apache tomcat",
	}},
	{SignalParked, partStarts, []string{
		"domain for sale", "this domain is for sale", "this domain name is for sale", "domain parked",
		"parked domain", "domain is parked", "buy this domain", "domain name for sale",
	}},
}

// when limits a bodyRule to the responses its markers mean something on.
type when int

const (
	always when = iota
	// onError: a status of 400 or more. The markers are quoted in tutorials,
	// which answer 200.
	onError
	// onText: not an HTML document. The markers are file contents.
	onText
	// onStub: an HTML page with next to nothing on it.
	onStub
)

// bodyRules recognize a page by its markup: every group must match, any literal
// of a group is enough. Literals are lowercase. A rule belongs here only if a
// page that writes about the thing does not carry the literals.
var bodyRules = []struct {
	signal Signal
	when   when
	groups [][]string
}{
	// Remote access. These are also matched against a redirect's Location,
	// which is all a gateway answers "/" with.
	{SignalRemoteAccess, always, [][]string{{
		"/global-protect/", "/remote/fgt_lang", "/remote/logincheck", "/remote/login", "/dana-na/",
		"/+cscoe+/", "/+cscou+/", "/vpn/js/rdx", "/vpn/index.html", "/logon/logonpoint",
		"/rdweb/", "/my.policy", "/owa/auth", "/guacamole/", "/sslvpn/", "/portal/webclient/",
	}}},
	{SignalDevice, always, [][]string{{"/doc/page/login.asp", "/webfig/", "/hp/device/", "/cgi/login.cgi"}}},

	// Debug pages and runtime errors, beside modkit.BodyHasStackTrace.
	{SignalDebugError, onError, [][]string{{"seeing this error because you have"}, {"debug = true"}}},
	{SignalDebugError, onError, [][]string{{"werkzeug debugger"}}},
	{SignalDebugError, onError, [][]string{{"window.ignite(", "flare-client", "filp/whoops", `class="whoops`, "whoops container"}}},
	{SignalDebugError, onError, [][]string{{"action controller: exception caught", "actioncontroller::", "activerecord::", "better_errors", "__web_console"}}},
	{SignalDebugError, onError, [][]string{{"server error in '"}, {"stack trace:", "source error:", "exception details:"}}},
	{SignalDebugError, onError, [][]string{{"<br> &nbsp; &nbsp;at ", "symfony exception", "plug.debugger", "play-error-page"}}},
	{SignalDebugError, always, [][]string{{"fatal error</b>:", "parse error</b>:", "warning</b>:"}, {"on line <b>"}}},
	{SignalDebugError, always, [][]string{{"sf-toolbar-", `id="djdebug"`, `id="djdebugtoolbar"`, "phpdebugbar.debugbar"}}},

	// Diagnostic endpoints.
	{SignalDiagnostics, always, [][]string{{"phpinfo()</title>"}, {`class="p">php version`, "configure command"}}},
	{SignalDiagnostics, always, [][]string{{`"_links"`}, {`/actuator"`, `/actuator/health`, `/actuator/env`}}},
	{SignalDiagnostics, always, [][]string{{"<h1>apache server status for", "<h1>apache server information"}}},
	{SignalDiagnostics, onText, [][]string{{"# help "}, {"# type "}}},
	{SignalDiagnostics, always, [][]string{{"/debug/pprof/"}, {"full goroutine stack dump"}}},

	// Files that should not be served.
	{SignalSensitiveFile, onText, [][]string{{"repositoryformatversion ="}}},
	{SignalSensitiveFile, onText, [][]string{{"db_password=", "app_key=base64:", "aws_secret_access_key=", "database_url="}}},
	{SignalSensitiveFile, onText, [][]string{{"-----begin rsa private key", "-----begin openssh private key", "-----begin private key", "-----begin ec private key"}}},
	{SignalSensitiveFile, onText, [][]string{{"-- mysql dump", "-- mariadb dump", "-- postgresql database dump"}}},

	// APIs of infrastructure products that answer "/" with JSON.
	{SignalConsole, onText, [][]string{{`"kind":"status"`, `"kind": "status"`}, {`"apiversion":"v1"`, `"apiversion": "v1"`}}},
	{SignalConsole, onText, [][]string{{`"couchdb":"welcome"`, `"docker-distribution-api-version"`}}},
	{SignalAPIDocs, onText, [][]string{{`"openapi"`, `"swagger"`}, {`"info"`, `"paths"`}}},

	// A hosting provider's "nobody has claimed this name".
	{SignalUnclaimed, onError, [][]string{{
		"<code>nosuchbucket</code>", "there isn't a github pages site here",
		"herokucdn.com/error-pages/no-such-app", "fastly error: unknown domain",
	}}},
	// An application server that is up and has no route here.
	{SignalFrameworkError, onError, [][]string{{"whitelabel error page", "<pre>cannot get /", "<h3>apache tomcat/", "error 404--not found"}}},

	{SignalParked, always, [][]string{{
		"sedoparking.com", "parkingcrew.net", "bodis.com/", "parklogic.com", "d38psrni17bvxu.cloudfront.net",
		"afternic.com/forsale", "hugedomains.com/domain_profile", "above.com/marketplace", "window.park = \"",
	}}},
	{SignalParked, onStub, [][]string{{
		"domain is parked", "domain may be for sale", "buy this domain", "domain is for sale", "parked free, courtesy of",
	}}},
	{SignalDefaultPage, onStub, [][]string{{"<h1>it works!</h1>", "iisstart.png", "/cgi-sys/defaultwebpage.cgi", "nginx web server is successfully installed"}}},
	{SignalMaintenance, onStub, [][]string{{"under maintenance", "undergoing maintenance", "be right back", "be back soon"}}},
}

// sensitiveNames are the parts of file names that make a directory or bucket
// listing worth opening first. They are looked at only on a listing.
var sensitiveNames = []string{
	".sql", ".env", ".bak", ".pem", ".key", ".git/", ".svn/", ".zip", ".tar", ".tgz", ".7z", ".rar", ".kdbx",
	".pfx", ".p12", ".config", ".htpasswd", "id_rsa", "backup", "passwd", "password", "credential", "secret", "dump",
}

// stackTraceNeedles are literals of which modkit.StackTracePatterns' matches
// always contain one, so an error page without any skips the regexes.
// TestStackTraceNeedles holds the two together.
var stackTraceNeedles = []string{
	"traceback (most recent call last)", "goroutine ", ".java:", ".js:", ".ts:", ".mjs:", ".cjs:", ":line", ": line", ".rb:", ".php(",
}

// proseMarkers are what a published article or a CMS page declares about itself
// and a product's own UI does not. Such a page is never recognized by its title
// or by product markers.
var proseMarkers = []string{
	`property="og:`, `property='og:`, `name="generator"`, "name=generator", "name='generator'",
	"wp-content/", "<article", `"@type":"article"`, `"@type":"blogposting"`, `"@type":"newsarticle"`,
	`"@type":"techarticle"`, `"@type": "article"`, `"@type": "blogposting"`, `"@type": "techarticle"`,
}

// loginMarkers show that a product page is its login screen, beside a password
// input.
var loginMarkers = []string{"j_username", "login?from", "current-password", `"issignedin":false`}

// The literals the page-shape signals use.
const (
	needleLink      = "<a " // literal 0: the one Scan counts
	needleTitle     = "<title"
	needleForm      = "<form"
	needleSourceMap = "sourcemappingurl="
)

var (
	documentNeedles = []string{"<html", "<!doctype html", "<body"}
	inputNeedles    = []string{"<input", "<textarea", "<select"}
	fileNeedles     = []string{`type="file"`, "type='file'", "type=file"}
	managerNeedles  = []string{"/manager/html", "/manager/status", "/host-manager/html"}
	bucketNeedles   = []string{"<listbucketresult", "<enumerationresults", "storage#objects"}
)

// compiledRule is a bodyRule over needle numbers.
type compiledRule struct {
	signal Signal
	when   when
	groups []needleset.Hits
}

// titlePhrase is one titleRules phrase, filed under its first byte.
type titlePhrase struct {
	text   string
	match  titleMatch
	signal Signal
}

// pageIndex is every table compiled over one needleset.
type pageIndex struct {
	set      *needleset.Set
	consoles *dashboardsig.ConsoleMatcher
	rules    []compiledRule
	titles   [256][]titlePhrase
	// products are the partIsProduct phrases, which a part need not start with.
	products []titlePhrase

	title, form, sourceMap                             int
	document, input, file, password, apiDoc            needleset.Hits
	prose, login, listing, bucket, sensitive, stack    needleset.Hits
	spa, spaDocument, manager, ruleAny, remote, wafAny needleset.Hits
	// wafHeaders are the headers that mark a block on a success status, and
	// wafUngated is set when the WAF table holds a success-status row that
	// neither a header nor a literal can stand in for.
	wafHeaders []string
	wafUngated bool
}

var pages = buildPageIndex()

func buildPageIndex() *pageIndex {
	x := &pageIndex{}
	literals := []string{needleLink}
	numbers := map[string]int{needleLink: 0}
	intern := func(l string) int {
		n, ok := numbers[l]
		if !ok {
			n = len(literals)
			numbers[l] = n
			literals = append(literals, l)
		}
		return n
	}
	internAll := func(ls []string) []int {
		out := make([]int, len(ls))
		for i, l := range ls {
			out[i] = intern(l)
		}
		return out
	}
	// Masks are built once the set's width is known.
	var finish []func(words int)
	mask := func(dst *needleset.Hits, ls ...string) {
		ids := internAll(ls)
		finish = append(finish, func(words int) { *dst = hitsOf(words, ids) })
	}

	x.title, x.form, x.sourceMap = intern(needleTitle), intern(needleForm), intern(needleSourceMap)
	mask(&x.document, documentNeedles...)
	mask(&x.input, inputNeedles...)
	mask(&x.file, fileNeedles...)
	mask(&x.password, passwordInputMarkers...)
	mask(&x.apiDoc, apiDocMarkers...)
	mask(&x.prose, proseMarkers...)
	mask(&x.login, loginMarkers...)
	mask(&x.listing, dirListingHints...)
	mask(&x.bucket, bucketNeedles...)
	mask(&x.sensitive, sensitiveNames...)
	mask(&x.stack, stackTraceNeedles...)
	mask(&x.manager, managerNeedles...)
	mask(&x.spa, dashboardsig.SPAShellMarkers()...)
	mask(&x.spaDocument, "<html", "<!doctype html", "<div")

	add := func(signal Signal, w when, groups [][]string) {
		ids := make([][]int, len(groups))
		for i, g := range groups {
			ids[i] = internAll(g)
		}
		finish = append(finish, func(words int) {
			r := compiledRule{signal: signal, when: w}
			for _, g := range ids {
				r.groups = append(r.groups, hitsOf(words, g))
			}
			// The first group gates the rule, so it gates the whole table too.
			for _, id := range ids[0] {
				x.ruleAny.Add(id)
			}
			if signal == SignalRemoteAccess {
				for _, id := range ids[0] {
					x.remote.Add(id)
				}
			}
			x.rules = append(x.rules, r)
		})
	}
	finish = append(finish, func(words int) {
		x.ruleAny, x.remote = make(needleset.Hits, words), make(needleset.Hits, words)
	})
	for _, r := range bodyRules {
		add(r.signal, r.when, r.groups)
	}
	for _, ui := range apidocsig.DocUIs {
		add(SignalAPIDocs, always, ui.Groups)
	}
	for _, ide := range apidocsig.GraphQLIDEs {
		// An IDE's display name is what an article about it says; its asset and
		// element names are not.
		var markers []string
		for _, m := range ide.Markers {
			if !strings.Contains(m, " ") && !strings.HasPrefix(m, ">") {
				markers = append(markers, strings.ToLower(m))
			}
		}
		add(SignalAPIDocs, always, [][]string{markers})
	}

	var wafLiterals []string
	for _, row := range waf.Signatures {
		if row.Kind == waf.KindSigPresence || !coversSuccess(row.Match.Status) {
			continue
		}
		switch {
		case row.Match.Header != "":
			x.wafHeaders = append(x.wafHeaders, row.Match.Header)
		case row.Match.BodyOp == waf.OpContains || row.Match.BodyOp == waf.OpIContains:
			wafLiterals = append(wafLiterals, strings.ToLower(row.Match.Body))
		default:
			x.wafUngated = true
		}
	}
	mask(&x.wafAny, wafLiterals...)

	x.consoles = dashboardsig.NewConsoleMatcher(intern)
	x.set = needleset.MustCompile(literals)
	if x.set.Words() > maxWords {
		panic("surface_scoring: too many literals for maxWords")
	}
	for _, f := range finish {
		f(x.set.Words())
	}
	x.consoles.Seal(x.set.Words())

	for _, r := range titleRules {
		for _, p := range r.phrases {
			if r.match == partIsProduct {
				x.products = append(x.products, titlePhrase{text: p, match: r.match, signal: r.signal})
				continue
			}
			x.titles[p[0]] = append(x.titles[p[0]], titlePhrase{text: p, match: r.match, signal: r.signal})
		}
	}
	return x
}

func hitsOf(words int, ids []int) needleset.Hits {
	h := make(needleset.Hits, words)
	for _, id := range ids {
		h.Add(id)
	}
	return h
}

func coversSuccess(statuses []int) bool {
	for _, s := range statuses {
		if s < 400 {
			return true
		}
	}
	return false
}

// maxWords bounds a needleset result so it can live on the stack.
const maxWords = 12

// pageView is one response as the page tables read it.
type pageView struct {
	hits   needleset.Hits
	status int
	html   bool
	links  int
	size   int
	title  string // lowercased, entity-decoded
	prose  bool
}

// stubLinks and stubBytes bound a page with next to nothing on it.
const (
	stubLinks = 10
	stubBytes = 64 << 10
)

func (r *compiledRule) matches(v *pageView) bool {
	switch r.when {
	case onError:
		if v.status < 400 {
			return false
		}
	case onText:
		if v.html {
			return false
		}
	case onStub:
		if v.links >= stubLinks || v.size > stubBytes {
			return false
		}
	}
	for _, g := range r.groups {
		if !v.hits.Any(g) {
			return false
		}
	}
	return true
}

// recognize returns the page-kind signals of v: what the page is, as opposed to
// what shape it has.
func (x *pageIndex) recognize(v *pageView) Signal {
	var out Signal
	if v.hits.Any(x.ruleAny) {
		for i := range x.rules {
			if r := &x.rules[i]; out&r.signal == 0 && r.matches(v) {
				out |= r.signal
			}
		}
	}
	if v.title != "" {
		dashboardsig.TitleParts(v.title, func(part string) bool {
			for _, p := range x.titles[part[0]] {
				if p.matches(part) && (!v.prose || p.signal&anySink != 0) {
					out |= p.signal
				}
			}
			if !v.prose && len(part) <= productTitleBytes {
				for _, p := range x.products {
					if out&p.signal == 0 && dashboardsig.PartIsProduct(part, p.text) {
						out |= p.signal
					}
				}
			}
			return true
		})
	}
	if x.consoles.MatchBody(dashboardsig.ConsolePage{
		Hits: v.hits, Title: v.title, Prose: v.prose, Banner: !v.html && v.size <= bannerBytes,
	}) {
		out |= SignalConsole
	}
	if out&SignalDefaultPage != 0 && v.hits.Any(x.manager) {
		// Tomcat's welcome page links its manager application, which is worth
		// more than the page. SignalConsole lifts the default-page cap.
		out |= SignalConsole
	}
	if v.links >= 2*stubLinks {
		// A headline on a full page, such as a cinema's "Coming soon".
		out &^= SignalMaintenance
	}
	return out
}

func (p titlePhrase) matches(part string) bool {
	if !strings.HasPrefix(part, p.text) {
		return false
	}
	rest := part[len(p.text):]
	if p.match == partIs {
		return strings.Trim(rest, " .!…") == ""
	}
	return rest == "" || !isWordByte(rest[0])
}

func isWordByte(c byte) bool { return c >= 'a' && c <= 'z' || c >= 0x80 }

const (
	// bannerBytes is the largest body read as a product's plain banner.
	bannerBytes = 4 << 10
	// titleScanBytes bounds the search for <title>, titleBytes the title.
	titleScanBytes = 64 << 10
	titleBytes     = 256
	// productTitleBytes is the longest title part that can be a product name
	// and a few UI words.
	productTitleBytes = 48
)

// pageTitle returns the lowercased text of the first <title> in body.
func pageTitle(body []byte) string {
	if len(body) > titleScanBytes {
		body = body[:titleScanBytes]
	}
	for i := 0; i+len(needleTitle) < len(body); i++ {
		if body[i] != '<' || body[i+1]|0x20 != 't' || !strings.EqualFold(string(body[i:i+len(needleTitle)]), needleTitle) {
			continue
		}
		rest := body[i+len(needleTitle):]
		open := bytes.IndexByte(rest, '>')
		if open < 0 {
			return ""
		}
		rest = rest[open+1:]
		if end := bytes.IndexByte(rest, '<'); end >= 0 {
			rest = rest[:end]
		}
		if len(rest) > titleBytes {
			rest = rest[:titleBytes]
		}
		t := string(rest)
		if strings.IndexByte(t, '&') >= 0 {
			t = html.UnescapeString(t)
		}
		return strings.TrimSpace(strings.ToLower(strings.ReplaceAll(t, "’", "'")))
	}
	return ""
}
