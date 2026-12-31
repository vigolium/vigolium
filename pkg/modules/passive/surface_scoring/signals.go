package surface_scoring

import (
	"bytes"
	"math/bits"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/vigolium/vigolium/pkg/authsig"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/modules/infra"
	"github.com/vigolium/vigolium/pkg/modules/infra/dashboardsig"
	"github.com/vigolium/vigolium/pkg/modules/modkit"
	"github.com/vigolium/vigolium/pkg/needleset"
	"github.com/vigolium/vigolium/pkg/storagesig"
)

// Signal is a set of attack-surface facts about one record, one bit each. What
// each bit is worth is in signalTable; the score is computed from the set alone,
// so it is reproducible from the record.
type Signal uint64

const (
	// -- Input surface: can an active module act on this record at all? --

	// SignalHasInput - the OBSERVED request carried client-supplied input: a query
	// string or a body. Attacker-actionable immediately, which is what makes it
	// the strongest single predictor in the set.
	SignalHasInput Signal = 1 << iota
	// SignalAdvertisedInput - the response reveals input surface the observed
	// request did not exercise: an Allow / Access-Control-Allow-Methods listing a
	// mutating method, or form markup in the body.
	//
	// Its own bit rather than folded into SignalHasInput. A probe sends one bare
	// GET per host, so without this the input axis would be dead on exactly the
	// corpus that most needs ranking - but "<form> somewhere on the page" is true
	// of most HTML documents, and merging the two would have made the strong
	// predictor near-constant on an HTML corpus. That is the same defect the
	// SignalAuthBearing and SignalDynamic comments below describe avoiding.
	SignalAdvertisedInput
	// SignalStateChanging - a method that mutates (POST/PUT/PATCH/DELETE).
	// Drives access-control, CSRF and mass-assignment surface.
	SignalStateChanging
	// SignalUpload - the request is a file upload (multipart) or the response
	// offers one (a file input). Its own vulnerability class.
	SignalUpload

	// -- Context: does the stack or auth posture raise the odds? --

	// SignalTechStack - the host has at least one detected technology stack.
	// Host-scoped, so it is resolved at flush rather than per record (see Module).
	SignalTechStack
	// SignalLegacyStack - the path ends in a server-executed extension of an
	// older generation (.php, .jsp, .do, .aspx, .cgi...). These map a file
	// directly to a handler, predate framework-level defaults, and are what the
	// Struts/PHP/ASP.NET module families exist for.
	SignalLegacyStack
	// SignalAuthBearing - the exchange carries identity: an Authorization header,
	// or a session cookie in either direction.
	//
	// Deliberately NOT "any cookie". A CDN sets __cf_bm and an analytics tag sets
	// _ga on essentially every response they front, so crediting any Set-Cookie
	// made this bit near-constant on a CDN-fronted corpus - a constant added to
	// every score, which changes no ordering and costs a signal slot.
	SignalAuthBearing
	// SignalAuthSurface - the exchange advertises an authentication boundary: a
	// WWW-Authenticate challenge, a password input, or a redirect into an SSO /
	// OAuth / SAML flow.
	//
	// Distinct from SignalAuthBearing, which is about a session already in hand.
	// A host with accounts is a host with access-control surface, and on a sweep
	// a login page is the single most informative thing a bare GET can return.
	SignalAuthSurface
	// SignalNonStandardPort - the endpoint answers on a port other than 80/443.
	// On a host list this is disproportionately a dev, admin, or internal service
	// that was never meant to be reachable.
	SignalNonStandardPort

	// -- Shape: what does the response look like? --

	// SignalRichHTML - an HTML document carrying interactive or navigational
	// substance (form inputs, or a real set of links).
	SignalRichHTML
	// SignalSPA - the response is a single-page-app shell.
	SignalSPA
	// SignalJSON - the response body is JSON.
	SignalJSON
	// SignalResponsive - the application answered: not a WAF/CDN edge block, and
	// either a success status or an error verbose enough to leak a stack trace.
	SignalResponsive

	// -- Posture: what do the headers say about the origin behind the edge? --

	// SignalDynamic - the response is origin-rendered or personalized rather than
	// served from an edge cache: an explicit no-store/private/no-cache, or a Vary
	// on Cookie/Authorization, and not a cache hit.
	//
	// Positive evidence only. "No cache headers at all" is the majority case and
	// crediting it would make the bit another near-constant; what earns the point
	// is the origin explicitly saying this response is per-request.
	SignalDynamic
	// SignalPermissiveCORS - the response opts into cross-origin reads: an
	// Access-Control-Allow-Origin of "*" or "null", or any allowed origin
	// combined with Access-Control-Allow-Credentials. A specific allowlisted
	// origin without credentials is normal configuration and earns nothing.
	SignalPermissiveCORS
	// SignalLeakedInternals - the response exposes something about the origin it
	// did not mean to: a source map reference, a directory listing, an
	// origin/dev-server banner, or a debug/version header.
	SignalLeakedInternals
	// SignalAPISurface - the endpoint presents as a programmatic API beyond
	// merely returning JSON: rate-limit or gateway headers, an API/GraphQL path,
	// or an OpenAPI/Swagger/GraphiQL document.
	SignalAPISurface

	// -- Page kind: what is it? Set by the tables in pages.go. --

	// SignalConsole - an admin tool or infrastructure product: the
	// dashboardsig catalog, plus the management UIs in pages.go.
	SignalConsole
	// SignalOpenConsole - SignalConsole, answering 200 with content and no sign
	// of a login. A single-page-app shell does not earn it: the same shell is
	// served to everyone and the login is behind it.
	SignalOpenConsole
	// SignalDebugError - a stack trace, or a framework's debug page.
	SignalDebugError
	// SignalDirListing - a generated directory or bucket listing.
	SignalDirListing
	// SignalSensitiveListing - SignalDirListing that names a dump, a backup, a
	// key or a credentials file.
	SignalSensitiveListing
	// SignalSensitiveFile - the body is a file that should not be served: a
	// .git/config, an env file, a private key, a database dump.
	SignalSensitiveFile
	// SignalDiagnostics - phpinfo, Spring actuator, server-status, metrics, pprof.
	SignalDiagnostics
	// SignalAPIDocs - an API description document, its UI, or a GraphQL IDE.
	SignalAPIDocs
	// SignalRemoteAccess - a VPN, remote desktop or webmail gateway.
	SignalRemoteAccess
	// SignalDevice - the panel of a printer, camera, router, NAS or BMC.
	SignalDevice
	// SignalUnclaimed - a hosting provider saying the name behind this host is
	// not claimed.
	SignalUnclaimed
	// SignalFrameworkError - an application server's own error page: the
	// application is up and has no route here.
	SignalFrameworkError
	// SignalAdminHint - the hostname, the path or the title names an
	// administrative or non-production place.
	SignalAdminHint

	// -- Sinks: nothing here to look at. These cap the score. --

	// SignalEdgeBlock - a WAF or CDN block, challenge, or "origin unreachable".
	SignalEdgeBlock
	// SignalParked - a parked or for-sale domain.
	SignalParked
	// SignalDefaultPage - a web server's untouched welcome page.
	SignalDefaultPage
	// SignalMaintenance - a maintenance or coming-soon page.
	SignalMaintenance
	// SignalNotFound - a 404 or 410, or a page titled as one.
	SignalNotFound
	// SignalErrorPage - any other error status with nothing to read in it.
	SignalErrorPage
	// SignalEmpty - a success with no body.
	SignalEmpty
	// SignalStaticAsset - a script, style, image, font or archive.
	SignalStaticAsset

	// signalSentinel must stay LAST: it is the bit after the final signal.
	signalSentinel
)

// allSignalBits has every defined signal bit set.
const allSignalBits = signalSentinel - 1

// signalRow is what one signal is worth and what it is called.
type signalRow struct {
	bit    Signal
	points int
	reason string
}

// signalTable is the whole scoring model. The score is the sum of the points of
// the signals present, at most maxScore, then lowered by sinkTable.
//
// How the points were chosen. A sweep sends one bare GET per host, so what the
// page IS decides its place: 25 points and up. A scan's records carry input,
// which is worth more than any shape: SignalHasInput alone outweighs everything
// an ordinary page can earn, so an endpoint that takes parameters is ahead of
// one that does not. Everything else separates pages of the same kind.
//
// The order is the order reasons are listed in: what matters most first.
// TestArchetypeOrder holds the outcomes this table is meant to have.
var signalTable = []signalRow{
	{SignalDebugError, 55, "debug-error"},
	{SignalSensitiveFile, 55, "sensitive-file"},
	{SignalDiagnostics, 45, "diagnostics"},
	{SignalAPIDocs, 35, "api-docs"},
	{SignalRemoteAccess, 35, "remote-access"},
	{SignalOpenConsole, 32, "open-console"}, // on top of admin-console
	{SignalSensitiveListing, 30, "sensitive-files-listed"},
	{SignalHasInput, 30, "input"},
	{SignalUnclaimed, 30, "unclaimed-resource"},
	{SignalConsole, 25, "admin-console"},
	{SignalDirListing, 25, "directory-listing"},
	{SignalDevice, 25, "device-panel"},
	{SignalAuthSurface, 20, "login"},
	{SignalUpload, 20, "file-upload"},
	{SignalStateChanging, 15, "state-changing"},
	{SignalFrameworkError, 12, "app-server-error"},
	{SignalAdminHint, 12, "admin-hint"},
	{SignalAPISurface, 10, "api"},
	{SignalJSON, 10, "json"},
	{SignalResponsive, 8, "answers"},
	{SignalLegacyStack, 6, "legacy-handler"},
	{SignalSPA, 6, "spa"},
	{SignalAuthBearing, 5, "session"},
	{SignalAdvertisedInput, 5, "form-or-method"},
	{SignalLeakedInternals, 5, "leaked-internals"},
	{SignalNonStandardPort, 4, "nonstandard-port"},
	{SignalPermissiveCORS, 4, "open-cors"},
	{SignalTechStack, 3, "known-stack"},
	{SignalRichHTML, 3, "links-or-inputs"},
	{SignalDynamic, 2, "dynamic"},
}

// sinkRow caps the score of a record that has nothing to look at.
type sinkRow struct {
	bit    Signal
	reason string
	cap    int
	// inputCap is the cap for a request that carried input: the response is
	// poor, but the endpoint takes parameters. maxScore means no cap.
	inputCap int
	// unless lists the signals that make the cap wrong: a debug page is a 404
	// or a 500 too.
	unless Signal
}

const maxScore = 100

// findings are the signals that make a page worth opening whatever its status.
const findings = SignalConsole | SignalDebugError | SignalDirListing | SignalSensitiveFile |
	SignalDiagnostics | SignalAPIDocs | SignalRemoteAccess | SignalDevice | SignalUnclaimed | SignalFrameworkError

var sinkTable = []sinkRow{
	{SignalEdgeBlock, "edge-block", 2, 20, 0},
	{SignalParked, "parked", 3, 3, 0},
	{SignalEmpty, "empty", 4, maxScore, findings | SignalAuthSurface},
	{SignalNotFound, "not-found", 5, 20, findings | SignalAuthSurface | SignalJSON},
	{SignalDefaultPage, "default-page", 6, 6, findings},
	{SignalErrorPage, "error-page", 7, maxScore, findings | SignalAuthSurface | SignalJSON},
	{SignalMaintenance, "maintenance", 8, 20, findings},
	{SignalStaticAsset, "static-asset", 10, 15, findings},
}

// anySink has every sink bit set.
const anySink = SignalEdgeBlock | SignalParked | SignalDefaultPage | SignalMaintenance |
	SignalNotFound | SignalErrorPage | SignalEmpty | SignalStaticAsset

// richHTMLMinAnchors is how many <a > tags an HTML document needs to count as
// navigationally rich when it carries no form inputs. A single "back to home"
// link is not surface; a nav bar is.
const richHTMLMinAnchors = 5

// Body windows. A page says what it is in its head, so a large body is read at
// its two ends: the head, and a tail for what sits last (a source map comment,
// a form under a long page). A JSON document names itself in its first keys.
const (
	bodyHeadBytes = 96 << 10
	bodyTailBytes = 16 << 10
	jsonHeadBytes = 4 << 10
)

// legacyHandlerExtensions are path extensions that name a server-executed
// handler from an older application generation. Deliberately NOT included:
// .js/.ts (client-side), .html/.htm (static), and .json/.xml (data), none of
// which imply a server-side execution model. Mirrors the shape of
// modkit.HasStaticAssetExtension.
var legacyHandlerExtensions = []string{
	".php", ".php3", ".php4", ".php5", ".php7", ".phtm", ".phtml", ".phps",
	".asp", ".aspx", ".asmx", ".ashx", ".axd",
	".jsp", ".jspx", ".jspa", ".jsf", ".do", ".action",
	".cfm", ".cfml",
	".cgi", ".pl", ".shtml",
}

// legacyHandlerPathInfoPrefixes is legacyHandlerExtensions with a trailing
// slash, for the PATH_INFO form (/index.php/users/1). Built once: concatenating
// inside the match loop cost 24 throwaway allocations on every record scanned.
var legacyHandlerPathInfoPrefixes = func() []string {
	out := make([]string, len(legacyHandlerExtensions))
	for i, ext := range legacyHandlerExtensions {
		out[i] = ext + "/"
	}
	return out
}()

// mutatingMethods are the methods that, when advertised by a response, mean the
// endpoint accepts input the observed request did not send.
var mutatingMethods = []string{"post", "put", "patch", "delete"}

// originServerBanners are Server values that name an application server or
// development server directly, meaning the response came from an origin rather
// than from a CDN or hardened reverse proxy. Matched as lowercase substrings;
// "thin/" and "php-cli" carry their separator so they cannot match inside an
// unrelated word.
var originServerBanners = []string{
	"werkzeug", "gunicorn", "jetty", "webrick", "puma", "thin/", "tornado",
	"kestrel", "hypercorn", "uvicorn", "waitress", "sinatra", "rack",
	"mongrel", "jboss", "glassfish", "weblogic", "development server",
	"simplehttp", "php-cli",
}

// debugHeaders leak a framework version or an internal identifier by their mere
// presence. Kept tight on purpose: X-Powered-By is common enough on PHP and
// Express corpora to behave like a constant, so it is not here.
var debugHeaders = []string{
	"X-Debug-Token", "X-Debug-Token-Link", "X-AspNet-Version",
	"X-AspNetMvc-Version", "X-Backend-Server", "X-Symfony-Profiler",
}

// apiHeaderPrefixes are response-header name prefixes that mark a programmatic
// API: client-visible rate limiting, or an API gateway announcing itself.
var apiHeaderPrefixes = []string{
	"x-ratelimit-", "ratelimit-", "x-rate-limit-",
	"x-api-version", "x-kong-", "x-envoy-upstream-", "x-amzn-requestid",
}

// apiPathMarkers are lowercase request-path substrings that name an API route.
// Version segments (/v1/, /v2/) are deliberately absent: they appear in docs and
// asset paths often enough to be noise.
var apiPathMarkers = []string{"/api/", "/graphql", "/odata", "/jsonrpc", "/rest/"}

// apiDocMarkers show that a page or a JSON document refers to an interface
// description. SignalAPIDocs, which says it is one, asks for more.
var apiDocMarkers = []string{`"openapi"`, `"swagger"`, "swagger-ui"}

// dirListingHints are the cheap pre-gate for a directory listing: enough to
// decide whether modkit.DetectDirectoryListingServer's fuller (and pricier)
// analysis is worth running on this body.
var dirListingHints = []string{"index of ", "directory listing for ", "<title>directory:"}

// passwordInputMarkers are the three ways a password field is written in the
// wild, mirroring hasFileInput's quoting variants.
var passwordInputMarkers = []string{
	`type="password"`, "type='password'", "type=password",
}

// Score converts a signal set to the stored surface score.
func (s Signal) Score() int {
	sum := 0
	for rest := uint64(s); rest != 0; rest &= rest - 1 {
		sum += signalPoints[bits.TrailingZeros64(rest)]
	}
	sum = min(sum, maxScore)
	if s&anySink != 0 {
		for i := range sinkTable {
			sum = min(sum, sinkTable[i].limit(s))
		}
	}
	return sum
}

// limit is the most a record with these signals can score because of this sink.
func (r *sinkRow) limit(s Signal) int {
	switch {
	case s&r.bit == 0 || s&r.unless != 0:
		return maxScore
	case s&(SignalHasInput|SignalStateChanging) != 0:
		return r.inputCap
	}
	return r.cap
}

// signalPoints is signalTable's points by bit number.
var signalPoints = func() (out [64]int) {
	for _, r := range signalTable {
		out[bits.TrailingZeros64(uint64(r.bit))] = r.points
	}
	return out
}()

// Reasons names the signals behind Score: the sinks that capped it, then what
// earned points, most points first. The slice is shared between callers and must
// not be modified.
func (s Signal) Reasons() []string {
	if s == 0 {
		return nil
	}
	if v, ok := reasonsMemo.Load(s); ok {
		return v.([]string)
	}
	out := make([]string, 0, bits.OnesCount64(uint64(s)))
	for i := range sinkTable {
		if r := &sinkTable[i]; r.limit(s) < maxScore {
			out = append(out, r.reason)
		}
	}
	for _, r := range signalTable {
		if s&r.bit != 0 {
			out = append(out, r.reason)
		}
	}
	reasonsMemo.Store(s, out)
	return out
}

// reasonsMemo keeps one slice per distinct signal set. A scan of any size has a
// few hundred.
var reasonsMemo sync.Map // Signal -> []string

// recordSignals computes the signals derivable from the record itself. The
// host-scoped SignalTechStack is deliberately NOT computed here: under
// ParallelPassive every eligible passive module for one record runs
// concurrently, so reading the tech registry at this point races the very
// fingerprint module that would populate it. Returns 0 when there is no
// response, which cannot earn any signal.
func recordSignals(item *httpmsg.HttpRequestResponse, host string, scanCtx *modkit.ScanContext) Signal {
	return RecordSignals(item, func() modkit.ContentClass {
		if scanCtx == nil {
			return modkit.ContentClassUnknown
		}
		return scanCtx.ContentClass.Get(host)
	})
}

// IngestScore is the record-scoped surface score and its reasons computed at
// ingest, before any module ran: the record writer stamps them so a fresh scan's
// assessment order (risk_score DESC, surface_score DESC) is not merely
// chronological. The passive module re-scores at flush with the host-scoped tech
// signal added, which can only raise it.
func IngestScore(item *httpmsg.HttpRequestResponse) (int, []string) {
	s := RecordSignals(item, nil)
	return s.Score(), s.Reasons()
}

// RecordSignals is the pure record-scoped signal computation. hostClass, when
// non-nil, resolves the host's content class for a record whose own
// Content-Type is indeterminate.
func RecordSignals(item *httpmsg.HttpRequestResponse, hostClass func() modkit.ContentClass) Signal {
	if item == nil {
		return 0
	}
	req := item.Request()
	resp := item.Response()
	if req == nil || resp == nil {
		return 0
	}

	// -- request --

	// Path() includes any query string. Go's ToLower returns the input unchanged
	// for an all-lowercase ASCII string, so the common case costs nothing.
	path, query, _ := strings.Cut(strings.ToLower(req.Path()), "?")
	getOnly := !isStateChanging(req.Method())

	var out Signal
	if query != "" || len(req.Body()) > 0 {
		out |= SignalHasInput
	}
	if !getOnly {
		out |= SignalStateChanging
	}
	if hasLegacyHandlerExtension(path) {
		out |= SignalLegacyStack
	}
	if isMultipartRequest(req) {
		out |= SignalUpload
	}
	if isNonStandardPort(req) {
		out |= SignalNonStandardPort
	}
	if hostNamesAdmin(req) || pathNamesAdmin(path) {
		out |= SignalAdminHint
	}

	// -- response head --
	//
	// One walk over the headers answers every question about them.
	status := resp.StatusCode()
	hdr := scanHeaders(resp.Headers())
	out |= hdr.signals
	if hasAPIPath(path) {
		out |= SignalAPISurface
	}
	if out&SignalAuthBearing == 0 && (req.Header("Authorization") != "" || hasSessionCookieHeader(req.Header("Cookie"))) {
		out |= SignalAuthBearing
	}
	if hdr.location != "" && locationIsLogin(hdr.location) {
		out |= SignalAuthSurface
	}

	class := modkit.ClassifyContentType(hdr.contentType)
	if class == modkit.ContentClassUnknown && hostClass != nil {
		// The record's own Content-Type is indeterminate - fall back to the host's
		// root class, the same two-tier resolution the executor's content-class
		// gate uses (see Executor.passesContentClassFilter).
		class = hostClass()
	}

	// -- body --

	body := resp.Body()
	var buf [maxWords]uint64
	view := pageView{
		hits:   buf[:pages.set.Words()],
		status: status,
		html:   class == modkit.ContentClassHTML,
		size:   len(body),
	}
	script := isScriptOrStyle(hdr.contentType)
	switch {
	case class == modkit.ContentClassBinary:
	case script:
		// A bundle quotes markup without rendering it. Its one fact of its own is
		// the source map comment on its last line.
		var tail [maxWords]uint64
		hits := needleset.Hits(tail[:pages.set.Words()])
		pages.set.Scan(body[max(0, len(body)-bodyTailBytes/4):], hits)
		if hits.Has(pages.sourceMap) {
			out |= SignalLeakedInternals
		}
	case class == modkit.ContentClassJSON:
		pages.set.Scan(body[:min(len(body), jsonHeadBytes)], view.hits)
		out |= SignalJSON
	default:
		view.links = scanPage(body, view.hits)
		view.html = view.html || view.hits.Any(pages.document)
		if view.html && view.hits.Has(pages.title) {
			view.title = pageTitle(body)
		}
		view.prose = view.hits.Any(pages.prose)
		out |= shapeSignals(&view, class)
	}
	if hdr.location != "" {
		// A gateway answers "/" with nothing but the path of its login page.
		var loc [maxWords]uint64
		hits := needleset.Hits(loc[:pages.set.Words()])
		pages.set.Scan([]byte(hdr.location), hits)
		if hits.Any(pages.remote) {
			out |= SignalRemoteAccess
		}
	}

	// -- page kind --

	if view.hits.Any(pages.apiDoc) {
		out |= SignalAPISurface
	}
	out |= pages.recognize(&view)
	if out&SignalAPIDocs != 0 {
		out |= SignalAPISurface
	}
	out |= listingSignals(resp, &view)
	if status >= 400 && out&SignalDebugError == 0 && view.hits.Any(pages.stack) &&
		modkit.BodyHasStackTrace(resp.BodyToString()) {
		out |= SignalDebugError
	}
	if out&SignalAdminHint == 0 && !view.prose && titleNamesAdmin(view.title) {
		out |= SignalAdminHint
	}
	if out&SignalConsole != 0 {
		if out&SignalAuthSurface == 0 && (view.hits.Any(pages.login) || pathIsLogin(path)) {
			out |= SignalAuthSurface
		}
		if status == 200 && len(body) > 0 && out&(SignalAuthSurface|SignalSPA|SignalDefaultPage) == 0 {
			out |= SignalOpenConsole
		}
	}

	// -- did the application answer? --

	switch {
	case isEdgeAnswer(resp, status, hdr, &view):
		out |= SignalEdgeBlock
	case status >= 200 && status < 400:
		if len(body) > 0 || hdr.location != "" && out&SignalAuthSurface != 0 {
			out |= SignalResponsive
		}
	case out&SignalDebugError != 0, status == 401 && hdr.signals&SignalAuthSurface != 0:
		// An error that prints its stack, or a challenge, is the application
		// talking.
		out |= SignalResponsive
	}
	switch {
	case status == 404 || status == 410:
		out |= SignalNotFound
	case status >= 400 && status != 401:
		out |= SignalErrorPage
	case status >= 200 && status < 300 && len(bytes.TrimSpace(body[:min(len(body), 64)])) == 0 && len(body) <= 64:
		out |= SignalEmpty
	}
	if getOnly && class != modkit.ContentClassHTML && (script || modkit.HasStaticAssetExtension(path)) {
		out |= SignalStaticAsset
	}
	return out
}

// scanPage finds every literal in a page and returns how many links it has. A
// body longer than the two windows is read at its ends only.
func scanPage(body []byte, hits needleset.Hits) int {
	if len(body) <= bodyHeadBytes+bodyTailBytes {
		return pages.set.Scan(body, hits)
	}
	return pages.set.Scan(body[:bodyHeadBytes], hits) + pages.set.Scan(body[len(body)-bodyTailBytes:], hits)
}

// shapeSignals reads the signals about a page's markup.
func shapeSignals(v *pageView, class modkit.ContentClass) Signal {
	var out Signal
	if class == modkit.ContentClassHTML && isRichHTML(v) {
		out |= SignalRichHTML
	}
	if v.hits.Any(pages.spa) && v.hits.Any(pages.spaDocument) {
		out |= SignalSPA
	}
	if v.hits.Has(pages.form) {
		out |= SignalAdvertisedInput
	}
	if v.hits.Any(pages.file) {
		out |= SignalUpload
	}
	if v.hits.Any(pages.password) {
		out |= SignalAuthSurface
	}
	if v.hits.Has(pages.sourceMap) {
		out |= SignalLeakedInternals
	}
	return out
}

// listingSignals recognizes a directory or bucket listing. The detectors are the
// shared ones behind the listing modules: they know each server's format and
// reject a content page merely titled "Index of X". Both lowercase the whole
// body, so they run only on a page that carries one of their markers.
func listingSignals(resp *httpmsg.HttpResponse, v *pageView) Signal {
	if v.status >= 400 {
		return 0
	}
	listing := v.hits.Any(pages.listing) && modkit.DetectDirectoryListingServer(resp.BodyToString()) != ""
	if !listing && v.hits.Any(pages.bucket) {
		_, listing = storagesig.StrongListing(resp.BodyToString())
	}
	switch {
	case !listing:
		return 0
	case v.hits.Any(pages.sensitive):
		return SignalDirListing | SignalSensitiveListing
	}
	return SignalDirListing
}

// isEdgeAnswer reports whether the CDN or WAF answered rather than the
// application. The classifier behind modkit.IsEdgeBlockedResponse walks its whole
// table, so a success status asks it only when the response carries something a
// success-status row of that table looks for.
func isEdgeAnswer(resp *httpmsg.HttpResponse, status int, hdr headerScan, v *pageView) bool {
	if status >= 520 && status <= 530 {
		return true // Cloudflare could not reach the origin
	}
	if status < 400 && !pages.wafUngated && !hdr.wafHeader && !v.hits.Any(pages.wafAny) {
		return false
	}
	return modkit.IsEdgeBlockedResponse(resp)
}

// isScriptOrStyle reports whether a Content-Type names a script or a style sheet.
func isScriptOrStyle(contentType string) bool {
	return containsFold(contentType, "javascript") || containsFold(contentType, "ecmascript") || containsFold(contentType, "text/css")
}

// containsAny reports whether haystack contains any of the needles. The needles
// are lowercase literals and haystack must already be lowercased.
func containsAny(haystack string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

// isStateChanging reports whether the method mutates server state. GET and HEAD
// do not; the executor already drops OPTIONS/TRACE/CONNECT upstream.
func isStateChanging(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

// hasLegacyHandlerExtension reports whether the path names a server-executed
// handler of an older generation.
//
// Path() returns the request target from the request line, which INCLUDES any
// query string, so that is trimmed first - otherwise /x.php?next=/a.jsp would be
// judged on the query. The second check catches PATH_INFO routing
// (/index.php/users/1), which is itself a legacy shape worth the point.
func hasLegacyHandlerExtension(path string) bool {
	p := strings.ToLower(path)
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	for i, ext := range legacyHandlerExtensions {
		if strings.HasSuffix(p, ext) || strings.Contains(p, legacyHandlerPathInfoPrefixes[i]) {
			return true
		}
	}
	return false
}

// hasSessionCookieHeader reports whether a request Cookie header carries at
// least one cookie whose name denotes a server-side session.
func hasSessionCookieHeader(header string) bool {
	if header == "" {
		return false
	}
	for pair := range strings.SplitSeq(header, ";") {
		name, _, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok {
			continue
		}
		if infra.IsSessionCookieName(name) {
			return true
		}
	}
	return false
}

// hasAnyPrefixFold reports whether s starts with any of the prefixes,
// case-insensitively and without allocating.
func hasAnyPrefixFold(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if len(s) >= len(p) && strings.EqualFold(s[:len(p)], p) {
			return true
		}
	}
	return false
}

// equalsAnyFold reports whether s equals any of the names, case-insensitively.
func equalsAnyFold(s string, names []string) bool {
	for _, n := range names {
		if strings.EqualFold(s, n) {
			return true
		}
	}
	return false
}

// hasAPIPath reports whether the request path names an API route. lowerPath must
// already be lowercased. It includes any query string, which is harmless here:
// the markers are path shapes that a query cannot plausibly fake.
func hasAPIPath(lowerPath string) bool {
	return containsAny(lowerPath, apiPathMarkers) || strings.HasSuffix(lowerPath, "/api")
}

// isMultipartRequest reports whether the request itself is a file upload. Split
// from hasFileInput so the request half can be decided before any body work.
func isMultipartRequest(req *httpmsg.HttpRequest) bool {
	ct := req.Header("Content-Type")
	return ct != "" && strings.Contains(strings.ToLower(ct), "multipart/form-data")
}

// isRichHTML reports whether an HTML body carries interactive or navigational
// substance: form inputs, or a real set of links.
//
// It deliberately does not use body size: an HTML document whose bulk is an
// inline JS bundle is large and thin at the same time. A JSON or plain-text error
// served as text/html is not a document and earns nothing.
func isRichHTML(v *pageView) bool {
	return v.hits.Any(pages.document) && (v.hits.Any(pages.input) || v.links >= richHTMLMinAnchors)
}

// isNonStandardPort reports whether the endpoint answers somewhere other than
// its scheme's default port, so http on 443 and https on 80 both count.
func isNonStandardPort(req *httpmsg.HttpRequest) bool {
	svc := req.Service()
	return svc != nil && svc.Port() != 0 && svc.Port() != httpmsg.GetDefaultPort(svc.Protocol())
}

// locationIsLogin reports whether a redirect goes into a login or SSO flow.
//
// It asks authsig, which owns the repo's login/IdP URL vocabulary and matches an
// identity provider on the parsed hostname, so a provider named in a query
// string does not count.
func locationIsLogin(location string) bool {
	u, err := url.Parse(location)
	return err == nil && authsig.LooksLikeLoginURL(u)
}

// headerScan is what one walk over the response headers answers.
type headerScan struct {
	signals     Signal
	contentType string
	location    string
	// wafHeader: a header of a success-status row of the WAF table is present.
	wafHeader bool
}

// scanHeaders reads every response header once. The switch is on the name's
// length, which is what tells the names apart cheapest.
func scanHeaders(headers []httpmsg.HttpHeader) headerScan {
	var out headerScan
	var acao, acac string
	var dynamic, cacheHit bool
	for i := range headers {
		name, value := headers[i].Name, headers[i].Value
		if name == "" {
			continue
		}
		switch len(name) {
		case 3:
			if strings.EqualFold(name, "Age") {
				n, err := strconv.Atoi(strings.TrimSpace(value))
				cacheHit = cacheHit || err == nil && n > 0
			}
		case 4:
			if strings.EqualFold(name, "Vary") {
				dynamic = dynamic || containsFold(value, "cookie") || containsFold(value, "authorization")
			}
		case 5:
			if strings.EqualFold(name, "Allow") {
				out.signals |= mutatingMethodSignal(value)
			}
		case 6:
			if strings.EqualFold(name, "Server") {
				out.signals |= serverSignals(value)
			}
		case 7, 14, 15:
			if strings.EqualFold(name, "X-Cache") || strings.EqualFold(name, "X-Cache-Status") || strings.EqualFold(name, "CF-Cache-Status") {
				cacheHit = cacheHit || containsFold(value, "hit")
			}
		case 8:
			if out.location == "" && strings.EqualFold(name, "Location") {
				out.location = value
			}
		case 10:
			if strings.EqualFold(name, "Set-Cookie") {
				if cookie, _, ok := strings.Cut(value, "="); ok && infra.IsSessionCookieName(cookie) {
					out.signals |= SignalAuthBearing
				}
			}
		case 12:
			if out.contentType == "" && strings.EqualFold(name, "Content-Type") {
				out.contentType = value
			}
		case 13:
			if strings.EqualFold(name, "Cache-Control") {
				dynamic = dynamic || containsFold(value, "no-store") || containsFold(value, "private") || containsFold(value, "no-cache")
			}
		case 16:
			if value != "" && strings.EqualFold(name, "WWW-Authenticate") {
				out.signals |= SignalAuthSurface
			}
		case 27:
			if strings.EqualFold(name, "Access-Control-Allow-Origin") {
				acao = strings.TrimSpace(value)
			}
		case 28:
			if strings.EqualFold(name, "Access-Control-Allow-Methods") {
				out.signals |= mutatingMethodSignal(value)
			}
		case 32:
			if strings.EqualFold(name, "Access-Control-Allow-Credentials") {
				acac = strings.TrimSpace(value)
			}
		}
		switch name[0] | 0x20 {
		case 'x', 'r':
			if hasAnyPrefixFold(name, apiHeaderPrefixes) {
				out.signals |= SignalAPISurface
			}
			if equalsAnyFold(name, debugHeaders) {
				out.signals |= SignalLeakedInternals
			}
		}
		if pages.consoles.MatchHeader(name, value) {
			out.signals |= SignalConsole
		}
		if !out.wafHeader && equalsAnyFold(name, pages.wafHeaders) {
			out.wafHeader = true
		}
	}
	// A cache hit vetoes: the edge is handing back an artifact.
	if dynamic && !cacheHit {
		out.signals |= SignalDynamic
	}
	// One allowlisted origin without credentials is ordinary configuration.
	if acao != "" && (strings.EqualFold(acac, "true") || acao == "*" || strings.EqualFold(acao, "null")) {
		out.signals |= SignalPermissiveCORS
	}
	return out
}

// mutatingMethodSignal reads a method list: one that names a method with a body
// means the endpoint takes input the observed request did not send.
func mutatingMethodSignal(methods string) Signal {
	for _, m := range mutatingMethods {
		if containsFold(methods, m) {
			return SignalAdvertisedInput
		}
	}
	return 0
}

// serverSignals reads the Server header: an application or development server
// answering directly, or a device's embedded web server.
func serverSignals(value string) Signal {
	var out Signal
	for _, b := range originServerBanners {
		if containsFold(value, b) {
			out |= SignalLeakedInternals
			break
		}
	}
	for _, b := range deviceServerBanners {
		if containsFold(value, b) {
			return out | SignalDevice
		}
	}
	return out
}

// deviceServerBanners are Server values of web servers embedded in printers,
// cameras, routers and management controllers. Lowercase substrings.
var deviceServerBanners = []string{
	"goahead", "boa/", "mini_httpd", "rompager", "dnvrs-webs", "hikvision", "app-webs", "uc-httpd",
	"hp http server", "hp-chaisoe", "virata-emweb", "allegro-software", "epson", "canon http",
	"kyocera", "debut/", "km-mfp-http", "mikrotik", "hp-ilo", "ivi-httpd", "netbox",
}

// containsFold reports whether s contains the lowercase ASCII needle in any case.
func containsFold(s, lower string) bool {
	first := lower[0]
	for i := 0; i+len(lower) <= len(s); i++ {
		if c := s[i]; (c == first || c|0x20 == first) && strings.EqualFold(s[i:i+len(lower)], lower) {
			return true
		}
	}
	return false
}

// adminNames are the words that name an administrative, internal or
// non-production place when they are a whole label of a hostname or a whole
// segment of a path.
var adminNames = map[string]bool{
	"admin": true, "adm": true, "administrator": true, "administration": true, "backoffice": true,
	"backend": true, "cpanel": true, "console": true, "manage": true, "manager": true, "management": true,
	"internal": true, "intranet": true, "corp": true, "private": true, "vpn": true, "remote": true,
	"staging": true, "stage": true, "stg": true, "dev": true, "develop": true, "development": true,
	"test": true, "testing": true, "uat": true, "qa": true, "preprod": true, "sandbox": true, "debug": true,
	"jenkins": true, "gitlab": true, "git": true, "ci": true, "jira": true, "confluence": true, "sonar": true,
	"nexus": true, "grafana": true, "kibana": true, "prometheus": true, "phpmyadmin": true, "pma": true,
	"db": true, "database": true, "backup": true, "backups": true, "actuator": true, "wp-admin": true,
}

// hostNamesAdmin reports whether a label of the hostname, or a dash-separated
// word of one, is an admin name. The registered domain does not count: test.com
// is a company. "admin2" and "dev01" do.
func hostNamesAdmin(req *httpmsg.HttpRequest) bool {
	svc := req.Service()
	if svc == nil {
		return false
	}
	host := strings.ToLower(svc.Host())
	for dots := strings.Count(host, "."); dots != 1; dots-- {
		label, rest, _ := strings.Cut(host, ".")
		for word := range strings.SplitSeq(label, "-") {
			if word = strings.TrimRight(word, "0123456789"); adminNames[word] {
				return true
			}
		}
		if rest == "" {
			return false
		}
		host = rest
	}
	return false
}

// pathNamesAdmin reports whether one of the first three segments of a lowercase
// path is an admin name.
func pathNamesAdmin(path string) bool {
	for range 3 {
		path = strings.TrimPrefix(path, "/")
		segment, rest, more := strings.Cut(path, "/")
		if adminNames[segment] {
			return true
		}
		if !more {
			return false
		}
		path = rest
	}
	return false
}

// titleNamesAdmin reports whether one part of a page title names an
// administration UI: "Acme Admin", "Admin login", "Control panel | Acme".
func titleNamesAdmin(title string) bool {
	if !strings.Contains(title, "admin") && !strings.Contains(title, "intranet") &&
		!strings.Contains(title, "backoffice") && !strings.Contains(title, "control panel") {
		return false
	}
	found := false
	dashboardsig.TitleParts(title, func(part string) bool {
		if strings.Count(part, " ") > 2 {
			return true // a sentence
		}
		first, _, _ := strings.Cut(part, " ")
		last := part[strings.LastIndexByte(part, ' ')+1:]
		switch {
		case strings.Contains(" "+part+" ", " admin "), first == "administration",
			first == "intranet", last == "intranet", first == "backoffice", last == "backoffice",
			strings.HasSuffix(part, "admin panel"), strings.HasSuffix(part, "control panel"):
			found = true
		}
		return !found
	})
	return found
}

// pathIsLogin reports whether the last segment of a lowercase path, less its
// extension, is a login route.
func pathIsLogin(path string) bool {
	path = strings.TrimSuffix(path, "/")
	base, _, _ := strings.Cut(path[strings.LastIndexByte(path, '/')+1:], ".")
	switch base {
	case "login", "signin", "sign-in", "sign_in", "log-in", "logon":
		return true
	}
	return false
}
