package server

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/vigolium/vigolium/pkg/apicontract"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/utils"
	"go.uber.org/zap"
)

const projectUUIDLocalsKey = "project_uuid"

// ProjectMiddlewareConfig tunes ProjectUUIDMiddleware.
type ProjectMiddlewareConfig struct {
	// AutoCreate restores the pre-v0.6 behaviour: an unknown X-Project-UUID
	// is created on first use instead of answering 404 (config
	// server.auto_create_projects).
	AutoCreate bool
	// Reader, when set, serves the project lookup so the per-request check
	// never borrows a writer connection (Handlers.readerRepo). The writer
	// repo passed to ProjectUUIDMiddleware still creates opted-in projects.
	Reader *database.Repository
}

// ProjectUUIDMiddleware extracts the project UUID from the X-Project-UUID
// request header and stores it in Fiber locals. Falls back to DefaultProjectUUID
// when the header is empty.
//
// A header that is not a UUID is a 400 invalid_project_uuid. When repo is
// non-nil, a UUID with no project row is a 404 project_not_found, unless the
// request opts in to creating it (X-Project-Create: 1 or ?create=1) or
// cfg.AutoCreate is set; a lookup that fails for any other reason is a 503
// database_unavailable rather than a request quietly run against a project
// that may not exist. Public/utility endpoints and the project-management
// routes (which address a project by path, and must stay reachable to
// recover from a stale header) skip the check, as does the default project,
// which is seeded separately.
func ProjectUUIDMiddleware(repo *database.Repository, cfg ...ProjectMiddlewareConfig) fiber.Handler {
	var conf ProjectMiddlewareConfig
	if len(cfg) > 0 {
		conf = cfg[0]
	}
	return func(c fiber.Ctx) error {
		// Clone: Fiber runs with Immutable off, so c.Get returns a string that
		// aliases fasthttp's reused header buffer (TrimSpace only narrows it).
		// This value is handed to background scans and agent runs and keys
		// long-lived maps, all of which outlive the request.
		projectUUID := strings.Clone(strings.TrimSpace(c.Get("X-Project-UUID")))
		if projectUUID == "" {
			projectUUID = database.DefaultProjectUUID
		}
		c.Locals(projectUUIDLocalsKey, projectUUID)

		if projectUUID == database.DefaultProjectUUID || isProjectHeaderExemptPath(c.Path()) {
			return c.Next()
		}
		if !validProjectUUID(projectUUID) {
			return respondError(c, fiber.StatusBadRequest, ErrInvalidProjectUUID,
				fmt.Sprintf("got %q; send a UUID such as one from GET /api/projects", projectUUID))
		}
		if repo == nil {
			return c.Next()
		}

		lookup := repo
		if conf.Reader != nil {
			lookup = conf.Reader
		}
		_, err := lookup.GetProjectByUUID(c.Context(), projectUUID)
		switch {
		case err == nil:
			return c.Next()
		case !errors.Is(err, sql.ErrNoRows):
			return respondErrorCode(c, fiber.StatusServiceUnavailable, apicontract.CodeDatabaseUnavailable,
				"project lookup failed: "+err.Error())
		case conf.AutoCreate || projectCreateRequested(c):
			if err := createProjectStub(c, repo, projectUUID); err != nil {
				return respondErrorCode(c, fiber.StatusServiceUnavailable, apicontract.CodeDatabaseUnavailable,
					"failed to create project: "+err.Error())
			}
			return c.Next()
		default:
			return respondError(c, fiber.StatusNotFound, ErrProjectNotFound,
				"no project has UUID "+projectUUID+"; pass "+apicontract.ProjectCreateHeader+": 1 or ?create=1 to create it")
		}
	}
}

// validProjectUUID accepts the canonical 36-character form only (no braces
// or urn: prefix), so the value stored in locals is the value in the DB.
func validProjectUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	_, err := uuid.Parse(s)
	return err == nil
}

// projectCreateRequested reports whether the request opted in to creating
// the project its X-Project-UUID names.
func projectCreateRequested(c fiber.Ctx) bool {
	return utils.Truthy(c.Get(apicontract.ProjectCreateHeader)) || utils.Truthy(c.Query("create"))
}

// isPublicProjectPath returns true for public/utility endpoints (health
// checks, swagger, static UI) that never consult the project.
func isPublicProjectPath(path string) bool {
	if path == "/" || path == "/health" || path == "/ready" || path == "/server-info" || path == "/metrics" || path == "/favicon.ico" {
		return true
	}
	return strings.HasPrefix(path, "/swagger")
}

// isProjectHeaderExemptPath reports whether X-Project-UUID is ignored for
// path: the public endpoints, login, and project management (/api/projects
// and /api/projects/:uuid/...), which must keep working for a client whose
// stored UUID went stale so it can list projects and pick another. The
// workbench's client.ts keeps the same list.
func isProjectHeaderExemptPath(path string) bool {
	if isPublicProjectPath(path) || path == "/api/auth/login" {
		return true
	}
	return path == "/api/projects" || strings.HasPrefix(path, "/api/projects/")
}

// createProjectStub inserts a project row for projectUUID. A concurrent
// insert of the same UUID counts as success.
func createProjectStub(c fiber.Ctx, repo *database.Repository, projectUUID string) error {
	name := "auto-" + projectUUID[:8]
	now := time.Now().UTC()
	stub := &database.Project{
		UUID:        projectUUID,
		Name:        name,
		Description: "Created on first use (X-Project-Create)",
		OwnerUUID:   database.DefaultUserUUID,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := repo.CreateProject(c.Context(), stub); err != nil {
		if _, getErr := repo.GetProjectByUUID(c.Context(), projectUUID); getErr == nil {
			return nil
		}
		return err
	}
	zap.L().Info("created project on first use",
		zap.String("project_uuid", projectUUID),
		zap.String("name", name))
	return nil
}

// getProjectUUID retrieves the project UUID from Fiber context locals.
func getProjectUUID(c fiber.Ctx) string {
	if v, ok := c.Locals(projectUUIDLocalsKey).(string); ok && v != "" {
		return v
	}
	return database.DefaultProjectUUID
}

// inRequestProject reports whether a loaded row (records, findings, OAST
// interactions, scans) belongs to the request's active project (X-Project-UUID,
// or the default project when the header is absent). Point endpoints that fetch
// by a global id/uuid use this to enforce project-selection semantics — the
// docs promise the header scopes all operations — so an operator scoped to one
// engagement can't read, mutate, or delete another's data via a raw id. Callers
// surface a mismatch as 404 (not 403) so cross-project existence isn't leaked.
func inRequestProject(c fiber.Ctx, rowProjectUUID string) bool {
	return rowProjectUUID == getProjectUUID(c)
}

const authUserLocalsKey = "auth_user"

// BearerAuth returns fiber middleware that validates Bearer tokens and resolves user identity.
// Checks the UserStore first (file-based users), then falls back to legacy API keys (admin role).
// Skips authentication for public endpoints: /, /health, /ready, /swagger/*, /metrics.
func BearerAuth(validKeys []string, store *UserStore) fiber.Handler {
	return func(c fiber.Ctx) error {
		path := c.Path()
		// Skip auth for public endpoints
		if path == "/" || path == "/health" || path == "/ready" || path == "/metrics" || strings.HasPrefix(path, "/swagger") {
			return c.Next()
		}

		authHeader := c.Get("Authorization")
		if authHeader == "" {
			return respondError(c, fiber.StatusUnauthorized, ErrMissingAuthHeader)
		}

		token := strings.TrimPrefix(authHeader, "Bearer ")
		if token == authHeader || token == "" {
			return respondError(c, fiber.StatusUnauthorized, ErrInvalidAuthToken)
		}

		// 1. Try file-based user store first
		if user := store.Lookup(token); user != nil {
			c.Locals(authUserLocalsKey, user)
			return c.Next()
		}

		// 2. Fall back to legacy API key → admin
		if slices.Contains(validKeys, token) {
			c.Locals(authUserLocalsKey, &ResolvedUser{
				UUID: database.DefaultUserUUID,
				Name: "vigolium-admin",
				Role: RoleAdmin,
			})
			return c.Next()
		}

		return respondError(c, fiber.StatusUnauthorized, ErrInvalidAuthToken)
	}
}

// getAuthUser retrieves the resolved user from Fiber context locals.
func getAuthUser(c fiber.Ctx) *ResolvedUser {
	if v, ok := c.Locals(authUserLocalsKey).(*ResolvedUser); ok {
		return v
	}
	return nil
}

// RoleGuard returns middleware that rejects requests from users whose role
// is not in the allowed set. Must be applied after BearerAuth.
// When no auth user is present (--no-auth mode), requests are allowed through.
func RoleGuard(allowed ...string) fiber.Handler {
	return func(c fiber.Ctx) error {
		if !hasRole(c, allowed...) {
			return respondError(c, fiber.StatusForbidden, ErrForbidden)
		}
		return c.Next()
	}
}

// hasRole reports whether the request's user holds one of roles. No user
// means auth was skipped (--no-auth), where every role check passes.
func hasRole(c fiber.Ctx, roles ...string) bool {
	user := getAuthUser(c)
	return user == nil || slices.Contains(roles, user.Role)
}

// explicitCORSOrigins parses an explicit server.cors_allowed_origins list
// into its origins (scheme://host[:port], the form a browser sends, so an
// entry written with a trailing slash still matches) and their hostnames, all
// lower-cased. Only an explicit list names anyone: "", "*" and
// "reflect-origin" say nothing about which sites the operator trusts.
func explicitCORSOrigins(corsAllowedOrigins string) (origins, hosts map[string]struct{}) {
	origins, hosts = map[string]struct{}{}, map[string]struct{}{}
	switch corsAllowedOrigins {
	case "", "*", "reflect-origin":
		return origins, hosts
	}
	for entry := range strings.SplitSeq(corsAllowedOrigins, ",") {
		u, err := url.Parse(strings.TrimSpace(entry))
		if err != nil || u.Host == "" {
			continue
		}
		origins[strings.ToLower(u.Scheme+"://"+u.Host)] = struct{}{}
		hosts[strings.ToLower(u.Hostname())] = struct{}{}
	}
	return origins, hosts
}

// loopbackHostPolicy is the Host allow-list of an API listening on a
// loopback address. Such a listener is only reachable from this machine, so
// a Host naming anything else means a name was pointed at 127.0.0.1 - DNS
// rebinding, which turns a hostile page into a same-origin caller.
type loopbackHostPolicy struct {
	loopbackBind bool                // the API listens on a loopback address
	hosts        map[string]struct{} // server.allowed_hosts plus the hosts of explicit CORS origins, lower-cased
}

func newLoopbackHostPolicy(serviceAddr, corsAllowedOrigins string, allowedHosts []string) loopbackHostPolicy {
	_, hosts := explicitCORSOrigins(corsAllowedOrigins)
	p := loopbackHostPolicy{hosts: hosts}
	if host, _, err := net.SplitHostPort(serviceAddr); err == nil && host != "" {
		p.loopbackBind = IsLoopbackHost(host)
	}
	for _, h := range allowedHosts {
		if h = strings.ToLower(hostHeaderName(strings.TrimSpace(h))); h != "" {
			p.hosts[h] = struct{}{}
		}
	}
	return p
}

// allows decides one request by its raw Host header. A non-loopback bind
// accepts every Host. A request with no Host at all (HTTP/1.0) passes: every
// browser sends one, and rebinding needs a browser.
func (p loopbackHostPolicy) allows(host string) bool {
	if !p.loopbackBind || host == "" {
		return true
	}
	name := hostHeaderName(host)
	if IsLoopbackHost(name) {
		return true
	}
	_, listed := p.hosts[strings.ToLower(name)]
	return listed
}

// LoopbackHostGuard refuses every request, browser or not, that reached a
// loopback-bound API under a Host name that is neither a loopback name nor
// one the operator listed in server.allowed_hosts (or as an explicit
// server.cors_allowed_origins entry). It runs in every auth mode: without an
// API key it is the DNS-rebinding defence, with one it is defence in depth.
// Non-loopback binds are not checked.
func LoopbackHostGuard(serviceAddr, corsAllowedOrigins string, allowedHosts []string) fiber.Handler {
	policy := newLoopbackHostPolicy(serviceAddr, corsAllowedOrigins, allowedHosts)
	if !policy.loopbackBind {
		return func(c fiber.Ctx) error { return c.Next() }
	}
	return func(c fiber.Ctx) error {
		// The Host header as sent: fiber's own host accessors may honour
		// X-Forwarded-Host, which page script can set.
		if policy.allows(string(c.Request().Header.Host())) {
			return c.Next()
		}
		// The refusal names no host: the Host header is caller-supplied text.
		return respondErrorMsg(c, fiber.StatusForbidden,
			"request refused: this server listens on a loopback address and answers only to loopback Host names and those in server.allowed_hosts",
			"add the hostname to server.allowed_hosts if this server is reached through it on purpose (a reverse proxy, a local DNS name)")
	}
}

// noAuthBrowserPolicy is what an unauthenticated server knows about itself.
type noAuthBrowserPolicy struct {
	origins map[string]struct{} // explicit server.cors_allowed_origins entries, lower-cased
}

// newNoAuthBrowserPolicy reads the policy off the CORS setting.
func newNoAuthBrowserPolicy(corsAllowedOrigins string) noAuthBrowserPolicy {
	origins, _ := explicitCORSOrigins(corsAllowedOrigins)
	return noAuthBrowserPolicy{origins: origins}
}

// allows decides one request. host is the raw Host header, origin and
// secFetchSite the request headers of those names, apiPath whether the path
// is under /api/.
func (p noAuthBrowserPolicy) allows(host, origin, secFetchSite string, apiPath bool) bool {
	// Neither header: not a browser, as far as this server can tell. A browser
	// attaches Sec-Fetch-Site only to https and loopback URLs, and Origin only
	// to cross-origin or non-GET requests, so a same-origin GET over plain
	// http under a non-loopback name also lands here.
	if origin == "" && secFetchSite == "" {
		return true
	}

	// DNS rebinding (a same-origin page under a name pointed at this machine)
	// is LoopbackHostGuard's business; it runs before this guard.

	// The dashboard's own pages and assets; a link from another site may open them.
	if !apiPath {
		return true
	}

	if origin != "" {
		// A sandboxed frame, or any other page with an opaque origin.
		if strings.EqualFold(origin, "null") {
			return false
		}
		// A browser serializes an origin as scheme://host[:port]; anything
		// else names no one.
		u, err := url.Parse(origin)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return false
		}
		// A browser extension (chrome-extension://, moz-extension://, ...).
		if u.Scheme != "http" && u.Scheme != "https" {
			return true
		}
		if _, listed := p.origins[strings.ToLower(origin)]; listed {
			return true
		}
		if IsLoopbackHost(u.Hostname()) {
			return true
		}
		// Same origin: the page was served by the host it is calling.
		return strings.EqualFold(u.Host, host)
	}

	// No Origin: a same-origin read or an address-bar visit, unless the
	// browser says another site started it.
	return !strings.EqualFold(secFetchSite, "cross-site")
}

// hostHeaderName returns the hostname in a Host header value: without the
// port, and without the brackets around an IPv6 literal.
func hostHeaderName(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
}

// NoAuthBrowserGuard refuses browser requests a server running without
// authentication should not act on: another site's page reaching the API.
// With no API key, the browser's Origin is the only evidence of who is
// asking. Non-browser clients are never refused. A page that reached the
// server under a name that is not its own (DNS rebinding) is refused earlier,
// by LoopbackHostGuard.
func NoAuthBrowserGuard(corsAllowedOrigins string) fiber.Handler {
	const apiPrefix = "/api/"
	policy := newNoAuthBrowserPolicy(corsAllowedOrigins)
	return func(c fiber.Ctx) error {
		// The Host header as sent: fiber's own host accessors may honour
		// X-Forwarded-Host, which page script can set.
		host := string(c.Request().Header.Host())
		// Folded, because the router is: it matches paths case-insensitively,
		// so /API/findings reaches the same handler as /api/findings.
		path := c.Path()
		apiPath := len(path) >= len(apiPrefix) && strings.EqualFold(path[:len(apiPrefix)], apiPrefix)
		if policy.allows(host, c.Get(fiber.HeaderOrigin), c.Get("Sec-Fetch-Site"), apiPath) {
			return c.Next()
		}
		return respondErrorMsg(c, fiber.StatusForbidden,
			"request refused: this server runs without authentication and only answers browser requests from its own origin",
			"add the page's origin to server.cors_allowed_origins, or run the server with an API key")
	}
}

// DebugRequestMiddleware logs the raw request body, URL/query parameters,
// and headers for every incoming request when --debug is enabled.
//
// Sensitive headers and BYOK body fields are scrubbed before the line is
// emitted — see redact.go for the precise lists. JSON-shaped bodies are
// parsed and re-serialized; non-JSON or malformed bodies are summarized
// rather than logged verbatim so a binary upload doesn't tank the log.
func DebugRequestMiddleware() fiber.Handler {
	return func(c fiber.Ctx) error {
		fields := []zap.Field{
			zap.String("method", c.Method()),
			zap.String("path", c.Path()),
		}

		// Query parameters — scoped scrubbing isn't worth it here because
		// the same secret field names aren't passed as query strings on any
		// agent endpoint. If that changes, extend redact.go to also walk a
		// url.Values map.
		if raw := string(c.Request().URI().QueryString()); raw != "" {
			fields = append(fields, zap.String("query", raw))
		}

		// Headers
		fields = append(fields, zap.Any("headers", redactSensitiveHeaders(c.GetReqHeaders())))

		// Body (for POST/PUT/PATCH). Never on the large-upload routes: c.Body()
		// on a streamed upload drains the whole object into memory, so with
		// --debug on, logging alone would materialize a half-gigabyte tarball
		// that the handler was carefully staging to disk. Log its shape instead.
		if bodyLimitExemptPaths[c.Path()] {
			fields = append(fields,
				zap.String("body", "<not read: upload route>"),
				zap.Int("declared_content_length", c.Request().Header.ContentLength()))
		} else if body := c.Body(); len(body) > 0 {
			if scrubbed := redactJSONBody(body); len(scrubbed) > 0 {
				fields = append(fields, zap.ByteString("body", scrubbed))
			}
		}

		zap.L().Debug("Incoming request", fields...)

		return c.Next()
	}
}

const defaultBodyLimit = 4 << 20 // 4 MB — default for non-upload routes

// maxOversizeDrainBytes is how much of a rejected body is discarded so the
// sender can finish and read the 413 instead of taking a connection reset. It
// is a courtesy budget, not a limit: nothing is retained, but neither is the
// server willing to spend unbounded socket time reading bytes it has already
// refused.
const maxOversizeDrainBytes = 8 << 20 // 8 MB

// bodyLimitExemptPaths are routes that accept large uploads (archive bundles,
// source-code tarballs) and must skip the 4 MB cap. The matching is exact —
// every entry covers a single POST endpoint.
var bodyLimitExemptPaths = map[string]bool{
	"/api/import":                true,
	"/api/storage/upload-source": true,
}

// DefaultBodyLimitMiddleware rejects request bodies larger than defaultBodyLimit
// for routes that aren't in bodyLimitExemptPaths.
//
// With StreamRequestBody enabled (see fiber.Config) the declared-Content-Length
// check rejects an oversized body before it is read into memory, so a normal
// JSON route no longer buffers up to the framework's 512 MB ceiling just to
// bounce it. A chunked or otherwise undeclared body has no length to check, and
// there the naive `len(c.Body()) > limit` is the problem rather than the fix:
// c.Body() drains the stream first and asks afterwards, and the only ceiling on
// that drain is the framework BodyLimit — so a sender who omits Content-Length
// gets to grow the server's heap by 512 MB per request on a route whose limit is
// 4 MB, and a handful of concurrent senders can exhaust memory on requests that
// were always going to be rejected.
//
// So the undeclared case is read explicitly, through a reader capped one byte
// past the limit: at most limit+1 bytes are ever allocated, and crossing the
// threshold is detectable without having consumed what follows.
func DefaultBodyLimitMiddleware() fiber.Handler {
	tooLarge := func(c fiber.Ctx) error {
		if req := c.Request(); req.IsBodyStream() {
			_, _ = io.Copy(io.Discard, io.LimitReader(req.BodyStream(), maxOversizeDrainBytes))
		}
		// Whatever is left unread would be parsed as the next request on this
		// connection, so it cannot be reused.
		c.Response().Header.SetConnectionClose()
		return respondErrorMsg(c, fiber.StatusRequestEntityTooLarge, "request body exceeds 4 MB limit")
	}
	return func(c fiber.Ctx) error {
		if bodyLimitExemptPaths[c.Path()] {
			return c.Next()
		}

		req := c.Request()
		cl := req.Header.ContentLength()
		if cl > defaultBodyLimit {
			return tooLarge(c)
		}
		if cl < 0 && req.IsBodyStream() {
			// Undeclared length (chunked or identity). Read at most limit+1.
			// Deliberately not pre-sized: the cap is 4 MB and most requests are
			// a few hundred bytes, so ReadAll's growth beats allocating the
			// ceiling every time.
			body, err := io.ReadAll(io.LimitReader(req.BodyStream(), defaultBodyLimit+1))
			if err != nil {
				return respondError(c, fiber.StatusBadRequest, fmt.Errorf("failed to read request body: %w", err))
			}
			if len(body) > defaultBodyLimit {
				return tooLarge(c)
			}
			// Hand the bytes back as an ordinary in-memory body. SetBodyRaw
			// adopts the slice rather than copying it into the pooled body
			// buffer (SetBody would), which is safe because we own it and
			// nothing else aliases it; it also closes and releases the stream,
			// correct here since we have read everything it could produce.
			req.SetBodyRaw(body)
		}
		if len(c.Body()) > defaultBodyLimit {
			return tooLarge(c)
		}
		return c.Next()
	}
}

// AuthorHeaderMiddleware stamps the `X-Author:` response header, the companion
// to the `Server:` banner. The value comes from ServerConfig.Author (wired from
// pkg/cli.Author) rather than a literal here — pkg/server cannot import pkg/cli
// without an import cycle, and a second copy of the name would drift.
// registerRoutes skips this middleware entirely when the author is unset, so an
// empty header is never written.
func AuthorHeaderMiddleware(author string) fiber.Handler {
	return func(c fiber.Ctx) error {
		c.Set("X-Author", author)
		return c.Next()
	}
}

// SecurityHeadersMiddleware adds security headers to all responses.
func SecurityHeadersMiddleware() fiber.Handler {
	return func(c fiber.Ctx) error {
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("X-Frame-Options", "DENY")
		c.Set("X-XSS-Protection", "1; mode=block")
		return c.Next()
	}
}
