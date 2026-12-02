package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/vigolium/vigolium/pkg/database"
)

// -----------------------------------------------------------------------------
// BearerAuth
// -----------------------------------------------------------------------------

func TestBearerAuth(t *testing.T) {
	const apiKey = "legacy-api-key"
	const fileCode = "vgl_file_user_code"
	store := NewUserStore([]FileUser{
		{Name: "dana", Email: "dana@test.local", AccessCode: fileCode, Role: RoleViewer},
	})

	newApp := func() *fiber.App {
		app := fiber.New()
		app.Use(BearerAuth([]string{apiKey}, store))
		// Echo whatever user resolution landed in locals.
		app.Get("/api/whoami", func(c fiber.Ctx) error {
			u := getAuthUser(c)
			if u == nil {
				return c.JSON(fiber.Map{"resolved": false})
			}
			return c.JSON(fiber.Map{"resolved": true, "role": u.Role, "name": u.Name})
		})
		app.Get("/health", func(c fiber.Ctx) error { return c.SendString("ok") })
		app.Get("/swagger/index.html", func(c fiber.Ctx) error { return c.SendString("doc") })
		return app
	}

	call := func(app *fiber.App, path, authHeader string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		resp, err := app.Test(req, fiber.TestConfig{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatalf("call %s: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}

	t.Run("public paths skip auth", func(t *testing.T) {
		app := newApp()
		for _, p := range []string{"/health", "/swagger/index.html"} {
			if status, _ := call(app, p, ""); status != http.StatusOK {
				t.Errorf("public path %s got %d, want 200", p, status)
			}
		}
	})

	t.Run("missing header rejected", func(t *testing.T) {
		if status, _ := call(newApp(), "/api/whoami", ""); status != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", status)
		}
	})

	t.Run("non-bearer header rejected", func(t *testing.T) {
		if status, _ := call(newApp(), "/api/whoami", "Basic abc"); status != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", status)
		}
	})

	t.Run("empty bearer token rejected", func(t *testing.T) {
		if status, _ := call(newApp(), "/api/whoami", "Bearer "); status != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", status)
		}
	})

	t.Run("file user resolves to its role", func(t *testing.T) {
		status, m := call(newApp(), "/api/whoami", "Bearer "+fileCode)
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200", status)
		}
		if m["role"] != RoleViewer || m["name"] != "dana" {
			t.Errorf("resolution mismatch: %+v", m)
		}
	})

	t.Run("legacy api key resolves to admin", func(t *testing.T) {
		status, m := call(newApp(), "/api/whoami", "Bearer "+apiKey)
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200", status)
		}
		if m["role"] != RoleAdmin {
			t.Errorf("legacy key should map to admin, got %+v", m)
		}
	})

	t.Run("unknown token rejected", func(t *testing.T) {
		if status, _ := call(newApp(), "/api/whoami", "Bearer totally-unknown"); status != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", status)
		}
	})
}

// -----------------------------------------------------------------------------
// RoleGuard
// -----------------------------------------------------------------------------

func TestRoleGuard(t *testing.T) {
	mkApp := func(allowed []string, user *ResolvedUser) *fiber.App {
		app := fiber.New()
		app.Use(func(c fiber.Ctx) error {
			if user != nil {
				c.Locals(authUserLocalsKey, user)
			}
			return c.Next()
		})
		app.Get("/guarded", RoleGuard(allowed...), func(c fiber.Ctx) error {
			return c.SendString("ok")
		})
		return app
	}

	call := func(app *fiber.App) int {
		req := httptest.NewRequest(http.MethodGet, "/guarded", nil)
		resp, err := app.Test(req, fiber.TestConfig{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatalf("call: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}

	t.Run("no user passes (no-auth mode)", func(t *testing.T) {
		if status := call(mkApp([]string{RoleAdmin}, nil)); status != http.StatusOK {
			t.Errorf("status = %d, want 200", status)
		}
	})

	t.Run("allowed role passes", func(t *testing.T) {
		u := &ResolvedUser{Role: RoleOperator}
		if status := call(mkApp([]string{RoleAdmin, RoleOperator}, u)); status != http.StatusOK {
			t.Errorf("status = %d, want 200", status)
		}
	})

	t.Run("disallowed role rejected", func(t *testing.T) {
		u := &ResolvedUser{Role: RoleViewer}
		if status := call(mkApp([]string{RoleAdmin}, u)); status != http.StatusForbidden {
			t.Errorf("status = %d, want 403", status)
		}
	})
}

// -----------------------------------------------------------------------------
// NoAuthBrowserGuard
// -----------------------------------------------------------------------------

// noAuthGuardCase is one request as noAuthBrowserPolicy.allows sees it.
type noAuthGuardCase struct {
	name         string
	host         string
	origin       string
	secFetchSite string
	apiPath      bool
	want         bool
}

func runNoAuthGuardCases(t *testing.T, p noAuthBrowserPolicy, cases []noAuthGuardCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := p.allows(tc.host, tc.origin, tc.secFetchSite, tc.apiPath); got != tc.want {
				t.Errorf("allows(host=%q, origin=%q, sec-fetch-site=%q, apiPath=%v) = %v, want %v",
					tc.host, tc.origin, tc.secFetchSite, tc.apiPath, got, tc.want)
			}
		})
	}
}

func TestNoAuthBrowserGuard_Policy(t *testing.T) {
	const self = "127.0.0.1:9002"
	p := newNoAuthBrowserPolicy("reflect-origin")

	runNoAuthGuardCases(t, p, []noAuthGuardCase{
		// Neither header: curl, a script, a proxy plugin. The Host is not consulted.
		{name: "non-browser client", host: self, apiPath: true, want: true},
		{name: "non-browser client under another name", host: "vigolium.internal:9002", apiPath: true, want: true},

		// The dashboard this server serves, and a UI on another local port.
		{name: "own dashboard write", host: self, origin: "http://127.0.0.1:9002", apiPath: true, want: true},
		{name: "own dashboard read", host: self, secFetchSite: "same-origin", apiPath: true, want: true},
		{name: "address-bar visit to an API URL", host: self, secFetchSite: "none", apiPath: true, want: true},
		{name: "local dev UI", host: "localhost:9002", origin: "http://localhost:5173", apiPath: true, want: true},
		{name: "own dashboard over IPv6", host: "[::1]:9002", origin: "http://[::1]:9002", apiPath: true, want: true},

		// Another site's page.
		{name: "another site", host: self, origin: "https://other.example", apiPath: true, want: false},
		{name: "sandboxed frame", host: self, origin: "null", apiPath: true, want: false},
		{name: "origin that is not a serialized origin", host: self, origin: "other.example", apiPath: true, want: false},
		{name: "cross-site request without Origin", host: self, secFetchSite: "cross-site", apiPath: true, want: false},
		{name: "link to the dashboard", host: self, secFetchSite: "cross-site", apiPath: false, want: true},
		{name: "browser extension", host: self, origin: "chrome-extension://abc", apiPath: true, want: true},
	})
}

func TestNoAuthBrowserGuard_ExplicitOrigins(t *testing.T) {
	const self = "127.0.0.1:9002"

	listed := newNoAuthBrowserPolicy("https://ui.example.test, https://b.example.test")
	runNoAuthGuardCases(t, listed, []noAuthGuardCase{
		{name: "listed origin", host: self, origin: "https://ui.example.test", apiPath: true, want: true},
		{name: "second listed origin", host: self, origin: "https://b.example.test", apiPath: true, want: true},
		// A reverse proxy in front of the loopback listener, under a listed name.
		{name: "listed host", host: "ui.example.test", secFetchSite: "same-origin", apiPath: true, want: true},
		{name: "unlisted origin", host: self, origin: "https://evil.example", apiPath: true, want: false},
	})
}

func TestNoAuthBrowserGuard_Middleware(t *testing.T) {
	app := fiber.New()
	app.Use(NoAuthBrowserGuard("reflect-origin"))
	app.Post("/api/x", func(c fiber.Ctx) error { return c.SendString("ok") })
	app.Get("/", func(c fiber.Ctx) error { return c.SendString("ui") })

	call := func(method, path, host string, headers map[string]string) (int, string) {
		req := httptest.NewRequest(method, path, nil)
		req.Host = host
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := app.Test(req, fiber.TestConfig{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	t.Run("cross-site origin refused with a JSON error", func(t *testing.T) {
		const origin = "https://other.example"
		status, body := call(http.MethodPost, "/api/x", "127.0.0.1:9002", map[string]string{"Origin": origin})
		if status != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", status)
		}
		var e ErrorResponse
		if err := json.Unmarshal([]byte(body), &e); err != nil {
			t.Fatalf("body is not a JSON error: %v (%q)", err, body)
		}
		if e.Error == "" || e.Code != http.StatusForbidden {
			t.Errorf("error body = %+v, want a message and code 403", e)
		}
		// The refusal names no one: an origin is caller-supplied text.
		if strings.Contains(body, "other.example") {
			t.Errorf("refusal echoes the offending origin: %q", body)
		}
	})

	t.Run("same request without Origin passes", func(t *testing.T) {
		if status, _ := call(http.MethodPost, "/api/x", "127.0.0.1:9002", nil); status != http.StatusOK {
			t.Errorf("status = %d, want 200", status)
		}
	})

	// The router matches paths case-insensitively, so another spelling of
	// /api/ reaches the same handler and must meet the same rule.
	t.Run("path case does not hide an API route", func(t *testing.T) {
		if status, _ := call(http.MethodPost, "/API/x", "127.0.0.1:9002", nil); status != http.StatusOK {
			t.Fatalf("POST /API/x without Origin = %d, want 200: the fixture no longer routes it", status)
		}
		status, _ := call(http.MethodPost, "/API/x", "127.0.0.1:9002", map[string]string{"Origin": "https://other.example"})
		if status != http.StatusForbidden {
			t.Errorf("status = %d, want 403", status)
		}
	})
}

// TestNoAuthBrowserGuard_OnlyInNoAuthMode: the guard stands in for the missing
// API key and for nothing else. With authentication on, the same cross-site
// request is the bearer check's business (401, not the guard's 403).
func TestNoAuthBrowserGuard_OnlyInNoAuthMode(t *testing.T) {
	status := func(cfg ServerConfig) int {
		app := fiber.New()
		registerRoutes(app, &Handlers{}, cfg)

		req := httptest.NewRequest(http.MethodGet, "/api/info", nil)
		req.Host = "127.0.0.1:9002"
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		resp, err := app.Test(req, fiber.TestConfig{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatalf("GET /api/info: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}

	if got := status(ServerConfig{NoAuth: true, ServiceAddr: "127.0.0.1:9002"}); got != http.StatusForbidden {
		t.Errorf("no-auth status = %d, want 403", got)
	}
	if got := status(ServerConfig{ServiceAddr: "127.0.0.1:9002", APIKeys: []string{"k"}}); got != http.StatusUnauthorized {
		t.Errorf("authenticated status = %d, want 401", got)
	}
}

// -----------------------------------------------------------------------------
// LoopbackHostGuard
// -----------------------------------------------------------------------------

func TestLoopbackHostPolicy(t *testing.T) {
	loopback := newLoopbackHostPolicy("127.0.0.1:9002", "https://ui.example.test", []string{"vigolium.lan", " Dev.Example.Test:8080 "})
	for _, tc := range []struct {
		host string
		want bool
	}{
		// Loopback names, with and without a port.
		{"127.0.0.1:9002", true},
		{"127.0.0.1", true},
		{"127.0.0.2:9002", true},
		{"localhost:9002", true},
		{"LOCALHOST", true},
		{"[::1]:9002", true},
		{"::1", true},
		// No Host at all (HTTP/1.0): no browser sends that.
		{"", true},
		// server.allowed_hosts, case-insensitive, port ignored on both sides.
		{"vigolium.lan:9002", true},
		{"VIGOLIUM.LAN", true},
		{"dev.example.test:9002", true},
		// The host of an explicit server.cors_allowed_origins entry.
		{"ui.example.test", true},
		// DNS rebinding: a name pointed at this machine.
		{"rebind.example:9002", false},
		{"rebind.example", false},
		{"localhost.rebind.example:9002", false},
		{"127.0.0.1.nip.io:9002", false},
		{"10.0.0.5:9002", false},
		{"vigolium.lan.rebind.example", false},
	} {
		if got := loopback.allows(tc.host); got != tc.want {
			t.Errorf("loopback bind: allows(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}

	for _, bind := range []string{"[::1]:9002", "localhost:9002", "127.0.0.2:9002"} {
		if p := newLoopbackHostPolicy(bind, "", nil); !p.loopbackBind || p.allows("rebind.example:9002") {
			t.Errorf("bind %s: loopbackBind=%v, rebinding name allowed=%v; want a loopback bind that refuses it",
				bind, p.loopbackBind, p.allows("rebind.example:9002"))
		}
	}

	// A routable bind (or an unparseable one) has no Host rule.
	for _, bind := range []string{"0.0.0.0:9002", ":9002", "192.0.2.10:9002", ""} {
		if p := newLoopbackHostPolicy(bind, "", nil); !p.allows("rebind.example:9002") {
			t.Errorf("bind %q: rebinding name refused, want non-loopback binds unaffected", bind)
		}
	}
}

// TestLoopbackHostGuard_Routes drives the full route stack: a rebinding Host
// is refused for every client in every auth mode on a loopback bind, and a
// routable bind is unaffected.
func TestLoopbackHostGuard_Routes(t *testing.T) {
	do := func(cfg ServerConfig, host string, headers map[string]string) (int, string) {
		app := fiber.New()
		registerRoutes(app, &Handlers{}, cfg)
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		req.Host = host
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := app.Test(req, fiber.TestConfig{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatalf("GET /health: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	noAuth := ServerConfig{NoAuth: true, ServiceAddr: "127.0.0.1:9002"}
	withKey := ServerConfig{ServiceAddr: "127.0.0.1:9002", APIKeys: []string{"k"}}
	listed := ServerConfig{NoAuth: true, ServiceAddr: "127.0.0.1:9002", AllowedHosts: []string{"vigolium.lan"}}
	routable := ServerConfig{ServiceAddr: "0.0.0.0:9002", APIKeys: []string{"k"}}

	t.Run("curl-style rebinding request refused with a JSON error naming the setting", func(t *testing.T) {
		status, body := do(noAuth, "rebind.example:9002", nil)
		if status != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", status)
		}
		var e ErrorResponse
		if err := json.Unmarshal([]byte(body), &e); err != nil {
			t.Fatalf("body is not a JSON error: %v (%q)", err, body)
		}
		if !strings.Contains(e.Error, "server.allowed_hosts") {
			t.Errorf("error = %q, want it to name server.allowed_hosts", e.Error)
		}
		// The Host header is caller-supplied text.
		if strings.Contains(body, "rebind.example") {
			t.Errorf("refusal echoes the offending host: %q", body)
		}
	})

	t.Run("refused with an API key too", func(t *testing.T) {
		if status, _ := do(withKey, "rebind.example:9002", nil); status != http.StatusForbidden {
			t.Errorf("status = %d, want 403", status)
		}
	})

	t.Run("spoofed X-Forwarded-Host does not stand in for Host", func(t *testing.T) {
		status, _ := do(noAuth, "rebind.example:9002", map[string]string{"X-Forwarded-Host": "127.0.0.1"})
		if status != http.StatusForbidden {
			t.Errorf("status = %d, want 403", status)
		}
	})

	for _, host := range []string{"127.0.0.1:9002", "localhost:9002", "127.0.0.2:9002", "[::1]:9002"} {
		t.Run("loopback name "+host+" passes", func(t *testing.T) {
			if status, _ := do(noAuth, host, nil); status != http.StatusOK {
				t.Errorf("status = %d, want 200", status)
			}
		})
	}

	t.Run("listed name passes", func(t *testing.T) {
		if status, _ := do(listed, "vigolium.lan:9002", nil); status != http.StatusOK {
			t.Errorf("status = %d, want 200", status)
		}
	})

	t.Run("non-loopback bind unaffected", func(t *testing.T) {
		if status, _ := do(routable, "rebind.example:9002", nil); status != http.StatusOK {
			t.Errorf("status = %d, want 200", status)
		}
	})
}

// -----------------------------------------------------------------------------
// DefaultBodyLimitMiddleware / SecurityHeadersMiddleware
// -----------------------------------------------------------------------------

func TestDefaultBodyLimitMiddleware(t *testing.T) {
	// Raise Fiber's framework-level BodyLimit above our middleware's cap so the
	// 413 we assert on comes from DefaultBodyLimitMiddleware, not from Fiber
	// rejecting the body before our middleware ever runs.
	app := fiber.New(fiber.Config{BodyLimit: defaultBodyLimit * 4})
	app.Use(DefaultBodyLimitMiddleware())
	app.Post("/api/regular", func(c fiber.Ctx) error { return c.SendString("ok") })
	app.Post("/api/import", func(c fiber.Ctx) error { return c.SendString("ok") })

	post := func(path string, size int) int {
		body := strings.Repeat("x", size)
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "text/plain")
		resp, err := app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})
		if err != nil {
			t.Fatalf("post %s: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}

	t.Run("small body on regular route ok", func(t *testing.T) {
		if status := post("/api/regular", 1024); status != http.StatusOK {
			t.Errorf("status = %d, want 200", status)
		}
	})

	t.Run("oversized body on regular route rejected", func(t *testing.T) {
		if status := post("/api/regular", defaultBodyLimit+1); status != http.StatusRequestEntityTooLarge {
			t.Errorf("status = %d, want 413", status)
		}
	})

	t.Run("oversized body on exempt route allowed", func(t *testing.T) {
		if status := post("/api/import", defaultBodyLimit+1); status != http.StatusOK {
			t.Errorf("exempt route status = %d, want 200", status)
		}
	})
}

func TestSecurityHeadersMiddleware(t *testing.T) {
	app := fiber.New()
	app.Use(SecurityHeadersMiddleware())
	app.Get("/x", func(c fiber.Ctx) error { return c.SendString("ok") })

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	resp, err := app.Test(req, fiber.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	want := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"X-XSS-Protection":       "1; mode=block",
	}
	for h, v := range want {
		if got := resp.Header.Get(h); got != v {
			t.Errorf("header %s = %q, want %q", h, got, v)
		}
	}
}

// -----------------------------------------------------------------------------
// isPublicProjectPath / getProjectUUID / ProjectUUIDMiddleware
// -----------------------------------------------------------------------------

func TestIsPublicProjectPath(t *testing.T) {
	// Note: the prefix match on "/swagger" is intentionally broad — any path
	// starting with /swagger (including "/swaggerish") is treated as public.
	public := []string{"/", "/health", "/server-info", "/metrics", "/swagger", "/swagger/index.html", "/swaggerish"}
	private := []string{"/api/stats", "/api/projects", "/api/findings", "/sw", "/api/swagger"}
	for _, p := range public {
		if !isPublicProjectPath(p) {
			t.Errorf("isPublicProjectPath(%q) = false, want true", p)
		}
	}
	for _, p := range private {
		if isPublicProjectPath(p) {
			t.Errorf("isPublicProjectPath(%q) = true, want false", p)
		}
	}
}

func TestProjectUUIDMiddleware_HeaderAndDefault(t *testing.T) {
	app := fiber.New()
	// nil repo → no auto-create path, just locals population.
	app.Use(ProjectUUIDMiddleware(nil))
	app.Get("/api/echo-project", func(c fiber.Ctx) error {
		return c.SendString(getProjectUUID(c))
	})

	call := func(headerVal string) string {
		req := httptest.NewRequest(http.MethodGet, "/api/echo-project", nil)
		if headerVal != "" {
			req.Header.Set("X-Project-UUID", headerVal)
		}
		resp, err := app.Test(req, fiber.TestConfig{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatalf("call: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		bodyBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		return string(bodyBytes)
	}

	if got := call(""); got != database.DefaultProjectUUID {
		t.Errorf("empty header → %q, want default %q", got, database.DefaultProjectUUID)
	}
	const custom = "33333333-4444-5555-6666-777777777777"
	if got := call(custom); got != custom {
		t.Errorf("header value not propagated: %q", got)
	}
}

// TestProjectUUIDMiddleware_ValueDetachedFromRequestBuffer pins that the
// project UUID stored for the request is a copy. Fiber (Immutable off) hands
// out strings that alias fasthttp's reused header buffer; handlers pass this
// value to background scans and use it as a map key, so an aliased string
// changes project underneath a running scan when the next request arrives.
func TestProjectUUIDMiddleware_ValueDetachedFromRequestBuffer(t *testing.T) {
	const original = "33333333-4444-5555-6666-777777777777"
	// Same length as original, so fasthttp rewrites the header value in place.
	const overwrite = "99999999-8888-7777-6666-555555555555"

	app := fiber.New()
	app.Use(ProjectUUIDMiddleware(nil))
	var retained string
	app.Get("/api/echo-project", func(c fiber.Ctx) error {
		retained = getProjectUUID(c)
		// Stand in for the next request reusing this header buffer.
		c.Request().Header.Set("X-Project-UUID", overwrite)
		return c.SendString("ok")
	})

	req := httptest.NewRequest(http.MethodGet, "/api/echo-project", nil)
	req.Header.Set("X-Project-UUID", original)
	resp, err := app.Test(req, fiber.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	_ = resp.Body.Close()

	if retained != original {
		t.Errorf("retained project UUID = %q after the header buffer was reused, want %q", retained, original)
	}
}

func TestProjectUUIDMiddleware_AutoCreatesProject(t *testing.T) {
	db, repo := newProjectModelTestDB(t)
	app := fiber.New()
	app.Use(ProjectUUIDMiddleware(repo))
	app.Get("/api/touch", func(c fiber.Ctx) error { return c.SendString("ok") })

	const customUUID = "11111111-2222-3333-4444-555555555555"
	req := httptest.NewRequest(http.MethodGet, "/api/touch", nil)
	req.Header.Set("X-Project-UUID", customUUID)
	req.Header.Set("X-Project-Create", "1") // creation is opt-in
	resp, err := app.Test(req, fiber.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	_ = resp.Body.Close()

	// The middleware should have lazily created the stub project row.
	p, err := repo.GetProjectByUUID(context.Background(), customUUID)
	if err != nil {
		t.Fatalf("expected auto-created project, got err: %v", err)
	}
	if p.UUID != customUUID {
		t.Errorf("auto-created project UUID = %q, want %q", p.UUID, customUUID)
	}
	if p.OwnerUUID != database.DefaultUserUUID {
		t.Errorf("owner = %q, want default user", p.OwnerUUID)
	}
	_ = db
}

func TestProjectUUIDMiddleware_PublicPathNoAutoCreate(t *testing.T) {
	_, repo := newProjectModelTestDB(t)
	app := fiber.New()
	app.Use(ProjectUUIDMiddleware(repo))
	app.Get("/health", func(c fiber.Ctx) error { return c.SendString("ok") })

	const customUUID = "99999999-8888-7777-6666-555555555555"
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set("X-Project-UUID", customUUID)
	resp, err := app.Test(req, fiber.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	_ = resp.Body.Close()

	// Public path must NOT trigger auto-create.
	if _, err := repo.GetProjectByUUID(context.Background(), customUUID); err == nil {
		t.Errorf("public path should not auto-create project %q", customUUID)
	}
}
