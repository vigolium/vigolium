package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/vigolium/vigolium/pkg/agent"
	"github.com/vigolium/vigolium/pkg/database"
)

func TestRedactAgentSource(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://oauth2:ghp_SECRET@github.com/org/repo.git", "https://github.com/org/repo.git"},
		{"https://ghp_SECRET@github.com/org/repo.git", "https://github.com/org/repo.git"},
		{"ssh://git:SECRET@git.example.com/org/repo.git", "ssh://git.example.com/org/repo.git"},
		// url.Parse rejects it; the userinfo is still cut and host/path kept.
		{"https://oauth2:SEC%zzRET@github.com/org/repo.git", "https://github.com/org/repo.git"},
		{"https://github.com/org/repo.git", "https://github.com/org/repo.git"},
		{"https://example.com/src.tar.gz?token=SECRET", "https://example.com/src.tar.gz?token=%3Credacted%3E"},
		{"git@github.com:org/repo.git", "git@github.com:org/repo.git"},
		{"/srv/src/app", "/srv/src/app"},
		{"gs://bucket/src.tar.gz", "gs://bucket/src.tar.gz"},
		{"", ""},
	}
	for _, tc := range cases {
		got := redactAgentSource(tc.in)
		if got != tc.want {
			t.Errorf("redactAgentSource(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if strings.Contains(got, "SECRET") || strings.Contains(got, "SEC%zz") {
			t.Errorf("redactAgentSource(%q) leaked the credential: %q", tc.in, got)
		}
	}
}

func TestScrubAgentSourceError(t *testing.T) {
	raw := "https://oauth2:SEC%zzRET@github.com/org/repo.git"
	err := errors.New(`resolve source: invalid git URL: parse "` + raw + `": invalid URL escape "%zz"`)
	got := scrubAgentSourceError(err, raw).Error()
	if strings.Contains(got, "SEC%zzRET") || strings.Contains(got, "oauth2:") {
		t.Fatalf("scrubbed error still carries the credential: %s", got)
	}
	if !strings.Contains(got, "github.com/org/repo.git") {
		t.Errorf("scrubbed error lost the safe part of the source: %s", got)
	}

	plain := errors.New("source path does not exist")
	if got := scrubAgentSourceError(plain, "/srv/src"); !errors.Is(got, plain) || got.Error() != plain.Error() {
		t.Error("an error with nothing to hide must be returned as is")
	}
	if scrubAgentSourceError(nil, raw) != nil {
		t.Error("nil stays nil")
	}
}

// The debug request log must not print a source URL's credentials either:
// "source" is not a sensitive key, so the value itself is checked.
func TestRedactJSONBody_StripsSourceUserinfo(t *testing.T) {
	body := []byte(`{"source":"https://oauth2:ghp_SECRET@github.com/org/repo.git","target":"https://example.com"}`)
	got := string(redactJSONBody(body))
	if strings.Contains(got, "ghp_SECRET") {
		t.Fatalf("debug body kept the token: %s", got)
	}
	if !strings.Contains(got, "github.com/org/repo.git") || !strings.Contains(got, "https://example.com") {
		t.Errorf("debug body lost non-secret values: %s", got)
	}
}

// Rows written before the fix (or by an older node) still hold a raw source;
// the sessions API must never hand it back.
func TestAgentSessionSummary_RedactsStoredSource(t *testing.T) {
	s := agenticScanToSessionSummary(&database.AgenticScan{
		UUID:       "run-1",
		SourcePath: "https://oauth2:ghp_SECRET@github.com/org/repo.git",
	})
	if s.SourcePath != "https://github.com/org/repo.git" {
		t.Fatalf("source_path = %q, want the userinfo stripped", s.SourcePath)
	}
}

// Regression: an audit whose git source carries a token stored that raw URL in
// agentic_scans.source_path when the row was created, and it stayed there when
// the clone failed; the clone error (url.Parse quotes the URL) also reached
// error_message. Neither the row nor /agent/sessions/:id may carry the token.
func TestAuditRun_SourceCredentialNeverPersisted(t *testing.T) {
	h, repo, _ := newAgentTestHandlers(t)
	const secret = "SEC%zzRET"
	source := "https://oauth2:" + secret + "@github.com/org/repo.git"

	app := fiber.New()
	app.Post("/start", func(c fiber.Ctx) error {
		return h.startAuditRun(c, auditRunPlan{
			source:  source,
			timeout: time.Minute,
			harness: agent.DefaultAuditHarness(),
		})
	})
	app.Get("/api/agent/sessions/:id", h.HandleAgentSessionDetail)

	resp, body, err := postJSON(app, "/start", map[string]any{})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start = %d, want 202; body %s", resp.StatusCode, body)
	}
	runUUID := startedRunUUID(t, body)

	// The clone fails on the malformed URL without touching the network.
	var run *database.AgenticScan
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		run, err = repo.GetAgenticScan(context.Background(), runUUID)
		if err == nil && run.Status == "failed" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if run == nil || run.Status != "failed" {
		t.Fatalf("run did not fail on the bad source: %+v (err %v)", run, err)
	}
	if strings.Contains(run.SourcePath, secret) || strings.Contains(run.SourcePath, "oauth2") {
		t.Errorf("source_path persisted the credential: %q", run.SourcePath)
	}
	if run.SourcePath != "https://github.com/org/repo.git" {
		t.Errorf("source_path = %q, want the redacted URL", run.SourcePath)
	}
	if strings.Contains(run.ErrorMessage, secret) {
		t.Errorf("error_message persisted the credential: %q", run.ErrorMessage)
	}

	status, detail := doReq(t, app, http.MethodGet, "/api/agent/sessions/"+runUUID, "", nil)
	if status != http.StatusOK {
		t.Fatalf("sessions/:id = %d; body %s", status, detail)
	}
	if strings.Contains(string(detail), secret) {
		t.Errorf("sessions API returned the credential: %s", detail)
	}
}

// The combined (driver=auto/both) path writes the parent row before the clone;
// it must store the redacted source too.
func TestCombinedAuditRun_SourceCredentialNeverPersisted(t *testing.T) {
	h, repo, _ := newAgentTestHandlers(t)
	const secret = "SEC%zzRET"
	req := AgentAuditRequest{Source: "https://oauth2:" + secret + "@github.com/org/repo.git"}

	app := fiber.New()
	app.Post("/start", func(c fiber.Ctx) error {
		return h.startCombinedAuditRun(c, agent.AuditDriverAuto, req, []string{"lite"}, nil,
			agent.AuditDriverIntensityPreset{Timeout: time.Minute}, nil, agent.AuthOverride{}, agent.AuthOverride{}, nil)
	})
	resp, body, err := postJSON(app, "/start", map[string]any{})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start = %d, want 202; body %s", resp.StatusCode, body)
	}
	runUUID := startedRunUUID(t, body)

	var run *database.AgenticScan
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		run, err = repo.GetAgenticScan(context.Background(), runUUID)
		if err == nil && database.IsTerminalAgenticScanStatus(run.Status) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if run == nil {
		t.Fatalf("run row missing: %v", err)
	}
	if strings.Contains(run.SourcePath, secret) || strings.Contains(run.SourcePath, "oauth2") {
		t.Errorf("source_path persisted the credential: %q", run.SourcePath)
	}
	if strings.Contains(run.ErrorMessage, secret) {
		t.Errorf("error_message persisted the credential: %q", run.ErrorMessage)
	}
}

func startedRunUUID(t *testing.T, body []byte) string {
	t.Helper()
	var resp AgenticScanResponse
	if err := json.Unmarshal(body, &resp); err != nil || resp.AgenticScanUUID == "" {
		t.Fatalf("no agentic_scan_uuid in %s (err %v)", body, err)
	}
	return resp.AgenticScanUUID
}

// swarm and autopilot resolve the source while building their config and, on
// failure, carried on with the raw value: the runner then wrote it to
// source_path and into the agent's prompt. The config must hold the redacted
// source instead.
func TestAgentConfig_UnresolvedSourceIsRedacted(t *testing.T) {
	h, _, _ := newAgentTestHandlers(t)
	source := "https://oauth2:SEC%zzRET@github.com/org/repo.git"

	swarmCfg := h.buildSwarmConfig(AgentSwarmRequest{SourcePath: source, Input: "https://example.com"}, database.DefaultProjectUUID)
	if swarmCfg.SourcePath != "https://github.com/org/repo.git" {
		t.Errorf("swarm cfg.SourcePath = %q, want the redacted URL", swarmCfg.SourcePath)
	}

	apCfg := h.buildAutopilotPipelineConfig(AgentAutopilotRequest{SourcePath: source, Target: "https://example.com"}, database.DefaultProjectUUID, "parent")
	if apCfg.SourcePath != "https://github.com/org/repo.git" {
		t.Errorf("autopilot cfg.SourcePath = %q, want the redacted URL", apCfg.SourcePath)
	}
}
