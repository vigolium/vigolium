package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/vigolium/vigolium/pkg/agent"
	"github.com/vigolium/vigolium/pkg/apicontract"
	"github.com/vigolium/vigolium/pkg/database"
)

const pinOtherProject = "33333333-3333-4333-8333-333333333333"

// seedPinnedRuns stores the earlier runs a pinned scan_uuid may collide with.
func seedPinnedRuns(t *testing.T, repo *database.Repository) {
	t.Helper()
	for _, run := range []*database.AgenticScan{
		{UUID: "swarm-live", ProjectUUID: database.DefaultProjectUUID, Mode: "swarm", Status: "running"},
		{UUID: "swarm-done", ProjectUUID: database.DefaultProjectUUID, Mode: "swarm", Status: "completed"},
		{UUID: "swarm-other", ProjectUUID: pinOtherProject, Mode: "swarm", Status: "completed"},
		{UUID: "audit-done", ProjectUUID: database.DefaultProjectUUID, Mode: "audit", Status: "failed"},
		{UUID: "audit-live", ProjectUUID: database.DefaultProjectUUID, Mode: "audit", Status: "running"},
		{UUID: "query-done", ProjectUUID: database.DefaultProjectUUID, Mode: "query", Status: "completed"},
		{UUID: "autopilot-done", ProjectUUID: database.DefaultProjectUUID, Mode: "autopilot", Status: "completed"},
	} {
		if err := repo.CreateAgenticScan(context.Background(), run); err != nil {
			t.Fatalf("seed %s: %v", run.UUID, err)
		}
	}
}

func assertPinRefused(t *testing.T, status int, body []byte, contains string) {
	t.Helper()
	if status != http.StatusConflict {
		t.Fatalf("status = %d, want 409; body %s", status, body)
	}
	// v1 error body: {"error": msg, "code": status, "error_code": code}.
	var env struct {
		Error     string                `json:"error"`
		ErrorCode apicontract.ErrorCode `json:"error_code"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	if env.ErrorCode != apicontract.CodeConflict {
		t.Errorf("error_code = %q, want %q; body %s", env.ErrorCode, apicontract.CodeConflict, body)
	}
	if !strings.Contains(env.Error, contains) {
		t.Errorf("error %q should contain %q", env.Error, contains)
	}
	if strings.Contains(string(body), pinOtherProject) {
		t.Errorf("refusal disclosed the other project's UUID: %s", body)
	}
}

// Regression: the REST agent endpoints only refused a scan_uuid of another
// project. Like `agent audit|swarm|query --scan-uuid`, they must also refuse a
// run of another mode and a finished run, before any row or slot is taken.
func TestAgentEndpoints_RefusePinnedScanUUID(t *testing.T) {
	h, repo, _ := newAgentTestHandlers(t)
	seedPinnedRuns(t, repo)
	app := newAgentTestApp(h)

	cases := []struct {
		name, path string
		body       map[string]any
		contains   string
		pinned     string
	}{
		{"swarm: finished swarm", "/api/agent/run/swarm", map[string]any{"input": "https://example.com"}, "already finished (completed)", "swarm-done"},
		{"swarm: another project, even resuming", "/api/agent/run/swarm", map[string]any{"input": "https://example.com", "start_from": "scan"}, "another project", "swarm-other"},
		{"swarm: another mode, even resuming", "/api/agent/run/swarm", map[string]any{"input": "https://example.com", "start_from": "scan"}, `existing "audit" run`, "audit-done"},
		{"query: finished query", "/api/agent/run/query", map[string]any{"prompt": "hi"}, "already finished", "query-done"},
		{"query: another mode", "/api/agent/run/query", map[string]any{"prompt": "hi"}, `existing "swarm" run`, "swarm-live"},
		{"autopilot: finished autopilot", "/api/agent/run/autopilot", map[string]any{"target": "https://example.com"}, "already finished", "autopilot-done"},
		{"autopilot: another project", "/api/agent/run/autopilot", map[string]any{"target": "https://example.com"}, "another project", "swarm-other"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.body["scan_uuid"] = tc.pinned
			resp, body, err := postJSON(app, tc.path, tc.body)
			if err != nil {
				t.Fatal(err)
			}
			assertPinRefused(t, resp.StatusCode, body, tc.contains)
			if !strings.Contains(string(body), "scan_uuid "+tc.pinned) {
				t.Errorf("message should name the REST field: %s", body)
			}
		})
	}

	// Nothing was registered or touched for any refused request.
	h.agentMu.Lock()
	n := len(h.agenticScanStatus)
	h.agentMu.Unlock()
	if n != 0 {
		t.Errorf("refused requests registered %d runs", n)
	}
	if got := len(h.agentHeavySem); got != 0 {
		t.Errorf("refused requests left %d heavy slots taken", got)
	}
	for _, id := range []string{"swarm-done", "query-done", "autopilot-done"} {
		run, err := repo.GetAgenticScan(context.Background(), id)
		if err != nil || run.Status != "completed" {
			t.Errorf("%s was rewritten: %+v (err %v)", id, run, err)
		}
	}
}

// The audit entry points (single-driver and driver=auto/both) apply the same
// rule; audit never resumes.
func TestAuditStart_RefusesPinnedScanUUID(t *testing.T) {
	h, repo, _ := newAgentTestHandlers(t)
	seedPinnedRuns(t, repo)

	cleaned := 0
	app := fiber.New()
	app.Post("/single/:pin", func(c fiber.Ctx) error {
		return h.startAuditRun(c, auditRunPlan{
			source:      "/nonexistent",
			scanUUID:    c.Params("pin"),
			timeout:     time.Minute,
			harness:     agent.DefaultAuditHarness(),
			authCleanup: func() { cleaned++ },
		})
	})
	app.Post("/combined/:pin", func(c fiber.Ctx) error {
		return h.startCombinedAuditRun(c, agent.AuditDriverAuto, AgentAuditRequest{Source: "/nonexistent", ScanUUID: c.Params("pin")},
			[]string{"lite"}, nil, agent.AuditDriverIntensityPreset{Timeout: time.Minute}, nil,
			agent.AuthOverride{}, agent.AuthOverride{}, func() { cleaned++ })
	})

	for _, tc := range []struct{ path, contains string }{
		{"/single/audit-done", "already finished (failed)"},
		{"/single/swarm-live", `existing "swarm" run, not a new audit run`},
		{"/single/swarm-other", "another project"},
		{"/combined/audit-done", "already finished (failed)"},
		{"/combined/swarm-live", `existing "swarm" run, not a new audit run`},
		{"/combined/swarm-other", "another project"},
	} {
		status, body := doReq(t, app, http.MethodPost, tc.path, "", nil)
		assertPinRefused(t, status, body, tc.contains)
	}
	if cleaned != 6 {
		t.Errorf("auth cleanup ran %d times, want once per refused request (6)", cleaned)
	}
	if got := len(h.agentHeavySem); got != 0 {
		t.Errorf("refused requests left %d heavy slots taken", got)
	}
}

// What the rule allows: a fresh UUID, a row another node pre-created for this
// very run (same project and mode, still running), and a finished swarm when
// start_from re-enters it.
func TestRefusePinnedAgentRun_Allows(t *testing.T) {
	h, repo, _ := newAgentTestHandlers(t)
	seedPinnedRuns(t, repo)

	app := fiber.New()
	app.Post("/check", func(c fiber.Ctx) error {
		refused, err := h.refusePinnedAgentRun(c, c.Query("pin"), c.Query("project"), c.Query("mode"), c.Query("resume") == "1")
		if refused {
			return err
		}
		return c.SendStatus(http.StatusNoContent)
	})
	for _, q := range []string{
		"pin=&mode=swarm",
		"pin=fresh-uuid&mode=swarm",
		"pin=swarm-live&mode=swarm",
		"pin=audit-live&mode=audit",
		"pin=swarm-done&mode=swarm&resume=1",
		"pin=swarm-other&mode=swarm&project=" + pinOtherProject + "&resume=1",
	} {
		if status, body := doReq(t, app, http.MethodPost, "/check?"+q, "", nil); status != http.StatusNoContent {
			t.Errorf("%s: status %d, want 204; body %s", q, status, body)
		}
	}
	// Resuming never lifts the other-mode refusal.
	status, body := doReq(t, app, http.MethodPost, "/check?pin=audit-done&mode=swarm&resume=1", "", nil)
	assertPinRefused(t, status, body, `existing "audit" run`)
}
