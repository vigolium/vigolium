package server

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/database"
)

// Regression: the swarm's http_request_base64 seed was sent to its target
// whenever it arrived without a response — no opt-in and no scope check. It
// now follows /api/ingest-http: nothing is sent without fetch_responses, and
// an out-of-scope request is never sent even with it.
func TestSwarmSeed_FetchIsOptInAndScopeChecked(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	target := newHitTarget(t)
	inScope := strings.TrimPrefix(target.srv.URL, "http://")            // 127.0.0.1:port
	outOfScope := strings.Replace(inScope, "127.0.0.1", "localhost", 1) // same listener, other host name
	writeServerProjectOverlay(t, overlayProjectA, "scope:\n  host:\n    include: [\"127.0.0.1\"]\n")

	db, repo := newPinnedTestDB(t)
	h := NewHandlers(&fakeQueue{}, db, repo, nil, ServerConfig{NoAgent: true}, config.DefaultSettings(), ingestTestRequester(t), nil)
	t.Cleanup(h.Close)

	app := fiber.New()
	app.Use(projectFromHeader)
	app.Post("/seed", func(c fiber.Ctx) error {
		var req AgentSwarmRequest
		if err := c.Bind().JSON(&req); err != nil {
			return err
		}
		recordUUID, answered, err := h.ingestSwarmBase64(c, &req)
		if answered {
			return err
		}
		return c.SendString(recordUUID)
	})

	seed := func(host, path string, fetch bool) string {
		t.Helper()
		raw := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
		status, body := postProjectJSON(t, app, "/seed", overlayProjectA, map[string]any{
			"http_request_base64": base64.StdEncoding.EncodeToString([]byte(raw)),
			"url":                 "http://" + host,
			"fetch_responses":     fetch,
		})
		if status != http.StatusOK {
			t.Fatalf("seed %s%s: status %d: %s", host, path, status, body)
		}
		return string(body)
	}
	statusOf := func(recordUUID string) int {
		t.Helper()
		var rec database.HTTPRecord
		if err := db.NewSelect().Model(&rec).Where("uuid = ?", recordUUID).Scan(context.Background()); err != nil {
			t.Fatalf("load record %s: %v", recordUUID, err)
		}
		return rec.StatusCode
	}

	// Default: stored request-only, nothing sent.
	if id := seed(inScope, "/default", false); statusOf(id) != 0 {
		t.Errorf("default seed stored a response")
	}
	if hits := target.got(); len(hits) != 0 {
		t.Fatalf("seed without fetch_responses sent %v", hits)
	}

	// Opt-in, out of scope: still not sent.
	if id := seed(outOfScope, "/out", true); statusOf(id) != 0 {
		t.Errorf("out-of-scope seed stored a response")
	}
	// Opt-in, in scope: sent and stored with the answer.
	if id := seed(inScope, "/in", true); statusOf(id) != 200 {
		t.Errorf("in-scope seed with fetch_responses stored no response")
	}
	if got := strings.Join(target.got(), ","); got != "GET /in" {
		t.Fatalf("sent %q, want only GET /in", got)
	}

	// The server's --disable-fetch-response refuses every send.
	h.config.DisableFetchResponse = true
	seed(inScope, "/refused", true)
	if n := len(target.got()); n != 1 {
		t.Fatalf("disabled server still sent: %v", target.got())
	}
}
