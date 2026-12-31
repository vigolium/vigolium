package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/vigolium/vigolium/internal/config"
)

// hostileSkip lists the operations that would start a scan, an agent, another
// program or a request to another host.
var hostileSkip = []string{"/scan", "/agent/run", "/agent/chat", "/burp/", "/storage/", "/verify", "/diagnostics"}

// TestRESTSurvivesHostileInput sends hostile path, query and body values to
// every operation in the Swagger spec. A handler may refuse them, never panic.
func TestRESTSurvivesHostileInput(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)

	var spec struct {
		Paths map[string]map[string]struct {
			Parameters []struct{ Name, In string }
		}
	}
	if err := json.Unmarshal(swaggerSpec, &spec); err != nil {
		t.Fatal(err)
	}

	repo := newTestRepo(t)
	cfg := ServerConfig{NoAuth: true, NoAgent: true}
	h := NewHandlers(&fakeQueue{}, repo.DB(), repo, nil, cfg, config.DefaultSettings(), nil, nil)
	var trapped string
	app := fiber.New(fiber.Config{BodyLimit: 1 << 20, ErrorHandler: func(c fiber.Ctx, err error) error {
		if strings.Contains(err.Error(), "runtime error") || strings.Contains(err.Error(), "reflect") ||
			strings.Contains(err.Error(), "nil map") {
			trapped = err.Error()
		}
		return c.Status(fiber.StatusInternalServerError).SendString(err.Error())
	}})
	registerRoutes(app, h, cfg)

	values := []string{"0", "-1", "9223372036854775808", "%00", "%FF%C8%BA", "..%2F..%2Fx", "a'%22%3B--", "NaN", "null", "1e309", strings.Repeat("9", 400)}
	bodies := []string{
		"", "null", "[]", "{}", "1", `"x"`, `{"a":`, "\xff\xfe",
		`{"url":null,"urls":[null],"targets":{},"name":[],"status":1,"severity":{},"config":[],"value":{},"key":"","path":"\u0000","records":[null],"content":[],"input_mode":"curl","input":"curl -X"}`,
		`{"key":"scope.host.include.add","value":"[","name":"\ud800","uuid":"x","id":-1,"include":null,"host":{"include":[null]},"input_mode":"har","content":"{\"log\":{\"entries\":[null]}}"}`,
		`{"input_mode":"burp_base64","http_request_base64":"!!","http_response_base64":"AA==","url":"http://127.0.0.1:1/%zz"}`,
		`{"input_mode":"openapi","content":"openapi: 3.0.0\npaths: {/a: {get: ~}}"}`,
	}
	if testing.Short() {
		values, bodies = values[1:5], append(bodies[1:2:2], bodies[7:]...)
	}
	statuses := map[int]int{}
	send := func(method, target, contentType, body string) {
		t.Helper()
		req, err := http.NewRequest(method, "http://127.0.0.1"+target, strings.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", contentType)
		trapped = ""
		resp, err := app.Test(req, fiber.TestConfig{Timeout: 20 * time.Second, FailOnTimeout: true})
		if err != nil {
			t.Errorf("%s %s %q: %v", method, target, body, err)
			return
		}
		reply, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		statuses[resp.StatusCode]++
		if resp.StatusCode == http.StatusInternalServerError {
			t.Logf("%s %.120s %.80q: %.200s", method, target, body, reply)
		}
		if trapped != "" {
			t.Errorf("%s %s %q panicked: %s", method, target, body, trapped)
		}
	}

	for path, ops := range spec.Paths {
		skip := false
		for _, s := range hostileSkip {
			skip = skip || strings.Contains(path, s) && !strings.HasPrefix(path, "/api/scans/{uuid}")
		}
		if skip {
			continue
		}
		for method, op := range ops {
			method = strings.ToUpper(method)
			fill := func(v string) string {
				out := path
				for strings.Contains(out, "{") {
					i, j := strings.Index(out, "{"), strings.Index(out, "}")
					name := out[i+1 : j]
					if name == "table" {
						out = out[:i] + "findings" + out[j+1:]
						continue
					}
					out = out[:i] + v + out[j+1:]
				}
				return out
			}
			for _, v := range values {
				target := fill(v)
				var raw []string
				for _, p := range op.Parameters {
					if p.In == "query" {
						raw = append(raw, url.QueryEscape(p.Name)+"="+v)
					}
				}
				if len(raw) > 0 {
					target += "?" + strings.Join(raw, "&")
				}
				send(method, target, "application/json", "{}")
			}
			if method == http.MethodGet {
				continue
			}
			for _, b := range bodies {
				send(method, fill("1"), "application/json", b)
				send(method, fill("1"), "multipart/form-data; boundary=x",
					"--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"../x\"\r\n\r\n"+b+"\r\n--x--\r\n")
			}
		}
	}
	// Requests that never get past routing would prove nothing.
	if statuses[http.StatusOK] == 0 || statuses[http.StatusBadRequest] == 0 {
		t.Errorf("handlers were not reached: statuses %v", statuses)
	}
	t.Logf("statuses: %v", statuses)
}
