package discovery

import (
	"context"
	"net/http"
	"sync"
	"testing"

	pkghttp "github.com/vigolium/vigolium/pkg/deparos/http"
)

// roundTripFunc adapts a function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// recordedRequest is what the egress rung saw of one request: the headers it
// was about to put on the wire.
type recordedRequest struct{ cookie, hostHeader, operator string }

// TestEngineStartHostHeadersStayOnTheStartHost drives the engine's own client —
// the single pipe every discovery request goes through — and pins the rule: a
// credential bound to the start host rides on that host's requests only, while
// the operator's headers still reach every host.
func TestEngineStartHostHeadersStayOnTheStartHost(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]recordedRequest{} // URL hostname → what was about to be sent

	// The egress rung sits inside retry, next to the transport, so it sees the
	// request as it would leave — and answering here keeps the test off the network.
	recorder := func(http.RoundTripper) http.RoundTripper {
		return roundTripFunc(func(r *http.Request) (*http.Response, error) {
			mu.Lock()
			seen[r.URL.Hostname()] = recordedRequest{r.Header.Get("Cookie"), r.Host, r.Header.Get("X-Operator")}
			mu.Unlock()
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: http.NoBody, Request: r}, nil
		})
	}

	cfg := testConfig("https://app.example.test")
	cfg.Engine.CustomHeaders = map[string]string{"X-Operator": "1"}
	cfg.Engine.StartHostHeaders = map[string]string{"Cookie": "sid=harvested", "Host": "vhost.internal"}
	cfg.Engine.Egress = recorder

	engine, err := testEngineWithConfig(cfg)
	if err != nil {
		t.Fatalf("create engine: %v", err)
	}
	defer engine.Stop()

	// Built the way the engine builds its own requests: the spanning headers go
	// on in the builder, the start-host ones are the client's business.
	for _, u := range []string{"https://app.example.test/a", "https://cdn.example.test/a"} {
		req, reqErr := pkghttp.NewRequest(u).Headers(cfg.Engine.CustomHeaders).Build()
		if reqErr != nil {
			t.Fatalf("build request for %s: %v", u, reqErr)
		}
		rc, sendErr := engine.httpClient.Send(context.Background(), req)
		if sendErr != nil {
			t.Fatalf("send %s: %v", u, sendErr)
		}
		rc.Close()
	}

	mu.Lock()
	start, startSeen := seen["app.example.test"]
	sibling, siblingSeen := seen["cdn.example.test"]
	mu.Unlock()
	if !startSeen || !siblingSeen {
		t.Fatalf("both hosts must reach the egress rung; saw start=%v sibling=%v", startSeen, siblingSeen)
	}

	if want := (recordedRequest{cookie: "sid=harvested", hostHeader: "vhost.internal", operator: "1"}); start != want {
		t.Fatalf("start host request = %+v, want %+v", start, want)
	}
	// The sibling is in scope, so it is still crawled with the operator's
	// headers — but it gets neither the harvested cookie nor the start host's
	// virtual-host override.
	if want := (recordedRequest{cookie: "", hostHeader: "cdn.example.test", operator: "1"}); sibling != want {
		t.Fatalf("sibling host request = %+v, want %+v", sibling, want)
	}

	// The host-bound rung is added in NewEngine, not in engineMiddleware: the
	// configurable chain has the same rungs with or without start-host headers.
	plain := testConfig("https://app.example.test")
	plain.Engine.CustomHeaders = map[string]string{"X-Operator": "1"}
	plain.Engine.Egress = recorder
	if with, without := len(engineMiddleware(&cfg.Engine)), len(engineMiddleware(&plain.Engine)); with != without {
		t.Fatalf("engineMiddleware has %d rungs with StartHostHeaders and %d without; it must not change", with, without)
	}
}
