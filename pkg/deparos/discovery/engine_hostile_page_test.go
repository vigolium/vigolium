package discovery

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A landing page whose meta refresh holds runes that grow when lower-cased used
// to panic on the goroutine that starts the engine, which ended the process.
func TestEngineStartSurvivesGrowingMetaRefresh(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<meta http-equiv="refresh" content="` + strings.Repeat("\u023a", 9) + `url=/x">`))
	}))
	t.Cleanup(srv.Close)

	engine, err := testEngineWithConfig(testConfig(srv.URL))
	if err != nil {
		t.Fatalf("create engine: %v", err)
	}
	defer engine.Stop()
	if err := engine.Start(); err != nil {
		t.Fatalf("start engine: %v", err)
	}
}

// A panic in one work item must not end the worker that runs it.
func TestCoordinatorGuardRecovers(t *testing.T) {
	c := &PayloadCoordinator{}
	c.guard("work item", "http://h/", func() { panic("boom") })
}
