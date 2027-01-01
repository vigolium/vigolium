package http

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/core/egress"
	"github.com/vigolium/vigolium/pkg/core/hosterrors"
	"github.com/vigolium/vigolium/pkg/core/network"
	"github.com/vigolium/vigolium/pkg/core/services"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/types"
)

// Every unanswered request counts toward quarantine when the scan goes through
// a proxy. net/http then races two timers for the client timeout, and the one
// that wins about half the time used to produce an error the breaker did not
// count, so a dead host was quarantined late or never.
func TestProxiedTimeoutsAllCountTowardQuarantine(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer proxy.Close()

	const sends = 40
	opts := types.DefaultOptions()
	opts.ProxyURL = proxy.URL
	opts.Timeout = 20 * time.Millisecond
	opts.Retries = 0
	if err := network.Init(opts); err != nil {
		t.Fatal(err)
	}
	breaker := hosterrors.NewWithConfig(hosterrors.Config{MaxHostError: sends})
	defer breaker.Close()
	r, err := NewRequester(opts, &services.Services{Options: opts, HostErrors: breaker, Egress: egress.New(egress.Config{Breaker: breaker})})
	if err != nil {
		t.Fatal(err)
	}
	defer r.CloseIdleConnections()

	rr, err := httpmsg.GetRawRequestFromURL("http://target.test/")
	if err != nil {
		t.Fatal(err)
	}
	for range sends {
		_, _, _ = r.Execute(rr, Options{NoClustering: true})
	}
	if st := breaker.State("target.test:80"); st != hosterrors.StateOpen {
		t.Fatalf("breaker = %v after %d unanswered requests, want open", st, sends)
	}

	// The breaker's recovery probe takes another way to doRequest.
	probe := r.WithBaseline(rr)
	for range sends {
		if err := probe.sendBaselineProbe(context.Background(), "target.test:80", Options{}); err == nil || !strings.Contains(err.Error(), "Client.Timeout") {
			t.Fatalf("recovery probe error = %v, want a named client timeout", err)
		}
	}
}

func TestNameClientTimeout(t *testing.T) {
	failedDo := func(cause error) error { return &url.Error{Op: "Get", URL: "http://x/", Err: cause} }
	breaker := hosterrors.NewWithConfig(hosterrors.Config{MaxHostError: 1})
	defer breaker.Close()
	counts := func(key string, err error) bool {
		breaker.MarkFailed(key, err, false)
		return breaker.State(key) == hosterrors.StateOpen
	}

	named := nameClientTimeout(context.Background(), failedDo(context.DeadlineExceeded))
	if !counts("client", named) || !errors.Is(named, context.DeadlineExceeded) || ClassifyTransportError(named) != TransportErrTimeout {
		t.Errorf("client timeout = %v, want a counted timeout that is still DeadlineExceeded", named)
	}

	// The caller's own deadline says nothing about the host.
	expired, cancel := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer cancel()
	if err := nameClientTimeout(expired, failedDo(context.DeadlineExceeded)); counts("caller", err) {
		t.Errorf("caller deadline = %v, counted against the host", err)
	}
	// Nor is a body cut short an unanswered request.
	if err := nameClientTimeout(context.Background(), context.DeadlineExceeded); counts("body", err) {
		t.Errorf("body deadline = %v, counted against the host", err)
	}
}
