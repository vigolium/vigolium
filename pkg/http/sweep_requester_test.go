package http

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/core/network"
	"github.com/vigolium/vigolium/pkg/core/services"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/types"
)

func newSweepRequester(t *testing.T) *Requester {
	t.Helper()
	opts := types.DefaultOptions()
	opts.TransportProfile = TransportProfileSweep
	opts.Retries = 2
	opts.Timeout = 3 * time.Second
	if err := network.Init(opts); err != nil {
		t.Fatal(err)
	}
	r, err := NewRequester(opts, &services.Services{Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.CloseIdleConnections)
	return r
}

func TestSweepDefersRetryToCaller(t *testing.T) {
	var hits atomic.Int64
	srv := flakyServer(t, 1, &hits)
	r := newSweepRequester(t)
	in, err := httpmsg.GetRawRequestFromURL(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = r.Execute(in, Options{NoClustering: true, DeferRetry: true})
	var later *RetryLaterError
	if !errors.As(err, &later) || hits.Load() != 1 {
		t.Fatalf("err = %v after %d requests, want a RetryLaterError after 1", err, hits.Load())
	}
	resp, _, err := r.Execute(in, Options{NoClustering: true, DeferRetry: true})
	if err != nil {
		t.Fatalf("second attempt: %v", err)
	}
	resp.Close()
}

func TestSweepCapsBodyAndReportsHandshake(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, SweepMaxBodyRead+1<<20))
	}))
	defer srv.Close()
	r := newSweepRequester(t)
	var seen atomic.Int64
	r.SetTLSObserver(func(host string, _ int, state tls.ConnectionState) {
		if host == "127.0.0.1" && len(state.PeerCertificates) > 0 {
			seen.Add(1)
		}
	})
	in, err := httpmsg.GetRawRequestFromURL(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp, _, err := r.Execute(in, Options{NoClustering: true})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Close()
	if got := len(resp.BodyBytes()); int64(got) != SweepMaxBodyRead {
		t.Errorf("body = %d bytes, want %d", got, SweepMaxBodyRead)
	}
	if seen.Load() != 1 {
		t.Errorf("%d handshakes reported, want 1", seen.Load())
	}
}
