package database

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

// withLookups swaps the resolver calls for one test.
func withLookups(t *testing.T, host func(context.Context, string) ([]string, error)) {
	t.Helper()
	prevHost, prevCNAME := lookupHost, lookupCNAME
	lookupHost = host
	lookupCNAME = func(_ context.Context, name string) (string, error) { return name + ".", nil }
	t.Cleanup(func() { lookupHost, lookupCNAME = prevHost, prevCNAME })
}

var errLost = &net.DNSError{Err: "i/o timeout", IsTimeout: true}

// A lookup whose answer was lost is asked again: a burst of lookups drops
// answers, and every dropped one used to become a "dead" host downstream.
func TestResolveHostnameNowRetriesALostAnswer(t *testing.T) {
	const host = "retry.sweep.invalid"
	t.Cleanup(func() { dnsCache.Remove(host) })
	calls := 0
	withLookups(t, func(context.Context, string) ([]string, error) {
		calls++
		if calls == 1 {
			return nil, errLost
		}
		return []string{"192.0.2.7"}, nil
	})
	a, _, _ := ResolveHostnameNow(context.Background(), host)
	if len(a) != 1 || a[0] != "192.0.2.7" || calls != 2 {
		t.Fatalf("a=%v after %d lookups; want the second ask's answer", a, calls)
	}
}

// A lookup lost on every attempt is congestion, not "does not resolve": it is
// not cached, so the next caller asks again.
func TestResolveHostnameNowDoesNotCacheALostAnswer(t *testing.T) {
	const host = "lost.sweep.invalid"
	t.Cleanup(func() { dnsCache.Remove(host) })
	withLookups(t, func(context.Context, string) ([]string, error) { return nil, errLost })
	if a, _, _ := ResolveHostnameNow(context.Background(), host); len(a) != 0 {
		t.Fatalf("a=%v; want nothing", a)
	}
	if _, ok := dnsCache.Get(host); ok {
		t.Error("a lookup that only timed out was cached as a negative answer")
	}
}

// A definite answer is asked once, and NXDOMAIN is cached like any answer.
func TestResolveHostnameNowAsksADefiniteAnswerOnce(t *testing.T) {
	const host = "nx.sweep.invalid"
	t.Cleanup(func() { dnsCache.Remove(host) })
	calls := 0
	withLookups(t, func(context.Context, string) ([]string, error) {
		calls++
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	})
	ResolveHostnameNow(context.Background(), host)
	if calls != 1 {
		t.Errorf("asked %d times; an NXDOMAIN is an answer", calls)
	}
	if _, ok := dnsCache.Get(host); !ok {
		t.Error("an NXDOMAIN was not cached")
	}
}

// Blocking lookups are held to dnsSweepSem, however wide the caller's pool:
// 128 workers asking at once lost about half their answers on 2026-12-02.
func TestResolveHostnameNowBoundsLookupsInFlight(t *testing.T) {
	var mu sync.Mutex
	inFlight, widest := 0, 0
	withLookups(t, func(context.Context, string) ([]string, error) {
		mu.Lock()
		inFlight++
		widest = max(widest, inFlight)
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		return []string{"192.0.2.9"}, nil
	})
	var wg sync.WaitGroup
	for i := range 128 {
		host := fmt.Sprintf("w%d.sweep.invalid", i)
		t.Cleanup(func() { dnsCache.Remove(host) })
		wg.Add(1)
		go func() {
			defer wg.Done()
			ResolveHostnameNow(context.Background(), host)
		}()
	}
	wg.Wait()
	if widest > cap(dnsSweepSem) {
		t.Errorf("%d lookups in flight, want at most %d", widest, cap(dnsSweepSem))
	}
}
