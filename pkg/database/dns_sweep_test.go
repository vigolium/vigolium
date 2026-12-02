package database

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// withLookups swaps the address lookup for one test's host; every other name
// (a background resolve another test left in flight) keeps the real resolver.
func withLookups(t *testing.T, owned func(string) bool, host func(context.Context, string) ([]string, error)) {
	t.Helper()
	prev := resolver.Load()
	resolver.Store(&dnsResolver{
		host: func(ctx context.Context, name string) ([]string, error) {
			if owned(name) {
				return host(ctx, name)
			}
			return prev.host(ctx, name)
		},
		cname: func(ctx context.Context, name string) (string, error) {
			if owned(name) {
				return name + ".", nil
			}
			return prev.cname(ctx, name)
		},
	})
	t.Cleanup(func() { resolver.Store(prev) })
}

// only is the owned predicate for one host.
func only(host string) func(string) bool { return func(n string) bool { return n == host } }

var errLost = &net.DNSError{Err: "i/o timeout", IsTimeout: true}

// A lookup whose answer was lost is asked again: a burst of lookups drops
// answers, and every dropped one used to become a "dead" host downstream.
func TestResolveHostnameNowRetriesALostAnswer(t *testing.T) {
	const host = "retry.sweep.invalid"
	t.Cleanup(func() { dnsCache.Remove(host) })
	calls := 0
	withLookups(t, only(host), func(context.Context, string) ([]string, error) {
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
	withLookups(t, only(host), func(context.Context, string) ([]string, error) { return nil, errLost })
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
	withLookups(t, only(host), func(context.Context, string) ([]string, error) {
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
	withLookups(t, func(n string) bool { return strings.HasSuffix(n, ".sweep.invalid") }, func(context.Context, string) ([]string, error) {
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
