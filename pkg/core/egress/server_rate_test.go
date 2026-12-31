package egress

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/time/rate"
)

// addrTable is an addrsOf that reads "host=addr,addr" pairs.
func addrTable(table map[string]string) func(context.Context, string) []string {
	return func(_ context.Context, host string) []string {
		if a := table[host]; a != "" {
			return strings.Split(a, ",")
		}
		return nil
	}
}

// maxLevel is the largest fill of a bucket that drains at perSec while the
// sends in times fill it: a limiter of that rate needs at least this burst.
func maxLevel(times []time.Time, perSec float64) float64 {
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	level, peak := 0.0, 0.0
	for i := range times {
		if i > 0 {
			level = max(0, level-perSec*times[i].Sub(times[i-1]).Seconds())
		}
		level++
		peak = max(peak, level)
	}
	return peak
}

// drive sends from workers per host through g until stop, and returns when each
// host's attempts were admitted.
func drive(t *testing.T, g *Gate, hosts []string, workers int, d time.Duration) map[string][]time.Time {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	var mu sync.Mutex
	sent := map[string][]time.Time{}
	var wg sync.WaitGroup
	for _, h := range hosts {
		for range workers {
			wg.Go(func() {
				for {
					release, err := g.Acquire(ctx, h+":80", LaneNormal)
					if err != nil {
						return
					}
					now := time.Now()
					release(Outcome{})
					mu.Lock()
					sent[h] = append(sent[h], now)
					mu.Unlock()
				}
			})
		}
	}
	wg.Wait()
	return sent
}

// slack allows for the time between a grant and the clock reading.
const slack = 6

func TestServerRatesPacePerServerAndInAll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // fake time: no slow machine can shift the timers
		const perServer, inAll = 50, 200
		table := map[string]string{}
		var hosts []string
		for i := range 8 {
			h := fmt.Sprintf("h%d", i)
			hosts = append(hosts, h)
			table[h] = fmt.Sprintf("10.0.0.%d", i)
		}
		g := New(Config{
			Rate:    rate.NewLimiter(inAll, perServer),
			Servers: NewServerRates(perServer, addrTable(table)),
		})
		sent := drive(t, g, hosts, 10, 1500*time.Millisecond)

		var all []time.Time
		for _, h := range hosts {
			all = append(all, sent[h]...)
			if got := maxLevel(sent[h], perServer); got > perServer+slack {
				t.Errorf("%s got a burst of %.0f over %d/s, want at most %d", h, got, perServer, perServer)
			}
			// 350 tokens in 1.5s over 8 servers: 44 each.
			if n := len(sent[h]); n < 30 {
				t.Errorf("%s got %d attempts, want an equal share of about 44", h, n)
			}
		}
		if got := maxLevel(all, inAll); got > perServer+slack {
			t.Errorf("the scan sent a burst of %.0f over %d/s, want at most %d", got, inAll, perServer)
		}
	})
}

// Names on one address, names whose addresses overlap, and hosts with no known
// address each get one server's rate together.
func TestServerRatesOneRatePerAddress(t *testing.T) {
	for name, table := range map[string]map[string]string{
		"same address": {"a": "10.0.0.1", "b": "10.0.0.1", "c": "10.0.0.1"},
		"overlapping":  {"a": "10.0.0.1,10.0.0.2", "b": "10.0.0.3,10.0.0.4", "c": "10.0.0.2,10.0.0.3"},
		"not known":    {},
	} {
		t.Run(name, func(t *testing.T) {
			const perServer = 40
			g := New(Config{Servers: NewServerRates(perServer, addrTable(table))})
			var sent map[string][]time.Time
			synctest.Test(t, func(t *testing.T) {
				sent = drive(t, g, []string{"a", "b", "c"}, 5, 600*time.Millisecond)
			})
			var all []time.Time
			for _, s := range sent {
				all = append(all, s...)
			}
			if got := maxLevel(all, perServer); got > perServer+slack {
				t.Errorf("burst of %.0f over %d/s, want at most %d", got, perServer, perServer)
			}
		})
	}
}

// Two servers turn out to be one after both used up their burst: the bucket
// they share must not hold a fresh one.
func TestServerRatesJoinKeepsLowerTokens(t *testing.T) {
	s := NewServerRates(20, addrTable(map[string]string{"a": "1", "b": "2", "ab": "1,2"}))
	ctx := context.Background()
	for range 20 {
		if err := s.wait(ctx, "b", nil); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.wait(ctx, "a", nil)
	_ = s.wait(ctx, "ab", nil)
	if s.servers["1"] != s.servers["2"] {
		t.Fatal("servers 1 and 2 still have a bucket each")
	}
	if got := s.servers["1"].limiter.Tokens(); got > 5 {
		t.Errorf("joined bucket holds %.1f tokens, want about 0", got)
	}
}

func TestServerRatesCancel(t *testing.T) {
	s := NewServerRates(1, addrTable(map[string]string{"a": "1", "b": "2"}))
	total := rate.NewLimiter(1, 1)
	if err := s.wait(context.Background(), "a", total); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 40)
	for i := range 40 {
		go func() { errs <- s.wait(ctx, []string{"a", "b"}[i%2], total) }()
	}
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	cancel()
	for range 40 {
		if err := <-errs; !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want canceled", err)
		}
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("waiters returned %v after the cancel", d)
	}
	for a, b := range s.servers {
		if b.waiting != 0 || len(b.turn) != 0 {
			t.Errorf("server %s: waiting=%d turn held=%d after every waiter left", a, b.waiting, len(b.turn))
		}
	}
}

func TestServerRatesDropIdleServers(t *testing.T) {
	s := NewServerRates(1000, func(_ context.Context, host string) []string { return []string{host} })
	ctx := context.Background()
	peak := 0
	for i := range 20000 {
		if err := s.wait(ctx, fmt.Sprintf("10.%d", i), nil); err != nil {
			t.Fatal(err)
		}
		peak = max(peak, len(s.servers))
		if i%500 == 0 {
			time.Sleep(time.Millisecond) // one token takes 1 ms to refill
		}
	}
	if peak > 4*minServerSweep {
		t.Errorf("kept %d of 20000 servers, want the refilled ones dropped", peak)
	}
	runtime.KeepAlive(s)
}

// A redirect hop is paced as traffic to the server it goes to, and a view with
// a rate of its own takes no token of the scan's.
func TestServerRatesTokenAndWithRate(t *testing.T) {
	var asked atomic.Value
	g := New(Config{Servers: NewServerRates(5, func(_ context.Context, host string) []string {
		asked.Store(host)
		return []string{host}
	})})
	if err := g.Token(context.Background(), "hop"); err != nil {
		t.Fatal(err)
	}
	if asked.Load() != "hop" {
		t.Errorf("hop was paced as %v", asked.Load())
	}
	asked.Store("")
	if err := g.WithRate(nil).Token(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	if asked.Load() != "" {
		t.Error("WithRate(nil) still took a server token")
	}
}

func BenchmarkServerRatesWait(b *testing.B) {
	s := NewServerRates(1<<30, func(context.Context, string) []string { return []string{"10.0.0.1"} })
	total := rate.NewLimiter(1<<30, 1<<30)
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		_ = s.wait(ctx, "h", total)
	}
}
