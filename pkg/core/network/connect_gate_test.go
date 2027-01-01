package network

import (
	"context"
	"errors"
	"net"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// tracedDial connects the way net.Dialer reports it: ConnectStart, a wait,
// ConnectDone, then handshake (time the connection is open but not returned).
func tracedDial(connect, handshake time.Duration, pending, peak *atomic.Int64) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		trace := httptrace.ContextClientTrace(ctx)
		if n := pending.Add(1); n > peak.Load() {
			peak.Store(n)
		}
		if trace.ConnectStart != nil {
			trace.ConnectStart(network, addr)
		}
		var err error
		select {
		case <-time.After(connect):
		case <-ctx.Done():
			err = ctx.Err()
		}
		pending.Add(-1)
		trace.ConnectDone(network, addr, err)
		if err != nil {
			return nil, err
		}
		time.Sleep(handshake)
		return &net.TCPConn{}, nil
	}
}

func TestConnectGateBoundsPendingConnects(t *testing.T) {
	g := NewConnectGate(3)
	var pending, peak atomic.Int64
	dial := g.Dial(tracedDial(5*time.Millisecond, 0, &pending, &peak))
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(func() {
			slot, err := g.Acquire(context.Background(), 1)
			if err != nil {
				t.Error(err)
				return
			}
			defer slot.Release()
			if _, err := dial(WithConnectSlot(context.Background(), slot), "tcp", "a:1"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := peak.Load(); got > 3 {
		t.Errorf("%d connects pending at once, want at most 3", got)
	}
	if !g.sem.TryAcquire(3) {
		t.Error("the gate did not get all its slots back")
	}
}

// A handshake is not a pending connect: the next dial must not wait for it.
func TestConnectGateFreesSlotOnConnect(t *testing.T) {
	g := NewConnectGate(1)
	var pending, peak atomic.Int64
	slot, err := g.Acquire(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = g.Dial(tracedDial(0, time.Second, &pending, &peak))(WithConnectSlot(context.Background(), slot), "tcp", "a:1")
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	next, err := g.Acquire(ctx, 1)
	if err != nil {
		t.Fatalf("slot still held during the handshake: %v", err)
	}
	next.Release()
	<-done
	if !g.sem.TryAcquire(1) || g.sem.TryAcquire(1) {
		t.Error("slot not released exactly once")
	}
}

// A redirect hop runs on the first request's context, whose slot is spent.
func TestConnectGateSecondDialGoesUncounted(t *testing.T) {
	g := NewConnectGate(1)
	var pending, peak atomic.Int64
	dial := g.Dial(tracedDial(0, 0, &pending, &peak))
	slot, _ := g.Acquire(context.Background(), 1)
	ctx := WithConnectSlot(context.Background(), slot)
	for range 2 {
		if _, err := dial(ctx, "tcp", "a:1"); err != nil {
			t.Fatal(err)
		}
	}
	slot.Release()
	if !g.sem.TryAcquire(1) || g.sem.TryAcquire(1) {
		t.Error("slot not released exactly once")
	}
}

func TestSweepConnectGivesUpUnlessPatient(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out SweepConnectTimeout")
	}
	g := NewConnectGate(1)
	var pending, peak atomic.Int64
	dial := g.Dial(tracedDial(SweepConnectTimeout+500*time.Millisecond, 0, &pending, &peak))
	_, err := dial(context.Background(), "tcp", "a:1")
	var nerr net.Error
	if !IsShortConnect(err) || !errors.As(err, &nerr) || !nerr.Timeout() {
		t.Errorf("err = %v, want a short connect timeout", err)
	}
	if _, err := dial(WithPatientConnect(context.Background()), "tcp", "a:1"); err != nil {
		t.Errorf("patient dial: %v", err)
	}
}
