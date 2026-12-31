package network

import (
	"context"
	"errors"
	"net"
	"net/http/httptrace"
	"os"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"
)

// maxPendingConnects is how many TCP connects a host sweep keeps waiting for an
// answer at once, over the whole process.
//
// An unanswered connect is what a NAT runs out of. Measured from a cloud
// sandbox on 2026-12-02: connects to live addresses all succeeded at 1,000
// starts a second on their own. Held beside a steady stream of connects to
// filtered addresses, they kept succeeding (77 of 80) with 8, 16 or 32 such
// connects pending, and all failed (0 of 50) with 64; after the filtered
// connects were given up the egress came back within ten seconds. A sweep of a
// zone that drops SYNs is mostly such connects: four probes holding 100 each
// answered 28 of 120 live names, one holding 20 answered 44 of 47. The budget
// is the whole machine's, so this leaves headroom under 32 for other traffic.
//
// Every pending connect counts, not only the slow ones: which connects will go
// unanswered is not known until they have, and by then they cannot be taken
// back. The bound costs a live host little, since its connect is pending for
// one round trip.
const maxPendingConnects = 24

// maxConnectsPerDial caps what one dial reserves. fastdialer's first dial of a
// name connects to all of its addresses at once.
const maxConnectsPerDial = maxPendingConnects / 2

// SweepConnectTimeout is how long a sweep waits for a TCP connect the first time
// it asks. Long enough for the SYN and its first retransmission (at 1s); the
// next one leaves at 3s, so waiting a little longer buys nothing.
const SweepConnectTimeout = 3 * time.Second

// SweepConnects is the gate every host-sweep connect goes through: the scheme
// probe's and the sweep transport's.
var SweepConnects = NewConnectGate(maxPendingConnects)

// ConnectGate bounds the TCP connects that are waiting for an answer.
type ConnectGate struct {
	sem *semaphore.Weighted
}

// NewConnectGate returns a gate that lets limit connects wait at once.
func NewConnectGate(limit int) *ConnectGate {
	return &ConnectGate{sem: semaphore.NewWeighted(int64(limit))}
}

// Acquire waits for room for a dial that may connect to addrs addresses at once.
// Do it before the clock of whatever bounds the dial starts: a wait here is the
// sweep's own queue and says nothing about the host. Release the slot, or hand
// it to the dial with WithConnectSlot and still release it: releasing is
// idempotent, and leaves a slot a dial has taken over alone.
func (g *ConnectGate) Acquire(ctx context.Context, addrs int) (*ConnectSlot, error) {
	n := int64(min(max(addrs, 1), maxConnectsPerDial))
	if err := g.sem.Acquire(ctx, n); err != nil {
		return nil, err
	}
	return &ConnectSlot{gate: g, held: n}, nil
}

// ConnectSlot is one dial's share of a ConnectGate.
type ConnectSlot struct {
	gate *ConnectGate

	mu      sync.Mutex
	held    int64
	claimed bool
}

// Release gives the slot back unless a dial has claimed it.
func (s *ConnectSlot) Release() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.claimed {
		s.free(s.held)
	}
}

// claim hands the slot to the one dial that will release it. False when another
// dial already had it (a redirect hop runs on the first request's context).
func (s *ConnectSlot) claim() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.claimed || s.held == 0 {
		return false
	}
	s.claimed = true
	return true
}

func (s *ConnectSlot) answered(n int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.free(n)
}

func (s *ConnectSlot) free(n int64) {
	if n = min(n, s.held); n > 0 {
		s.held -= n
		s.gate.sem.Release(n)
	}
}

type connectSlotKey struct{}

// WithConnectSlot hands slot to the first dial made under ctx.
func WithConnectSlot(ctx context.Context, slot *ConnectSlot) context.Context {
	return context.WithValue(ctx, connectSlotKey{}, slot)
}

type patientConnectKey struct{}

// WithPatientConnect lets the dials under ctx take the dialer's whole timeout to
// connect instead of SweepConnectTimeout.
func WithPatientConnect(ctx context.Context) context.Context {
	return context.WithValue(ctx, patientConnectKey{}, true)
}

type answeringPortKey struct{}

// WithAnsweringPort marks a request whose port accepted a connect moments ago.
// Its own will be answered too, so it needs no slot: behind a list of filtered
// hosts, the hosts already found alive would otherwise wait their turn.
func WithAnsweringPort(ctx context.Context) context.Context {
	return context.WithValue(ctx, answeringPortKey{}, true)
}

// PortAnswers reports WithAnsweringPort.
func PortAnswers(ctx context.Context) bool {
	known, _ := ctx.Value(answeringPortKey{}).(bool)
	return known
}

// connectTimeoutError is a connect given up after SweepConnectTimeout.
type connectTimeoutError struct{ addr string }

func (e *connectTimeoutError) Error() string {
	return "connect to " + e.addr + ": no answer within " + SweepConnectTimeout.String()
}
func (e *connectTimeoutError) Timeout() bool   { return true }
func (e *connectTimeoutError) Temporary() bool { return true }
func (e *connectTimeoutError) Unwrap() error   { return os.ErrDeadlineExceeded }

// IsShortConnect reports a connect given up after SweepConnectTimeout, which a
// patient one may still make.
func IsShortConnect(err error) bool {
	var short *connectTimeoutError
	return errors.As(err, &short)
}

// Dial wraps a transport's dial func (plain or TLS) for a host sweep. The slot
// the caller acquired is held until the TCP connect is answered, so a TLS
// handshake does not occupy it, and a connect that gets no answer is given up
// after SweepConnectTimeout (see WithPatientConnect).
//
// A dial with no slot of its own is one that needs none (WithAnsweringPort) or a
// redirect hop. The hop goes ahead uncounted: it runs inside its request's timeout, which a wait here would use up, and it
// follows a server that just answered.
func (g *ConnectGate) Dial(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		slot, _ := ctx.Value(connectSlotKey{}).(*ConnectSlot)
		if slot.claim() {
			defer slot.answered(maxConnectsPerDial) // whatever is left
		} else {
			slot = nil
		}

		dctx, cancel := context.WithCancelCause(ctx)
		defer cancel(nil)
		// The clock starts at the first connect, not here: a name the dialer
		// still has to look up is not a port that does not answer.
		var (
			mu    sync.Mutex
			timer *time.Timer
			open  bool
		)
		stop := func() {
			mu.Lock()
			defer mu.Unlock()
			open = true
			if timer != nil {
				timer.Stop()
			}
		}
		defer stop()
		trace := &httptrace.ClientTrace{
			ConnectDone: func(_, _ string, err error) {
				if slot != nil {
					slot.answered(1)
				}
				if err == nil {
					stop()
				}
			},
		}
		if patient, _ := ctx.Value(patientConnectKey{}).(bool); !patient {
			trace.ConnectStart = func(_, _ string) {
				mu.Lock()
				defer mu.Unlock()
				if timer == nil && !open {
					timer = time.AfterFunc(SweepConnectTimeout, func() { cancel(&connectTimeoutError{addr: addr}) })
				}
			}
		}

		conn, err := dial(httptrace.WithClientTrace(dctx, trace), network, addr)
		if err != nil {
			if cause := context.Cause(dctx); IsShortConnect(cause) {
				return nil, cause
			}
			return nil, err
		}
		return conn, nil
	}
}
