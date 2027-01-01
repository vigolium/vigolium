package portsweep

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// memoConfirm is how many connects must agree that a port does not accept
	// before the memo says so: one lost SYN must not decide for every name on
	// the address.
	memoConfirm = 2
	// memoSilentTTL is how long a silent port is remembered. Silence may be the
	// network's rather than the port's, so it is asked again now and then.
	memoSilentTTL = 30 * time.Second
)

// PortMemo remembers which ports accept a connect, by address. A host list holds
// many names per address (virtual hosts, wildcard DNS), and whether a port
// accepts is a fact about the address: without it every name on a filtered
// address waits out its own connect timeouts. Safe for concurrent use.
type PortMemo struct {
	mu    sync.Mutex
	ports map[string]*portFact
}

type portFact struct {
	outcome dialOutcome
	seen    int
	at      time.Time
}

// NewPortMemo returns an empty memo, for one sweep.
func NewPortMemo() *PortMemo { return &PortMemo{ports: make(map[string]*portFact)} }

func memoKey(host string, addrs []string, port int) string {
	where := host
	if len(addrs) > 0 {
		where = strings.Join(addrs, ",")
	}
	return where + "|" + strconv.Itoa(port)
}

func (m *PortMemo) lookup(host string, addrs []string, port int) (dialOutcome, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.ports[memoKey(host, addrs, port)]
	switch {
	case f == nil:
		return dialClosed, false
	case f.outcome == dialOpen:
		return dialOpen, true
	case f.seen < memoConfirm:
		return dialClosed, false
	case f.outcome == dialTimedOut && time.Since(f.at) > memoSilentTTL:
		f.seen = 0
		return dialClosed, false
	}
	return f.outcome, true
}

func (m *PortMemo) note(host string, addrs []string, port int, outcome dialOutcome) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := memoKey(host, addrs, port)
	f := m.ports[key]
	if f == nil {
		f = &portFact{outcome: outcome}
		m.ports[key] = f
	}
	switch {
	case f.outcome == dialOpen: // one accept settles it
		return
	case f.outcome != outcome:
		f.outcome, f.seen = outcome, 0
	}
	f.seen++
	f.at = time.Now()
}

// Accepts reports whether addr is known to accept a connect on port.
func (m *PortMemo) Accepts(addr string, port int) (open, known bool) {
	outcome, known := m.lookup(addr, nil, port)
	return known && outcome == dialOpen, known
}

// Connect is the package's Connect, remembered. A cancelled one is not: it says
// nothing about the port.
func (m *PortMemo) Connect(ctx context.Context, addr string, port int, timeout time.Duration) (open bool) {
	open, unanswered := Connect(ctx, addr, port, timeout)
	outcome := dialClosed
	switch {
	case open:
		outcome = dialOpen
	case unanswered:
		outcome = dialTimedOut
	}
	if open || ctx.Err() == nil {
		m.note(addr, nil, port, outcome)
	}
	return open
}
