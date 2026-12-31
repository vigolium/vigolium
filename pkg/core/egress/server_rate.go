package egress

import (
	"context"
	"math"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// ServerRates paces every server on its own, so a scan of many servers is not
// held to one server's rate. A server is an address, not a name: names that
// share an address share a bucket.
//
// A name with several addresses may be dialed at any of them, so its addresses
// join one bucket, along with every bucket that already held one of them. No
// address is then ever paced by two buckets.
type ServerRates struct {
	perServer int
	addrsOf   func(ctx context.Context, host string) []string

	mu      sync.Mutex
	servers map[string]*serverRate
	sweepAt int
}

// minServerSweep is the number of known addresses at which idle buckets are
// first dropped.
const minServerSweep = 1024

// serverRate is one server's bucket. All fields but turn and limiter are
// guarded by ServerRates.mu.
type serverRate struct {
	// turn is held by the one attempt that is waiting for its tokens. It keeps a
	// token from being taken for an attempt that then sits in the scan-wide
	// queue while the bucket refills behind it: that would let a server receive
	// the queued attempts and the refilled ones together. It also gives servers
	// equal shares of the scan-wide rate, however many attempts each has waiting.
	turn    chan struct{}
	limiter *rate.Limiter
	addrs   []string
	waiting int
	// joined marks a bucket whose addresses moved to another one.
	joined bool
}

// NewServerRates paces each server at perServer requests per second, with a
// burst of the same size. addrsOf names the addresses a host's connections may
// go to; hosts for which it returns none share one bucket.
func NewServerRates(perServer int, addrsOf func(ctx context.Context, host string) []string) *ServerRates {
	return &ServerRates{
		perServer: perServer,
		addrsOf:   addrsOf,
		servers:   make(map[string]*serverRate),
		sweepAt:   minServerSweep,
	}
}

// wait takes a token from the bucket of host's server and then one from total
// (nil = no limit over all servers).
func (s *ServerRates) wait(ctx context.Context, host string, total *rate.Limiter) error {
	addrs := s.addrsOf(ctx, host)
	if len(addrs) == 0 {
		addrs = []string{""}
	}
	for {
		b := s.enter(addrs)
		retry, err := s.waitTurn(ctx, b, total)
		s.leave(b)
		if !retry {
			return err
		}
	}
}

func (s *ServerRates) waitTurn(ctx context.Context, b *serverRate, total *rate.Limiter) (retry bool, err error) {
	select {
	case b.turn <- struct{}{}:
		defer func() { <-b.turn }()
	case <-ctx.Done():
		return false, ctx.Err()
	}
	s.mu.Lock()
	joined := b.joined
	s.mu.Unlock()
	if joined {
		return true, nil
	}
	if err := b.limiter.Wait(ctx); err != nil {
		return false, err
	}
	if total == nil {
		return false, nil
	}
	return false, total.Wait(ctx)
}

// enter returns the one bucket for addrs and marks it in use until leave.
func (s *ServerRates) enter(addrs []string) *serverRate {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b *serverRate
	for _, a := range addrs {
		if b = s.servers[a]; b != nil {
			break
		}
	}
	if b == nil {
		b = &serverRate{
			turn:    make(chan struct{}, 1),
			limiter: rate.NewLimiter(rate.Limit(s.perServer), s.perServer),
		}
	}
	b.waiting++
	for _, a := range addrs {
		switch other := s.servers[a]; other {
		case b:
		case nil:
			s.servers[a] = b
			b.addrs = append(b.addrs, a)
		default:
			s.join(b, other)
		}
	}
	if len(s.servers) >= s.sweepAt {
		s.sweep()
	}
	return b
}

func (s *ServerRates) leave(b *serverRate) {
	s.mu.Lock()
	b.waiting--
	s.mu.Unlock()
}

// join moves other's addresses to b. b keeps the lower token count of the two,
// so no address gets a second burst.
func (s *ServerRates) join(b, other *serverRate) {
	now := time.Now()
	if extra := b.limiter.TokensAt(now) - other.limiter.TokensAt(now); extra > 0 {
		b.limiter.ReserveN(now, min(int(math.Ceil(extra)), s.perServer))
	}
	for _, a := range other.addrs {
		s.servers[a] = b
	}
	b.addrs = append(b.addrs, other.addrs...)
	other.addrs, other.joined = nil, true
}

// sweep drops the buckets nothing waits on that have refilled: a new bucket
// would be in the same state.
func (s *ServerRates) sweep() {
	now := time.Now()
	for a, b := range s.servers {
		if b.waiting == 0 && b.limiter.TokensAt(now) >= float64(s.perServer) {
			delete(s.servers, a)
		}
	}
	s.sweepAt = max(minServerSweep, 2*len(s.servers))
}
