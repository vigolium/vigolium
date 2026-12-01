package modkit

import (
	"context"
	"sync"
	"sync/atomic"
)

// Defaults are conservative — each confirm round spawns a real browser process,
// which is dramatically more expensive than a regular HTTP scan request.
const (
	defaultBrowserProbesPerHost = 1
	defaultBrowserProbesPerScan = 100
)

// BrowserBudget bounds how often one module escalates to a real browser probe
// within one scan: at most perHost probes at a time per host, and at most
// maxPerScan probes in total. The total is monotonic — finishing a probe frees
// its per-host slot but never gives its share of the total back — so the owning
// module must be a per-scan instance (implement modules.PerScanModule), or the
// budget would be spent once for the life of the process.
type BrowserBudget struct {
	maxPerScan int32 // hard cap on the TOTAL browser probes launched per scan

	mu             sync.Mutex
	hostSemaphores map[string]chan struct{}
	perHost        int

	// launched is a MONOTONIC count of probes launched this scan. It is never
	// decremented on release, so maxPerScan bounds the total number of browser
	// processes for the whole scan. (The previous `remaining` counter was restored
	// on release, which made it only a per-instant concurrency limit — sequential
	// confirmations could launch an unbounded number of browsers.)
	launched atomic.Int32
}

// NewBrowserBudget returns a fresh budget. Pass <= 0 to use defaults.
func NewBrowserBudget(perHost, totalPerScan int) *BrowserBudget {
	if perHost <= 0 {
		perHost = defaultBrowserProbesPerHost
	}
	if totalPerScan <= 0 {
		totalPerScan = defaultBrowserProbesPerScan
	}
	return &BrowserBudget{
		maxPerScan:     int32(totalPerScan),
		perHost:        perHost,
		hostSemaphores: make(map[string]chan struct{}),
	}
}

// Reserve consumes one probe slot for host. The returned release must be called
// once the probe is done. ok=false means the per-scan total cap is exhausted or
// ctx was cancelled while waiting on the per-host concurrency semaphore.
func (b *BrowserBudget) Reserve(ctx context.Context, host string) (release func(), ok bool) {
	if b == nil {
		return func() {}, true
	}

	// Claim one of the scan's total probe tokens (monotonic). A rejected or
	// cancelled reserve returns its token since it never actually launched a probe.
	if b.launched.Add(1) > b.maxPerScan {
		b.launched.Add(-1)
		return nil, false
	}

	sem := b.hostSem(host)
	select {
	case sem <- struct{}{}:
		return func() {
			<-sem
			// Intentionally do NOT decrement launched: the probe ran and counts
			// against the scan's total budget for good.
		}, true
	case <-ctx.Done():
		b.launched.Add(-1) // never launched — return the total token
		return nil, false
	}
}

func (b *BrowserBudget) hostSem(host string) chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	sem, ok := b.hostSemaphores[host]
	if !ok {
		sem = make(chan struct{}, b.perHost)
		b.hostSemaphores[host] = sem
	}
	return sem
}
