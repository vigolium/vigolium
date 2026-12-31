package scanevents

import (
	"sync"
)

// The stream has exactly one writer per process — stdout — and its producers are
// spread across packages that do not otherwise know about each other (the
// runner's phase loop, the shared requester's block notifier, the host limiter's
// pre-arm sink, the bridge importer). Threading an emitter through every one of
// them would mean a parameter on a dozen constructors whose only purpose is to
// be nil in the common case, so the stream is addressed the way zap's logger is:
// a package-level default, installed once at startup, no-op until then.
//
// A -P/--parallel fan-out runs each target as its own child PROCESS, so
// "one process, one stream" holds there too — the children's streams are
// separate pipes, and each event's scan_uuid says which invocation it came from.
var (
	globalMu sync.RWMutex
	global   *Emitter
)

// Install makes e the process default. Passing nil disables the stream.
func Install(e *Emitter) {
	globalMu.Lock()
	global = e
	globalMu.Unlock()
}

// Default returns the process emitter. The result may be nil, which every
// Emitter method tolerates — callers do not need a nil check.
func Default() *Emitter {
	globalMu.RLock()
	defer globalMu.RUnlock()
	return global
}

// On reports whether a stream is attached. Use it to skip work that exists only
// to build an event (counting rows, formatting a detail string), never to guard
// an Emit call.
func On() bool { return Default().Enabled() }

// Emit writes one event to the process default.
func Emit(ev Event) { Default().Emit(ev) }

// Finish emits the terminal scan.finished event on the process default, once per
// emitter. Installing a fresh emitter (the next scan in a multi-target run)
// arms a fresh latch — see Emitter.terminalOnce.
func Finish(ev Event) { Default().Finish(ev) }
