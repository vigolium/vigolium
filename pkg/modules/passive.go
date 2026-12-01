package modules

import (
	"context"
	"time"

	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/output"
)

// PassiveModule is the interface for passive scanning modules.
// Passive modules analyze existing HTTP traffic without sending additional requests.
//
// Implementations must be thread-safe as scan methods will be called
// concurrently from multiple goroutines.
type PassiveModule interface {
	Module

	// Scope returns what parts of the HTTP transaction to analyze.
	Scope() PassiveScanScope

	// ScanPerRequest performs passive analysis on each request/response.
	ScanPerRequest(ctx *httpmsg.HttpRequestResponse, scanCtx *ScanContext) ([]*output.ResultEvent, error)

	// ScanPerHost performs passive analysis once per unique host.
	ScanPerHost(ctx *httpmsg.HttpRequestResponse, scanCtx *ScanContext) ([]*output.ResultEvent, error)
}

// ContextualPassiveModule is an optional interface for passive modules that
// support cancellation and timeout propagation through context.
// Modules can implement this incrementally without breaking the legacy
// PassiveModule interface.
type ContextualPassiveModule interface {
	ScanPerRequestContext(ctx context.Context, item *httpmsg.HttpRequestResponse, scanCtx *ScanContext) ([]*output.ResultEvent, error)
	ScanPerHostContext(ctx context.Context, item *httpmsg.HttpRequestResponse, scanCtx *ScanContext) ([]*output.ResultEvent, error)
}

// Flusher is an optional interface for passive modules that buffer data
// and need end-of-scan finalization. The executor calls Flush after all
// workers have finished processing.
//
// The registry shares one module instance between every scan in the process,
// and scans run concurrently in server mode, so an implementation must keep
// its buffer per scan — key it on the ScanContext with modkit.ScanLocal — and
// flush only the entry for the scanCtx it is handed.
type Flusher interface {
	Flush(scanCtx *ScanContext)
}

// BatchFlusher is an optional interface for passive modules that buffer data
// and produce deferred findings at end-of-scan. Unlike Flusher (side-effects only),
// BatchFlusher returns result events that the executor emits through the normal
// result pipeline (post-hooks, DB storage, callbacks).
//
// The same per-scan rule as Flusher applies: keep the buffer in a
// modkit.ScanLocal and emit only what the scanCtx it is handed observed.
type BatchFlusher interface {
	FlushFindings(scanCtx *ScanContext) ([]*output.ResultEvent, error)
}

// TimeoutHinter is an optional interface for active or passive modules that
// need more time than the global per-module timeout (PassiveModuleTimeout for
// passive modules, ActiveModuleTimeout for active modules). The executor only
// honors the hint when it exceeds the applicable default; modules that do not
// implement this interface use the executor's default timeout.
type TimeoutHinter interface {
	TimeoutHint() time.Duration
}

// ScopeAwareModule is an optional interface for passive modules that should
// only run on in-scope records. Modules returning true will be skipped when
// the current item is out of scope. Default behavior (not implementing this
// interface) is to run on all records regardless of scope.
type ScopeAwareModule interface {
	ScopeAware() bool
}

// BodyOnlyPassive is an optional interface for passive modules whose verdict
// depends only on the response body (and its Content-Type) — link finders,
// JS sink scanners, storage-pattern scanners. When BodyOnly returns true the
// executor runs the module once per distinct (Content-Type, body) per scan and
// skips identical bodies served at other URLs: the same bundle at 50 URLs used
// to be scanned 50 times.
type BodyOnlyPassive interface {
	BodyOnly() bool
}
