package jstangle

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

type fakeServiceBackend struct {
	calls atomic.Int64
	scan  func(context.Context, []byte, ScanOptions) (*ScanResult, error)
}

func (b *fakeServiceBackend) ScanWithOptions(ctx context.Context, content []byte, options ScanOptions) (*ScanResult, error) {
	b.calls.Add(1)
	if b.scan != nil {
		return b.scan(ctx, content, options)
	}
	result := &ScanResult{
		Requests: []ExtractedRequest{{URL: "/api/original", Method: "GET"}},
		Code:     &CodeRecord{Filename: "asset.js", Content: "generated"},
		Analysis: &AnalysisResultV2{SchemaVersion: 2},
	}
	result.Analysis.Source.URL = options.SourceURL
	return result, nil
}

func (b *fakeServiceBackend) Capabilities() (*Capabilities, error) {
	return &Capabilities{Type: "capabilities", ProtocolVersion: ProtocolVersion, SourceHash: "test-source-hash"}, nil
}

func testService(backend serviceBackend, maxWeight, cacheBytes int64) *Service {
	return newServiceWithBackend(&ServiceConfig{MaxWeight: maxWeight, CacheBytes: cacheBytes}, backend)
}

func TestServiceCachesByContentAndRebindsSource(t *testing.T) {
	backend := &fakeServiceBackend{}
	service := testService(backend, 4, 1024*1024)
	defer func() { _ = service.Close() }()

	content := []byte(`fetch('/api/original')`)
	first, err := service.ScanWithOptions(context.Background(), content, ScanOptions{
		Profile: ProfileDiscovery, SourceURL: "https://one.example/assets/app.js",
	})
	if err != nil {
		t.Fatalf("first analysis: %v", err)
	}
	first.Requests[0].URL = "/consumer-mutated"
	first.Code.Content = "consumer-mutated"

	second, err := service.ScanWithOptions(context.Background(), content, ScanOptions{
		Profile: ProfileDiscovery, SourceURL: "https://two.example/static/app.js",
	})
	if err != nil {
		t.Fatalf("cached analysis: %v", err)
	}
	if got := backend.calls.Load(); got != 1 {
		t.Fatalf("backend calls = %d, want 1", got)
	}
	if second.Analysis == nil || second.Analysis.Source.URL != "https://two.example/static/app.js" {
		t.Fatalf("source URL was not rebound: %#v", second.Analysis)
	}
	if second.Requests[0].URL != "/api/original" || second.Code == nil || second.Code.Content != "generated" {
		t.Fatalf("cached result was mutated by another consumer: %#v", second)
	}
	stats := service.Stats()
	if stats.CacheHits != 1 || stats.JobsStarted != 1 || stats.PayloadEntries != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if profile := stats.Profiles[string(ProfileDiscovery)]; profile.Jobs != 1 || profile.Complete != 1 {
		t.Fatalf("profile metrics counted cache hits or lost the worker job: %+v", stats.Profiles)
	}
}

func TestServiceCoalescesInflightAndIsolatesCallerCancellation(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	backend := &fakeServiceBackend{scan: func(ctx context.Context, _ []byte, _ ScanOptions) (*ScanResult, error) {
		close(started)
		select {
		case <-release:
			return &ScanResult{Requests: []ExtractedRequest{{URL: "/api/shared", Method: "GET"}}}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	service := testService(backend, 4, 0)
	defer func() { _ = service.Close() }()

	ctx1, cancel1 := context.WithCancel(context.Background())
	firstErr := make(chan error, 1)
	go func() {
		_, err := service.ScanWithOptions(ctx1, []byte("same-content"), ScanOptions{Profile: ProfileEndpoints})
		firstErr <- err
	}()
	<-started

	secondResult := make(chan *ScanResult, 1)
	secondErr := make(chan error, 1)
	go func() {
		result, err := service.ScanWithOptions(context.Background(), []byte("same-content"), ScanOptions{Profile: ProfileEndpoints})
		secondResult <- result
		secondErr <- err
	}()

	deadline := time.Now().Add(time.Second)
	for service.Stats().Coalesced == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel1()
	if err := <-firstErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("first caller error = %v, want context.Canceled", err)
	}
	close(release)
	if err := <-secondErr; err != nil {
		t.Fatalf("second caller failed after first cancelled: %v", err)
	}
	if result := <-secondResult; result == nil || len(result.Requests) != 1 {
		t.Fatalf("second caller received incomplete result: %#v", result)
	}
	if got := backend.calls.Load(); got != 1 {
		t.Fatalf("backend calls = %d, want 1", got)
	}
}

func TestServiceCancelsBackendWhenLastWaiterLeaves(t *testing.T) {
	started := make(chan struct{})
	backendCancelled := make(chan struct{})
	backend := &fakeServiceBackend{scan: func(ctx context.Context, _ []byte, _ ScanOptions) (*ScanResult, error) {
		close(started)
		<-ctx.Done()
		close(backendCancelled)
		return nil, ctx.Err()
	}}
	service := testService(backend, 2, 0)
	defer func() { _ = service.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := service.ScanWithOptions(ctx, []byte("cancel-me"), ScanOptions{Profile: ProfileEndpoints})
		done <- err
	}()
	<-started
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("caller error = %v, want context.Canceled", err)
	}
	select {
	case <-backendCancelled:
	case <-time.After(time.Second):
		t.Fatal("backend context was not cancelled after the last waiter left")
	}
}

func TestServiceWeightedAdmissionSerializesHeavyJobs(t *testing.T) {
	started := make(chan string, 2)
	release := make(chan struct{}, 2)
	var active atomic.Int64
	var maxActive atomic.Int64
	backend := &fakeServiceBackend{scan: func(ctx context.Context, content []byte, _ ScanOptions) (*ScanResult, error) {
		current := active.Add(1)
		defer active.Add(-1)
		for {
			observed := maxActive.Load()
			if current <= observed || maxActive.CompareAndSwap(observed, current) {
				break
			}
		}
		started <- string(content)
		select {
		case <-release:
			return &ScanResult{Requests: []ExtractedRequest{}}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	service := testService(backend, 2, 0)
	defer func() { _ = service.Close() }()

	var wg sync.WaitGroup
	for _, content := range []string{"first", "second"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = service.ScanWithOptions(context.Background(), []byte(content), ScanOptions{Profile: ProfileEndpoints})
		}()
	}

	<-started
	select {
	case second := <-started:
		t.Fatalf("second heavy job started before admission released: %s", second)
	case <-time.After(75 * time.Millisecond):
	}
	release <- struct{}{}
	<-started
	release <- struct{}{}
	wg.Wait()
	if got := maxActive.Load(); got != 1 {
		t.Fatalf("maximum concurrent backend jobs = %d, want 1", got)
	}
}

func TestByteLRUEvictsLeastRecentlyUsedByBytes(t *testing.T) {
	cache := newByteLRU[string](6)
	cache.add("a", "A", 3)
	cache.add("b", "B", 3)
	if _, ok := cache.get("a"); !ok {
		t.Fatal("expected a in cache")
	}
	cache.add("c", "C", 3)
	if _, ok := cache.get("b"); ok {
		t.Fatal("least-recently-used entry b was not evicted")
	}
	if _, ok := cache.get("a"); !ok {
		t.Fatal("recent entry a was evicted")
	}
}

func TestServiceLargeDiscoveryUsesLiteProfile(t *testing.T) {
	var observedProfile AnalysisProfile
	backend := &fakeServiceBackend{scan: func(_ context.Context, _ []byte, options ScanOptions) (*ScanResult, error) {
		observedProfile = options.Profile
		return &ScanResult{Code: &CodeRecord{Content: "must-be-dropped"}, Analysis: &AnalysisResultV2{}}, nil
	}}
	service := newServiceWithBackend(&ServiceConfig{
		MaxWeight: 2, CacheBytes: 1024 * 1024,
		NormalInputBytes: 16, MaxASTInputBytes: 128, HardInputBytes: 256,
	}, backend)
	defer func() { _ = service.Close() }()
	result, err := service.ScanWithOptions(context.Background(), []byte("fetch('/api/users') plus padding"), ScanOptions{Profile: ProfileDiscovery})
	if err != nil {
		t.Fatal(err)
	}
	if observedProfile != ProfileDiscoveryLite {
		t.Fatalf("backend profile = %q, want discovery-lite", observedProfile)
	}
	if result.Code != nil || result.Analysis == nil || result.Analysis.Stats.Status != "partial" {
		t.Fatalf("large-input degradation was not explicit: %#v", result)
	}
	if len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "large_input_profile_degraded" {
		t.Fatalf("missing degradation diagnostic: %#v", result.Diagnostics)
	}
	if stats := service.Stats(); stats.DegradedJobs != 1 || stats.FallbackJobs != 0 {
		t.Fatalf("unexpected degradation metrics: %+v", stats)
	}
}

func TestServiceVeryLargeUsesBoundedFallbackWithoutBackend(t *testing.T) {
	backend := &fakeServiceBackend{}
	service := newServiceWithBackend(&ServiceConfig{
		MaxWeight: 2, CacheBytes: 1024 * 1024,
		NormalInputBytes: 16, MaxASTInputBytes: 64, HardInputBytes: 512,
	}, backend)
	defer func() { _ = service.Close() }()
	content := []byte("fetch('/api/users'); import('./lazy.js'); //# sourceMappingURL=app.js.map\n" + string(make([]byte, 80)))
	result, err := service.ScanWithOptions(context.Background(), content, ScanOptions{Profile: ProfileDiscovery, SourceURL: "https://example.test/assets/app.js"})
	if err != nil {
		t.Fatal(err)
	}
	if backend.calls.Load() != 0 {
		t.Fatalf("AST backend was called %d time(s)", backend.calls.Load())
	}
	if result.Analysis == nil || result.Analysis.Stats.Status != "partial" || result.Completion == nil || result.Completion.Status != "partial" {
		t.Fatalf("fallback did not report partial output: %#v", result)
	}
	if len(result.RequestFacts) != 1 || result.RequestFacts[0].Provenance.Confidence != "low" {
		t.Fatalf("fallback endpoint hint missing or replayable: %#v", result.RequestFacts)
	}
	if len(result.AssetFacts) < 2 {
		t.Fatalf("fallback asset extraction incomplete: %#v", result.AssetFacts)
	}
	if stats := service.Stats(); stats.FallbackJobs != 1 || stats.JobsCompleted != 1 {
		t.Fatalf("unexpected fallback metrics: %+v", stats)
	}
}

// Unminifying reads source and never builds a tree, so the AST ceiling must not
// gate it. It used to: a bundle above max_ast_input_mb was handed straight to
// the regex pass, which produces no document at all, and the caller got its own
// input back labelled "neither minified nor bundled".
func TestServiceAboveASTCeilingStillUnpacks(t *testing.T) {
	var dispatched ScanOptions
	backend := &fakeServiceBackend{scan: func(_ context.Context, _ []byte, options ScanOptions) (*ScanResult, error) {
		dispatched = options
		return &ScanResult{
			Beautified: &BeautifiedCode{Format: "webpack", ModuleCount: 400, Changed: true, Content: "// beautified"},
			Analysis:   &AnalysisResultV2{SchemaVersion: 2},
			Completion: &ScanCompletion{Status: "complete", Profile: options.Profile},
		}, nil
	}}
	service := newServiceWithBackend(&ServiceConfig{
		MaxWeight: 2, CacheBytes: 1024 * 1024,
		NormalInputBytes: 16, MaxASTInputBytes: 64, MaxUnpackInputBytes: 4096, HardInputBytes: 8192,
	}, backend)
	defer func() { _ = service.Close() }()

	content := []byte(`fetch("/api/v3/late");` + strings.Repeat(" ", 200))
	result, err := service.ScanWithOptions(context.Background(), content, ScanOptions{Profile: ProfileFull})
	if err != nil {
		t.Fatal(err)
	}
	if backend.calls.Load() != 1 {
		t.Fatalf("an unpackable input above the AST ceiling must still reach the engine; calls=%d", backend.calls.Load())
	}
	if dispatched.Profile != ProfileBeautify {
		t.Fatalf("dispatched profile = %q, want beautify (the one profile that needs no AST)", dispatched.Profile)
	}
	if !result.HasBeautified() || result.Beautified.ModuleCount != 400 {
		t.Fatalf("unpacked document did not reach the caller: %#v", result.Beautified)
	}
	// The endpoint half of a full request still has to come from the string pass,
	// asked under the caller's profile rather than the forced beautify one.
	if len(result.RequestFacts) != 1 || result.RequestFacts[0].URL.Rendered != "/api/v3/late" {
		t.Fatalf("string-pass endpoints were not merged in: %#v", result.RequestFacts)
	}
}

// Above the unpack ceiling there is nothing the engine can do cheaply, so the
// regex pass remains the correct tier.
func TestServiceAboveUnpackCeilingSkipsTheEngine(t *testing.T) {
	backend := &fakeServiceBackend{}
	service := newServiceWithBackend(&ServiceConfig{
		MaxWeight: 2, CacheBytes: 1024 * 1024,
		NormalInputBytes: 16, MaxASTInputBytes: 64, MaxUnpackInputBytes: 128, HardInputBytes: 8192,
	}, backend)
	defer func() { _ = service.Close() }()

	content := []byte(`fetch("/api/v3/huge");` + strings.Repeat(" ", 300))
	if _, err := service.ScanWithOptions(context.Background(), content, ScanOptions{Profile: ProfileFull}); err != nil {
		t.Fatal(err)
	}
	if backend.calls.Load() != 0 {
		t.Fatalf("input above the unpack ceiling reached the engine %d time(s)", backend.calls.Load())
	}
}

// The input tiers are configurable above what the embedded helper accepts. An
// input past the helper's ceiling must go to the string pass, never to a worker
// that would refuse it.
func TestServiceNeverDispatchesAboveHelperCeiling(t *testing.T) {
	service := newServiceWithBackend(&ServiceConfig{
		MaxWeight: 2, NormalInputBytes: 1 << 20, MaxASTInputBytes: 4 << 20,
		MaxUnpackInputBytes: 32 << 20, HardInputBytes: 32 << 20,
	}, &fakeServiceBackend{})
	defer func() { _ = service.Close() }()

	if got := service.inputPolicy(ProfileFull, 16<<20); got != inputPolicyUnpackOnly {
		t.Fatalf("policy at the helper ceiling = %d, want unpack-only (%d)", got, inputPolicyUnpackOnly)
	}
	if got := service.inputPolicy(ProfileFull, 16<<20+1); got != inputPolicyFallback {
		t.Fatalf("policy one byte above the helper ceiling = %d, want fallback (%d)", got, inputPolicyFallback)
	}
	if got := service.inputPolicy(ProfileBeautify, 20<<20); got != inputPolicyFallback {
		t.Fatalf("beautify policy above the helper ceiling = %d, want fallback (%d)", got, inputPolicyFallback)
	}
}

// A profile whose product is AST-derived gains nothing from a dispatch that
// cannot parse, so it must keep short-circuiting.
func TestServiceAboveASTCeilingSkipsEngineForNonBeautifyProfiles(t *testing.T) {
	backend := &fakeServiceBackend{}
	service := newServiceWithBackend(&ServiceConfig{
		MaxWeight: 2, CacheBytes: 1024 * 1024,
		NormalInputBytes: 16, MaxASTInputBytes: 64, MaxUnpackInputBytes: 4096, HardInputBytes: 8192,
	}, backend)
	defer func() { _ = service.Close() }()

	content := []byte(`fetch("/api/v3/endpoints-only");` + strings.Repeat(" ", 200))
	if _, err := service.ScanWithOptions(context.Background(), content, ScanOptions{Profile: ProfileEndpoints}); err != nil {
		t.Fatal(err)
	}
	if backend.calls.Load() != 0 {
		t.Fatalf("endpoints-only profile dispatched an unparseable input %d time(s)", backend.calls.Load())
	}
}

func TestServiceParserFailureDegradesToBoundedFallback(t *testing.T) {
	backend := &fakeServiceBackend{scan: func(_ context.Context, _ []byte, options ScanOptions) (*ScanResult, error) {
		result := &ScanResult{Analysis: &AnalysisResultV2{}}
		result.Analysis.Stats.Status = "failed"
		result.Completion = &ScanCompletion{Status: "failed", ReasonCode: "ast_node_limit_reached", Profile: options.Profile}
		result.Diagnostics = []Diagnostic{{Type: "diagnostic", Severity: "error", Stage: "parse", Code: "ast_node_limit_reached"}}
		return result, nil
	}}
	service := newServiceWithBackend(&ServiceConfig{
		MaxWeight: 2, CacheBytes: 1024 * 1024,
		NormalInputBytes: 1024, MaxASTInputBytes: 2048, HardInputBytes: 4096,
	}, backend)
	defer func() { _ = service.Close() }()
	result, err := service.ScanWithOptions(context.Background(), []byte(`fetch('/api/fallback')`), ScanOptions{Profile: ProfileEndpoints})
	if err != nil {
		t.Fatal(err)
	}
	if result.Completion == nil || result.Completion.Status != "partial" || result.Completion.ReasonCode != "ast_node_limit_reached_fallback" {
		t.Fatalf("failed AST result did not become an explicit partial fallback: %#v", result.Completion)
	}
	if len(result.RequestFacts) != 1 || result.RequestFacts[0].Provenance.Confidence != "low" {
		t.Fatalf("fallback did not retain a bounded hint: %#v", result.RequestFacts)
	}
	if stats := service.Stats(); stats.FallbackJobs != 1 || stats.DegradedJobs != 1 {
		t.Fatalf("unexpected parser fallback stats: %+v", stats)
	}
}

// A failed status means the AST stages failed, not that the job produced
// nothing: beautify does not need the AST and routinely completes on an input
// whose parse was rejected. The fallback must supplement that output, never
// replace it.
func TestServiceFallbackPreservesEngineOutputOnFailedStatus(t *testing.T) {
	backend := &fakeServiceBackend{scan: func(_ context.Context, _ []byte, options ScanOptions) (*ScanResult, error) {
		result := &ScanResult{
			Beautified: &BeautifiedCode{
				Filename: "asset.js", Format: "webpack", ModuleCount: 400,
				ModulePaths: []string{"./src/api.js"}, Changed: true, Content: "// beautified",
			},
			Analysis: &AnalysisResultV2{SchemaVersion: 2},
		}
		result.Analysis.Stats.Status = "failed"
		result.Analysis.Stats.StageMetrics = []StageMetric{
			{Stage: "parse", Status: "failed"},
			{Stage: "beautify", Status: "complete", DurationMS: 5339},
		}
		result.Completion = &ScanCompletion{Status: "failed", ReasonCode: "ast_node_limit_reached", Profile: options.Profile}
		return result, nil
	}}
	service := newServiceWithBackend(&ServiceConfig{
		MaxWeight: 2, CacheBytes: 1024 * 1024,
		NormalInputBytes: 1024, MaxASTInputBytes: 2048, HardInputBytes: 4096,
	}, backend)
	defer func() { _ = service.Close() }()

	result, err := service.ScanWithOptions(context.Background(), []byte(`fetch('/api/v3/kept')`), ScanOptions{Profile: ProfileFull})
	if err != nil {
		t.Fatal(err)
	}
	if !result.HasBeautified() || result.Beautified.ModuleCount != 400 || result.Beautified.Format != "webpack" {
		t.Fatalf("fallback discarded the engine's beautified document: %#v", result.Beautified)
	}
	if result.Status() != "partial" {
		t.Fatalf("merged result should be partial, got %q", result.Status())
	}
	// The stage metrics are the evidence that beautify succeeded; losing them
	// leaves a caller unable to tell a rescued result from a pure regex guess.
	var beautifyRan bool
	for _, stage := range result.Analysis.Stats.StageMetrics {
		if stage.Stage == "beautify" && stage.Status == "complete" {
			beautifyRan = true
		}
	}
	if !beautifyRan {
		t.Fatalf("merged result lost the engine stage metrics: %#v", result.Analysis.Stats.StageMetrics)
	}
	if len(result.RequestFacts) != 1 || result.RequestFacts[0].Provenance.Confidence != "low" {
		t.Fatalf("fallback hint was not appended: %#v", result.RequestFacts)
	}
}

// The regex pass cannot resolve a verb, and an empty method is the schema's
// own "unresolved" convention. Emitting "GET" made a guess indistinguishable
// from a resolved method, and the replay gate reads this field directly.
func TestFallbackDoesNotFabricateAMethod(t *testing.T) {
	result := cheapFallbackAnalysis([]byte(`fetch("/api/v3/guessed")`), normalizeScanOptions(ScanOptions{Profile: ProfileEndpoints}), "hash")
	if len(result.RequestFacts) != 1 {
		t.Fatalf("expected one fallback hint, got %d", len(result.RequestFacts))
	}
	if method := result.RequestFacts[0].Method.Rendered; method != "" {
		t.Fatalf("fallback fabricated method %q; unresolved methods must be empty", method)
	}
	if result.Requests[0].Method != "" {
		t.Fatalf("legacy projection fabricated method %q", result.Requests[0].Method)
	}
}

// Merging must not duplicate a URL the engine already reported.
func TestMergeFallbackSkipsURLsTheEngineAlreadyFound(t *testing.T) {
	engine := &ScanResult{
		RequestFacts: []HTTPRequestFact{{
			Kind: "httpRequest", URL: ValueTemplate{Rendered: "/api/v3/known"},
			Method:     ValueTemplate{Rendered: "POST"},
			Provenance: Provenance{Extractor: "fetch", Confidence: "high"},
		}},
		Analysis:   &AnalysisResultV2{SchemaVersion: 2},
		Completion: &ScanCompletion{Status: "failed"},
	}
	fallback := cheapFallbackAnalysisWithReason(
		[]byte(`fetch("/api/v3/known");fetch("/api/v3/extra")`),
		normalizeScanOptions(ScanOptions{Profile: ProfileEndpoints}), "hash", "reason", "message",
	)
	mergeFallbackInto(engine, fallback, "reason")

	if len(engine.RequestFacts) != 2 {
		t.Fatalf("expected the known URL deduped and the new one appended, got %d", len(engine.RequestFacts))
	}
	if engine.RequestFacts[0].Method.Rendered != "POST" || engine.RequestFacts[0].Provenance.Extractor != "fetch" {
		t.Fatalf("merge overwrote the engine's own resolved fact: %#v", engine.RequestFacts[0])
	}
	if engine.RequestFacts[1].URL.Rendered != "/api/v3/extra" {
		t.Fatalf("merge appended the wrong fact: %#v", engine.RequestFacts[1])
	}
}

func TestServiceWorkerFailureDegradesDiscoveryButNotDOM(t *testing.T) {
	backend := &fakeServiceBackend{scan: func(context.Context, []byte, ScanOptions) (*ScanResult, error) {
		return nil, errors.New("worker crashed")
	}}
	service := newServiceWithBackend(&ServiceConfig{
		MaxWeight: 2, CacheBytes: 1024 * 1024,
		NormalInputBytes: 1024, MaxASTInputBytes: 2048, HardInputBytes: 4096,
	}, backend)
	defer func() { _ = service.Close() }()
	result, err := service.ScanWithOptions(context.Background(), []byte(`fetch('/api/recovered')`), ScanOptions{Profile: ProfileDiscovery})
	if err != nil || result == nil || result.Completion == nil || result.Completion.ReasonCode != "worker_failure_fallback" {
		t.Fatalf("discovery worker failure did not degrade safely: result=%#v err=%v", result, err)
	}
	if _, err := service.ScanWithOptions(context.Background(), []byte(`location.hash`), ScanOptions{Profile: ProfileDOMSecurity}); err == nil {
		t.Fatal("DOM-only worker failure was incorrectly presented as endpoint fallback")
	}
}

// Above the AST ceiling a full or inspect request is dispatched as beautify, the
// one profile with no string fallback. A worker failure used to be judged by
// that forced profile, so a caller who asked for endpoints got an error and no
// result. The caller's own profile decides.
func TestServiceWorkerFailureAboveASTCeilingFallsBackForEndpointProfiles(t *testing.T) {
	newFailingService := func() *Service {
		backend := &fakeServiceBackend{scan: func(context.Context, []byte, ScanOptions) (*ScanResult, error) {
			return nil, errors.New("worker crashed")
		}}
		return newServiceWithBackend(&ServiceConfig{
			MaxWeight: 2, CacheBytes: 1024 * 1024,
			NormalInputBytes: 16, MaxASTInputBytes: 64, MaxUnpackInputBytes: 4096, HardInputBytes: 8192,
		}, backend)
	}
	content := []byte(`fetch("/api/v3/late");` + strings.Repeat(" ", 200))

	// Each case gets its own service: both dispatch as beautify, so they share
	// a cache key and the second would otherwise be answered from the first.
	full := newFailingService()
	defer func() { _ = full.Close() }()
	result, err := full.ScanWithOptions(context.Background(), content, ScanOptions{Profile: ProfileFull})
	if err != nil {
		t.Fatalf("a full request above the AST ceiling must fall back when the worker fails: %v", err)
	}
	if len(result.RequestFacts) != 1 || result.RequestFacts[0].URL.Rendered != "/api/v3/late" {
		t.Fatalf("string-pass endpoints did not reach the caller: %#v", result.RequestFacts)
	}
	fallbackDiagnostics := 0
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "worker_failure_fallback" {
			fallbackDiagnostics++
		}
	}
	if fallbackDiagnostics != 1 {
		t.Fatalf("worker_failure_fallback diagnostics = %d, want 1: %#v", fallbackDiagnostics, result.Diagnostics)
	}
	// One string pass, counted once: the unpack-only merge must not run it again.
	if stats := full.Stats(); stats.FallbackJobs != 1 {
		t.Fatalf("fallback jobs = %d, want 1: %+v", stats.FallbackJobs, stats)
	}

	beautify := newFailingService()
	defer func() { _ = beautify.Close() }()
	if _, err := beautify.ScanWithOptions(context.Background(), content, ScanOptions{Profile: ProfileBeautify}); err == nil {
		t.Fatal("a beautify request has no string fallback; its worker failure must stay an error")
	}
}

func TestServiceHardInputLimitRejectsBeforeBackend(t *testing.T) {
	backend := &fakeServiceBackend{}
	service := newServiceWithBackend(&ServiceConfig{
		MaxWeight: 1, HardInputBytes: 16, MaxASTInputBytes: 8, NormalInputBytes: 4,
	}, backend)
	defer func() { _ = service.Close() }()
	_, err := service.ScanWithOptions(context.Background(), make([]byte, 17), ScanOptions{Profile: ProfileEndpoints})
	if !errors.Is(err, ErrInputTooLarge) {
		t.Fatalf("error = %v, want ErrInputTooLarge", err)
	}
	if backend.calls.Load() != 0 || service.Stats().RejectedJobs != 1 {
		t.Fatalf("hard rejection reached backend or lost metrics: calls=%d stats=%+v", backend.calls.Load(), service.Stats())
	}
}

// observeWarnings routes the global logger to an observer for the test.
func observeWarnings(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zapcore.WarnLevel)
	t.Cleanup(zap.ReplaceGlobals(zap.New(core)))
	return logs
}

// diagnosticWithCode returns the result's first diagnostic carrying code.
func diagnosticWithCode(result *ScanResult, code string) (Diagnostic, bool) {
	if result == nil {
		return Diagnostic{}, false
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == code {
			return diagnostic, true
		}
	}
	return Diagnostic{}, false
}

// The fallback diagnostic used to carry a fixed sentence, so a caller could not
// tell a crashed worker from a refused input, and nothing was logged at all.
func TestServiceFallbackDiagnosticCarriesTheError(t *testing.T) {
	logs := observeWarnings(t)
	backend := &fakeServiceBackend{scan: func(context.Context, []byte, ScanOptions) (*ScanResult, error) {
		return nil, errors.New("worker crashed: exit status 137")
	}}
	service := testService(backend, 4, 0)
	defer func() { _ = service.Close() }()

	for _, content := range []string{`fetch("/api/one")`, `fetch("/api/two")`, `fetch("/api/three")`} {
		result, err := service.ScanWithOptions(context.Background(), []byte(content), ScanOptions{Profile: ProfileDiscovery})
		if err != nil {
			t.Fatalf("%s: a discovery scan must fall back when the worker fails: %v", content, err)
		}
		diagnostic, ok := diagnosticWithCode(result, "worker_failure_fallback")
		if !ok {
			t.Fatalf("%s: no worker_failure_fallback diagnostic: %#v", content, result.Diagnostics)
		}
		if !strings.Contains(diagnostic.Message, "exit status 137") {
			t.Fatalf("%s: diagnostic %q does not carry the worker error", content, diagnostic.Message)
		}
	}
	if got := backend.calls.Load(); got != 3 {
		t.Fatalf("backend calls = %d, want 3 (one per script)", got)
	}
	if got := logs.FilterMessageSnippet("worker analysis failed").Len(); got != 1 {
		t.Fatalf("worker-failure warnings = %d, want exactly 1 for three failed scripts", got)
	}
}

func TestDiagnosticErrorTextIsOneBoundedLine(t *testing.T) {
	if got := diagnosticErrorText(errors.New("read worker response:\n\tunexpected EOF;  stderr: boom\r\n")); got != "read worker response: unexpected EOF; stderr: boom" {
		t.Fatalf("whitespace was not collapsed: %q", got)
	}
	exact := strings.Repeat("é", maxDiagnosticErrorRunes)
	if got := diagnosticErrorText(errors.New(exact)); got != exact {
		t.Fatalf("an error of exactly %d runes was cut: %d bytes", maxDiagnosticErrorRunes, len(got))
	}
	if got := diagnosticErrorText(errors.New(exact + "é")); got != exact+"…" {
		t.Fatalf("a long error was not cut on a rune boundary at %d runes: %q", maxDiagnosticErrorRunes, got)
	}
}

// setDeadlineSeams shortens the run-deadline grace and the admission wait for
// one test. Call it before building the service: the flights read both.
func setDeadlineSeams(t *testing.T, grace, admissionWait time.Duration) {
	t.Helper()
	savedGrace, savedWait := workerDeadlineGrace, maxAdmissionWait
	workerDeadlineGrace, maxAdmissionWait = grace, admissionWait
	t.Cleanup(func() { workerDeadlineGrace, maxAdmissionWait = savedGrace, savedWait })
}

// A job's deadline used to start when the job was created, so the time it spent
// queued for admission came out of its own budget: a job that waited longer than
// its deadline was killed before it ran at all.
func TestServiceDeadlineStartsAfterAdmission(t *testing.T) {
	setDeadlineSeams(t, 0, MaxScanTimeout)
	aStarted := make(chan struct{})
	releaseA := make(chan struct{})
	var bRemaining atomic.Int64
	backend := &fakeServiceBackend{scan: func(ctx context.Context, content []byte, _ ScanOptions) (*ScanResult, error) {
		if string(content) == "a" {
			close(aStarted)
			select {
			case <-releaseA:
				return &ScanResult{Requests: []ExtractedRequest{}}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if deadline, ok := ctx.Deadline(); ok {
			bRemaining.Store(int64(time.Until(deadline)))
		}
		return &ScanResult{Requests: []ExtractedRequest{}}, nil
	}}
	// Weight 1: one job at a time.
	service := testService(backend, 1, 0)
	defer func() { _ = service.Close() }()

	aErr := make(chan error, 1)
	go func() {
		_, err := service.ScanWithOptions(context.Background(), []byte("a"), ScanOptions{Profile: ProfileEndpoints, Deadline: 5 * time.Second})
		aErr <- err
	}()
	<-aStarted
	bErr := make(chan error, 1)
	go func() {
		_, err := service.ScanWithOptions(context.Background(), []byte("b"), ScanOptions{Profile: ProfileEndpoints, Deadline: 300 * time.Millisecond})
		bErr <- err
	}()
	// B queues behind A for longer than B's whole deadline.
	time.Sleep(500 * time.Millisecond)
	close(releaseA)

	if err := <-aErr; err != nil {
		t.Fatalf("job A: %v", err)
	}
	if err := <-bErr; err != nil {
		t.Fatalf("job B queued past its deadline and was not run: %v", err)
	}
	if remaining := time.Duration(bRemaining.Load()); remaining <= 200*time.Millisecond {
		t.Fatalf("job B entered the backend with %s of its 300ms deadline left, want more than 200ms", remaining)
	}
	if got := backend.calls.Load(); got != 2 {
		t.Fatalf("backend calls = %d, want 2", got)
	}
}

// A job that outran its deadline used to get neither a result nor the string
// fallback. The input is what was slow, so the fallback is cached.
func TestServiceDeadlineExceededFallsBackAndIsCached(t *testing.T) {
	setDeadlineSeams(t, 0, MaxScanTimeout)
	backend := &fakeServiceBackend{scan: func(ctx context.Context, _ []byte, _ ScanOptions) (*ScanResult, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	service := testService(backend, 4, 1024*1024)
	defer func() { _ = service.Close() }()

	content := []byte(`fetch("/api/v3/slow")`)
	options := ScanOptions{Profile: ProfileDiscovery, Deadline: 50 * time.Millisecond}
	result, err := service.ScanWithOptions(context.Background(), content, options)
	if err != nil || result == nil {
		t.Fatalf("a timed-out discovery scan must fall back: result=%#v err=%v", result, err)
	}
	diagnostic, ok := diagnosticWithCode(result, "worker_timeout_fallback")
	if !ok {
		t.Fatalf("no worker_timeout_fallback diagnostic: %#v", result.Diagnostics)
	}
	if !strings.Contains(diagnostic.Message, "exceeded its deadline") {
		t.Fatalf("timeout diagnostic = %q", diagnostic.Message)
	}
	if len(result.RequestFacts) != 1 || result.RequestFacts[0].URL.Rendered != "/api/v3/slow" {
		t.Fatalf("string-pass endpoint did not reach the caller: %#v", result.RequestFacts)
	}

	again, err := service.ScanWithOptions(context.Background(), content, options)
	if err != nil {
		t.Fatalf("second scan: %v", err)
	}
	if _, ok := diagnosticWithCode(again, "worker_timeout_fallback"); !ok {
		t.Fatalf("cached result lost its timeout diagnostic: %#v", again.Diagnostics)
	}
	if got := backend.calls.Load(); got != 1 {
		t.Fatalf("backend calls = %d, want 1: a timeout fallback is cached", got)
	}
}

// "No worker" says nothing about the input, so that fallback must not be
// remembered: the next call for the same script has to try the worker again.
func TestServiceWorkerUnavailableFallbackIsNotCached(t *testing.T) {
	setDeadlineSeams(t, 0, MaxScanTimeout)
	var attempts atomic.Int64
	backend := &fakeServiceBackend{scan: func(context.Context, []byte, ScanOptions) (*ScanResult, error) {
		if attempts.Add(1) == 1 {
			return nil, fmt.Errorf("%w: no helper", ErrWorkerUnavailable)
		}
		return &ScanResult{
			Requests: []ExtractedRequest{{URL: "/api/from-worker", Method: "GET"}},
			Analysis: &AnalysisResultV2{SchemaVersion: 2},
		}, nil
	}}
	service := testService(backend, 4, 1024*1024)
	defer func() { _ = service.Close() }()

	content := []byte(`fetch("/api/v3/later")`)
	options := ScanOptions{Profile: ProfileDiscovery}
	first, err := service.ScanWithOptions(context.Background(), content, options)
	if err != nil {
		t.Fatalf("first scan must fall back when no worker is available: %v", err)
	}
	diagnostic, ok := diagnosticWithCode(first, "worker_unavailable_fallback")
	if !ok {
		t.Fatalf("no worker_unavailable_fallback diagnostic: %#v", first.Diagnostics)
	}
	if !strings.Contains(diagnostic.Message, "no helper") {
		t.Fatalf("diagnostic %q does not carry the cause", diagnostic.Message)
	}

	second, err := service.ScanWithOptions(context.Background(), content, options)
	if err != nil {
		t.Fatalf("second scan: %v", err)
	}
	if got := backend.calls.Load(); got != 2 {
		t.Fatalf("backend calls = %d, want 2: an unavailable fallback must not be cached", got)
	}
	if _, stale := diagnosticWithCode(second, "worker_unavailable_fallback"); stale {
		t.Fatalf("second scan returned the fallback again: %#v", second.Diagnostics)
	}
	if len(second.Requests) != 1 || second.Requests[0].URL != "/api/from-worker" {
		t.Fatalf("second scan did not return the worker's result: %#v", second.Requests)
	}
}

// A job that cannot be admitted in time is answered as "no worker available":
// uncached, and without ever reaching the backend.
func TestServiceAdmissionWaitExceededFallsBackUncached(t *testing.T) {
	setDeadlineSeams(t, 0, 100*time.Millisecond)
	aStarted := make(chan struct{})
	releaseA := make(chan struct{})
	backend := &fakeServiceBackend{scan: func(ctx context.Context, content []byte, _ ScanOptions) (*ScanResult, error) {
		if string(content) == "a" {
			close(aStarted)
			select {
			case <-releaseA:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return &ScanResult{Requests: []ExtractedRequest{}}, nil
	}}
	service := testService(backend, 1, 1024*1024)
	defer func() { _ = service.Close() }()

	aErr := make(chan error, 1)
	go func() {
		_, err := service.ScanWithOptions(context.Background(), []byte("a"), ScanOptions{Profile: ProfileEndpoints, Deadline: 5 * time.Second})
		aErr <- err
	}()
	<-aStarted

	content := []byte(`fetch("/api/v3/queued")`)
	queued, err := service.ScanWithOptions(context.Background(), content, ScanOptions{Profile: ProfileDiscovery})
	if err != nil {
		t.Fatalf("a job that ran out of admission wait must fall back: %v", err)
	}
	if _, ok := diagnosticWithCode(queued, "worker_unavailable_fallback"); !ok {
		t.Fatalf("no worker_unavailable_fallback diagnostic: %#v", queued.Diagnostics)
	}
	if got := backend.calls.Load(); got != 1 {
		t.Fatalf("backend calls = %d, want 1: the queued job never reached the backend", got)
	}

	close(releaseA)
	if err := <-aErr; err != nil {
		t.Fatalf("job A: %v", err)
	}
	// The gate is free again and nothing was cached for the queued script.
	admitted, err := service.ScanWithOptions(context.Background(), content, ScanOptions{Profile: ProfileDiscovery})
	if err != nil {
		t.Fatalf("scan after the gate freed: %v", err)
	}
	if _, stale := diagnosticWithCode(admitted, "worker_unavailable_fallback"); stale {
		t.Fatalf("the unavailable fallback was served from cache: %#v", admitted.Diagnostics)
	}
	if got := backend.calls.Load(); got != 2 {
		t.Fatalf("backend calls = %d, want 2", got)
	}
	if weight := service.Stats().ActiveWeight; weight != 0 {
		t.Fatalf("active weight = %d after every job returned, want 0", weight)
	}
}

// The shared service's construction error is sticky and the passive modules
// that ask for it drop the error, so the process has to say once why its
// JavaScript analysis is off.
func TestDefaultServiceLogsWhenTheHelperIsUnavailable(t *testing.T) {
	defaultServiceMu.Lock()
	savedService, savedErr, savedConfig := defaultService, defaultServiceErr, defaultServiceConfig
	savedActive, savedWarned := activeServiceConfig, configMismatchWarned
	defaultService, defaultServiceErr = nil, nil
	defaultServiceMu.Unlock()
	t.Cleanup(func() {
		defaultServiceMu.Lock()
		if defaultService != nil && defaultService != savedService {
			_ = defaultService.Close()
		}
		defaultService, defaultServiceErr, defaultServiceConfig = savedService, savedErr, savedConfig
		activeServiceConfig, configMismatchWarned = savedActive, savedWarned
		defaultServiceMu.Unlock()
	})
	setEmbeddedForTest(t, nil, nil)
	logs := observeWarnings(t)

	for call := 1; call <= 2; call++ {
		if service, err := DefaultService(); err == nil || service != nil {
			t.Fatalf("call %d: DefaultService = %v, %v; want an error with no helper embedded", call, service, err)
		}
	}
	if got := logs.FilterMessageSnippet("helper unavailable").Len(); got != 1 {
		t.Fatalf("helper-unavailable warnings = %d, want exactly 1 across two calls", got)
	}
}

// largeDocumentBackend answers every job with two documents of docBytes each.
func largeDocumentBackend(docBytes int) *fakeServiceBackend {
	document := strings.Repeat("a", docBytes)
	return &fakeServiceBackend{scan: func(context.Context, []byte, ScanOptions) (*ScanResult, error) {
		return &ScanResult{
			Requests:   []ExtractedRequest{{URL: "/api/x", Method: "GET"}},
			Code:       &CodeRecord{Filename: "a.js", Content: document},
			Beautified: &BeautifiedCode{Filename: "a.js", Changed: true, Content: document},
			Analysis:   &AnalysisResultV2{SchemaVersion: 2},
		}, nil
	}}
}

// A cache miss must not copy the documents: they are immutable strings, and
// re-encoding them cost about ten transient copies per miss.
func TestServiceCacheMissDoesNotReencodeDocuments(t *testing.T) {
	const docBytes = 4 << 20
	service := testService(largeDocumentBackend(docBytes), 4, 64<<20)
	defer func() { _ = service.Close() }()

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	first, err := service.ScanWithOptions(context.Background(), []byte("fetch('/api/x')"), ScanOptions{Profile: ProfileFull})
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 4*docBytes {
		t.Fatalf("a cache miss allocated %d bytes for two %d-byte documents", allocated, docBytes)
	}

	// Sharing bytes must not share ownership: a caller's edit stays its own.
	first.Code.Content = "consumer-mutated"
	first.Beautified.Content = "consumer-mutated"
	second, err := service.ScanWithOptions(context.Background(), []byte("fetch('/api/x')"), ScanOptions{Profile: ProfileFull})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Code.Content) != docBytes || len(second.Beautified.Content) != docBytes {
		t.Fatalf("the cached documents were changed through a caller's copy")
	}
	if service.Stats().CacheHits != 1 {
		t.Fatalf("the second call was not served from the cache: %+v", service.Stats())
	}
}

// With caching off there is nothing to store, so every scan runs the backend
// and still hands back whole documents.
func TestServiceSkipsTheCacheCopyWhenCachingIsOff(t *testing.T) {
	const docBytes = 1 << 20
	backend := largeDocumentBackend(docBytes)
	service := testService(backend, 4, 0)
	defer func() { _ = service.Close() }()

	for scan := 1; scan <= 2; scan++ {
		result, err := service.ScanWithOptions(context.Background(), []byte("fetch('/api/x')"), ScanOptions{Profile: ProfileFull})
		if err != nil {
			t.Fatalf("scan %d: %v", scan, err)
		}
		if result.Code == nil || len(result.Code.Content) != docBytes {
			t.Fatalf("scan %d did not return the whole %d-byte transformed document", scan, docBytes)
		}
	}
	if got := backend.calls.Load(); got != 2 {
		t.Fatalf("backend calls = %d, want 2: nothing may be cached when caching is off", got)
	}
	if stats := service.Stats(); stats.CacheHits != 0 || stats.MetadataEntries != 0 || stats.PayloadEntries != 0 {
		t.Fatalf("caching is off but the cache was used: %+v", stats)
	}
}

func BenchmarkServiceCacheMiss(b *testing.B) {
	service := testService(largeDocumentBackend(2<<20), 4, 64<<20)
	defer func() { _ = service.Close() }()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		content := []byte(fmt.Sprintf("fetch('/api/%d')", i))
		if _, err := service.ScanWithOptions(context.Background(), content, ScanOptions{Profile: ProfileFull}); err != nil {
			b.Fatal(err)
		}
	}
}
