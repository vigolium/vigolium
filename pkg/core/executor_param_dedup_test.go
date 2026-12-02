package core

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	protohttp "github.com/vigolium/vigolium/pkg/http"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/modules"
	"github.com/vigolium/vigolium/pkg/modules/modkit"
	"github.com/vigolium/vigolium/pkg/output"
	"github.com/vigolium/vigolium/pkg/work"
)

// classedIPStub is a per-insertion-point module with a vuln class. When gate is
// set, its scan blocks until gate closes and then marks the param found (the
// way xss_dom_confirm does) before returning, so the mark is visible the moment
// its active-task slot frees. reached, when set, is closed by CanProcess: the
// executor calls CanProcess right before the dispatch-time dedup check.
type classedIPStub struct {
	activeStub
	class   string
	gate    chan struct{}
	reached chan struct{}
	calls   atomic.Int32
}

func (m *classedIPStub) VulnClass() string { return m.class }

// AllowedInsertionPointTypes keeps the request to exactly one point (the "id"
// query value) so a single active-task slot is held by one task at a time.
func (m *classedIPStub) AllowedInsertionPointTypes() modules.InsertionPointTypeSet {
	return modkit.NewInsertionPointTypeSet(httpmsg.INS_PARAM_URL)
}

func (m *classedIPStub) CanProcess(_ *httpmsg.HttpRequestResponse) bool {
	if m.reached != nil {
		close(m.reached)
	}
	return true
}

func (m *classedIPStub) ScanPerInsertionPoint(item *httpmsg.HttpRequestResponse, ip httpmsg.InsertionPoint, _ *protohttp.Requester, scanCtx *modules.ScanContext) ([]*output.ResultEvent, error) {
	m.calls.Add(1)
	if m.gate != nil {
		<-m.gate
		scanCtx.MarkParamFound(item, ip, m.class)
	}
	return nil, nil
}

// runQueuedSameClass dispatches two same-class per-IP modules over a request
// with a single query param, with one active-task slot. The first holds the
// slot until the second has passed its dispatch-time check and is queued on
// the semaphore, then marks the param. It returns how often the second ran.
func runQueuedSameClass(t *testing.T, noParamDedup bool) int32 {
	t.Helper()
	reached := make(chan struct{})
	gate := make(chan struct{})
	first := &classedIPStub{activeStub: activeStub{id: "first", scopes: modules.ScanScopeInsertionPoint}, class: "sqli", gate: gate}
	second := &classedIPStub{activeStub: activeStub{id: "second", scopes: modules.ScanScopeInsertionPoint}, class: "sqli", reached: reached}

	e := NewExecutor(ExecutorConfig{Workers: 1, ActiveTaskLimit: 1, NoParamDedup: noParamDedup}, nil,
		[]modules.ActiveModule{first, second}, nil)
	require.Equal(t, []string{"first", "second"}, ids(e.perIPActive))

	_, item := makeTestItem("example.com", "/item?id=1", "<html></html>")
	elig := computeEligibility(item)
	tr := e.newItemTracker(context.Background(), work.NewWithModules(item, nil), false)
	dispatched := make(chan struct{})
	go func() {
		e.runActivePerInsertionPoint(context.Background(), nil, item, &allModulesFilter, &elig, tr, "")
		close(dispatched)
	}()

	select {
	case <-reached:
	case <-time.After(5 * time.Second):
		t.Fatal("second module never reached dispatch")
	}
	// Let the dispatcher pass the second module's dispatch-time check (nothing
	// marked yet) and block on the full semaphore.
	time.Sleep(50 * time.Millisecond)
	close(gate)

	<-dispatched
	tr.done()
	<-tr.finished
	assert.Equal(t, int32(1), first.calls.Load())
	return second.calls.Load()
}

func TestRunActivePerIP_QueuedSameClassTaskRechecksBeforeRunning(t *testing.T) {
	assert.Equal(t, int32(0), runQueuedSameClass(t, false),
		"a task queued before a same-class module marked the param must skip when it runs")
}

func TestRunActivePerIP_NoParamDedupRunsEveryModule(t *testing.T) {
	assert.Equal(t, int32(1), runQueuedSameClass(t, true),
		"--no-param-dedup must let every same-class module test the param")
}

func TestRunActivePerIP_DispatchSkipsMarkedParam(t *testing.T) {
	mod := &classedIPStub{activeStub: activeStub{id: "late", scopes: modules.ScanScopeInsertionPoint}, class: "ssti"}
	e := NewExecutor(ExecutorConfig{Workers: 1}, nil, []modules.ActiveModule{mod}, nil)
	_, item := makeTestItem("Example.COM", "/item?id=1", "")
	// Marked through the module-facing helper; the executor must see the same key.
	e.scanCtx.MarkParamFound(item, queryPoint(t, item, "id"), "ssti")

	elig := computeEligibility(item)
	tr := e.newItemTracker(context.Background(), work.NewWithModules(item, nil), false)
	e.runActivePerInsertionPoint(context.Background(), nil, item, &allModulesFilter, &elig, tr, "")
	tr.done()
	<-tr.finished
	assert.Equal(t, int32(0), mod.calls.Load())
}

func TestProcessResults_MarkUsesModuleKey(t *testing.T) {
	e := &Executor{scanCtx: &modkit.ScanContext{ParamFindings: &modkit.ParameterFindingRegistry{}}}
	mod := &classifiedPassiveModule{trackingPassiveModule: &trackingPassiveModule{id: "m"}}
	e.processResults(context.Background(), []*output.ResultEvent{{
		URL:              "https://example.com/users?id=1",
		FuzzingParameter: "id",
	}}, mod, nil, nil)

	_, item := makeTestItem("example.com", "/users?id=2", "")
	id := queryPoint(t, item, "id")
	assert.True(t, e.scanCtx.ParamAlreadyFound(item, id, "xss"),
		"executor post-emit mark and module check must share one key")

	e.scanCtx.NoParamDedup = true
	assert.False(t, e.scanCtx.ParamAlreadyFound(item, id, "xss"))
}

// queryPoint returns item's point named by identity locator loc in the query.
func queryPoint(t *testing.T, item *httpmsg.HttpRequestResponse, loc string) httpmsg.InsertionPoint {
	t.Helper()
	pts, err := httpmsg.CreateAllInsertionPoints(item.Request().Raw(), true)
	require.NoError(t, err)
	ip := httpmsg.FindInsertionPointByID(pts, "URL_PARAM:"+loc)
	require.NotNil(t, ip, "no URL_PARAM:%s", loc)
	return ip
}

// sameNameReporter is a per-insertion-point module with a vuln class that
// reports a finding on every query point it is handed.
type sameNameReporter struct {
	classedIPStub
	mu   sync.Mutex
	seen []string
}

func (m *sameNameReporter) ScanPerInsertionPoint(_ *httpmsg.HttpRequestResponse, ip httpmsg.InsertionPoint, _ *protohttp.Requester, _ *modules.ScanContext) ([]*output.ResultEvent, error) {
	m.mu.Lock()
	m.seen = append(m.seen, httpmsg.PointID(ip))
	m.mu.Unlock()
	return []*output.ResultEvent{{
		ModuleID:         m.id,
		URL:              "https://example.com/item",
		FuzzingParameter: ip.Name(),
		Request:          string(ip.BuildRequest([]byte("x'"))),
		Info:             output.Info{Name: "same-name"},
	}}, nil
}

// TestRunActivePerIP_MarkedFirstOccurrenceKeepsSecond: with the first `id` of
// `?id=1&id=2` already found for a class, a same-class module is dispatched on
// the second `id` and only on it.
func TestRunActivePerIP_MarkedFirstOccurrenceKeepsSecond(t *testing.T) {
	mod := &sameNameReporter{classedIPStub: classedIPStub{activeStub: activeStub{id: "late", scopes: modules.ScanScopeInsertionPoint}, class: "sqli"}}
	e := NewExecutor(ExecutorConfig{Workers: 1}, nil, []modules.ActiveModule{mod}, nil)
	_, item := makeTestItem("example.com", "/item?id=1&id=2", "")
	e.scanCtx.MarkParamFound(item, queryPoint(t, item, "id"), "sqli")

	elig := computeEligibility(item)
	tr := e.newItemTracker(context.Background(), work.NewWithModules(item, nil), false)
	e.runActivePerInsertionPoint(context.Background(), nil, item, &allModulesFilter, &elig, tr, "")
	tr.done()
	<-tr.finished
	assert.Equal(t, []string{"URL_PARAM:id#2"}, mod.seen)
}

// TestProcessResults_SecondOccurrenceNotDeduplicated: `?id=1&id=2` is two
// points. A finding on each is two findings — stamped with their own
// identities, stored as two rows — and the first one's param-dedup mark does
// not close the second for a later same-class module.
func TestProcessResults_SecondOccurrenceNotDeduplicated(t *testing.T) {
	e, db := newRepoExecutor(t)
	var mu sync.Mutex
	var got []*output.ResultEvent
	e.cfg.OnResult = func(r *output.ResultEvent) {
		mu.Lock()
		got = append(got, r)
		mu.Unlock()
	}
	_, item := makeTestItem("example.com", "/item?id=1&id=2", "<html></html>")
	first, second := queryPoint(t, item, "id"), queryPoint(t, item, "id#2")

	mod := &sameNameReporter{classedIPStub: classedIPStub{activeStub: activeStub{id: "reporter", scopes: modules.ScanScopeInsertionPoint}, class: "sqli"}}
	e.processResults(context.Background(), mustScan(t, mod, item, first), mod, item, first)
	e.processResults(context.Background(), mustScan(t, mod, item, second), mod, item, second)

	require.Len(t, got, 2, "the finding on the second id must not collapse into the first")
	assert.Equal(t, "URL_PARAM:id", got[0].InsertionPointID)
	assert.Equal(t, "URL_PARAM:id#2", got[1].InsertionPointID)
	assert.Equal(t, "id", got[1].FuzzingParameter, "the name stays the plain parameter name")
	assert.NotEqual(t, got[0].ID(), got[1].ID())
	findings := loadFindings(t, db)
	require.Len(t, findings, 2)
	ids := []string{findings[0].InsertionPoint.ID, findings[1].InsertionPoint.ID}
	assert.ElementsMatch(t, []string{"URL_PARAM:id", "URL_PARAM:id#2"}, ids)

	// A same-class module still tests a point no finding was made on (a fresh
	// store: the first finding above is already recorded and would not emit).
	fresh, _ := newRepoExecutor(t)
	sc := &modkit.ScanContext{ParamFindings: &modkit.ParameterFindingRegistry{}}
	fresh.scanCtx = sc
	fresh.processResults(context.Background(), mustScan(t, mod, item, first), mod, item, first)
	assert.True(t, sc.ParamAlreadyFound(item, first, "sqli"))
	assert.False(t, sc.ParamAlreadyFound(item, second, "sqli"),
		"a finding on the first id must not mark the second id found")
}

func mustScan(t *testing.T, m *sameNameReporter, item *httpmsg.HttpRequestResponse, ip httpmsg.InsertionPoint) []*output.ResultEvent {
	t.Helper()
	res, err := m.ScanPerInsertionPoint(item, ip, nil, nil)
	require.NoError(t, err)
	return res
}

func TestSortActiveByPriority_OrdersWithinVulnClass(t *testing.T) {
	mk := func(id, class string, cp int) modules.ActiveModule {
		return &classPrioStub{classedIPStub: classedIPStub{activeStub: activeStub{id: id}, class: class}, cp: cp}
	}
	mods := []modules.ActiveModule{
		mk("sqli-time", "sqli", modkit.ClassCostTiming),
		&activeStub{id: "other"},
		mk("ssrf-x", "ssrf", modkit.ClassCostInBand),
		mk("sqli-error", "sqli", modkit.ClassCostInBand),
		mk("sqli-boolean", "sqli", modkit.ClassCostBoolean),
	}
	sortActiveByPriority(mods)
	assert.Equal(t, []string{"sqli-error", "other", "ssrf-x", "sqli-boolean", "sqli-time"}, ids(mods),
		"same-class modules reorder by cost within their own slots; others stay put")
}

type classPrioStub struct {
	classedIPStub
	cp int
}

func (m *classPrioStub) ClassPriority() int { return m.cp }
