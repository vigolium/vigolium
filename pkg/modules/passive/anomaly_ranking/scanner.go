package anomaly_ranking

import (
	"context"
	"sort"
	"strings"
	"sync"

	"go.uber.org/zap"
	"golang.org/x/net/html"

	"github.com/vigolium/vigolium/pkg/anomaly"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/modules/modkit"
	"github.com/vigolium/vigolium/pkg/output"
)

const (
	// flushThreshold is the number of responses per host before ranking and flushing.
	flushThreshold = 50

	// maxRecordsPerHost caps the buffer size for a single host.
	maxRecordsPerHost = 500

	// maxTrackedHosts limits how many distinct hosts we track concurrently.
	maxTrackedHosts = 1000

	// minBatchSize is the minimum number of records needed for meaningful ranking.
	minBatchSize = 3
)

// bufferedEntry pairs extracted attributes with the request hash for UUID resolution.
type bufferedEntry struct {
	attrs       *anomaly.AttributeSet
	requestHash string
}

// hostBuffers is one scan's buffered responses, per hostname.
type hostBuffers struct {
	mu      sync.Mutex
	buffers map[string][]bufferedEntry
}

func newHostBuffers() *hostBuffers {
	return &hostBuffers{buffers: make(map[string][]bufferedEntry)}
}

// Module implements a passive module that ranks HTTP responses by statistical
// anomaly and updates risk_score on the corresponding database records.
// It buffers per-host response attributes and flushes when the threshold is reached.
type Module struct {
	modkit.BasePassiveModule

	// scans holds each scan's per-host buffers. The registry shares this module
	// between every scan in the process, so the buffer is keyed by the
	// executor's ScanContext (see modkit.ScanLocal).
	scans  modkit.ScanLocal[hostBuffers]
	engine *anomaly.Engine
}

// New creates a new anomaly ranking passive module.
func New() *Module {
	m := &Module{
		BasePassiveModule: modkit.NewBasePassiveModule(
			ModuleID,
			ModuleName,
			ModuleDesc,
			ModuleShort,
			ModuleConfirmation,
			ModuleSeverity,
			ModuleConfidence,
			modkit.ScanScopeRequest,
			modkit.PassiveScanScopeResponse,
		),
		engine: anomaly.NewDefaultEngine(),
	}
	m.ModuleTags = ModuleTags
	return m
}

// ScanPerRequest extracts response attributes and buffers them per host.
// When a host buffer reaches the flush threshold, it ranks and updates risk scores.
func (m *Module) ScanPerRequest(ctx *httpmsg.HttpRequestResponse, scanCtx *modkit.ScanContext) ([]*output.ResultEvent, error) {
	if ctx.Response() == nil || ctx.Service() == nil {
		return nil, nil
	}

	host := ctx.Service().Host()
	if host == "" {
		return nil, nil
	}

	statusCode := ctx.Response().StatusCode()
	body := ctx.Response().BodyToString()
	headers := headersToMap(ctx.Response().Headers())

	// Reuse the response's shared parsed HTML document instead of parsing the
	// body again; only for a declared HTML response, so a JSON or
	// JS body is never parsed as HTML just to be ignored.
	var doc *html.Node
	if strings.Contains(strings.ToLower(ctx.Response().Header("Content-Type")), "html") {
		doc, _ = ctx.Response().HTMLDocument()
	}
	attrs, err := anomaly.ExtractAttributesFromRawDoc(statusCode, body, headers, doc)
	if err != nil {
		return nil, nil // silently skip extraction failures
	}

	reqHash := ctx.Request().ID()

	st := m.scans.Get(scanCtx, newHostBuffers)
	st.mu.Lock()

	// Enforce max tracked hosts
	if _, exists := st.buffers[host]; !exists && len(st.buffers) >= maxTrackedHosts {
		st.mu.Unlock()
		return nil, nil
	}

	buf := st.buffers[host]

	// Enforce max records per host
	if len(buf) >= maxRecordsPerHost {
		st.mu.Unlock()
		return nil, nil
	}

	buf = append(buf, bufferedEntry{attrs: attrs, requestHash: reqHash})
	st.buffers[host] = buf

	if len(buf) >= flushThreshold {
		// Take ownership of buffer and clear it
		batch := buf
		delete(st.buffers, host)
		st.mu.Unlock()

		m.rankAndUpdate(batch, scanCtx)
	} else {
		st.mu.Unlock()
	}

	return nil, nil
}

// Flush implements modules.Flusher. Called after all workers finish to rank
// any remaining buffered records.
func (m *Module) Flush(scanCtx *modkit.ScanContext) {
	st := m.scans.Take(scanCtx)
	if st == nil {
		return
	}
	st.mu.Lock()
	remaining := st.buffers
	st.buffers = nil
	st.mu.Unlock()

	for _, batch := range remaining {
		if len(batch) < minBatchSize {
			continue
		}
		m.rankAndUpdate(batch, scanCtx)
	}
}

// rankAndUpdate ranks a batch of buffered entries and updates risk scores in the database.
func (m *Module) rankAndUpdate(batch []bufferedEntry, scanCtx *modkit.ScanContext) {
	if scanCtx == nil || scanCtx.RiskScoreUpdater == nil || scanCtx.RequestUUIDResolver == nil {
		return
	}

	// Build ResponseRecords for the engine
	records := make([]*anomaly.ResponseRecord, len(batch))
	for i, entry := range batch {
		records[i] = anomaly.NewResponseRecord(*entry.attrs, entry.requestHash)
	}

	if err := m.engine.RankAndSort(records); err != nil {
		zap.L().Debug("Anomaly ranking failed", zap.Error(err))
		return
	}

	scores := make(map[string]int, len(records))
	raw := make([]int, len(records))
	for i, rec := range records {
		raw[i] = rec.Score
	}
	percentiles := lowerSharePercentiles(raw)

	for i, rec := range records {
		reqHash, ok := rec.Metadata.(string)
		if !ok {
			continue
		}
		uuid := scanCtx.RequestUUIDResolver.ResolveRequestUUID(reqHash)
		if uuid == "" {
			continue
		}
		scores[uuid] = percentiles[i]
	}

	if len(scores) == 0 {
		return
	}

	if err := scanCtx.RiskScoreUpdater.UpdateRiskScores(context.Background(), scores); err != nil {
		zap.L().Debug("Failed to update risk scores", zap.Error(err))
	}
}

// headersToMap converts httpmsg.HttpHeader slice to the map format expected by ExtractAttributesFromRaw.
func headersToMap(headers []httpmsg.HttpHeader) map[string][]string {
	m := make(map[string][]string, len(headers))
	for _, h := range headers {
		key := strings.ToLower(h.Name)
		m[key] = append(m[key], h.Value)
	}
	return m
}

// lowerSharePercentiles maps each anomaly score to the percentage of the batch
// with a strictly lower score. Ties share one value: fifty identical responses
// all score 0 instead of a position-ordered 100, 98, ... 2, which ranked
// interchangeable records as if they differed.
func lowerSharePercentiles(scores []int) []int {
	n := len(scores)
	out := make([]int, n)
	if n == 0 {
		return out
	}
	sorted := append([]int(nil), scores...)
	sort.Ints(sorted)
	for i, s := range scores {
		lower := sort.SearchInts(sorted, s) // count of values < s
		out[i] = lower * 100 / n
	}
	return out
}
