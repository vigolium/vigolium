package surface_scoring

import (
	"context"
	"sync"

	"go.uber.org/zap"

	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/modules/modkit"
	"github.com/vigolium/vigolium/pkg/output"
)

const (
	// maxRecordsPerHost caps the buffer for a single host. Records past the cap
	// keep surface_score 0 (the un-scored default) rather than growing the buffer.
	maxRecordsPerHost = 500

	// maxBufferedEntries caps the module's total memory across every host.
	//
	// It replaced a per-host-count cap of 1000, which was the wrong dimension to
	// bound: a host sweep (`run probe -T hosts.txt`) buffers exactly one entry per
	// host, so a 1041-host list silently stopped scoring at host 1000 while using
	// a hundred kilobytes. Capping total entries bounds the thing that actually
	// costs memory - an entry is a request hash plus a bitmask, so 200k of them is
	// roughly 20 MB - and lets a sweep of any size score every host it reaches.
	maxBufferedEntries = 200_000
)

// bufferedEntry is one record awaiting the host-scoped signal. It holds only a
// request hash and a bitmask - no response bodies are retained past
// ScanPerRequest.
//
// The hash, not the record UUID, is what is buffered: records are persisted
// asynchronously by the record writer, so at ScanPerRequest time the row often
// does not exist yet and ResolveRequestUUID returns "". Resolving here silently
// dropped every record on a fast scan. The resolution happens in Flush, which
// runs after the writers have drained.
type bufferedEntry struct {
	requestHash string
	signals     Signal
}

// recordBuffer is one scan's records awaiting the host-scoped signal.
type recordBuffer struct {
	mu      sync.Mutex
	buffers map[string][]bufferedEntry // key: registry host key (hostname[:port])
	// buffered is the running total across every host, checked against
	// maxBufferedEntries. Kept as a counter rather than summed on demand because
	// admits() runs on every record and would otherwise walk every host.
	buffered int
}

func newRecordBuffer() *recordBuffer {
	return &recordBuffer{buffers: make(map[string][]bufferedEntry)}
}

// Module implements a passive module that writes the per-record surface metadata
// every other view ranks on: http_records.surface_score, and the host's detected
// stack in http_records.technology.
//
// Scoring is split across two phases on purpose. The record-scoped signals are
// computed in ScanPerRequest, where the response is in hand. The host-scoped
// SignalTechStack - and the technology column it comes from - is resolved in
// Flush, because under ParallelPassive every eligible passive module for one
// record runs concurrently: reading the tech registry during ScanPerRequest
// would race the fingerprint module that populates it, and the record that first
// reveals a host's stack would score itself as if the host had none.
//
// The record writer has stamped the record-scoped part at ingest (IngestScore), so
// a scan that is interrupted before the executor's flush lacks only the points
// of SignalTechStack.
type Module struct {
	modkit.BasePassiveModule

	// scans holds each scan's record buffer. The registry shares this module
	// between every scan in the process, so the buffer is keyed by the
	// executor's ScanContext (see modkit.ScanLocal).
	scans modkit.ScanLocal[recordBuffer]
}

// New creates a new surface scoring passive module.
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
	}
	m.ModuleTags = ModuleTags
	return m
}

// ScanPerRequest computes the record-scoped signals and buffers them against the
// record's UUID. It emits no findings - the score is record metadata.
func (m *Module) ScanPerRequest(ctx *httpmsg.HttpRequestResponse, scanCtx *modkit.ScanContext) ([]*output.ResultEvent, error) {
	if scanCtx == nil || scanCtx.SurfaceScoreUpdater == nil || scanCtx.RequestUUIDResolver == nil {
		return nil, nil
	}
	if ctx == nil || ctx.Response() == nil || ctx.Request() == nil {
		return nil, nil
	}

	host := modkit.RegistryHostKey(ctx)
	if host == "" {
		return nil, nil
	}

	// Test the caps BEFORE scoring. A corpus is typically a handful of hosts, so
	// once a host fills its budget every later record would otherwise pay the full
	// per-record cost - body scans, regexes, insertion-point work - only for the
	// result to be dropped on the floor a few lines below.
	st := m.scans.Get(scanCtx, newRecordBuffer)
	if !st.admits(host) {
		return nil, nil
	}

	signals := recordSignals(ctx, host, scanCtx)

	st.mu.Lock()
	defer st.mu.Unlock()
	// Re-checked under the lock: admits() released it, so a concurrent worker may
	// have taken the last slot. Overshooting by a few entries would be harmless,
	// but the check is two integer comparisons.
	if st.buffered >= maxBufferedEntries {
		return nil, nil
	}
	buf := st.buffers[host]
	if len(buf) >= maxRecordsPerHost {
		return nil, nil
	}
	st.buffers[host] = append(buf, bufferedEntry{requestHash: ctx.Request().ID(), signals: signals})
	st.buffered++

	return nil, nil
}

// admits reports whether the buffer has room for another record on host.
func (b *recordBuffer) admits(host string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffered < maxBufferedEntries && len(b.buffers[host]) < maxRecordsPerHost
}

// Flush implements modules.Flusher. Called once after all workers finish, so
// every fingerprint module has published its detections by now and the
// host-scoped tech signal can be resolved without racing them. It is also when
// each buffered request hash is resolved to a record UUID - the rows are written
// asynchronously, so most do not exist yet while ScanPerRequest is running.
//
// It writes surface_score with its reasons, and technology, all derived from the
// same host-to-records map.
//
// The technology write lives here rather than in the fingerprint modules
// themselves because the registry is host-scoped while the column is
// record-scoped, and only this point in the scan knows both halves: which
// records belong to which host (buffered during ScanPerRequest) and what the
// full set of 26 fingerprint modules concluded about that host (settled only
// once every worker has exited). Doing it in each fingerprint module would mean
// 26 modules racing to overwrite one column with a partial view.
func (m *Module) Flush(scanCtx *modkit.ScanContext) {
	st := m.scans.Take(scanCtx)
	if st == nil {
		return
	}
	st.mu.Lock()
	buffers := st.buffers
	st.buffers = nil
	st.buffered = 0
	st.mu.Unlock()

	if scanCtx == nil || scanCtx.SurfaceScoreUpdater == nil ||
		scanCtx.RequestUUIDResolver == nil || len(buffers) == 0 {
		return
	}

	// Records are grouped by their final signal set, which decides both the score
	// and its reasons, so the repository writes one statement per outcome.
	groups := make(map[Signal][]string)
	// Deliberately NOT pre-sized: only records on a fingerprinted host land here,
	// which is frequently none at all.
	technology := make(map[string][]string)
	seen := make(map[string]struct{}, maxRecordsPerHost)

	for host, entries := range buffers {
		hostSignals := Signal(0)
		hostTech := scanCtx.TechStack.Tags(host)
		if len(hostTech) > 0 {
			hostSignals |= SignalTechStack
		}
		// Newest first, one group per record: a request sent twice is one row, and
		// its last response is the one that is stored.
		clear(seen)
		for i := len(entries) - 1; i >= 0; i-- {
			uuid := scanCtx.RequestUUIDResolver.ResolveRequestUUID(entries[i].requestHash)
			if uuid == "" {
				// The record was never persisted - there is no row to score.
				continue
			}
			if len(entries) > 1 {
				if _, dup := seen[uuid]; dup {
					continue
				}
				seen[uuid] = struct{}{}
			}
			signals := entries[i].signals | hostSignals
			groups[signals] = append(groups[signals], uuid)
			if len(hostTech) > 0 {
				// Every record on this host shares the one slice; the repository
				// groups by value before writing, so nothing copies it per record.
				technology[uuid] = hostTech
			}
		}
	}

	if len(groups) == 0 {
		return
	}

	updates := make([]modkit.SurfaceGroup, 0, len(groups))
	for signals, uuids := range groups {
		updates = append(updates, modkit.SurfaceGroup{Score: signals.Score(), Reasons: signals.Reasons(), UUIDs: uuids})
	}
	if err := scanCtx.SurfaceScoreUpdater.UpdateSurface(context.Background(), updates); err != nil {
		zap.L().Debug("surface_scoring: failed to update surface scores", zap.Error(err))
	}

	if scanCtx.TechAnnotator != nil && len(technology) > 0 {
		if err := scanCtx.TechAnnotator.SetRecordTechnology(context.Background(), technology); err != nil {
			zap.L().Debug("surface_scoring: failed to set record technology", zap.Error(err))
		}
	}
}
