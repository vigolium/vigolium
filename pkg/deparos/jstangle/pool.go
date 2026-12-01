package jstangle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vigolium/vigolium/internal/scratch"

	"go.uber.org/zap"
)

const (
	defaultWorkerMaxJobs   = 100
	defaultWorkerMaxRSS    = int64(1024 * 1024 * 1024)
	defaultWorkerStartTime = 20 * time.Second
	workerResponseOverhead = int64(2 * 1024 * 1024)
	// maxPoolWorkers bounds how far Grow can raise a pool. The available
	// channel is sized to it up front, so growing never has to swap the
	// channel acquire and release are blocked on. Twice the worker_count
	// validation ceiling (16).
	maxPoolWorkers = 32
)

// poolStartCooldown is how long an empty pool whose last worker start failed
// answers jobs with ErrWorkerUnavailable before it lets one through to try a
// start again. A var so tests can shorten it.
var poolStartCooldown = 5 * time.Second

type workerPoolConfig struct {
	Count        int
	MaxJobs      int
	MaxRSSBytes  int64
	StartTimeout time.Duration
}

type workerHelloRecord struct {
	Type         string       `json:"type"`
	WorkerID     string       `json:"workerId"`
	PID          int          `json:"pid"`
	Capabilities Capabilities `json:"capabilities"`
}

type workerLimits struct {
	MaxRequests      int   `json:"maxRequests"`
	MaxASTNodes      int   `json:"maxAstNodes"`
	MaxBundleModules int   `json:"maxBundleModules,omitempty"`
	MaxOutputBytes   int64 `json:"maxOutputBytes"`
	MaxArtifactBytes int64 `json:"maxArtifactBytes"`
	DeadlineMS       int64 `json:"deadlineMs"`
}

type workerAnalyzeRequest struct {
	Type          string          `json:"type"`
	ID            string          `json:"id"`
	Profile       AnalysisProfile `json:"profile"`
	SourceURL     string          `json:"sourceUrl,omitempty"`
	Filename      string          `json:"filename,omitempty"`
	MediaType     string          `json:"mediaType,omitempty"`
	ArtifactDir   string          `json:"artifactDir"`
	Beautify      bool            `json:"beautify,omitempty"`
	UnpackModules bool            `json:"unpackModules,omitempty"`
	ContentLength int             `json:"contentLength"`
	Limits        workerLimits    `json:"limits"`
}

type workerResultRecord struct {
	Type       string            `json:"type"`
	ID         string            `json:"id"`
	Result     *AnalysisResultV2 `json:"result,omitempty"`
	Completion ScanCompletion    `json:"completion"`
	Error      *Diagnostic       `json:"error,omitempty"`
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	original := len(p)
	remaining := b.max - b.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			p = p[:remaining]
		}
		_, _ = b.buf.Write(p)
	}
	return original, nil
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type framedWorker struct {
	id       string
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	stdout   io.ReadCloser
	stderr   *lockedBuffer
	done     chan struct{}
	waitErr  error
	jobs     atomic.Int64
	mu       sync.Mutex
	stopOnce sync.Once
}

func (w *framedWorker) exited() bool {
	select {
	case <-w.done:
		return true
	default:
		return false
	}
}

func (w *framedWorker) stop(graceful bool) {
	w.stopOnce.Do(func() {
		if !graceful {
			if w.cmd.Process != nil {
				_ = w.cmd.Process.Kill()
			}
			select {
			case <-w.done:
			case <-time.After(2 * time.Second):
			}
			return
		}
		w.mu.Lock()
		if !w.exited() {
			payload, _ := json.Marshal(map[string]string{"type": "shutdown"})
			_ = writeLengthFrame(w.stdin, payload, maxControlFrameBytes)
			_ = w.stdin.Close()
		}
		w.mu.Unlock()

		select {
		case <-w.done:
			return
		case <-time.After(2 * time.Second):
		}
		if w.cmd.Process != nil {
			_ = w.cmd.Process.Kill()
		}
		select {
		case <-w.done:
		case <-time.After(2 * time.Second):
		}
	})
}

type WorkerPool struct {
	scanner *Scanner
	config  workerPoolConfig
	// workerCommand builds the process for one worker. nil selects the embedded
	// helper in worker mode; tests set it to drive a fake child.
	workerCommand func(ctx context.Context) (*exec.Cmd, error)

	ctx    context.Context
	cancel context.CancelFunc

	startOnce sync.Once
	available chan *framedWorker

	mu      sync.Mutex
	workers map[*framedWorker]struct{}
	closed  bool
	// startErr is the most recent worker start failure, cleared by the next
	// start that succeeds. While the pool is empty it is answered without a new
	// attempt until startRetryAt. Both are guarded by mu.
	startErr     error
	startRetryAt time.Time
	// count is the target number of workers (config.Count raised by Grow) and
	// launched is set once ensureStarted has read it; both are guarded by mu, so
	// a Grow either lands before the initial launch (which then starts the new
	// count) or after it (and starts the difference itself), never in between.
	count    int
	launched bool
	seq      atomic.Uint64

	restarts atomic.Int64
	retries  atomic.Int64
	active   atomic.Int64
	started  atomic.Int64
}

type WorkerPoolStats struct {
	Workers int
	// Target is the worker count the pool keeps (configured, or raised by Grow).
	Target      int
	Jobs        int
	JobsStarted int64
	ActiveJobs  int64
	Restarts    int64
	Retries     int64
	RSSBytes    int64
}

func newWorkerPool(scanner *Scanner, config workerPoolConfig) *WorkerPool {
	if config.Count <= 0 {
		config.Count = 1
	}
	if config.MaxJobs <= 0 {
		config.MaxJobs = defaultWorkerMaxJobs
	}
	if config.MaxRSSBytes <= 0 {
		config.MaxRSSBytes = defaultWorkerMaxRSS
	}
	if config.StartTimeout <= 0 {
		config.StartTimeout = defaultWorkerStartTime
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &WorkerPool{
		scanner: scanner, config: config, ctx: ctx, cancel: cancel, count: config.Count,
		available: make(chan *framedWorker, max(config.Count, maxPoolWorkers)), workers: make(map[*framedWorker]struct{}),
	}
}

func (p *WorkerPool) ensureStarted() error {
	p.startOnce.Do(p.launch)
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.workers) > 0 || p.startErr == nil {
		return nil
	}
	// No live worker and the last start failed: fail fast rather than make
	// every job wait out a start attempt, and let one job through per cooldown
	// to try again (acquire respawns on demand when the pool is empty).
	if time.Now().Before(p.startRetryAt) {
		return fmt.Errorf("%w: %w", ErrWorkerUnavailable, p.startErr)
	}
	p.startRetryAt = time.Now().Add(poolStartCooldown)
	return nil
}

// launch starts the configured workers once. A start failure is not final:
// the workers that did start are kept, and each missing one is retried in the
// background.
func (p *WorkerPool) launch() {
	p.mu.Lock()
	p.launched = true
	count := p.count
	p.mu.Unlock()
	for i := 0; i < count; i++ {
		worker, err := p.startWorker()
		if err != nil {
			if errors.Is(err, ErrServiceClosed) || !p.recordStartFailure(err) {
				return
			}
			zap.L().Warn("jstangle: worker pool start failed; retrying the missing workers in the background",
				zap.Error(err), zap.Int("started", i), zap.Int("wanted", count))
			for missing := count - i; missing > 0; missing-- {
				go p.replaceWorkerWithBackoff()
			}
			return
		}
		p.available <- worker
	}
}

// recordStartFailure remembers a failed worker start for ensureStarted. It
// reports false, and records nothing, once the pool is closed.
func (p *WorkerPool) recordStartFailure(err error) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.startErr = err
	p.startRetryAt = time.Now().Add(poolStartCooldown)
	return true
}

// helperCommand is the production worker command: the extracted helper in
// worker mode.
func (p *WorkerPool) helperCommand(ctx context.Context) (*exec.Cmd, error) {
	binary, err := p.scanner.getBinary()
	if err != nil {
		return nil, err
	}
	return exec.CommandContext(ctx, binary.Path, "--worker"), nil
}

func (p *WorkerPool) startWorker() (*framedWorker, error) {
	build := p.workerCommand
	if build == nil {
		build = p.helperCommand
	}
	cmd, err := build(p.ctx)
	if err != nil {
		return nil, err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("create jstangle worker stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("create jstangle worker stdout: %w", err)
	}
	stderr := &lockedBuffer{max: 64 * 1024}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, fmt.Errorf("start jstangle worker: %w", err)
	}
	worker := &framedWorker{cmd: cmd, stdin: stdin, stdout: stdout, stderr: stderr, done: make(chan struct{})}
	go func() {
		worker.waitErr = cmd.Wait()
		close(worker.done)
	}()

	type helloOutcome struct {
		hello workerHelloRecord
		err   error
	}
	helloCh := make(chan helloOutcome, 1)
	go func() {
		payload, readErr := readLengthFrame(stdout, maxControlFrameBytes)
		if readErr != nil {
			helloCh <- helloOutcome{err: readErr}
			return
		}
		var hello workerHelloRecord
		if unmarshalErr := json.Unmarshal(payload, &hello); unmarshalErr != nil {
			helloCh <- helloOutcome{err: unmarshalErr}
			return
		}
		helloCh <- helloOutcome{hello: hello}
	}()

	select {
	case outcome := <-helloCh:
		if outcome.err != nil {
			worker.stop(false)
			return nil, fmt.Errorf("%w: worker hello: %w", ErrIncompleteOutput, outcome.err)
		}
		caps := outcome.hello.Capabilities
		if outcome.hello.Type != "workerHello" || outcome.hello.WorkerID == "" ||
			caps.ProtocolVersion != ProtocolVersion || caps.SourceHash == "" {
			worker.stop(false)
			return nil, fmt.Errorf("%w: invalid worker hello", ErrIncompatibleProtocol)
		}
		expected, capsErr := p.scanner.Capabilities()
		if capsErr != nil || expected.SourceHash != caps.SourceHash {
			worker.stop(false)
			return nil, fmt.Errorf("%w: worker source hash mismatch", ErrIncompatibleProtocol)
		}
		worker.id = outcome.hello.WorkerID
	case <-time.After(p.config.StartTimeout):
		worker.stop(false)
		return nil, fmt.Errorf("%w: worker startup timeout", ErrScanFailed)
	case <-p.ctx.Done():
		worker.stop(false)
		return nil, ErrServiceClosed
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		worker.stop(false)
		return nil, ErrServiceClosed
	}
	p.workers[worker] = struct{}{}
	p.startErr = nil
	p.mu.Unlock()
	return worker, nil
}

// Grow raises the pool to n workers and never lowers it (n is clamped to
// maxPoolWorkers). It returns the worker target now in effect. Before the pool
// has launched, the initial launch simply starts the larger count; after it,
// the extra workers are started in the background, so a caller (an engine
// being constructed) does not wait out Bun start-up. A start that fails is
// retried with backoff, exactly as a failed replacement is. Jobs in flight are
// unaffected: new workers only add to the available set.
func (p *WorkerPool) Grow(n int) (int, error) {
	p.mu.Lock()
	if p.closed {
		count := p.count
		p.mu.Unlock()
		return count, ErrServiceClosed
	}
	n = min(n, cap(p.available))
	if n <= p.count {
		count := p.count
		p.mu.Unlock()
		return count, nil
	}
	add := 0
	if p.launched {
		add = n - p.count
	}
	p.count = n
	p.mu.Unlock()

	for range add {
		go func() {
			if err := p.replaceWorker(); err != nil && !errors.Is(err, ErrServiceClosed) {
				zap.L().Warn("jstangle: failed to start an added worker; scheduling retry", zap.Error(err))
				p.replaceWorkerWithBackoff()
			}
		}()
	}
	return n, nil
}

func (p *WorkerPool) Capabilities() (*Capabilities, error) {
	return p.scanner.Capabilities()
}

func (p *WorkerPool) Checksum() string { return p.scanner.Checksum() }

func (p *WorkerPool) Stats() WorkerPoolStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	stats := WorkerPoolStats{
		Workers: len(p.workers), Target: p.count, JobsStarted: p.started.Load(), ActiveJobs: p.active.Load(),
		Restarts: p.restarts.Load(), Retries: p.retries.Load(),
	}
	for worker := range p.workers {
		stats.Jobs += int(worker.jobs.Load())
		if worker.cmd != nil && worker.cmd.Process != nil && !worker.exited() {
			stats.RSSBytes += workerRSSBytes(worker.cmd.Process.Pid)
		}
	}
	return stats
}

func (p *WorkerPool) ScanWithOptions(ctx context.Context, content []byte, options ScanOptions) (*ScanResult, error) {
	if err := p.ensureStarted(); err != nil {
		return nil, err
	}
	options = normalizeScanOptions(options)
	if len(content) > options.MaxInputBytes {
		return nil, fmt.Errorf("%w: input=%d limit=%d", ErrInputTooLarge, len(content), options.MaxInputBytes)
	}
	for attempt := 0; attempt < 2; attempt++ {
		worker, err := p.acquire(ctx)
		if err != nil {
			return nil, err
		}
		result, completed, runErr := p.runCancelable(ctx, worker, content, options)
		if completed && !worker.exited() {
			p.release(worker)
			return result, runErr
		}
		p.retire(worker, false)
		replaceErr := p.replaceWorker()
		if replaceErr != nil && !errors.Is(replaceErr, ErrServiceClosed) {
			// The pool is one worker short; recover in the background.
			go p.replaceWorkerWithBackoff()
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if replaceErr != nil {
			return nil, fmt.Errorf("%w: %w; replacement: %w", ErrScanFailed, runErr, replaceErr)
		}
		if attempt == 0 {
			p.retries.Add(1)
			continue
		}
		return nil, runErr
	}
	return nil, ErrScanFailed
}

type workerRunOutcome struct {
	result    *ScanResult
	completed bool
	err       error
}

func (p *WorkerPool) runCancelable(ctx context.Context, worker *framedWorker, content []byte, options ScanOptions) (*ScanResult, bool, error) {
	p.started.Add(1)
	p.active.Add(1)
	defer p.active.Add(-1)
	done := make(chan workerRunOutcome, 1)
	go func() {
		result, completed, err := p.runJob(worker, content, options)
		done <- workerRunOutcome{result: result, completed: completed, err: err}
	}()
	select {
	case outcome := <-done:
		return outcome.result, outcome.completed, outcome.err
	case <-ctx.Done():
		worker.stop(false)
		<-done
		return nil, false, ctx.Err()
	case <-p.ctx.Done():
		worker.stop(false)
		<-done
		return nil, false, ErrServiceClosed
	}
}

func (p *WorkerPool) runJob(worker *framedWorker, content []byte, options ScanOptions) (*ScanResult, bool, error) {
	started := time.Now()
	jobDir, err := scratch.MkdirTemp("jstangle-job-*")
	if err != nil {
		return nil, false, fmt.Errorf("create jstangle job directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(jobDir) }()

	id := fmt.Sprintf("job-%d", p.seq.Add(1))
	request := workerAnalyzeRequest{
		Type: "analyze", ID: id, Profile: options.Profile, SourceURL: options.SourceURL,
		Filename: options.Filename, MediaType: options.MediaType, ArtifactDir: jobDir,
		Beautify: options.Beautify, UnpackModules: options.UnpackModules, ContentLength: len(content),
		Limits: workerLimits{
			MaxRequests: options.MaxRequests, MaxASTNodes: options.MaxASTNodes, MaxBundleModules: options.MaxBundleModules,
			MaxOutputBytes:   options.MaxOutputBytes,
			MaxArtifactBytes: options.MaxArtifactBytes, DeadlineMS: options.Deadline.Milliseconds(),
		},
	}
	metadata, err := json.Marshal(request)
	if err != nil {
		return nil, false, err
	}

	worker.mu.Lock()
	defer worker.mu.Unlock()
	if worker.exited() {
		return nil, false, fmt.Errorf("%w: worker exited: %w; stderr: %s", ErrScanFailed, worker.waitErr, worker.stderr.String())
	}
	if err := writeLengthFrame(worker.stdin, metadata, maxControlFrameBytes); err != nil {
		return nil, false, fmt.Errorf("%w: write worker request: %w", ErrScanFailed, err)
	}
	if err := writeLengthFrame(worker.stdin, content, int64(options.MaxInputBytes)); err != nil {
		return nil, false, fmt.Errorf("%w: write worker content: %w", ErrScanFailed, err)
	}
	payload, err := readLengthFrame(worker.stdout, options.MaxOutputBytes+workerResponseOverhead)
	if err != nil {
		return nil, false, fmt.Errorf("%w: read worker response: %w; stderr: %s", ErrIncompleteOutput, err, worker.stderr.String())
	}
	var response workerResultRecord
	if err := json.Unmarshal(payload, &response); err != nil {
		return nil, false, fmt.Errorf("%w: decode worker response: %w", ErrIncompleteOutput, err)
	}
	if response.Type != "workerResult" || response.ID != id || response.Completion.ScanID != id ||
		response.Completion.ProtocolVersion != ProtocolVersion {
		return nil, false, fmt.Errorf("%w: inconsistent worker response", ErrIncompleteOutput)
	}
	worker.jobs.Add(1)
	// A "failed" status does NOT mean the job produced nothing. The worker fails a
	// run when a fatal stage (parse, and therefore the AST budget) fails, but the
	// stages that do not need the AST still ran: an oversized bundle routinely
	// comes back failed *and* carrying a complete beautified artifact plus stage
	// metrics. Discarding that envelope here threw away the caller's primary
	// output and forced a regex fallback that had strictly less information.
	//
	// Only a run that produced no envelope at all is an error - that is the worker
	// having thrown (see failedJob in worker.ts, which omits `result`). Everything
	// else is returned, and the status travels with it for the caller to judge.
	if response.Completion.Status == "cancelled" ||
		(response.Result == nil && response.Completion.Status == "failed") {
		message := ""
		if response.Error != nil {
			message = response.Error.Message
		}
		return nil, true, fmt.Errorf("%w: status=%s reason=%s %s", ErrScanFailed,
			response.Completion.Status, response.Completion.ReasonCode, message)
	}
	if response.Result == nil || response.Result.SchemaVersion != 2 || response.Result.JobID != id {
		return nil, false, fmt.Errorf("%w: missing analysis result", ErrIncompleteOutput)
	}
	caps, err := p.scanner.Capabilities()
	if err != nil || response.Result.Tool.SourceHash != caps.SourceHash {
		return nil, false, fmt.Errorf("%w: result source hash mismatch", ErrIncompatibleProtocol)
	}
	result := scanResultFromAnalysis(response.Result, &response.Completion)
	if err := loadArtifacts(result, jobDir, options.MaxArtifactBytes); err != nil {
		return nil, true, err
	}
	result.ScanDuration = time.Since(started)
	result.BytesScanned = len(content)
	return result, true, nil
}

func scanResultFromAnalysis(analysis *AnalysisResultV2, completion *ScanCompletion) *ScanResult {
	result := &ScanResult{
		Requests: []ExtractedRequest{}, Analysis: analysis, Completion: completion,
		Diagnostics: append([]Diagnostic(nil), analysis.Diagnostics...),
		Artifacts:   append([]ArtifactDescriptor(nil), analysis.Artifacts...),
	}
	for _, record := range analysis.Records {
		appendAnalysisRecord(result, record)
	}
	return result
}

func (p *WorkerPool) acquire(ctx context.Context) (*framedWorker, error) {
	// Fast path: a worker is ready.
	select {
	case worker := <-p.available:
		return worker, nil
	default:
	}
	// None immediately ready. If the pool has drained to zero live workers (e.g.
	// repeated replacement failures retired workers without respawning), try to
	// recover one now instead of blocking until ctx expires with no worker coming.
	p.mu.Lock()
	live := len(p.workers)
	closed := p.closed
	p.mu.Unlock()
	if !closed && live == 0 {
		if err := p.replaceWorker(); err != nil && !errors.Is(err, ErrServiceClosed) {
			zap.L().Warn("jstangle: on-demand worker respawn failed", zap.Error(err))
			// Do not block on a pool that just failed to start a worker: take
			// one only if another path has already put it back.
			select {
			case worker := <-p.available:
				return worker, nil
			default:
				return nil, fmt.Errorf("%w: %w", ErrWorkerUnavailable, err)
			}
		}
	}
	select {
	case worker := <-p.available:
		return worker, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.ctx.Done():
		return nil, ErrServiceClosed
	}
}

func (p *WorkerPool) release(worker *framedWorker) {
	if worker.jobs.Load() >= int64(p.config.MaxJobs) || worker.exited() || workerRSSBytes(worker.cmd.Process.Pid) > p.config.MaxRSSBytes {
		p.retire(worker, true)
		if err := p.replaceWorker(); err != nil && !errors.Is(err, ErrServiceClosed) {
			// A transient start/resource failure must not permanently shrink the
			// pool: retry in the background with backoff so capacity recovers,
			// instead of silently dropping to zero (after which acquire stalls until
			// each caller's ctx expires).
			zap.L().Warn("jstangle: failed to replace retired worker; scheduling retry", zap.Error(err))
			go p.replaceWorkerWithBackoff()
		}
		return
	}
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		worker.stop(true)
		return
	}
	select {
	case p.available <- worker:
	case <-p.ctx.Done():
		worker.stop(true)
	}
}

func (p *WorkerPool) retire(worker *framedWorker, graceful bool) {
	p.mu.Lock()
	if _, ok := p.workers[worker]; ok {
		delete(p.workers, worker)
		p.restarts.Add(1)
	}
	p.mu.Unlock()
	worker.stop(graceful)
}

func (p *WorkerPool) replaceWorker() error {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return ErrServiceClosed
	}
	worker, err := p.startWorker()
	if err != nil {
		if !errors.Is(err, ErrServiceClosed) {
			p.recordStartFailure(err)
		}
		return err
	}
	select {
	case p.available <- worker:
		return nil
	case <-p.ctx.Done():
		p.retire(worker, false)
		return ErrServiceClosed
	}
}

// replaceWorkerWithBackoff retries replaceWorker with bounded exponential backoff
// after a transient failure, stopping once capacity is restored (by any path),
// the pool is closed, or the attempt budget is exhausted. Prevents a run of
// transient process-start/resource failures from permanently draining the pool.
func (p *WorkerPool) replaceWorkerWithBackoff() {
	backoff := 200 * time.Millisecond
	for attempt := 0; attempt < 6; attempt++ {
		select {
		case <-p.ctx.Done():
			return
		case <-time.After(backoff):
		}

		p.mu.Lock()
		live := len(p.workers)
		closed := p.closed
		target := p.count
		p.mu.Unlock()
		if closed {
			return
		}
		if live >= target {
			return // capacity already restored elsewhere
		}

		if err := p.replaceWorker(); err == nil || errors.Is(err, ErrServiceClosed) {
			return
		}
		if backoff < 5*time.Second {
			backoff *= 2
		}
	}
	zap.L().Error("jstangle: worker replacement still failing after retries; JS-analysis capacity is degraded and later acquires may stall")
}

func workerRSSBytes(pid int) int64 {
	if pid <= 0 {
		return 0
	}
	switch runtime.GOOS {
	case "linux":
		data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "statm"))
		if err != nil {
			return 0
		}
		fields := strings.Fields(string(data))
		if len(fields) < 2 {
			return 0
		}
		pages, _ := strconv.ParseInt(fields[1], 10, 64)
		return pages * int64(os.Getpagesize())
	case "darwin":
		output, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
		if err != nil {
			return 0
		}
		kilobytes, _ := strconv.ParseInt(strings.TrimSpace(string(output)), 10, 64)
		return kilobytes * 1024
	default:
		return 0
	}
}

func (p *WorkerPool) stopAll(graceful bool) {
	p.mu.Lock()
	workers := make([]*framedWorker, 0, len(p.workers))
	for worker := range p.workers {
		workers = append(workers, worker)
		delete(p.workers, worker)
	}
	p.mu.Unlock()
	for _, worker := range workers {
		worker.stop(graceful)
	}
}

func (p *WorkerPool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()
	p.stopAll(true)
	p.cancel()
	return nil
}
