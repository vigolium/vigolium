package jstangle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	fakeWorkerEnv  = "JSTANGLE_FAKE_WORKER"
	fakeSourceHash = "fake-source-hash"
)

// TestMain turns this test binary into a fake worker child when fakeWorkerEnv
// is set, before any test runs. The pool tests below spawn it through
// WorkerPool.workerCommand, so they never need the embedded helper.
func TestMain(m *testing.M) {
	if mode := os.Getenv(fakeWorkerEnv); mode != "" {
		runFakeWorker(mode)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// writeFakeFrame sends one JSON record as a length-prefixed frame on stdout.
func writeFakeFrame(record any) bool {
	payload, err := json.Marshal(record)
	if err != nil {
		return false
	}
	return writeLengthFrame(os.Stdout, payload, maxControlFrameBytes) == nil
}

// runFakeWorker is the child side of the worker protocol. mode names the one
// place it misbehaves; "ok" (or any unknown mode) answers every job correctly.
func runFakeWorker(mode string) {
	// Hello phase.
	switch mode {
	case "no-hello":
		time.Sleep(time.Minute)
		return
	case "garbage-hello":
		_ = writeLengthFrame(os.Stdout, []byte("not json"), maxControlFrameBytes)
		time.Sleep(time.Minute)
		return
	}
	hello := workerHelloRecord{
		Type: "workerHello", WorkerID: fmt.Sprintf("fake-%d", os.Getpid()), PID: os.Getpid(),
		Capabilities: Capabilities{Type: "capabilities", ProtocolVersion: ProtocolVersion, SourceHash: fakeSourceHash},
	}
	switch mode {
	case "wrong-type-hello":
		hello.Type = "nope"
	case "old-protocol":
		hello.Capabilities.ProtocolVersion = ProtocolVersion - 1
	case "other-source-hash":
		hello.Capabilities.SourceHash = "someone-else"
	}
	if !writeFakeFrame(hello) {
		return
	}

	// Job loop. A graceful stop sends a shutdown frame and closes stdin, so the
	// content read below fails and the child exits.
	for {
		payload, err := readLengthFrame(os.Stdin, maxControlFrameBytes)
		if err != nil {
			return
		}
		var req workerAnalyzeRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			return
		}
		if _, err := readLengthFrame(os.Stdin, 64<<20); err != nil {
			return
		}

		switch mode {
		case "crash-on-job":
			os.Exit(3)
		case "hang-on-job":
			time.Sleep(time.Minute)
			return
		case "garbage-result":
			if writeLengthFrame(os.Stdout, []byte("not json"), maxControlFrameBytes) != nil {
				return
			}
			continue
		case "oversize-result":
			// A header announcing a 2 GiB frame, and no payload.
			_, _ = os.Stdout.Write([]byte{0x7f, 0xff, 0xff, 0xff})
			time.Sleep(time.Minute)
			return
		}

		id := req.ID
		if mode == "wrong-id" {
			id = "someone-else"
		}
		result := &AnalysisResultV2{Type: "analysisResult", SchemaVersion: 2, JobID: id, Profile: req.Profile}
		result.Tool.SourceHash = fakeSourceHash
		reply := workerResultRecord{
			Type: "workerResult", ID: id, Result: result,
			Completion: ScanCompletion{
				Type: "scanCompleted", ProtocolVersion: ProtocolVersion, SchemaVersion: 2,
				ScanID: id, Profile: req.Profile, Status: "complete",
			},
		}
		if !writeFakeFrame(reply) {
			return
		}
	}
}

// newFakePool starts no process itself; each worker the pool spawns runs this
// test binary as a fake child in the mode modeFor returns for that spawn
// (1 for the first process, 2 for the next, ...).
func newFakePool(t *testing.T, startTimeout time.Duration, modeFor func(spawn int) string) (*WorkerPool, *atomic.Int64) {
	t.Helper()
	scanner := &Scanner{
		binary:       &CachedBinary{Path: os.Args[0], Checksum: "fake"},
		capabilities: &Capabilities{Type: "capabilities", ProtocolVersion: ProtocolVersion, SourceHash: fakeSourceHash},
	}
	pool := newWorkerPool(scanner, workerPoolConfig{Count: 1, StartTimeout: startTimeout})
	spawns := &atomic.Int64{}
	pool.workerCommand = func(ctx context.Context) (*exec.Cmd, error) {
		cmd := exec.CommandContext(ctx, os.Args[0])
		cmd.Env = append(os.Environ(), fakeWorkerEnv+"="+modeFor(int(spawns.Add(1))))
		return cmd, nil
	}
	t.Cleanup(func() { _ = pool.Close() })
	return pool, spawns
}

// requireHelper skips a test that needs the real embedded helper.
func requireHelper(t *testing.T) {
	t.Helper()
	if !isEmbeddedBinaryValid() {
		t.Skip("skipping: no valid jstangle binary available (stub build or unsupported platform)")
	}
}

const fakeStartTimeout = 5 * time.Second

// always is a modeFor that runs every spawned child in the same mode.
func always(mode string) func(int) string {
	return func(int) string { return mode }
}

// firstThenOK runs the first spawned child in mode and every later one in "ok".
func firstThenOK(mode string) func(int) string {
	return func(spawn int) string {
		if spawn == 1 {
			return mode
		}
		return "ok"
	}
}

// fakeScan runs one small job on the pool under a 30-second context.
func fakeScan(pool *WorkerPool) (*ScanResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return pool.ScanWithOptions(ctx, []byte("fetch('/x')"), ScanOptions{Profile: ProfileEndpoints})
}

func TestFakePoolRunsJobs(t *testing.T) {
	pool, _ := newFakePool(t, fakeStartTimeout, always("ok"))
	for i := 0; i < 3; i++ {
		if _, err := fakeScan(pool); err != nil {
			t.Fatalf("scan %d: %v", i, err)
		}
	}
	if stats := pool.Stats(); stats.Workers != 1 || stats.Restarts != 0 || stats.Jobs != 3 {
		t.Fatalf("stats = %+v, want one worker, no restarts and three jobs", stats)
	}
}

func TestFakePoolStartTimeout(t *testing.T) {
	pool, _ := newFakePool(t, 300*time.Millisecond, always("no-hello"))
	started := time.Now()
	_, err := fakeScan(pool)
	elapsed := time.Since(started)
	if !errors.Is(err, ErrScanFailed) || !strings.Contains(err.Error(), "startup timeout") {
		t.Fatalf("error = %v, want ErrScanFailed with a startup timeout", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("a silent worker held the scan for %s, want under 5s", elapsed)
	}
}

func TestFakePoolRejectsBadHello(t *testing.T) {
	cases := []struct {
		mode string
		want error
	}{
		{"garbage-hello", ErrIncompleteOutput},
		{"wrong-type-hello", ErrIncompatibleProtocol},
		{"old-protocol", ErrIncompatibleProtocol},
		{"other-source-hash", ErrIncompatibleProtocol},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			pool, _ := newFakePool(t, fakeStartTimeout, always(tc.mode))
			if _, err := fakeScan(pool); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestFakePoolRetriesOnceOnBadReply(t *testing.T) {
	for _, mode := range []string{"wrong-id", "garbage-result"} {
		t.Run(mode, func(t *testing.T) {
			pool, spawns := newFakePool(t, fakeStartTimeout, always(mode))
			if _, err := fakeScan(pool); !errors.Is(err, ErrIncompleteOutput) {
				t.Fatalf("error = %v, want ErrIncompleteOutput", err)
			}
			if retries := pool.Stats().Retries; retries != 1 {
				t.Fatalf("retries = %d, want 1", retries)
			}
			// The first worker, the one the retry ran on, and its replacement.
			if got := spawns.Load(); got != 3 {
				t.Fatalf("spawned %d workers, want 3", got)
			}
		})
	}
}

func TestFakePoolRejectsOversizeReply(t *testing.T) {
	pool, _ := newFakePool(t, fakeStartTimeout, always("oversize-result"))
	_, err := fakeScan(pool)
	if !errors.Is(err, ErrIncompleteOutput) || !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("error = %v, want ErrIncompleteOutput wrapping ErrOutputTooLarge", err)
	}
}

func TestFakePoolRecoversFromOneCrash(t *testing.T) {
	pool, _ := newFakePool(t, fakeStartTimeout, firstThenOK("crash-on-job"))
	if _, err := fakeScan(pool); err != nil {
		t.Fatalf("scan across one worker crash: %v", err)
	}
	if stats := pool.Stats(); stats.Retries != 1 || stats.Restarts != 1 || stats.Workers != 1 {
		t.Fatalf("stats = %+v, want one retry, one restart and one worker", stats)
	}
}

func TestFakePoolGivesUpAfterTwoCrashes(t *testing.T) {
	pool, _ := newFakePool(t, fakeStartTimeout, always("crash-on-job"))
	_, err := fakeScan(pool)
	if !errors.Is(err, ErrIncompleteOutput) && !errors.Is(err, ErrScanFailed) {
		t.Fatalf("error = %v, want ErrIncompleteOutput or ErrScanFailed", err)
	}
	if retries := pool.Stats().Retries; retries != 1 {
		t.Fatalf("retries = %d, want 1", retries)
	}
}

func TestFakePoolCancelKillsTheJob(t *testing.T) {
	pool, _ := newFakePool(t, fakeStartTimeout, firstThenOK("hang-on-job"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := pool.ScanWithOptions(ctx, []byte("fetch('/x')"), ScanOptions{Profile: ProfileEndpoints})
		done <- err
	}()

	deadline := time.Now().Add(10 * time.Second)
	for pool.Stats().ActiveJobs != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if pool.Stats().ActiveJobs != 1 {
		t.Fatal("worker job did not start")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled scan error = %v, want context.Canceled", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("cancelling the context did not end the scan")
	}

	if _, err := fakeScan(pool); err != nil {
		t.Fatalf("scan after cancellation: %v", err)
	}
}

// setPoolStartCooldown shortens or lengthens the start cooldown for one test.
// Call it before newFakePool, so the pool is closed before the value is
// restored.
func setPoolStartCooldown(t *testing.T, cooldown time.Duration) {
	t.Helper()
	saved := poolStartCooldown
	poolStartCooldown = cooldown
	t.Cleanup(func() { poolStartCooldown = saved })
}

// pollUntil retries check every 50ms for at most 10s.
func pollUntil(t *testing.T, what string, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !check() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// The pool used to start under a sync.Once and answer every later scan with the
// first start error, so one failed start disabled analysis until restart.
func TestFakePoolStartFailureIsNotPermanent(t *testing.T) {
	setPoolStartCooldown(t, 100*time.Millisecond)
	pool, spawns := newFakePool(t, fakeStartTimeout, firstThenOK("garbage-hello"))

	_, err := fakeScan(pool)
	if !errors.Is(err, ErrWorkerUnavailable) || !errors.Is(err, ErrIncompleteOutput) {
		t.Fatalf("first scan error = %v, want ErrWorkerUnavailable wrapping ErrIncompleteOutput", err)
	}
	pollUntil(t, "a scan to succeed after the failed start", func() bool {
		_, err := fakeScan(pool)
		return err == nil
	})
	// The failed start, then one on-demand start; the background retry may add
	// one more if it was already under way.
	if got := spawns.Load(); got < 2 || got > 3 {
		t.Fatalf("spawned %d workers to recover from one failed start, want 2 or 3", got)
	}
}

// One worker failing to start used to stop the ones that had started.
func TestFakePoolKeepsWorkersThatStarted(t *testing.T) {
	pool, spawns := newFakePool(t, fakeStartTimeout, func(spawn int) string {
		if spawn == 2 {
			return "garbage-hello"
		}
		return "ok"
	})
	if target, err := pool.Grow(3); err != nil || target != 3 {
		t.Fatalf("Grow(3) = %d, %v", target, err)
	}

	if _, err := fakeScan(pool); err != nil {
		t.Fatalf("first scan with one of three workers failing to start: %v", err)
	}
	pollUntil(t, "the pool to reach three workers", func() bool {
		return pool.Stats().Workers == 3
	})
	// One good start, one bad, and one background retry per missing worker.
	if got := spawns.Load(); got != 4 {
		t.Fatalf("spawned %d workers, want 4", got)
	}
}

// A helper that can never start must not cost a start attempt per job: jobs
// fail fast inside the cooldown and nothing spawns on their behalf.
func TestFakePoolFailsFastWhileNoWorkerCanStart(t *testing.T) {
	setPoolStartCooldown(t, 5*time.Second)
	pool, spawns := newFakePool(t, fakeStartTimeout, always("garbage-hello"))

	if _, err := fakeScan(pool); err == nil {
		t.Fatal("first scan succeeded with a worker that cannot start")
	}
	started := time.Now()
	_, err := fakeScan(pool)
	if elapsed := time.Since(started); elapsed >= time.Second {
		t.Fatalf("second scan took %s, want under 1s", elapsed)
	}
	if !errors.Is(err, ErrWorkerUnavailable) {
		t.Fatalf("second scan error = %v, want ErrWorkerUnavailable", err)
	}

	const burst = 50
	for i := 0; i < burst; i++ {
		if _, err := fakeScan(pool); !errors.Is(err, ErrWorkerUnavailable) {
			t.Fatalf("scan %d inside the cooldown: error = %v, want ErrWorkerUnavailable", i, err)
		}
	}
	// The launch attempt plus the background retry's six at most; a pool that
	// spawned per job would be past fifty.
	if got := spawns.Load(); got > 7 {
		t.Fatalf("spawned %d workers across %d failing scans, want at most 7", got, burst+2)
	}
	if workers := pool.Stats().Workers; workers != 0 {
		t.Fatalf("workers = %d, want 0", workers)
	}
}

// A crashed worker whose replacement also fails leaves the pool empty. It is
// refilled in the background, without waiting for another job to ask.
func TestFakePoolRecoversWhenCrashReplacementFails(t *testing.T) {
	setPoolStartCooldown(t, 100*time.Millisecond)
	pool, spawns := newFakePool(t, fakeStartTimeout, func(spawn int) string {
		switch spawn {
		case 1:
			return "crash-on-job"
		case 2:
			return "garbage-hello"
		}
		return "ok"
	})

	if _, err := fakeScan(pool); !errors.Is(err, ErrScanFailed) {
		t.Fatalf("first scan error = %v, want ErrScanFailed", err)
	}
	// No scan runs while waiting, so only the background retry can refill the
	// pool. Scanning here would also start a worker on demand after the
	// cooldown, and the two can leave the pool one over its target.
	pollUntil(t, "the background retry to refill the pool", func() bool {
		return pool.Stats().Workers == 1
	})
	if _, err := fakeScan(pool); err != nil {
		t.Fatalf("scan after recovery: %v", err)
	}
	if workers := pool.Stats().Workers; workers != 1 {
		t.Fatalf("workers = %d after recovery, want 1", workers)
	}
	// The crashed worker, its failed replacement, and one background retry.
	if got := spawns.Load(); got != 3 {
		t.Fatalf("spawned %d workers, want 3", got)
	}
}
