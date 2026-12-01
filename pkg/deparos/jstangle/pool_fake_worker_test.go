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
