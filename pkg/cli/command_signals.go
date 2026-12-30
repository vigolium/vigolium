package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sync"

	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"github.com/vigolium/vigolium/pkg/apicontract"
	"github.com/vigolium/vigolium/pkg/cli/internal/clicommon"
	"github.com/vigolium/vigolium/pkg/terminal"
)

// The long-running commands outside the scan path - swarm, audit, fuzz,
// replay, dns - had no signal handler at all. Ctrl-C took Go's default action
// and killed the process where it stood: no deferred cleanup ran, so a
// --db-isolate run's scratch database was never merged, an agentic-scan row
// stayed `running` forever, a -j caller got no document, and the exit status was
// the shell's 130 rather than anything in the exit-code table.
//
// withInterruptContext gives each of them what the scan path has: the first
// SIGINT/SIGTERM cancels the command's context (cmd.Context()), the command's
// own loops see the cancellation and unwind through their normal ending - row
// finalized, isolated database merged, output and -j document written - and the
// run exits 5 with error.code `interrupted`. A second signal stops waiting and
// exits 5 at once.

// errInterruptSignal is the cancellation cause of a command a shutdown signal
// stopped. context.Cause carries it, so the ending can tell an operator's Ctrl-C
// from a --max-duration deadline or an `agent cancel` request.
var errInterruptSignal = errors.New("interrupted by signal")

// commandSignalExit ends the process on the escalating second signal; a test
// replaces it to observe the escalation without exiting.
var commandSignalExit = os.Exit

// activeCommandSignals is the handler of the command this process is running,
// nil when none is installed. Package-level so a test can deliver a signal
// through the same path a real one takes (deliver).
var activeCommandSignals *commandSignals

// commandSignals is one command's handler.
type commandSignals struct {
	ch     chan os.Signal
	done   chan struct{}
	cancel context.CancelCauseFunc
	once   sync.Once
	// stderr is the process's stderr when the handler was installed. The
	// watcher must not read os.Stderr: a native scan points that global at its
	// capture pipe while it runs and puts it back when it ends, unsynchronized
	// with a signal arriving.
	stderr *os.File
}

// startCommandSignals returns parent wrapped so that the first shutdown signal
// cancels it with errInterruptSignal, and the stop that unregisters the
// handler. stop is idempotent.
func startCommandSignals(parent context.Context) (context.Context, func()) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancelCause(parent)
	s := &commandSignals{
		// Room for the first signal and the escalating second, so neither is
		// dropped while the watcher is busy printing.
		ch:     make(chan os.Signal, 2),
		done:   make(chan struct{}),
		cancel: cancel,
		stderr: os.Stderr,
	}
	signal.Notify(s.ch, scanShutdownSignals...)
	go s.watch()
	activeCommandSignals = s
	return ctx, func() {
		s.once.Do(func() {
			signal.Stop(s.ch)
			close(s.done)
			cancel(nil)
			if activeCommandSignals == s {
				activeCommandSignals = nil
			}
		})
	}
}

// deliver hands sig to the handler as if the process had received it.
func (s *commandSignals) deliver(sig os.Signal) {
	if s != nil {
		s.ch <- sig
	}
}

func (s *commandSignals) watch() {
	var sig os.Signal
	select {
	case sig = <-s.ch:
	case <-s.done:
		return
	}
	zap.L().Info("Shutdown signal received; stopping", zap.String("signal", sig.String()))
	if !globalSilent {
		_, _ = fmt.Fprintln(s.stderr, terminal.WarnPrefix()+" stopping — finishing cleanup and writing partial results (Ctrl-C again to exit now)")
	}
	s.cancel(fmt.Errorf("%w (%s)", errInterruptSignal, sig))

	select {
	case <-s.ch:
	case <-s.done:
		return
	}
	// An impatient second signal: the operator chose not to wait for the
	// cleanup. os.Exit runs no defers, so say what is being skipped. Scratch is
	// deliberately left for the next run's collector: it may hold a
	// --db-isolate database that has not been merged yet.
	if !globalSilent {
		_, _ = fmt.Fprintln(s.stderr, terminal.WarnPrefix()+" exiting without finishing cleanup")
	}
	commandSignalExit(ExitIncomplete)
}

// interruptedBySignal reports whether ctx was cancelled by a shutdown signal.
func interruptedBySignal(ctx context.Context) bool {
	return ctx != nil && errors.Is(context.Cause(ctx), errInterruptSignal)
}

// withInterruptContext wraps a command's RunE so cmd.Context() is cancelled by
// the first SIGINT/SIGTERM, and a run that a signal stopped ends with exit 5
// and error.code `interrupted` (interruptOutcome).
func withInterruptContext(run func(*cobra.Command, []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		ctx, stop := startCommandSignals(cmd.Context())
		defer stop()
		cmd.SetContext(ctx)
		return interruptOutcome(ctx, cmd.CommandPath(), run(cmd, args))
	}
}

// interruptOutcome is the result of a command that ended with err: when a
// shutdown signal stopped it, the interrupted exit (5, `interrupted`) instead
// of whatever the cancellation surfaced as - "context canceled", a partial
// send count, an agent run "failed". The command has already done its normal
// ending by the time this runs: the output and the -j document are written, so
// like every exit-5 result this is a completed one. A usage error is left
// alone: it was decided from the command line, not by the interrupt.
func interruptOutcome(ctx context.Context, command string, err error) error {
	if !interruptedBySignal(ctx) {
		return err
	}
	var usage clicommon.UsageError
	if errors.As(err, &usage) {
		return err
	}
	var already interface{ Code() apicontract.ErrorCode }
	if errors.As(err, &already) && already.Code() == apicontract.CodeInterrupted {
		return err
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		return incompleteErrorf(apicontract.CodeInterrupted,
			"%s was interrupted; results cover what ran before the signal (it also reported: %v)", command, err)
	}
	return incompleteErrorf(apicontract.CodeInterrupted,
		"%s was interrupted; results cover what ran before the signal", command)
}
