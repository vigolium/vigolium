package cli

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/pkg/apicontract"
)

// The first signal cancels the command's context with the interrupt cause; the
// second ends the process with exit 5 without waiting for the cleanup.
func TestCommandSignalsCancelThenEscalate(t *testing.T) {
	exited := make(chan int, 1)
	prev := commandSignalExit
	t.Cleanup(func() { commandSignalExit = prev })
	commandSignalExit = func(code int) { exited <- code }

	ctx, stop := startCommandSignals(context.Background())
	defer stop()
	require.False(t, interruptedBySignal(ctx))

	activeCommandSignals.deliver(os.Interrupt)
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the first signal did not cancel the command context")
	}
	require.True(t, interruptedBySignal(ctx))

	// A context derived from the command's sees the same cause: the agent
	// commands wrap theirs in a deadline and a cancel watcher.
	derived, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	require.True(t, interruptedBySignal(derived))

	select {
	case code := <-exited:
		t.Fatalf("exited %d on the first signal", code)
	default:
	}
	activeCommandSignals.deliver(os.Interrupt)
	select {
	case code := <-exited:
		require.Equal(t, ExitIncomplete, code)
	case <-time.After(5 * time.Second):
		t.Fatal("the second signal did not end the process")
	}
}

// A native scan swaps os.Stderr for its capture pipe and back while the handler
// is live, so the watcher must not read that global when a signal arrives. The
// race detector is what fails here.
func TestCommandSignalsIgnoreStderrSwap(t *testing.T) {
	orig := os.Stderr
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	require.NoError(t, err)
	t.Cleanup(func() {
		os.Stderr = orig
		_ = devNull.Close()
	})

	ctx, stop := startCommandSignals(context.Background())
	defer stop()
	activeCommandSignals.ch <- os.Interrupt
	os.Stderr = devNull
	<-ctx.Done()
}

// A stopped handler leaves the context uninterrupted, so a command that ended
// on its own is not reported as interrupted.
func TestCommandSignalsStopIsNotAnInterrupt(t *testing.T) {
	ctx, stop := startCommandSignals(context.Background())
	stop()
	stop() // idempotent
	require.Error(t, ctx.Err())
	require.False(t, interruptedBySignal(ctx))
	require.Nil(t, activeCommandSignals)
	require.NoError(t, interruptOutcome(ctx, "x", nil))
}

func TestInterruptOutcome(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errInterruptSignal)

	for _, runErr := range []error{nil, context.Canceled, errors.New("agent swarm failed: boom"), incompleteErrorf(apicontract.CodePartial, "2 of 4 sends failed")} {
		err := interruptOutcome(ctx, "vigolium fuzz", runErr)
		require.Error(t, err)
		require.Equal(t, ExitIncomplete, classifyExitCode(err), "%v", runErr)
		require.Equal(t, apicontract.CodeInterrupted, classifyErrorCode(err, classifyExitCode(err)), "%v", runErr)
	}
	// A usage error was decided from the command line, not by the signal.
	usage := usageErrorf("bad flag")
	require.Equal(t, usage, interruptOutcome(ctx, "x", usage))

	// Without a signal the result is the command's own.
	plain := errors.New("plain")
	require.Equal(t, plain, interruptOutcome(context.Background(), "x", plain))
	other, cancelOther := context.WithCancel(context.Background())
	cancelOther()
	require.Equal(t, plain, interruptOutcome(other, "x", plain))
}
