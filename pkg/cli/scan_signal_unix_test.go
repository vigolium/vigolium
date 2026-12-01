//go:build unix

package cli

import (
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

// TestScanShutdownTrapsSIGTERM proves it through the real signal machinery: a
// SIGTERM delivered to this process reaches a channel registered with
// scanShutdownSignals.
//
// Safe because Notify is established before the signal is sent — Go's runtime
// then delivers it to the channel rather than letting the default action
// terminate the process — and Stop is deferred so nothing is left registered.
func TestScanShutdownTrapsSIGTERM(t *testing.T) {
	c := make(chan os.Signal, 2)
	signal.Notify(c, scanShutdownSignals...)
	defer signal.Stop(c)

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("raise SIGTERM: %v", err)
	}

	select {
	case got := <-c:
		if got != syscall.SIGTERM {
			t.Fatalf("received %v, want SIGTERM", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM was not delivered to the scan shutdown handler")
	}
}
