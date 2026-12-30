package network

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer/utils"
	"github.com/vigolium/vigolium/pkg/types"
)

// TestDialerRetriesRefusedPort: a port that refused the first dial is dialed
// again once refusedDialTTL has passed. fastdialer used to answer every later
// dial of that address with the first error for the life of the process, so a
// target that was restarting stayed unreachable.
func TestDialerRetriesRefusedPort(t *testing.T) {
	d, err := NewDialer(&types.Options{})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	defer d.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	if conn, err := d.Dial(context.Background(), "tcp", addr); err == nil {
		_ = conn.Close()
		t.Fatalf("dial of closed port %s succeeded", addr)
	}

	ln, err = net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("port %s was taken meanwhile: %v", addr, err)
	}
	defer func() { _ = ln.Close() }()

	deadline := time.Now().Add(refusedDialTTL + 5*time.Second)
	for {
		conn, err := d.Dial(context.Background(), "tcp", addr)
		if err == nil {
			_ = conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s still refused %v after it started listening: %v", addr, refusedDialTTL+5*time.Second, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestRefusedDialExpiryKeepsPolicy: expiring a cached failure must not let a
// denied address through.
func TestRefusedDialExpiryKeepsPolicy(t *testing.T) {
	d, err := NewDialer(&types.Options{ExcludeTargets: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	defer d.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	for i := range 2 {
		if i > 0 {
			time.Sleep(refusedDialTTL + 50*time.Millisecond)
		}
		if conn, err := d.Dial(context.Background(), "tcp", ln.Addr().String()); err == nil {
			_ = conn.Close()
			t.Fatal("dialed an excluded address")
		}
	}
}

// TestRefusedDialsKeepFirstFailure: repeats of a cached failure do not postpone
// its expiry, and each failure is refused exactly once.
func TestRefusedDialsKeepFirstFailure(t *testing.T) {
	var r refusedDials
	closed := fmt.Errorf("dial: %w", utils.ErrPortClosedOrFiltered)
	ctx := context.Background()

	r.record(ctx, "a.test", "80", closed)
	if err := r.validate("a.test", "", "80"); err != nil {
		t.Fatalf("refused before the failure was due: %v", err)
	}
	r.since["a.test:80"] = time.Now().Add(-refusedDialTTL)
	r.record(ctx, "a.test", "80", closed)
	if err := r.validate("b.test", "", "80"); err != nil {
		t.Fatalf("another host was refused: %v", err)
	}
	if err := r.validate("a.test", "", "80"); err == nil {
		t.Fatal("a due failure was not expired")
	}
	if err := r.validate("a.test", "", "80"); err != nil {
		t.Fatalf("refused twice for one failure: %v", err)
	}

	r.record(ctx, "a.test", "80", closed)
	r.record(ctx, "a.test", "80", nil)
	if len(r.since) != 0 {
		t.Fatal("a successful dial left the failure recorded")
	}
}
