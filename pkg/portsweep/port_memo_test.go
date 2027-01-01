package portsweep

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestPortMemo(t *testing.T) {
	m := NewPortMemo()
	addrs := []string{"192.0.2.1"}
	known := func(want dialOutcome, ok bool) {
		t.Helper()
		got, found := m.lookup("x", addrs, 80)
		if found != ok || (ok && got != want) {
			t.Fatalf("lookup = %v, %v; want %v, %v", got, found, want, ok)
		}
	}
	known(dialClosed, false)
	m.note("a", addrs, 80, dialTimedOut)
	known(dialClosed, false) // one lost SYN decides nothing
	m.note("b", addrs, 80, dialTimedOut)
	known(dialTimedOut, true) // for any name on the address
	m.ports[memoKey("", addrs, 80)].at = time.Now().Add(-memoSilentTTL - time.Second)
	known(dialClosed, false) // silence is asked again
	m.note("c", addrs, 80, dialOpen)
	m.note("c", addrs, 80, dialClosed)
	known(dialOpen, true)
}

func TestRaceDefaultPorts(t *testing.T) {
	listen := func() (int, *net.TCPListener) {
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l.Addr().(*net.TCPAddr).Port, l
	}
	first, _ := listen()
	second, _ := listen()
	closed, l := listen()
	_ = l.Close()

	for name, tc := range map[string]struct{ first, second, want int }{
		"both open":   {first, second, 0},
		"second only": {closed, second, 1},
		"none":        {closed, closed, -1},
	} {
		opts := SchemeOptions{Addrs: []string{"127.0.0.1"}, Known: NewPortMemo()}
		if won, _ := raceDefaultPorts(context.Background(), "h", opts, tc.first, tc.second); won != tc.want {
			t.Errorf("%s: won = %d, want %d", name, won, tc.want)
		}
	}

	// The first port is silent: the second answers after the head start.
	memo := NewPortMemo()
	for range memoConfirm {
		memo.note("127.0.0.1", nil, first, dialTimedOut)
	}
	if won, _ := raceDefaultPorts(context.Background(), "127.0.0.1", SchemeOptions{Known: memo}, first, second); won != 1 {
		t.Errorf("silent first port: won = %d, want 1", won)
	}
}
