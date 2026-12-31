package portsweep

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts(" 80,443, 8000-8002 ,https:8443,http:9000-9001,8001,8443,https:8000")
	want := []PortSpec{{80, ""}, {443, ""}, {8000, "https"}, {8001, ""}, {8002, ""}, {8443, "https"}, {9000, "http"}, {9001, "http"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v\nwant %v", got, err, want)
	}
	web, err := ParsePorts("web")
	if err != nil || len(web) != 2+len(DefaultPorts) || web[0].Port != 80 || web[1].Port != 443 {
		t.Errorf("web = %v, %v", web, err)
	}
	for _, bad := range []string{"", ",", "0", "65536", "80,x", "90-80", "ftp:21", "http:", "80-", "1-70000"} {
		if got, err := ParsePorts(bad); err == nil {
			t.Errorf("ParsePorts(%q) = %v, want an error", bad, got)
		}
	}
}

func serverPorts(t *testing.T, n int, body func(i int) string) []int {
	t.Helper()
	var ports []int
	for i := range n {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, body(i)) }))
		t.Cleanup(srv.Close)
		u, _ := url.Parse(srv.URL)
		p, _ := strconv.Atoi(u.Port())
		ports = append(ports, p)
	}
	return ports
}

func TestTarpit(t *testing.T) {
	same := serverPorts(t, 8, func(int) string { return "hello" })
	if !Tarpit(context.Background(), "127.0.0.1", same, 10, Options{}) {
		t.Error("eight of ten ports with one page is a tarpit")
	}
	if Tarpit(context.Background(), "127.0.0.1", same, 20, Options{}) {
		t.Error("eight of twenty ports is under the ratio")
	}
	distinct := serverPorts(t, 8, func(i int) string { return fmt.Sprint("app ", i) })
	if Tarpit(context.Background(), "127.0.0.1", distinct, 10, Options{}) {
		t.Error("eight different pages are eight services")
	}
}

func TestConnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if open, silent := Connect(context.Background(), "127.0.0.1", port, time.Second); !open || silent {
		t.Errorf("listening: open=%v silent=%v", open, silent)
	}
	_ = ln.Close()
	if open, silent := Connect(context.Background(), "127.0.0.1", port, time.Second); open || silent {
		t.Errorf("closed: open=%v silent=%v", open, silent)
	}
}
