package database

import (
	"context"
	"testing"

	"github.com/vigolium/vigolium/pkg/tlsprobe"
)

// A store from before the provider and policy columns gains them, keeps its
// rows, and a later write in the same run adds the facts beside what was there.
func TestHostObservationsGainProbeFacts(t *testing.T) {
	ctx := context.Background()
	db, path := newFileDB(t, "v6.sqlite")
	mustExec(t, db, `INSERT INTO host_observations (project_uuid, scan_uuid, hostname, port, dns_a, complete)
		VALUES (?, 's1', 'old.example', 443, '["104.16.0.1"]', 1)`, DefaultProjectUUID)
	for _, col := range []string{"cdn_name", "cdn_type", "csp"} {
		mustExec(t, db, "ALTER TABLE host_observations DROP COLUMN "+col)
	}
	_ = db.Close()

	w := openDBFile(t, path, false)
	defer func() { _ = w.Close() }()
	if _, err := w.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	repo := NewRepository(w)
	save := func(f HostFacts) {
		t.Helper()
		if err := repo.SaveHostObservations(ctx, DefaultProjectUUID, "s1", []HostObservationInput{{
			Hostname: "old.example", Port: 443, Complete: true, HostFacts: f}}); err != nil {
			t.Fatal(err)
		}
	}
	save(HostFacts{CDNName: "cloudflare", CDNType: "waf", TLS: &tlsprobe.Info{ProbeStatus: true, ALPN: "h2"}})
	save(HostFacts{CSP: &CSPHosts{FQDNs: []string{"api.example.com"}}})

	facts, err := repo.LookupHostObservation(ctx, DefaultProjectUUID, "s1", "old.example", 443)
	if err != nil || len(facts.A) != 1 || facts.CDNName != "cloudflare" || facts.CDNType != "waf" ||
		facts.CSP == nil || facts.HTTP2 == nil || !*facts.HTTP2 {
		t.Fatalf("facts = %+v, %v", facts, err)
	}
	m := facts.AsMap()
	for _, key := range []string{"cdn_name", "cdn_type", "http2", "csp", "a", "tls"} {
		if m[key] == nil {
			t.Errorf("no %q in %v", key, m)
		}
	}
	for _, has := range []string{"cdn", "csp"} {
		if rows, _, err := repo.ListHostObservationsWithCount(ctx, HostObservationQuery{ProjectUUID: DefaultProjectUUID, Has: has}); err != nil || len(rows) != 1 {
			t.Errorf("--has %s: %d rows, %v", has, len(rows), err)
		}
	}
}

// A row that holds only a policy (the origin a redirect ended on) still takes
// its addresses and certificate from the caches.
func TestPolicyOnlyRowIsCacheableEmpty(t *testing.T) {
	f := HostFacts{CSP: &CSPHosts{FQDNs: []string{"x.example"}}}
	if f.Empty() || !f.cacheableEmpty() {
		t.Errorf("Empty=%v cacheableEmpty=%v", f.Empty(), f.cacheableEmpty())
	}
}
