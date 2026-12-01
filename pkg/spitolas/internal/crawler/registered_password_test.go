package crawler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/browser"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/form"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/state"
)

// The password reported for a registered account is the one the forms were
// actually filled with: the remembered value when a field bounded it, else the
// crawl password.
func TestRegisteredPassword(t *testing.T) {
	c := newTestCrawler(t, 0)
	fc := c.formHandler.FillContext()
	crawl := fc.Password()
	if got := c.registeredPassword(); got == "" || got != crawl {
		t.Fatalf("registeredPassword() = %q, want the crawl password", got)
	}
	// A field's maxlength cut the value the signup form was filled with.
	cut := crawl[:7]
	fc.Remember(form.SemPassword, cut)
	if got := c.registeredPassword(); got != cut {
		t.Errorf("registeredPassword() = %q, want the value the form was filled with", got)
	}
}

// The registered password lives in the crawl stats only to reach the terminal
// line; marshalling the stats must leave it out.
func TestStatsDoNotSerializeThePassword(t *testing.T) {
	c := newTestCrawler(t, 0)
	password := c.registeredPassword()
	out, err := json.Marshal(Stats{SelfRegistered: true, SelfRegisterIdentity: "acme_crawl", SelfRegisterPassword: password})
	if err != nil {
		t.Fatalf("json.Marshal(Stats): %v", err)
	}
	if !strings.Contains(string(out), "acme_crawl") {
		t.Fatal("the marshalled stats lack the identity: this test no longer shows what is serialized")
	}
	if strings.Contains(string(out), password) || strings.Contains(string(out), "SelfRegisterPassword") {
		t.Error("the marshalled stats carry the registered password")
	}
}

// Each extra tab fills forms with its own handler, and every one of them must
// type the same crawl password: a signup filled in one tab is logged in with
// from another, and the password reported to the operator is the primary's.
func TestEveryTabSharesTheCrawlPassword(t *testing.T) {
	c := newTestCrawler(t, 0)
	primary := c.formHandler.FillContext()
	if primary.Password() == "" {
		t.Fatal("the crawl has no password")
	}
	index := &state.State{Name: "index"}
	for id := 1; id <= 3; id++ {
		tab := c.newTabWorker(id, &browser.Page{}, index, nil)
		if tab.formHandler == c.formHandler {
			t.Fatalf("tab %d shares the primary's form handler; this test no longer covers a second handler", id)
		}
		fc := tab.formHandler.FillContext()
		if fc != primary {
			t.Errorf("tab %d has its own fill context: its password would differ from the crawl's", id)
		}
		if fc.Password() != primary.Password() {
			t.Errorf("tab %d types a different password than the primary tab", id)
		}
	}
}
