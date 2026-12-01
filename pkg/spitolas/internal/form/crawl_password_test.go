package form

import (
	"strings"
	"testing"
	"unicode"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/action"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/config"
)

// The crawl password is random per crawl and satisfies the usual complexity
// rules; its class-guaranteeing characters lead, so a maxlength keeps them.
func TestCrawlPasswordIsRandomPerCrawl(t *testing.T) {
	a := NewFillContext(mustURL(t, "https://acme.com")).Password()
	b := NewFillContext(mustURL(t, "https://acme.com")).Password()
	if a == b {
		t.Fatalf("two crawls got the same password %q", a)
	}
	for _, p := range []string{a, b} {
		if len(p) != 16 || !strings.HasPrefix(p, crawlPasswordPrefix) {
			t.Errorf("password %q: want 16 bytes starting with %q", p, crawlPasswordPrefix)
		}
		var upper, lower, digit, symbol bool
		for _, r := range p[:len(crawlPasswordPrefix)] {
			switch {
			case unicode.IsUpper(r):
				upper = true
			case unicode.IsLower(r):
				lower = true
			case unicode.IsDigit(r):
				digit = true
			default:
				symbol = true
			}
		}
		if !upper || !lower || !digit || !symbol {
			t.Errorf("prefix of %q lacks a character class (upper=%v lower=%v digit=%v symbol=%v)", p, upper, lower, digit, symbol)
		}
	}
	var none *FillContext
	if none.Password() != "" {
		t.Error("a nil FillContext has no password")
	}
}

// Every password field of a crawl gets the crawl password, whatever its name,
// and the login pass can recall it.
func TestPasswordFieldsUseTheCrawlPassword(t *testing.T) {
	h := newTestHandler(config.FormFillNormal)
	fc := NewFillContext(mustURL(t, "https://acme.com"))
	h.SetFillContext(fc)
	want := fc.Password()

	for _, name := range []string{"password", "password_confirm", "pwd", "pin"} {
		if got := h.getValueForInput(detectedInput(action.InputTypePassword, name)); got != want {
			t.Errorf("password field %q = %q, want the crawl password", name, got)
		}
	}
	if got := h.getValueForInput(detectedInput(action.InputTypeText, "passwd")); got != want {
		t.Errorf("text field named passwd = %q, want the crawl password", got)
	}
	if got, ok := fc.Recall(SemPassword); !ok || got != want {
		t.Errorf("Recall(SemPassword) = %q, %v; want the crawl password", got, ok)
	}

	// A second tab has its own handler and the same fill context.
	tab := newTestHandler(config.FormFillNormal)
	tab.SetFillContext(fc)
	if got := tab.getValueForInput(detectedInput(action.InputTypePassword, "password")); got != want {
		t.Errorf("second handler on the same crawl = %q, want the crawl password", got)
	}

	// Without a fill context a handler still has one stable, private password.
	solo, other := newTestHandler(config.FormFillNormal), newTestHandler(config.FormFillNormal)
	p1 := solo.getValueForInput(detectedInput(action.InputTypePassword, "password"))
	p2 := solo.getValueForInput(detectedInput(action.InputTypePassword, "password_confirm"))
	if p1 == "" || p1 != p2 || p1 != solo.crawlPassword() {
		t.Errorf("handler without a fill context: %q then %q, want one stable value", p1, p2)
	}
	if p1 == other.crawlPassword() {
		t.Error("two handlers share a password: it is not generated per handler")
	}
}
