package form

import (
	"strings"
	"sync"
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

// A field's length bound applies to the crawl password, and what was typed is
// what the crawl remembers: the confirm field and a later login form get that
// value, not the full crawl password, so they match what the account was
// created with.
func TestLengthBoundedSignupRemembersWhatItTyped(t *testing.T) {
	field := func(name string, minLen, maxLen int) *DetectedInput {
		d := detectedInput(action.InputTypePassword, name)
		d.MinLength, d.MaxLength = minLen, maxLen
		return d
	}
	crawl := func() (*Handler, *FillContext) {
		h := newTestHandler(config.FormFillNormal)
		fc := NewFillContext(mustURL(t, "https://acme.com"))
		h.SetFillContext(fc)
		return h, fc
	}

	// A maxlength shorter than the crawl password cuts it from the end, so the
	// character classes at the front survive.
	h, fc := crawl()
	full := fc.Password()
	typed := h.getValueForInput(field("password", 0, 8))
	if len(typed) != 8 || !strings.HasPrefix(full, typed) || !strings.HasPrefix(typed, crawlPasswordPrefix) {
		t.Fatalf("password with maxlength 8 is %d bytes; want the first 8 of the crawl password, prefix included", len(typed))
	}
	if got, ok := fc.Recall(SemPassword); !ok || got != typed {
		t.Error("maxlength 8: the crawl must remember the value it typed, not the full crawl password")
	}
	if fc.Password() != full {
		t.Error("maxlength 8: the crawl password itself must not change")
	}
	for _, next := range []*DetectedInput{field("password_confirm", 0, 8), field("password_confirm", 0, 0), field("login_password", 0, 0)} {
		if got := h.getValueForInput(next); got != typed {
			t.Errorf("maxlength 8: field %q (maxlength %d) does not get the value the signup typed", next.Name, next.MaxLength)
		}
	}

	// A minlength longer than the crawl password pads it; the padded value is
	// the one remembered.
	h, fc = crawl()
	full = fc.Password()
	typed = h.getValueForInput(field("password", 20, 0))
	if len(typed) != 20 || !strings.HasPrefix(typed, full) {
		t.Fatalf("password with minlength 20 is %d bytes; want the crawl password padded to 20", len(typed))
	}
	if got, ok := fc.Recall(SemPassword); !ok || got != typed {
		t.Error("minlength 20: the crawl must remember the padded value it typed")
	}
	if got := h.getValueForInput(field("password_confirm", 0, 0)); got != typed {
		t.Error("minlength 20: the confirm field does not get the value the password field typed")
	}
}

// A password field's value never reaches a log line: LogValue swaps it for a
// marker. It is a password field by its type or by what its name, id,
// placeholder or label says. Any other field's value is logged as it is.
func TestLogValueRedactsPasswordFields(t *testing.T) {
	const typed = "typed-into-the-field"
	cached := func(inputType action.InputType, how action.How, value string) *DetectedInput {
		return FromFormInput(action.NewFormInput(inputType, action.NewIdentification(how, value)))
	}
	labelled := detectedInput(action.InputTypeText, "field_7")
	labelled.Label = "Choose a password"

	redacted := map[string]*DetectedInput{
		"type=password":                              detectedInput(action.InputTypePassword, "password"),
		"type=password with an unrelated name":       detectedInput(action.InputTypePassword, "pin"),
		"text input named like a password":           detectedInput(action.InputTypeText, "passwd"),
		"text input labelled as a password":          labelled,
		"cached password input, identified by xpath": cached(action.InputTypePassword, action.HowXPath, "//form/input[2]"),
		"cached text input with a password-like id":  cached(action.InputTypeText, action.HowID, "user_password"),
	}
	for name, input := range redacted {
		if got := LogValue(input, typed); got != "<redacted>" {
			t.Errorf("%s: LogValue = %q, want <redacted>", name, got)
		}
	}

	shown := map[string]*DetectedInput{
		"text input":                             detectedInput(action.InputTypeText, "city"),
		"email input":                            detectedInput(action.InputTypeEmail, "email"),
		"cached text input, identified by xpath": cached(action.InputTypeText, action.HowXPath, "//form/input[1]"),
		"no input":                               nil,
		"input without a form input":             {},
	}
	for name, input := range shown {
		if got := LogValue(input, typed); got != typed {
			t.Errorf("%s: LogValue = %q, want the value %q", name, got, typed)
		}
	}
}

// Tabs fill forms at the same time, each with its own handler and all with one
// fill context. Whichever tab reaches a password field first, every tab types
// the same password (run under -race).
func TestConcurrentTabsTypeOnePassword(t *testing.T) {
	fc := NewFillContext(mustURL(t, "https://acme.com"))
	want := fc.Password()

	const tabs = 8
	typed := make([][2]string, tabs)
	var wg sync.WaitGroup
	for i := range tabs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := newTestHandler(config.FormFillNormal)
			h.SetFillContext(fc)
			typed[i][0] = h.getValueForInput(detectedInput(action.InputTypePassword, "password"))
			typed[i][1] = h.getValueForInput(detectedInput(action.InputTypePassword, "password_confirm"))
		}()
	}
	wg.Wait()

	for i, got := range typed {
		if got[0] != want || got[1] != want {
			t.Errorf("tab %d: password field matches the crawl password: %v, confirm field: %v; want both",
				i, got[0] == want, got[1] == want)
		}
	}
	if got, ok := fc.Recall(SemPassword); !ok || got != want {
		t.Errorf("Recall(SemPassword) after concurrent fills: remembered=%v, equals the crawl password=%v", ok, got == want)
	}
}
