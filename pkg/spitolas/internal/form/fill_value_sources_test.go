package form

import (
	"strings"
	"testing"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/action"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/config"
)

// crawlHandler is a Handler wired the way a real crawl wires it: with a
// FillContext for the target.
func crawlHandler(t *testing.T, mode config.FormFillMode) *Handler {
	t.Helper()
	h := newTestHandler(mode)
	h.SetFillContext(NewFillContext(mustURL(t, "https://acme.com/signup")))
	return h
}

// The value of a file input is a path on the scanner's own machine. Nothing the
// page says — value, datalist, placeholder, pattern, or a field name that reads
// like an identity field — may become that path.
func TestFileInputValueNeverComesFromThePage(t *testing.T) {
	const pagePath = "/tmp/vgl-not-a-fixture"
	cases := map[string]func(d *DetectedInput){
		"value attribute": func(d *DetectedInput) { d.DefaultValue = pagePath },
		"datalist":        func(d *DetectedInput) { d.DatalistOptions = []string{pagePath} },
		"placeholder":     func(d *DetectedInput) { d.Placeholder = pagePath },
		"pattern":         func(d *DetectedInput) { d.Pattern = pagePath },
		"identity name":   func(d *DetectedInput) { d.Name = "email_attachment" },
	}
	for name, mutate := range cases {
		for _, withCtx := range []bool{false, true} {
			h := newTestHandler(config.FormFillNormal)
			if withCtx {
				h.SetFillContext(NewFillContext(mustURL(t, "https://acme.com")))
			}
			d := detectedInput(action.InputTypeFile, "upload")
			mutate(d)
			if got := h.getValueForInput(d); got != "" {
				t.Errorf("%s (fill context %v): file input value = %q, want \"\" (a generated fixture)", name, withCtx, got)
			}
		}
	}

	// An operator-configured path is the one exception.
	h := crawlHandler(t, config.FormFillNormal)
	d := detectedInput(action.InputTypeFile, "upload")
	d.DefaultValue = pagePath
	d.SetValues([]string{"/operator/chosen.pdf"})
	if got := h.getValueForInput(d); got != "/operator/chosen.pdf" {
		t.Errorf("configured file path = %q, want the operator's value", got)
	}
}

// A checkbox or radio takes its type's default, never text from the page or
// from an identity classification of its name.
func TestCheckboxAndRadioTakeTheirTypeDefault(t *testing.T) {
	h := crawlHandler(t, config.FormFillNormal)

	valueless := detectedInput(action.InputTypeCheckbox, "terms")
	valueless.DefaultValue = "on" // what the DOM reports for a checkbox without value=
	valueless.Required = true
	if got := h.getValueForInput(valueless); got != "true" {
		t.Errorf("required checkbox = %q, want \"true\" (ticked)", got)
	}

	named := detectedInput(action.InputTypeCheckbox, "newsletter_email")
	if got := h.getValueForInput(named); got != "true" {
		t.Errorf("checkbox named like an email field = %q, want \"true\"", got)
	}
	if v, ok := h.FillContext().Recall(SemEmail); ok {
		t.Errorf("a checkbox seeded the crawl identity with %q", v)
	}

	radio := detectedInput(action.InputTypeRadio, "plan")
	radio.DefaultValue = "pro"
	if got, want := h.getValueForInput(radio), h.getDefaultValue(radio); got != want {
		t.Errorf("radio = %q, want its type default %q", got, want)
	}

	random := crawlHandler(t, config.FormFillRandom)
	for i := 0; i < 20; i++ {
		box := detectedInput(action.InputTypeCheckbox, "terms")
		box.DefaultValue = "on"
		if got := random.getValueForInput(box); got != "1" && got != "0" {
			t.Fatalf("random-mode checkbox = %q, want \"1\" or \"0\"", got)
		}
	}
}

// minlength/maxlength shape an identity value; they do not replace it.
func TestIdentityValuesKeepTheirShapeUnderLengthBounds(t *testing.T) {
	h := crawlHandler(t, config.FormFillNormal)
	wantEmail := crawlLocalPart + "@" + config.DefaultIdentityEmailDomain

	email := detectedInput(action.InputTypeEmail, "email")
	email.MaxLength = 64
	if got := h.getValueForInput(email); got != wantEmail {
		t.Errorf("email with maxlength 64 = %q, want %q", got, wantEmail)
	}
	short := detectedInput(action.InputTypeEmail, "email2")
	short.MaxLength = 20
	if got := h.getValueForInput(short); len(got) > 20 || !strings.HasSuffix(got, "@"+config.DefaultIdentityEmailDomain) || strings.HasPrefix(got, "@") {
		t.Errorf("email with maxlength 20 = %q, want an address of at most 20 bytes at the identity domain", got)
	}

	plain := h.getValueForInput(detectedInput(action.InputTypePassword, "pwd"))
	pw := detectedInput(action.InputTypePassword, "password")
	pw.MinLength, pw.MaxLength = 8, 32
	confirm := detectedInput(action.InputTypePassword, "password_confirm")
	confirm.MinLength, confirm.MaxLength = 8, 32
	a, b := h.getValueForInput(pw), h.getValueForInput(confirm)
	if a == "" || a != b || a != plain {
		t.Errorf("password = %q, confirm = %q, unbounded = %q; want one value for all three", a, b, plain)
	}

	tight := detectedInput(action.InputTypePassword, "password")
	tight.MaxLength = 6
	if got := h.getValueForInput(tight); len(got) != 6 || !strings.HasPrefix(plain, got) {
		t.Errorf("password with maxlength 6 = %q, want the first 6 bytes of %q", got, plain)
	}
	long := detectedInput(action.InputTypePassword, "password")
	long.MinLength = 30
	first, second := h.getValueForInput(long), h.getValueForInput(long)
	if len(first) != 30 || !strings.HasPrefix(first, plain) || first != second {
		t.Errorf("password with minlength 30 = %q then %q, want %q padded to 30 bytes, stable", first, second, plain)
	}

	user := detectedInput(action.InputTypeText, "username")
	user.MaxLength = 6
	if got := h.getValueForInput(user); got != "acme_c" {
		t.Errorf("username with maxlength 6 = %q, want acme_c", got)
	}

	// An unclassified text field keeps the random-length rule.
	other := detectedInput(action.InputTypeText, "colour")
	other.MaxLength = 5
	if got := h.getValueForInput(other); got == "" || len(got) > 5 {
		t.Errorf("unclassified text with maxlength 5 = %q, want 1-5 random letters", got)
	}
}

func TestFitIdentityLength(t *testing.T) {
	tests := []struct {
		name           string
		sem            FieldSemantic
		in             string
		minLen, maxLen int
		want           string
	}{
		{"no bounds", SemPassword, "Abc123!x", 0, 0, "Abc123!x"},
		{"absent bounds are -1", SemPassword, "Abc123!x", -1, -1, "Abc123!x"},
		{"within bounds", SemPassword, "Abc123!x", 4, 16, "Abc123!x"},
		{"truncate", SemPassword, "Abc123!x", 0, 5, "Abc12"},
		{"pad", SemPassword, "Abc1!", 8, 0, "Abc1!xxx"},
		{"email keeps its domain when shortened", SemEmail, "vigolium-crawl@example.com", 0, 20, "vigolium@example.com"},
		{"email shorter than its own domain is cut", SemEmail, "a@example.com", 0, 5, "a@exa"},
		{"email padded in the local part", SemEmail, "a@b.io", 10, 0, "axxxx@b.io"},
		{"contradictory bounds: max wins, no padding", SemUsername, "acme_crawl", 20, 4, "acme"},
	}
	for _, tt := range tests {
		if got := fitIdentityLength(tt.sem, tt.in, tt.minLen, tt.maxLen); got != tt.want {
			t.Errorf("%s: fitIdentityLength(%q, %d, %d) = %q, want %q", tt.name, tt.in, tt.minLen, tt.maxLen, got, tt.want)
		}
	}
}

func TestLeftUntouched(t *testing.T) {
	mk := func(typ action.InputType, hidden, required bool) *DetectedInput {
		d := detectedInput(typ, "f")
		d.Hidden, d.Required = hidden, required
		return d
	}
	configured := mk(action.InputTypeHidden, true, false)
	configured.SetValues([]string{"operator"})
	tests := []struct {
		name string
		in   *DetectedInput
		want bool
	}{
		{"type=hidden", mk(action.InputTypeHidden, true, false), true},
		{"type=hidden with an operator value", configured, false},
		{"invisible optional text (honeypot shape)", mk(action.InputTypeText, true, false), true},
		{"invisible required text", mk(action.InputTypeText, true, true), false},
		{"visible text", mk(action.InputTypeText, false, false), false},
		{"invisible checkbox", mk(action.InputTypeCheckbox, true, true), true},
		{"visible checkbox", mk(action.InputTypeCheckbox, false, false), false},
		{"invisible radio", mk(action.InputTypeRadio, true, false), true},
		{"invisible select", mk(action.InputTypeSelect, true, false), false},
		{"invisible file input", mk(action.InputTypeFile, true, false), false},
	}
	for _, tt := range tests {
		if got := leftUntouched(tt.in); got != tt.want {
			t.Errorf("%s: leftUntouched = %v, want %v", tt.name, got, tt.want)
		}
	}
	if leftUntouched(nil) || leftUntouched(&DetectedInput{}) {
		t.Error("nil and FormInput-less inputs are not this rule's business")
	}
}

// Hidden controls never reach the browser (a nil page proves it) and a hidden
// field named like an identity field does not become the crawl's identity.
func TestHiddenControlsAreLeftUntouched(t *testing.T) {
	h := crawlHandler(t, config.FormFillNormal)
	token := detectedInput(action.InputTypeHidden, "user_id")
	token.Hidden, token.DefaultValue = true, "tok-123"
	honeypot := detectedInput(action.InputTypeText, "website")
	honeypot.Hidden = true
	box := detectedInput(action.InputTypeCheckbox, "agree")
	box.Hidden = true
	inputs := []*DetectedInput{token, honeypot, box}

	r := h.FillInputs(nil, inputs)
	if r.Skipped != 3 || r.Failed != 0 || r.Succeeded() != 0 {
		t.Errorf("skipped=%d failed=%d succeeded=%d, want 3, 0, 0", r.Skipped, r.Failed, r.Succeeded())
	}
	if v, ok := h.FillContext().Recall(SemUsername); ok {
		t.Errorf("a hidden field became the crawl's username: %q", v)
	}
	if handled := h.HandleFormElements(nil, inputs); len(handled) != len(inputs)+1 {
		t.Errorf("HandleFormElements returned %d entries, want %d (each input plus the end sentinel)", len(handled), len(inputs)+1)
	}
}

// An invisible field that must still be filled (required) gets the crawl's own
// identity, never the value the page planted in it.
func TestInvisibleRequiredFieldIgnoresThePageValue(t *testing.T) {
	h := crawlHandler(t, config.FormFillNormal)
	trap := detectedInput(action.InputTypeEmail, "email")
	trap.Hidden, trap.Required, trap.DefaultValue = true, true, "planted@target.example"
	got := h.getValueForInput(trap)
	if got == "planted@target.example" || !strings.Contains(got, "@") {
		t.Errorf("invisible required email = %q, want the crawl's own address", got)
	}
	if v, _ := h.FillContext().Recall(SemEmail); v == "planted@target.example" {
		t.Error("the page's planted address was remembered as the crawl identity")
	}
}
