package regexgate

import (
	"math/rand"
	"reflect"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestRequiredLiterals(t *testing.T) {
	tests := []struct {
		expr string
		want []litSet // nil: always runs
	}{
		{`(?i)You have an error`, []litSet{{"you have an error"}}},
		{`\bORA-[0-9]{5}\b`, []litSet{{"ora-"}}},
		{`foo\s+bar`, []litSet{{"foo"}, {"bar"}}},
		{`(?:foo|quux)=[0-9]+`, []litSet{{"foo=", "quux="}}},
		{`Exception|Error`, []litSet{{"exception", "error"}}},
		{`ab(?:cd)?ef`, []litSet{{"abef", "abcdef"}}},
		{`^abc$`, []litSet{{"abc"}}},
		{`(?m)^abc$`, []litSet{{"abc"}}},
		{`a\bbc`, []litSet{{"abc"}}},
		{`[Tt]oken`, []litSet{{"token"}}}, // the parser reads this as (?i)t
		{`[abc]oken`, []litSet{{"oken"}}},
		{`(?:abc)+`, []litSet{{"abc"}}},
		{`(?:abc){2,}`, []litSet{{"abc"}}},
		{`x(?i:Token)y`, []litSet{{"xtokeny"}}},
		{`abc[\s\S]*?def`, []litSet{{"abc"}, {"def"}}},
		{`(?:token|authtoken)`, []litSet{{"token", "authtoken"}}},

		// Not provable, or not worth a search.
		{``, nil},
		{`[a-z]+`, nil},
		{`(?:abc)?`, nil},
		{`(?:abc)*`, nil},
		{`(?:abc){0,3}`, nil},
		{`abc|[0-9]+`, nil},
		{`abc|`, nil},
		{`abc|x`, nil},
		{`é`, nil},
		{`caf[ée]`, []litSet{{"caf"}}},
		{`日本語`, nil},
		{`\x{FFFD}\x{FFFD}`, nil}, // also matches invalid bytes
		{`(?i)straße`, nil},
	}
	for _, tt := range tests {
		if got := MustCompile(tt.expr).need; (len(got) != 0 || len(tt.want) != 0) && !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q: need = %q, want %q", tt.expr, got, tt.want)
		}
	}
}

// Every rune that simple case folding maps onto an ASCII letter must fold to
// that letter in Text, or a `(?i)` pattern could match text the gate rejects.
func TestFoldCoversAllSimpleFolding(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f > unicode.MaxASCII {
				continue
			}
			want := strings.ToLower(string(f))
			raw := string(r)
			if got := NewText(raw).folded; got != want {
				t.Errorf("NewText(%U) folded to %q, want %q", r, got, want)
			}
			if got := NewTextFromLower(raw, strings.ToLower(raw)).folded; got != want {
				t.Errorf("NewTextFromLower(%U) folded to %q, want %q", r, got, want)
			}
		}
	}
}

func TestUnicodeFoldingAndInvalidUTF8StillMatch(t *testing.T) {
	tests := []struct{ expr, text string }{
		{`(?i)task`, "TASK"},
		{`(?i)task`, "ta\u017F\u212A"},
		{`(?i)[s]ql[k]ey`, "\u017Fql\u212Aey"},
		{"(?i)\u017Fql", "SQL"},
		{"(?i)\u212Aey", "key"},
		{"[\u212Ak]ey=", "\u212Aey="},
		{`sqlstate`, "\xff\xfesqlstate\xc5"},
		{`(?i)sqlstate`, "\xc5SQL\u017FTATE\xe2\x84"},
		{`(?i)index\s+of`, "İ INDEX\u2003\n OF"},
	}
	for _, tt := range tests {
		re, err := regexp.Compile(tt.expr)
		if err != nil {
			continue
		}
		g := MustCompile(tt.expr)
		for _, text := range texts(tt.text) {
			if g.MatchText(text) != re.MatchString(tt.text) {
				t.Errorf("%q on %q: gated = %v, regexp = %v", tt.expr, tt.text, g.MatchText(text), re.MatchString(tt.text))
			}
		}
	}
}

func TestNewTextNeverGrows(t *testing.T) {
	raw := strings.Repeat("\xff\x00\xe2\xc5A", 1000)
	if got := len(NewText(raw).folded); got > len(raw) {
		t.Fatalf("folded binary text is %d bytes, raw is %d", got, len(raw))
	}
	lower := "already lowercase"
	var a, b Text
	n := testing.AllocsPerRun(100, func() { a, b = NewText(lower), NewTextFromLower(lower, lower) })
	if n != 0 || a != b {
		t.Fatalf("lowercase text was copied: %v allocs", n)
	}
}

// texts returns every way production code folds s.
func texts(s string) []Text {
	return []Text{NewText(s), NewTextFromLower(s, strings.ToLower(s))}
}

// checkSame fails unless every gated method agrees with the plain regexp.
func checkSame(t *testing.T, g *Regexp, s string) {
	t.Helper()
	re := g.Regexp
	for _, text := range texts(s) {
		same := g.MatchText(text) == re.MatchString(s) &&
			g.FindText(text) == re.FindString(s) &&
			reflect.DeepEqual(g.FindTextIndex(text), re.FindStringIndex(s)) &&
			reflect.DeepEqual(g.FindTextSubmatch(text), re.FindStringSubmatch(s)) &&
			reflect.DeepEqual(g.FindAllText(text, -1), re.FindAllString(s, -1)) &&
			reflect.DeepEqual(g.FindAllTextIndex(text, 3), re.FindAllStringIndex(s, 3)) &&
			reflect.DeepEqual(g.FindAllTextSubmatch(text, 3), re.FindAllStringSubmatch(s, 3)) &&
			reflect.DeepEqual(g.FindAllTextSubmatchIndex(text, -1), re.FindAllStringSubmatchIndex(s, -1))
		if !same {
			t.Fatalf("gated result differs from regexp\npattern: %q\nneed:    %q\ntext:    %q", re, g.need, s)
		}
	}
}

// sample writes a random string that re is built to match (assertions aside).
func sample(rng *rand.Rand, re *syntax.Regexp, b *strings.Builder) {
	repeat := func(lo, hi int) {
		for range lo + rng.Intn(hi-lo+1) {
			sample(rng, re.Sub[0], b)
		}
	}
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 {
				for range rng.Intn(4) {
					r = unicode.SimpleFold(r)
				}
			}
			b.WriteRune(r)
		}
	case syntax.OpCharClass:
		if len(re.Rune) == 0 {
			return
		}
		i := rng.Intn(len(re.Rune)/2) * 2
		lo, hi := re.Rune[i], re.Rune[i+1]
		b.WriteRune(lo + rng.Int31n(min(hi-lo, 200)+1))
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteString([]string{"a", " ", "=", "é", "\xff", "\u017F"}[rng.Intn(6)])
	case syntax.OpCapture:
		sample(rng, re.Sub[0], b)
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			sample(rng, sub, b)
		}
	case syntax.OpAlternate:
		sample(rng, re.Sub[rng.Intn(len(re.Sub))], b)
	case syntax.OpQuest:
		repeat(0, 1)
	case syntax.OpStar:
		repeat(0, 2)
	case syntax.OpPlus:
		repeat(1, 3)
	case syntax.OpRepeat:
		hi := re.Max
		if hi < 0 || hi > re.Min+2 {
			hi = re.Min + 2
		}
		repeat(re.Min, hi)
	}
}

// checkPattern runs expr against text generated from its own syntax tree, clean
// and damaged, and returns how many of the inputs actually matched.
func checkPattern(t *testing.T, rng *rand.Rand, expr string, rounds int) (matched int) {
	t.Helper()
	g := MustCompile(expr)
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	pads := []string{"", " ", "\n", "x", "<div class=\"a\">", "\xff\xc5", "\u017F\u212Aİ", "\n\tat "}
	for range rounds {
		var b strings.Builder
		b.WriteString(pads[rng.Intn(len(pads))])
		sample(rng, tree, &b)
		b.WriteString(pads[rng.Intn(len(pads))])
		s := b.String()
		if g.MatchString(s) {
			matched++
		}
		checkSame(t, g, s)
		if len(s) > 0 {
			i := rng.Intn(len(s))
			checkSame(t, g, s[:i]+s[i+1:])
			checkSame(t, g, strings.ToUpper(s))
		}
	}
	return matched
}

func FuzzGateAgreesWithRegexp(f *testing.F) {
	for _, expr := range []string{
		`(?i)\b(?:SELECT|UPDATE)\s+.+\s+(?:FROM|SET)`, `(?s)a(?i:Bk)?c|d{2,3}e`,
		`^(?:ab|a[bB]c?)$|x`, `(?m)(?:^\s*at\s+\w+\.js:\d+$\n?){2,}`, "(?i)[\u212As]{2}",
	} {
		f.Add(expr, "task FROM", int64(1))
	}
	f.Fuzz(func(t *testing.T, expr, text string, seed int64) {
		if len(expr) > 200 || len(text) > 4096 {
			t.Skip()
		}
		if _, err := regexp.Compile(expr); err != nil {
			t.Skip()
		}
		checkSame(t, MustCompile(expr), text)
		checkPattern(t, rand.New(rand.NewSource(seed)), expr, 3)
	})
}

func TestGateOff(t *testing.T) {
	re, text := MustCompile(`needle`), NewText("haystack")
	if re.CanMatch(text) {
		t.Fatal("the gate should reject text without the literal")
	}
	defer SetBypassForTest(true)()
	if !re.CanMatch(text) {
		t.Fatal("the gate still rejects text while it is off")
	}
}
