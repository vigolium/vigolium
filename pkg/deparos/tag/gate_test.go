package tag

import (
	"math/rand"
	"os"
	"strings"
	"testing"
	"testing/quick"
)

// gateFragments are pieces of the text the gated regexes look for, plus the
// separators and near misses around them.
var gateFragments = []string{
	"at ", "at foo.Bar", "at x$1.<init>", "(", ")", "(x.java:12)", ".java:", "java.lang.", "java.io.", "java.util.",
	"java.sql.", "XException", "Exception", "org.springframework.", "javax.a", "File \"a.py\", line 3", "File \"", ".py", "\", line 3",
	"Traceback (most recent call last)", "ValueError:", "TypeError: ", "KeyError:", "AttributeError:", "ImportError:",
	"RuntimeError: ", "NameError:", "IndexError:", "ZeroDivisionError:", "ReferenceError: ", "SyntaxError: ",
	"RangeError: ", "URIError: ", "Fatal error: ", "on line 5", "Stack trace:", "#1 ", "PHP Warning:", "PHP Parse error:",
	"PHP Notice:", "PHP Error:", "PHP ", "Uncaught Error in", "Uncaught Exception in", "Uncaught TypeError in", ") in c:", "x: line 9", "\tline 9",
	"System.FormatException", "System.ArgumentException", "System.", "NullReferenceException", "InvalidOperationException",
	"Microsoft.a", " (a:1:2)", ":1:2)", ":10", "at Object.<anonymous>", "at Module", ".<anonymous>", "x.rb:3:in ", ".rb:", "NoMethodError: ",
	"ArgumentError: ", "StandardError: ", "goroutine 1 [", "goroutine ", "\tmain/a.go:12", ".go:1", "panic: ", "runtime error:",
	"SQL syntax", "MySQL", "ORA-01234:", "SQLSTATE[42]", "pg_query(): Query failed", "sqlite3.OperationalError", "sqlite.OperationalError",
	"Incorrect syntax near", "You have an error in your SQL syntax", "<b>", "Warning", "Parse error", "</b>:",
	"ASPNETCORE_ENVIRONMENT", "Development", "Laravel", "Django", "Error", "Call Stack", "node_modules/",
	"api_key", "\"apiKey\": ", "api-", "secret", "key", "token", "access-key", "client_secret", "auth", "private", "_", "-",
	"=", ":", "\"", "'", "abcdefghij0123456789", "abcdef0123456789abcdef012345678", "9", "A", "AKIA1234567890ABCDEF",
	"AIza", "ghp_", "github_pat_", "sk_live_", "xoxb-", strings.Repeat("aB3", 13),
	"\n", " ", "\t", "\u017f", "\u212a", "\u0130", "é", "日本", "\xff", "\xc5", "\x00",
}

// randomBody joins random fragments, varying their case and swapping in the two
// non-ASCII runes that (?i) folds to ASCII letters.
func randomBody(r *rand.Rand) string {
	var b strings.Builder
	for n := r.Intn(8) + 1; n > 0; n-- {
		fragment := gateFragments[r.Intn(len(gateFragments))]
		switch r.Intn(6) {
		case 0:
			fragment = strings.ToUpper(fragment)
		case 1:
			fragment = strings.ToLower(fragment)
		case 2:
			fragment = strings.NewReplacer("s", "\u017f", "k", "\u212a", "K", "\u212a").Replace(fragment)
		case 3:
			fragment = fragment[r.Intn(len(fragment)):]
		}
		b.WriteString(fragment)
	}
	return b.String()
}

func allGatedPatterns() []gatedPattern {
	return append(NewErrorPageMatcher().stackTracePatterns, NewAPIKeyMatcher().bodyPatterns...)
}

// TestGatedPatternsMatchPlainRegex checks every gated pattern on its own against
// its bare regex, so that one pattern's hit cannot hide another's miss.
func TestGatedPatternsMatchPlainRegex(t *testing.T) {
	patterns := allGatedPatterns()
	hits := make([]int, len(patterns))
	check := func(body string) {
		lower := newLowerBody([]byte(body))
		for i := range patterns {
			want := patterns[i].re.MatchString(body)
			if got := patterns[i].match([]byte(body), lower); got != want {
				t.Fatalf("%s on %q = %v, plain regex = %v", patterns[i].re, body, got, want)
			}
			if want {
				hits[i]++
			}
		}
	}

	rounds := 50000
	if testing.Short() {
		rounds = 5000
	}
	r := rand.New(rand.NewSource(1))
	for range rounds {
		check(randomBody(r))
	}
	// One known match per pattern that random joining rarely assembles, in the
	// spellings that a gate could get wrong.
	for _, body := range []string{
		`at a.b(C.java:1)`, `java.util.NoSuchElementException`, `org.springframework.beans.BeanException`, `javax.servlet.ServletException`,
		"File \"/a/b.py\", line 7", "Fatal error: x on line 9", "Stack trace:\n#0 a", "at A.B() in C:\\x.cs:\r\n line 5", "at A.B() in x:line 5",
		"at fn (/a/b.js:10:20)", "Laravel QueryException", "Django TemplateError", "<b>Fatal error</b>:", "Microsoft.Data.SqlException",
		"SQL syntax to use near '' MySQL", "ASPNETCORE_ENVIRONMENT = Development", "ora-00942:", "a/b.rb:12:in `x'", "sqlite3.OperationalError",
		`"apiKey": "abcdefghij0123456789"`, `secret_key=abcdefghij0123456789`, `access-key : 'abcdefghij0123456789'`, `clientSecret="abcdefghij0123456789"`,
		"AKIA1234567890ABCDEF", "AIza" + strings.Repeat("x", 35), "ghu_" + strings.Repeat("x", 36), "gho_" + strings.Repeat("x", 36),
		"ghp_" + strings.Repeat("x", 36), "ghr_" + strings.Repeat("x", 36), "github_pat_" + strings.Repeat("x", 22),
		"sk_live_" + strings.Repeat("x", 24), "pk_live_" + strings.Repeat("x", 24), "sk_test_" + strings.Repeat("x", 24), "pk_test_" + strings.Repeat("x", 24),
		"xoxb-0123456789", `auth_token = ` + strings.Repeat("0aF9", 8), `privateKey:"` + strings.Repeat("0aF9", 8) + `"`,
	} {
		check(body)
		check(strings.ToUpper(body))
		check(strings.ToLower(body))
		check(strings.NewReplacer("s", "\u017f", "k", "\u212a").Replace(strings.ToLower(body)))
		check("\xff日本" + body + "\xff")
	}
	for i, n := range hits {
		if n == 0 {
			t.Errorf("no input matched %s, so its gate was never exercised", patterns[i].re)
		}
	}
}

func FuzzGatedPatterns(f *testing.F) {
	r := rand.New(rand.NewSource(2))
	for range 200 {
		f.Add([]byte(randomBody(r)))
	}
	patterns := allGatedPatterns()
	f.Fuzz(func(t *testing.T, body []byte) {
		lower := newLowerBody(body)
		for i := range patterns {
			if got, want := patterns[i].match(body, lower), patterns[i].re.Match(body); got != want {
				t.Fatalf("%s on %q = %v, plain regex = %v", patterns[i].re, body, got, want)
			}
		}
	})
}

func TestHasHexRun(t *testing.T) {
	naive := func(s string) bool {
		run := 0
		for i := range len(s) {
			if !isLowerHex(s[i]) {
				run = 0
			} else if run++; run == 32 {
				return true
			}
		}
		return false
	}
	r := rand.New(rand.NewSource(3))
	property := func() bool {
		b := make([]byte, r.Intn(120))
		for i := range b {
			b[i] = 'a'
			if r.Intn(30) == 0 {
				b[i] = 'x'
			}
		}
		return hasHexRun(b) == naive(string(b))
	}
	if err := quick.Check(property, &quick.Config{MaxCount: 20000}); err != nil {
		t.Fatal(err)
	}
}

// plainPage is an ordinary HTML page with none of the text the matchers look for.
func plainPage(size int) []byte {
	const row = `<div class="card"><p>The status of Gate 7 (east) is at <a href="/p/12">open</a>.</p></div>` + "\n"
	return []byte(strings.Repeat(row, size/len(row)+1))
}

// TestPlainPageRunsNoFoldingRegex guards the reason the gates exist: on a page
// without any of the wanted text, no (?i) regex may scan the body.
func TestPlainPageRunsNoFoldingRegex(t *testing.T) {
	lower := newLowerBody(plainPage(16 << 10))
	patterns := allGatedPatterns()
	for i := range patterns {
		if strings.HasPrefix(patterns[i].re.String(), "(?i)") && patterns[i].mayMatch(lower) {
			t.Errorf("%s would scan a plain page", patterns[i].re)
		}
	}
}

// TestMatchersShareLowercasedBody checks that the body is lowercased once.
func TestMatchersShareLowercasedBody(t *testing.T) {
	in := &MatchInput{ResponseBody: plainPage(4 << 10)}
	NewAPIKeyMatcher().Match(in)
	first := in.lower
	NewErrorPageMatcher().Match(in)
	if first == nil || in.lower != first {
		t.Fatal("matchers did not share one lowercased body")
	}
}

func BenchmarkBodyMatchers(b *testing.B) {
	body := plainPage(16 << 10)
	if path := os.Getenv("BENCH_BODY"); path != "" {
		var err error
		if body, err = os.ReadFile(path); err != nil {
			b.Fatal(err)
		}
	}
	matchers := []TagMatcher{NewAPIKeyMatcher(), NewErrorPageMatcher()}
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		in := &MatchInput{ResponseBody: body}
		for _, m := range matchers {
			m.Match(in)
		}
	}
}
