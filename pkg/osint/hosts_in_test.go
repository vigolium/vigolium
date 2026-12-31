package osint

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var hostCharsRef = regexp.MustCompile(`[a-zA-Z0-9_][a-zA-Z0-9_.-]*`)

// hostsInRef says what hostsIn must return: it tests every name in the text.
func hostsInRef(text, domain string) []string {
	var out []string
	suffix := "." + domain
	for _, loc := range hostCharsRef.FindAllStringIndex(text, -1) {
		h := strings.ToLower(strings.TrimRight(text[loc[0]:loc[1]], ".-_"))
		if !strings.HasSuffix(h, suffix) {
			continue
		}
		if loc[0] > 0 && strings.IndexByte(`%\`, text[loc[0]-1]) >= 0 {
			h = escapeResidue.ReplaceAllString(h, "")
			if text[loc[0]-1] == '\\' && len(h) > 0 && strings.IndexByte("nrt", h[0]) >= 0 {
				h = h[1:]
			}
		}
		if h = strings.TrimLeft(h, ".-"); strings.HasSuffix(h, suffix) && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

func normalizeHostRef(s string) string {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	s = strings.TrimPrefix(s, "*.")
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" ||
			strings.ContainsFunc(label, func(r rune) bool { return r > 'z' }) {
			return ""
		}
	}
	return s
}

func checkHostsIn(t *testing.T, text string) {
	t.Helper()
	for _, domain := range []string{"a.b", "example.com", "n2f.co.uk"} {
		if got, want := hostsIn(text, domain), hostsInRef(text, domain); !slices.Equal(got, want) {
			t.Fatalf("hostsIn(%q, %q) = %q, want %q", text, domain, got, want)
		}
	}
}

func TestHostsInMatchesReference(t *testing.T) {
	parts := []string{"a", "b", ".", ".", "-", "_", "A", "B", "%", `\`, "2f", "252F", "u002f", "x2f", "n", "r", "t", "3a", " ", "/", "*", "@", "\"",
		"a.b", ".a.b", ".A.b", "x.a.b", "example.com", ".example.com", "www.Example.COM", ".n2f.co.uk", "\n", "é", "\xff", "0", "%2Fx.a.b"}
	r := rand.New(rand.NewPCG(1, 2))
	for range 60_000 {
		var b strings.Builder
		for range 1 + r.IntN(12) {
			b.WriteString(parts[r.IntN(len(parts))])
		}
		checkHostsIn(t, b.String())
		if got, want := normalizeHost(b.String()), normalizeHostRef(b.String()); got != want {
			t.Fatalf("normalizeHost(%q) = %q, want %q", b.String(), got, want)
		}
	}
}

func FuzzHostsIn(f *testing.F) {
	f.Add(`%252Fwww.example.com \u002fx.a.b.a.b.. .example.com-`)
	f.Fuzz(func(t *testing.T, text string) {
		checkHostsIn(t, text)
		if got, want := normalizeHost(text), normalizeHostRef(text); got != want {
			t.Errorf("normalizeHost(%q) = %q, want %q", text, got, want)
		}
	})
}

// benchPage is source code in which every tenth line names a host.
func benchPage() string {
	var b strings.Builder
	for i := range 20_000 {
		if i%10 == 0 {
			fmt.Fprintf(&b, `  "url": "https:%%2F%%2Fh%d.example.com/api/v1/users?id=%d",`+"\n", i%3000, i)
		} else {
			fmt.Fprintf(&b, "\tif resp.StatusCode != http.StatusOK { return fmt.Errorf(\"call %d: %%w\", err) }\n", i)
		}
	}
	return b.String()
}

func BenchmarkHostsIn(b *testing.B) {
	page := benchPage()
	for name, f := range map[string]func(string, string) []string{"index": hostsIn, "reference": hostsInRef} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(page)))
			b.ReportAllocs()
			for b.Loop() {
				f(page, "example.com")
			}
		})
	}
}

func BenchmarkCollectorAdd(b *testing.B) {
	names := make([]string, 100_000)
	for i := range names {
		names[i] = fmt.Sprintf("host-%d.region-%d.example.com", i, i%7)
	}
	b.ReportAllocs()
	for b.Loop() {
		c := &hostCollector{seen: map[string]*Host{}}
		for _, source := range []string{"one", "two", "three"} {
			for _, n := range names {
				c.add("example.com", source, n)
			}
		}
		c.result(subdomainPlan{})
	}
}
