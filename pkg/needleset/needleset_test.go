package needleset

import (
	"math/rand/v2"
	"strings"
	"testing"
)

func scan(s *Set, body string) (Hits, int) {
	h := make(Hits, s.Words())
	n := s.Scan([]byte(body), h)
	return h, n
}

func TestScanFindsOverlapsAndFoldsCase(t *testing.T) {
	lits := []string{"<a ", "she", "he", "hers", "<title>grafana", "é"}
	s := MustCompile(lits)
	h, n := scan(s, "<A href>uSHErs<a x> <TITLE>Grafana é")
	for i, l := range lits {
		if !h.Has(i) {
			t.Errorf("%q not found", l)
		}
	}
	if n != 2 {
		t.Errorf("literal 0 counted %d times, want 2", n)
	}
	if h, _ := scan(s, "nothing s h e to see"); h.Any(Hits{1<<6 - 1}) {
		t.Errorf("found %b in a body with no literal", h)
	}
}

// TestScanMatchesContains checks the automaton against the obvious spelling on
// random text over a small alphabet, where literals overlap constantly.
func TestScanMatchesContains(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	word := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = "abc<"[r.IntN(4)]
		}
		return string(b)
	}
	for range 300 {
		seen := map[string]bool{}
		var lits []string
		for len(lits) < 70 {
			if l := word(1 + r.IntN(6)); !seen[l] {
				seen[l] = true
				lits = append(lits, l)
			}
		}
		s := MustCompile(lits)
		body := word(r.IntN(60))
		h, _ := scan(s, strings.ToUpper(body))
		for i, l := range lits {
			if h.Has(i) != strings.Contains(body, l) {
				t.Fatalf("Has(%q) = %v in %q", l, h.Has(i), body)
			}
		}
	}
}

func TestMustCompileRejects(t *testing.T) {
	for _, lits := range [][]string{{""}, {"Upper"}, {"a", "a"}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("MustCompile(%q) did not panic", lits)
				}
			}()
			MustCompile(lits)
		}()
	}
}
