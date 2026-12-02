package state

import (
	"fmt"
	"strings"
	"testing"
)

func listPage(items int, text string) string {
	var b strings.Builder
	b.WriteString("<html><body><nav><a>Home</a><a>Products</a></nav><main><h1>" + text + "</h1><ul>")
	for i := 0; i < items; i++ {
		fmt.Fprintf(&b, "<li><a>%s %d</a><span>x</span></li>", text, i)
	}
	b.WriteString("</ul></main><footer><p>c</p></footer></body></html>")
	return b.String()
}

// Renderings of one template are structural clones; a different
// template is not.
func TestStructSimHash(t *testing.T) {
	a := StructSimHash(listPage(20, "alpha"))
	b := StructSimHash(listPage(20, "beta 2026-11-15"))
	if d := StructHamming(a, b); d != 0 {
		t.Errorf("same structure, different text: hamming %d, want 0", d)
	}
	c := StructSimHash(listPage(21, "alpha"))
	if d := StructHamming(a, c); d > structMaxHamming {
		t.Errorf("one extra list item: hamming %d, want <= %d", d, structMaxHamming)
	}
	form := StructSimHash("<html><body><form><input><input><select><option></option></select><textarea></textarea><button></button></form><table><tr><td></td></tr></table></body></html>")
	if d := StructHamming(a, form); d <= structMaxHamming {
		t.Errorf("different template: hamming %d, want > %d", d, structMaxHamming)
	}
	if URLTemplate("https://App.test/users/123/orders/9f1c2b3a-1111-2222-3333-444455556666?x=1") != "https://app.test/users/{}/orders/{}" {
		t.Errorf("URLTemplate = %s", URLTemplate("https://App.test/users/123/orders/9f1c2b3a-1111-2222-3333-444455556666?x=1"))
	}
}

func TestGraphFoldsStructuralClones(t *testing.T) {
	g := NewGraph()
	s1 := New("https://app.test/users/1", listPage(20, "alice"), listPage(20, "alice"), 1)
	s2 := New("https://app.test/users/2", listPage(20, "bob"), listPage(20, "bob"), 1)
	if _, added := g.PutIfAbsent(s1); !added {
		t.Fatal("first state must be added")
	}
	canon, added := g.PutIfAbsent(s2)
	if added || canon.ID != s1.ID {
		t.Errorf("structural clone must fold into %s, got added=%v id=%s", s1.ID, added, canon.ID)
	}
	if g.StructClones() != 1 {
		t.Errorf("StructClones = %d, want 1", g.StructClones())
	}
	other := New("https://app.test/settings", "<html><body><form><input></form></body></html>", "<html><body><form><input></form></body></html>", 1)
	if _, added := g.PutIfAbsent(other); !added {
		t.Error("a different template must be a new state")
	}
	if !SameStructure(listPage(20, "carol"), s1) {
		t.Error("SameStructure must accept a clone rendering")
	}
}

// framePage is a small framed document: a handful of elements whose text a
// click rewrites, as on the iframe test site.
func framePage(text string) string {
	return "<html><head><title>f</title></head><body><div><p>frame</p><a>one</a><a>two</a></div><div id=\"content\">" + text + "</div></body></html>"
}

// A capture of a page with its frames gets a StructID only when one of its
// documents reaches minStructElements on its own: the flattened sum of a few
// tiny documents is not a template.
func TestStructIDPerDocument(t *testing.T) {
	c := NewComparatorDefault()

	small := func(text string) string {
		return framePage("top") + framePage("a") + framePage(text) + framePage("b") + framePage("c")
	}
	if _, n := structShingles(c.PrepareForComparison(small("x"))); n < minStructElements {
		t.Fatalf("fixture: flattened capture has %d elements, want >= %d so the per-document rule is what decides", n, minStructElements)
	}
	if _, n := structShingles(StripDOM(framePage("x"), DefaultStripTags, DefaultStripAttrs)); n >= minStructElements {
		t.Fatalf("fixture: one frame document has %d elements, want < %d", n, minStructElements)
	}
	if got := len(captureDocuments(small("x"))); got != 5 {
		t.Fatalf("captureDocuments split the capture into %d documents, want 5", got)
	}

	s1 := c.CreateState("https://app.test/", small("first text"), 1)
	s2 := c.CreateState("https://app.test/", small("second text"), 1)
	if s1.StructID != 0 || s2.StructID != 0 {
		t.Errorf("small framed captures: StructID = %x, %x, want 0", s1.StructID, s2.StructID)
	}
	g := NewGraph()
	g.PutIfAbsent(s1)
	if _, added := g.PutIfAbsent(s2); !added {
		t.Error("a text change inside a small frame must be a new state")
	}

	// A big page keeps folding with small frames inside it.
	big := func(text string) string { return listPage(20, "page") + framePage("a") + framePage(text) }
	b1 := c.CreateState("https://app.test/list", big("first text"), 1)
	b2 := c.CreateState("https://app.test/list", big("second text"), 1)
	if b1.StructID == 0 || b1.StructID != StructSimHash(b1.StrippedDOM) {
		t.Errorf("big framed capture: StructID = %x, want the flattened DOM's SimHash %x", b1.StructID, StructSimHash(b1.StrippedDOM))
	}
	if _, added := g.PutIfAbsent(b1); !added {
		t.Fatal("first big page must be added")
	}
	if canon, added := g.PutIfAbsent(b2); added || canon.ID != b1.ID {
		t.Errorf("big page with a changed small frame must fold into %s, got added=%v id=%s", b1.ID, added, canon.ID)
	}

	// One document: the floor is the whole capture's, as before.
	if s := c.CreateState("https://app.test/one", listPage(20, "x"), 1); s.StructID == 0 {
		t.Error("single big document lost its StructID")
	}
	if s := c.CreateIndexState("https://app.test/", small("x")); s.StructID != 0 {
		t.Errorf("index from small framed capture: StructID = %x, want 0", s.StructID)
	}
}

func TestCaptureDocuments(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want int
	}{
		{"single document", "<html><body><p>x</p></body></html>", 1},
		{"no html tag", "<p>x</p>", 1},
		{"two documents", "<html><body></body></html><html><body></body></html>", 2},
		{"doctype starts the next document", "<!DOCTYPE html><html><body></body></html><!DOCTYPE html><html><body></body></html>", 2},
		{"html inside a script does not split", `<html><body><script>var s = "</p><html><body>";</script></body></html>`, 1},
		{"upper-case tag", "<html><body></body></html><HTML><BODY></BODY></HTML>", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docs := captureDocuments(tc.raw)
			if len(docs) != tc.want {
				t.Errorf("got %d documents %q, want %d", len(docs), docs, tc.want)
			}
			if strings.Join(docs, "") != tc.raw {
				t.Errorf("documents do not reassemble the capture: %q", docs)
			}
		})
	}
}
