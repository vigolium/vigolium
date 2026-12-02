package state

import (
	"hash/fnv"
	"math/bits"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/html"
)

// Structural near-duplicate detection. State identity is the exact
// hash of the stripped DOM, so two renderings of the same template that differ
// in a counter, a timestamp or one list item were two states, and the crawl
// spent its budget re-exploring each. StructID is a SimHash over the DOM's
// tag-path shingles: pages built from the same template land within a few bits
// of each other regardless of their text.

// structMaxHamming is the SimHash distance within which two states on the same
// URL template are clones.
const structMaxHamming = 3

// minStructElements is the smallest element count that gets a StructID. A
// capture of a page with its frames must reach it in one document (see
// Comparator.structID), not only in the flattened sum.
const minStructElements = 30

var tagTokenRe = regexp.MustCompile(`<(/?)([a-zA-Z][a-zA-Z0-9-]*)[^>]*?(/?)>`)

// voidTags never have a closing tag.
var voidTags = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true, "img": true,
	"input": true, "link": true, "meta": true, "source": true, "track": true, "wbr": true,
}

// StructSimHash is the 64-bit SimHash of html's tag-path shingles (each
// element's root-to-element tag path is one shingle), or 0 when html has
// fewer than minStructElements elements.
func StructSimHash(html string) uint64 {
	sum, n := structShingles(html)
	// Too little structure to call two pages the same template: a small DOM
	// (a wizard step, an error page) differs mostly in text, which SimHash
	// ignores, so such pages never fold (StructID 0).
	if n < minStructElements {
		return 0
	}
	return sum
}

// structShingles is the SimHash of html's tag-path shingles and the number of
// elements it was built from.
func structShingles(html string) (uint64, int) {
	var weights [64]int
	var stack []string
	n := 0
	for _, m := range tagTokenRe.FindAllStringSubmatch(html, -1) {
		closing, tag, selfClose := m[1] == "/", strings.ToLower(m[2]), m[3] == "/"
		if closing {
			for i := len(stack) - 1; i >= 0; i-- {
				if stack[i] == tag {
					stack = stack[:i]
					break
				}
			}
			continue
		}
		path := strings.Join(append(stack, tag), "/")
		h := fnv.New64a()
		_, _ = h.Write([]byte(path))
		sum := h.Sum64()
		for b := 0; b < 64; b++ {
			if sum&(1<<uint(b)) != 0 {
				weights[b]++
			} else {
				weights[b]--
			}
		}
		n++
		if !selfClose && !voidTags[tag] {
			stack = append(stack, tag)
		}
	}
	var out uint64
	for b := 0; b < 64; b++ {
		if weights[b] > 0 {
			out |= 1 << uint(b)
		}
	}
	return out, n
}

// structID is the StructID of a captured DOM: rawHTML as captured, stripped
// its PrepareForComparison form.
//
// A page captured with its frames (browser.Page.HTMLWithFramesFiltered) is
// the top document's HTML followed by each frame document's, and stripping
// parses that into one tree, so the flattened DOM of a page and a few tiny
// frames clears minStructElements although no document in it does. Each of
// those documents differs mostly in text, which is exactly what the floor
// keeps from folding, so the floor applies per document: a multi-document
// capture gets a StructID only when its largest document reaches
// minStructElements on its own. The SimHash itself still covers the whole
// capture. A big page keeps folding however many small frames it embeds
// (ad, analytics and captcha frames are common); a page made of small
// documents never folds.
func (c *Comparator) structID(rawHTML, stripped string) uint64 {
	sum := StructSimHash(stripped)
	if sum == 0 {
		return 0
	}
	docs := captureDocuments(rawHTML)
	if len(docs) < 2 {
		return sum
	}
	for _, doc := range docs {
		if _, n := structShingles(StripDOM(doc, c.stripTags, c.stripAttrs)); n >= minStructElements {
			return sum
		}
	}
	return 0
}

// captureDocuments splits a captured DOM into the documents it was built
// from. A document starts at a doctype or an <html> start tag once the one
// before it has had its own <html>. The tokenizer reads script and style
// bodies as text, so an "<html>" string inside a script does not split.
func captureDocuments(rawHTML string) []string {
	var docs []string
	z := html.NewTokenizer(strings.NewReader(rawHTML))
	start, off, sawHTML := 0, 0, false
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		size := len(z.Raw())
		switch tt {
		case html.DoctypeToken:
			if sawHTML {
				docs = append(docs, rawHTML[start:off])
				start, sawHTML = off, false
			}
		case html.StartTagToken:
			if name, _ := z.TagName(); string(name) == "html" {
				if sawHTML {
					docs = append(docs, rawHTML[start:off])
					start = off
				}
				sawHTML = true
			}
		}
		off += size
	}
	return append(docs, rawHTML[start:])
}

// StructHamming is the bit distance between two StructIDs.
func StructHamming(a, b uint64) int { return bits.OnesCount64(a ^ b) }

var idSegmentRe = regexp.MustCompile(`^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,})$`)

// URLTemplate is rawURL's scheme://host/path with id-like path segments
// replaced by "{}" and the query and fragment dropped, so /users/1 and
// /users/2 share a template.
func URLTemplate(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	segs := strings.Split(u.Path, "/")
	for i, s := range segs {
		if s != "" && idSegmentRe.MatchString(s) {
			segs[i] = "{}"
		}
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + strings.Join(segs, "/")
}

// structBucket keys the near-duplicate index: URL template plus the top 16
// SimHash bits.
func structBucket(rawURL string, structID uint64) string {
	return URLTemplate(rawURL) + "\x00" + strconv.FormatUint(structID>>48, 16)
}

// SameStructure reports whether a live stripped DOM is the state's page: the
// same stripped DOM, or a structural clone of it.
func SameStructure(liveStripped string, s *State) bool {
	if s == nil {
		return false
	}
	if liveStripped == s.StrippedDOM {
		return true
	}
	return s.StructID != 0 && StructHamming(StructSimHash(liveStripped), s.StructID) <= structMaxHamming
}
