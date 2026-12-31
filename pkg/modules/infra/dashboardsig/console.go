package dashboardsig

import (
	"strings"

	"github.com/vigolium/vigolium/pkg/needleset"
)

// ConsoleMatcher answers "is this page a cataloged product's own UI" for a
// caller that runs on every record and finds the body markers itself, in one
// pass with its other literals.
//
// It is stricter than MatchPassive on a body-only match. A page that writes
// about a product carries the product's name and often its routes too, so the
// marker groups count only together with evidence that the page is the product:
// the title is the product's own, or a marker is one prose does not spell
// ("grafanabootdata", not "sonarqube").
type ConsoleMatcher struct {
	products []consoleProduct
	markers  needleset.Hits // every marker, for the cheap "none present" answer
	// headers is indexed by name length: a response header is compared only
	// with the few catalog names of its own length.
	headers [maxHeaderName + 1][]HeaderSig
}

const maxHeaderName = 48

type consoleProduct struct {
	names  []string // lowercase spellings a title uses
	groups [][]int
	strong []int // markers that are proof on their own page
}

// NewConsoleMatcher compiles the catalog. intern maps a lowercase marker to the
// number the caller's needleset gives it; words is that set's Words(), known
// only once every literal is interned, so the mask is sized lazily by Seal.
func NewConsoleMatcher(intern func(marker string) int) *ConsoleMatcher {
	m := &ConsoleMatcher{}
	for i := range Catalog {
		p := &Catalog[i]
		for _, h := range p.Headers {
			if n := len(h.Name); n <= maxHeaderName {
				m.headers[n] = append(m.headers[n], h)
			}
		}
		if len(p.BodyMarkers) == 0 {
			continue
		}
		cp := consoleProduct{names: titleNames(p)}
		for _, g := range p.BodyMarkers {
			ids := make([]int, 0, len(g))
			for _, marker := range g {
				id := intern(marker)
				ids = append(ids, id)
				if isStrongMarker(p, marker) {
					cp.strong = append(cp.strong, id)
				}
			}
			cp.groups = append(cp.groups, ids)
		}
		m.products = append(m.products, cp)
	}
	return m
}

// Seal sizes the matcher for the finished needleset.
func (m *ConsoleMatcher) Seal(words int) {
	m.markers = make(needleset.Hits, words)
	for _, p := range m.products {
		for _, g := range p.groups {
			for _, id := range g {
				m.markers.Add(id)
			}
		}
	}
}

// MatchHeader reports whether one response header is product-unique.
func (m *ConsoleMatcher) MatchHeader(name, value string) bool {
	if len(name) > maxHeaderName {
		return false
	}
	for _, h := range m.headers[len(name)] {
		if strings.EqualFold(name, h.Name) &&
			(h.Contains == "" || strings.Contains(strings.ToLower(value), h.Contains)) {
			return true
		}
	}
	return false
}

// ConsolePage is what MatchBody reads.
type ConsolePage struct {
	Hits needleset.Hits
	// Title is the lowercased <title>, "" when the page has none.
	Title string
	// Prose marks a page that declares itself published content (an article, a
	// CMS page).
	Prose bool
	// Banner marks a short body that is not an HTML document, such as a JSON
	// root or "Ollama is running": there is no title to ask for.
	Banner bool
}

// MatchBody reports whether the page is a cataloged product's UI.
func (m *ConsoleMatcher) MatchBody(pg ConsolePage) bool {
	if pg.Prose || !pg.Hits.Any(m.markers) {
		return false
	}
	for i := range m.products {
		p := &m.products[i]
		if !allGroups(pg.Hits, p.groups) {
			continue
		}
		if pg.Banner || anyOf(pg.Hits, p.strong) || TitleIsProduct(pg.Title, p.names) {
			return true
		}
	}
	return false
}

func anyOf(h needleset.Hits, ids []int) bool {
	for _, id := range ids {
		if h.Has(id) {
			return true
		}
	}
	return false
}

func allGroups(h needleset.Hits, groups [][]int) bool {
	for _, g := range groups {
		if !anyOf(h, g) {
			return false
		}
	}
	return true
}

// isStrongMarker reports whether marker is one that only the product's own
// markup carries: a data- attribute, or an identifier that extends the product's
// name ("grafanabootdata", "consul-ui/"). The bare name, a phrase and a title
// are what an article spells too, and name plus a short suffix is what a page
// embedding the product loads ("matomo.js" on every site Matomo measures).
func isStrongMarker(p *Product, marker string) bool {
	if strings.HasPrefix(marker, "data-") {
		return true
	}
	if marker == p.ID || strings.ContainsAny(marker, " <") {
		return false
	}
	name := strings.SplitN(p.ID, "-", 2)[0]
	return strings.Contains(marker, name) && len(marker) > len(name)+3
}

// vendorWords open a catalog name without being part of what a title shows.
var vendorWords = map[string]bool{
	"apache": true, "hashicorp": true, "atlassian": true, "sonatype": true,
	"jfrog": true, "grafana": true, "prometheus": true,
}

// titleNames lists the spellings of p a title may use.
func titleNames(p *Product) []string {
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		for _, have := range out {
			if have == s {
				return
			}
		}
		if s != "" {
			out = append(out, s)
		}
	}
	add(p.ID)
	add(strings.ReplaceAll(p.ID, "-", " "))
	for name := range strings.SplitSeq(strings.ToLower(p.Name), "/") {
		add(name)
		if first, rest, ok := strings.Cut(strings.TrimSpace(name), " "); ok && vendorWords[first] {
			add(rest)
		}
	}
	return out
}

// uiWords are the words a product's own title puts beside its name.
var uiWords = map[string]bool{
	"console": true, "ui": true, "dashboard": true, "login": true, "log": true,
	"sign": true, "in": true, "to": true, "management": true, "manager": true,
	"server": true, "enterprise": true, "community": true, "edition": true,
	"web": true, "admin": true, "ce": true, "ee": true, "oss": true, "welcome": true,
	"repository": true, "browser": true, "apache": true, "hashicorp": true,
	"atlassian": true, "sonatype": true, "jfrog": true, "is": true, "running": true,
	"by": true, "home": true, "system": true, "for": true, "workflow": true, "automation": true,
	// "Prometheus Time Series Collection and Processing Server"
	"time": true, "series": true, "collection": true, "and": true, "processing": true,
}

// TitleIsProduct reports whether a lowercased page title is the title of one of
// the named products rather than a sentence that mentions it. The title is read
// in the parts its separators make ("Sign in [Jenkins]", "Dashboard - Grafana"),
// and one part must be the name with nothing beside it but UI words and version
// numbers: "How to secure Jenkins - Acme" has no such part.
func TitleIsProduct(title string, names []string) bool {
	found := false
	TitleParts(title, func(part string) bool {
		for _, name := range names {
			if PartIsProduct(part, name) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// PartIsProduct reports whether one part of a title is a product's name with
// nothing beside it but UI words and version numbers.
func PartIsProduct(part, name string) bool {
	before, after, ok := strings.Cut(part, name)
	return ok && onlyUIWords(before, true) && onlyUIWords(after, false)
}

// onlyUIWords reports whether s, the text on one side of a product name, holds
// only UI words and versions, and is separated from the name by a space.
func onlyUIWords(s string, before bool) bool {
	if s == "" {
		return true
	}
	if before && s[len(s)-1] != ' ' || !before && s[0] != ' ' && s[0] != '.' {
		return false
	}
	for w := range strings.FieldsSeq(s) {
		w = strings.Trim(w, ".,!:()")
		if w == "" || uiWords[w] || isVersionWord(w) {
			continue
		}
		return false
	}
	return true
}

func isVersionWord(w string) bool {
	w = strings.TrimPrefix(w, "v")
	return w != "" && w[0] >= '0' && w[0] <= '9'
}

// TitleParts calls yield with each trimmed, non-empty part of a title, split
// where titles are: at | / \ [ ] ( ) and bullets, and at a dash or colon that
// has a space beside it. It stops when yield returns false.
func TitleParts(title string, yield func(part string) bool) {
	start := 0
	emit := func(end int) bool {
		part := strings.TrimSpace(title[start:end])
		return part == "" || yield(part)
	}
	for i := 0; i < len(title); {
		width := 0
		switch title[i] {
		case '|', '/', '\\', '[', ']', '(', ')':
			width = 1
		case '-', ':':
			if i+1 < len(title) && title[i+1] == ' ' || i > 0 && title[i-1] == ' ' {
				width = 1
			}
		case 0xc2, 0xe2: // · « », and – — • ›
			for _, sep := range wideSeparators {
				if strings.HasPrefix(title[i:], sep) {
					width = len(sep)
					break
				}
			}
		}
		if width == 0 {
			i++
			continue
		}
		if !emit(i) {
			return
		}
		i += width
		start = i
	}
	emit(len(title))
}

var wideSeparators = []string{"·", "«", "»", "–", "—", "•", "›"}
