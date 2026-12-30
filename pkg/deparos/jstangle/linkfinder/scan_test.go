package linkfinder

import (
	"math/rand"
	"os"
	"reflect"
	"strings"
	"testing"
)

var allScans = map[string]*anchoredScan{
	"url": urlScan, "windowOpen": windowOpenScan, "htmlHref": htmlHrefScan, "jsAttribute": jsAttributeScan,
	"jsProperty": jsPropertyScan, "jsVariable": jsVariableScan, "jsHTTP": jsHTTPScan,
}

// scanFragments are the tokens the scanned patterns are made of, plus near
// misses. A space-free alphabet of short pieces makes tokens collide often.
var scanFragments = []string{
	"fetch", "fetch(", "(", ")", "'", "\"", "`", "/", "/a/b", "axios", ".get(", ".post(", "$", "$.", "jquery", "instance",
	"http", "https://x.y/z", "http://a", "http://", "://", "req.open(", "request.open(", "'GET'", "\"POST\"", ",", ", ", "foo", "+", " + ",
	"url", "path", "file", "pathname", ":", "=", "const ", "const", "let ", "let", "var ", "var", "x", "ab1", " ", "\n", "\t", "\r", "\f", "\v",
	"href", "src", "action", "=\"", "xlink:", "data-", "a.b", "='/x'", " = \"./", "= 'https://h", "var a=", "window.open(", "window.", "open(", "<a ", ">", "-", "_", "@", "[", "]", ".", "?a=1", "./",
	".ajax(", ".put(", ".fetch(", ".option(", ".options(", ".delete(", ".patch(", "0", "\\", "{", "}", "|", ";",
	"é", "日本", "\u0130", "\xff", "\xc5", "\xe2\x84", "\x00", "\u00a0",
}

func randomScript(r *rand.Rand) string {
	var b strings.Builder
	for n := r.Intn(16) + 1; n > 0; n-- {
		fragment := scanFragments[r.Intn(len(scanFragments))]
		switch r.Intn(24) {
		case 0, 1, 2, 3:
			fragment = strings.ToUpper(fragment)
		case 4:
			fragment = strings.NewReplacer("s", "\u017f", "k", "\u212a").Replace(fragment)
		case 5:
			fragment = fragment[:r.Intn(len(fragment))+1]
		}
		b.WriteString(fragment)
	}
	return b.String()
}

// checkScans compares every scan with FindAllStringSubmatch on the plain
// pattern: same matches, same groups, same order.
func checkScans(t *testing.T, data string) (matches map[string]int) {
	t.Helper()
	matches = make(map[string]int, len(allScans))
	text := newScanText(data)
	for name, scan := range allScans {
		want := scan.plain.FindAllStringSubmatch(data, -1)
		if got := scan.findAll(text); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s on %q\n got %q\nwant %q", name, data, got, want)
		}
		matches[name] = len(want)
	}
	return matches
}

func TestScansMatchPlainRegex(t *testing.T) {
	rounds := 200000
	if testing.Short() {
		rounds = 30000
	}
	r := rand.New(rand.NewSource(1))
	total := make(map[string]int)
	for range rounds {
		for name, n := range checkScans(t, randomScript(r)) {
			total[name] += n
		}
	}
	for name := range allScans {
		if total[name] == 0 {
			t.Errorf("no random input matched %s", name)
		}
	}
}

func TestScansMatchPlainRegexOnKnownShapes(t *testing.T) {
	for _, data := range []string{
		"", " ", "(", ".get(", "a.get('/x')", "$.get('/x')", "myhttp.get('/x')", "XHTTP.Get(\"/x\")", "axios.get(axios.get('/a'))",
		"axios.get(base + '/p')", "axios.get('/p/' + id + '/q')", "$.post(endpoint, cb)", "xmlRequest.open('GET', '/x')", "req.open(`post`,`/y`)",
		"fetch \n( '/x' )", "prefetch('/x')fetch('/y')", "a.options('/x')", ".get('/x')", "é.get('/x')",
		"varvarvar='/x'", "varlet = './x'", "var='/x'", "var x='/x',let='/y'", "constvar x = 'http://h/p'", "letter = '/x'; var = '/y'",
		"<a data-href=/x src=/y>", "<a hrefhref=/x>", "\nxlink:href='/x'", "href=/x", "<a hrefsrc=/a action=/b>", "<a\tdata@href?x=/y>",
		" href=\n/x\n href=/y", "<a href = \"/x\" href='/y'", "window.open('/x')window.open(\"/y\")", "WINDOW.OPEN('')window.open('/z')",
		"'url': '/a', url: base + '/b', path='/c', pathname : \"/d\", \"FILE\":'/e'", "url:url:'/x'", "https://a/bhttps://c/d http://https://e",
	} {
		checkScans(t, data)
		checkScans(t, "\xff"+data+"\xe2\x84")
		checkScans(t, "ſ"+data+"\u212a")
		checkScans(t, strings.Repeat(data, 3))
	}
}

func FuzzScans(f *testing.F) {
	r := rand.New(rand.NewSource(2))
	for range 200 {
		f.Add(randomScript(r))
	}
	f.Fuzz(func(t *testing.T, data string) { checkScans(t, data) })
}

// TestExtractPathsMatchesPlainRegex compares the whole extraction, with the
// fallback path (which runs the plain patterns) as the reference.
func TestExtractPathsMatchesPlainRegex(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	for range 5000 {
		data := randomScript(r)
		text := newScanText(data)
		got, want := make(map[string]struct{}), make(map[string]struct{})
		for seen, in := range map[*map[string]struct{}]scanText{&got: text, &want: {data: data}} {
			extractUsingURLRegex(in, *seen)
			extractUsingJSPatterns(in, *seen)
			extractUsingHTMLHref(in, *seen)
			extractUsingWindowOpen(in, *seen)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%q\n got %q\nwant %q", data, got, want)
		}
	}
}

// TestScanTriesFewStarts guards the performance property without timing: the
// regex engine is entered at a handful of offsets, also on input built to make
// one word look like many starts.
func TestScanTriesFewStarts(t *testing.T) {
	const n = 20000
	for _, tt := range []struct {
		name, data string
		scan       *anchoredScan
		max        int
	}{
		{"minified code", strings.Repeat("function a(b,c){return b.d(c)?e[1]:{f:g}}", n), jsHTTPScan, 0},
		{"keyword run", strings.Repeat("var", n), jsVariableScan, 2},
		{"mixed keyword run", strings.Repeat("constletvar", n), jsVariableScan, 2},
		{"attribute run without space", strings.Repeat("href", n), jsAttributeScan, 0},
		{"attribute run", " " + strings.Repeat("hrefsrcaction", n), htmlHrefScan, 3},
	} {
		if got := len(tt.scan.starts(newScanText(tt.data).lower)); got > tt.max {
			t.Errorf("%s: %d starts, want at most %d", tt.name, got, tt.max)
		}
	}
}

func BenchmarkExtractPathsBundle(b *testing.B) {
	body := []byte(strings.Repeat(`function a(b){var c=b.x%7||"str";if(b){return c+b.map(function(q){return q*3})}return{url:c}}`+"\n", 2000) +
		`fetch("/api/v1/items")`)
	if path := os.Getenv("BENCH_BODY"); path != "" {
		var err error
		if body, err = os.ReadFile(path); err != nil {
			b.Fatal(err)
		}
	}
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		ExtractPaths(body)
	}
}
