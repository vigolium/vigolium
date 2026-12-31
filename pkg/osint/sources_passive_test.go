package osint

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPassiveSources(t *testing.T) {
	// answer replies by the first entry whose key is part of "METHOD URL".
	type reply struct {
		match string
		code  int
		body  string
	}
	const ok = http.StatusOK
	tests := []struct {
		name, source string
		keys         []string
		replies      []reply
		want         []string
		wantErr      string // part of the error; "" wants none
	}{
		{"pages", "hexawatch", nil, []reply{
			{"cursor=c2", ok, `{"hits":[{"san":"b.example.com"}],"next_cursor":"c2"}`},
			{"api.hexawatch.eu", ok, `{"hits":[{"san":"*.a.example.com"},{"san":"example.com"}],"next_cursor":"c2"}`},
		}, []string{"a.example.com", "b.example.com"}, ""},
		{"plan limit", "hexawatch", nil, []reply{{"", ok, `{"hits":[{"san":"a.example.com"}],"next_cursor":"","upgrade_hint":{"reason":"truncated"}}`}}, []string{"a.example.com"}, "plan limits"},
		{"unknown domain", "hexawatch", nil, []reply{{"", ok, `{"hits":[],"next_cursor":""}`}}, nil, ""},
		{"not an answer", "hexawatch", nil, []reply{{"", ok, `{}`}}, nil, "unexpected answer"},

		{"pages", "subanalyzer", []string{"k"}, []reply{
			{"/domains/example.com", ok, `{"id":"7","status":"completed"}`},
			{"cursor=2", ok, `{"next":null,"results":[{"subdomain":"b.example.com"}]}`},
			{"/scans/7/subdomains", ok, `{"next":"https://subanalyzer.com/api/v1/scans/7/subdomains?cursor=2","results":[{"subdomain":"a.example.com"}]}`},
		}, []string{"a.example.com", "b.example.com"}, ""},
		{"never scanned", "subanalyzer", []string{"k"}, []reply{{"", http.StatusNotFound, `{}`}}, nil, ""},
		{"link elsewhere", "subanalyzer", []string{"k"}, []reply{
			{"/domains/", ok, `{"id":"7"}`},
			{"/scans/", ok, `{"next":"https://evil.example/x","results":[{"subdomain":"a.example.com"}]}`},
		}, []string{"a.example.com"}, "another host"},

		{"answer", "validin", []string{"k"}, []reply{{"/subdomains/example.com?wildcard=true&limit=20000", ok,
			`{"records":{"subdomains":[{"value":"a.example.com"}]},"limited":false,"records_returned":1}`}}, []string{"a.example.com"}, ""},
		{"plan limit", "validin", []string{"k"}, []reply{{"", ok,
			`{"records":{"subdomains":[{"value":"a.example.com"}]},"limited":true,"records_returned":1}`}}, []string{"a.example.com"}, "plan limits"},

		{"both lists", "vantaprism", nil, []reply{
			{"/domain/urls?", ok, `{"data":{"employee_urls":[{"url":"https://sso.example.com/login","machines":3}],"user_urls":[]}}`},
			{"/domain?", ok, `{"data":{"domain":"example.com","subdomains":["a.example.com"]}}`},
		}, []string{"a.example.com", "sso.example.com"}, ""},
		{"unknown domain", "vantaprism", nil, []reply{{"", ok, `{"data":null}`}}, nil, ""},

		{"pages", "whoisfreaks", []string{"k"}, []reply{
			{"page=1", ok, `{"status":true,"current_page":1,"total_pages":2,"subdomains":[{"subdomain":"a.example.com"}]}`},
			{"page=2", ok, `{"status":true,"current_page":2,"total_pages":2,"subdomains":[{"subdomain":"b.example.com"}]}`},
		}, []string{"a.example.com", "b.example.com"}, ""},
		{"refused", "whoisfreaks", []string{"k"}, []reply{{"", ok, `{"status":false,"message":"no credits"}`}}, nil, "no credits"},

		{"without a token", "gitlab", nil, []reply{
			{"/projects?search=example.com", ok, `[{"id":5,"description":"runs a.example.com","default_branch":"main"}]`},
			{"/projects/5/repository/files/README.md/raw?ref=main", ok, "see https:%2F%2Fb.example.com"},
		}, []string{"a.example.com", "b.example.com"}, ""},
		{"READMEs", "gitlab", nil, []reply{
			{"/projects?", ok, `[{"id":5,"default_branch":"a/b","readme_url":"https://gitlab.com/g/p/-/blob/a/b/docs/READ%20ME.rst"},
				{"id":6,"default_branch":"main","readme_url":null}]`},
			{"/projects/5/repository/files/docs%2FREAD%20ME.rst/raw?ref=a%2Fb", ok, "b.example.com"},
		}, []string{"b.example.com"}, ""},
		{"files refused", "gitlab", nil, []reply{
			{"/projects?", ok, `[{"id":5,"description":"a.example.com","default_branch":"main"}]`},
			{"/files/", http.StatusTooManyRequests, ""},
		}, []string{"a.example.com"}, "files: rate limited"},
		{"code search on a free plan", "gitlab", []string{"k"}, []reply{
			{"/projects?", ok, `[]`},
			{"/users?", ok, `[{"id":1,"website_url":"https://me.example.com"}]`},
			{"scope=blobs", http.StatusForbidden, `{}`},
		}, []string{"me.example.com"}, "Premium"},
		{"code search", "gitlab", []string{"k"}, []reply{
			{"/projects?", ok, `[]`}, {"/users?", ok, `[]`},
			{"scope=blobs", ok, `[{"project_id":9,"path":"conf/a b.yml","ref":"abc","data":"x: a.example.com"}]`},
			{"/projects/9/repository/files/conf%2Fa%20b.yml/raw?ref=abc", ok, "y: b.example.com"},
		}, []string{"a.example.com", "b.example.com"}, ""},

		{"answer", "builtwith", []string{"k"}, []reply{{"", ok,
			`{"Results":[{"Result":{"Paths":[{"Domain":"example.com","SubDomain":""},{"Domain":"example.com","SubDomain":"shop"}]}}],"Errors":[]}`}},
			[]string{"shop.example.com"}, ""},
		{"bad key", "builtwith", []string{"k"}, []reply{{"", ok, `{"Errors":[{"Message":"API Key is incorrect","Code":-2}]}`}}, nil, "API Key is incorrect"},

		{"answer", "chaos", []string{"k"}, []reply{{"/dns/example.com/subdomains", ok, `{"domain":"example.com","subdomains":["a","b.c"]}`}},
			[]string{"a.example.com", "b.c.example.com"}, ""},
		{"not an answer", "chaos", []string{"k"}, []reply{{"", ok, `{"error":"x"}`}}, nil, "unexpected answer"},

		{"rows", "hackertarget", nil, []reply{{"/hostsearch/", ok, "example.com,192.0.2.1\na.example.com,192.0.2.2\n"}, {"/reversedns/", ok, "b.example.com,192.0.2.3"}}, []string{"a.example.com", "b.example.com"}, ""},
		{"quota", "hackertarget", nil, []reply{{"", ok, "API count exceeded - Increase Quota with Membership"}}, nil, "API count exceeded"},

		{"answer", "reconeer", []string{"k"}, []reply{{"/api/domain/example.com", ok, `{"subdomains":[{"subdomain":"a.example.com"}]}`}}, []string{"a.example.com"}, ""},

		{"one address fails", "robtex", nil, []reply{
			{"freeapi.robtex.com/pdns/forward/example.com", ok, `{"rrname":"example.com","rrdata":"ns.example.com","rrtype":"NS","time_last":1}
{"rrname":"example.com","rrdata":"192.0.2.1","rrtype":"A","time_last":2}
{"rrname":"example.com","rrdata":"2001:db8::1","rrtype":"AAAA","time_last":3}`},
			{"/pdns/reverse/2001:db8::1", http.StatusBadGateway, ""},
			{"/pdns/reverse/192.0.2.1", ok, `{"rrname":"a.example.com","rrdata":"192.0.2.1","rrtype":"A"}`},
		}, []string{"a.example.com", "ns.example.com"}, "HTTP 502"},
		{"unknown domain", "robtex", []string{"k"}, []reply{{"proapi.robtex.com/pdns/forward/example.com?key=k", ok, "[]\n"}}, nil, ""},

		{"scroll", "securitytrails", []string{"k"}, []reply{
			{"POST https://api.securitytrails.com/v1/domains/list", ok, `{"meta":{"scroll_id":"s1"},"records":[{"hostname":"a.example.com"}]}`},
			{"/v1/scroll/s1", ok, `{"meta":{},"records":[{"hostname":"b.example.com"}]}`},
		}, []string{"a.example.com", "b.example.com"}, ""},
		{"plan without the list", "securitytrails", []string{"free"}, []reply{
			{"/domains/list", http.StatusForbidden, ""},
			{"/domain/example.com/subdomains", ok, `{"meta":{"limit_reached":true},"subdomain_count":9,"subdomains":["a"]}`},
		}, []string{"a.example.com"}, "1 of 9"},

		{"pages", "sitedossier", nil, []reply{
			{"/parentdomain/example.com/101", ok, `Parent domain: example.com <a href="/site/b.example.com">`},
			{"/parentdomain/example.com", ok, `Parent domain: example.com <a href="/site/a.example.com">x</a> <a href="/parentdomain/example.com/101"><b>Show next 100 items</b></a>`},
		}, []string{"a.example.com", "b.example.com"}, ""},
		{"unknown domain", "sitedossier", nil, []reply{{"", http.StatusNotFound, "No data"}}, nil, ""},
		{"bot check", "sitedossier", nil, []reply{{"", ok, "Please enter the text below"}}, nil, "unexpected answer"},

		{"pages", "urlscan", nil, []reply{
			{"search_after=1796144830180%2Cu1", ok, `{"results":[{"page":{"url":"https://b.example.com/x"},"task":{},"sort":[1,"u2"]}],"has_more":false}`},
			{"q=page.apexDomain%3Aexample.com+OR+task.apexDomain%3Aexample.com", ok,
				`{"results":[{"page":{"domain":"a.example.com"},"task":{"domain":"other.net"},"sort":[1796144830180,"u1"]}],"has_more":true}`},
		}, []string{"a.example.com", "b.example.com"}, ""},

		{"pages", "waybackarchive", nil, []reply{
			{"resumeKey=com%2Cexample", ok, "http://b.example.com/%zz?u=%20c.example.com\n"},
			{"showResumeKey=true", ok, "https://a.example.com/" + strings.Repeat("x", 70<<10) + "\nhttp://d.example.com/\n\ncom%2Cexample\n"},
		}, []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}, ""},

		{"refused", "windvane", []string{"k"}, []reply{{"", ok, `{"code":999,"msg":"record not found","data":null}`}}, nil, "record not found"},
		{"answer", "windvane", []string{"k"}, []reply{{"POST ", ok, `{"code":0,"data":{"list":[{"domain":"a.example.com"}],"page_response":{"total":"1","count":"1000"}}}`}}, []string{"a.example.com"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.source+" "+tt.name, func(t *testing.T) {
			got, err := askSource(t, tt.source, tt.keys, func(r *http.Request) (int, string) {
				asked := r.Method + " " + r.URL.String()
				for _, a := range tt.replies {
					if strings.Contains(asked, a.match) {
						return a.code, a.body
					}
				}
				t.Errorf("unexpected request %s", asked)
				return http.StatusTeapot, ""
			})
			if !slices.Equal(got, tt.want) {
				t.Errorf("hosts = %v, want %v", got, tt.want)
			}
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

// A year without the domain, or with a failing index, does not end the search.
func TestCommonCrawlYears(t *testing.T) {
	resetCommonCrawl(t)
	n := 0
	got, err := askSource(t, "commoncrawl", nil, func(r *http.Request) (int, string) {
		if r.URL.Path == "/collinfo.json" {
			var ids []string
			for year := range 100 {
				ids = append(ids, `{"id":"CC-MAIN-20`+string(rune('0'+year/10))+string(rune('0'+year%10))+`-01","cdx-api":"https://index.commoncrawl.org/x"}`)
			}
			return http.StatusOK, "[" + strings.Join(ids, ",") + "]"
		}
		n++
		return []int{http.StatusNotFound, http.StatusGatewayTimeout, http.StatusOK, http.StatusOK, http.StatusOK}[n-1], `{"url":"https://a.example.com/"}`
	})
	if n != 5 || !slices.Equal(got, []string{"a.example.com"}) || statusCode(err) != http.StatusGatewayTimeout {
		t.Errorf("requests = %d, hosts = %v, error = %v", n, got, err)
	}
}

func TestWithKeys(t *testing.T) {
	var sent []string
	_, err := askSource(t, "securitytrails", []string{"bad", "good"}, func(r *http.Request) (int, string) {
		sent = append(sent, r.Header.Get("APIKEY"))
		if r.URL.RawQuery != "" && strings.Contains(r.URL.String(), "bad") {
			t.Errorf("key in URL %s", r.URL)
		}
		if r.Header.Get("APIKEY") == "bad" {
			return http.StatusTooManyRequests, ""
		}
		if r.Method == http.MethodPost {
			if b, _ := io.ReadAll(r.Body); !strings.Contains(string(b), "apex_domain='example.com'") {
				t.Errorf("body = %s", b)
			}
			return http.StatusOK, `{"meta":{"scroll_id":"s"},"records":[{"hostname":"a.example.com"}]}`
		}
		return http.StatusOK, `{"records":[]}`
	})
	// The scroll belongs to the key that began it.
	if err != nil || !slices.Equal(sent, []string{"bad", "good", "good"}) {
		t.Errorf("keys sent = %v, error = %v", sent, err)
	}

	q := &sourceQuery{keys: []string{"a", "b"}}
	boom, calls := errors.New("boom"), 0
	if err := q.withKeys(func(string) error { calls++; return boom }); !errors.Is(err, boom) || calls != 1 {
		t.Errorf("another failure asked %d times, error %v", calls, err)
	}
}

func TestApexOf(t *testing.T) {
	for in, want := range map[string]string{
		"example.com": "example.com", "a.b.example.co.uk": "example.co.uk", "x.github.io": "github.io", "com": "com",
	} {
		if got := apexOf(in); got != want {
			t.Errorf("apexOf(%q) = %q, want %q", in, got, want)
		}
	}
}

// The next key is used once a service says, with status 200, that one is spent.
func TestHackerTargetNextKey(t *testing.T) {
	hosts, err := askSource(t, "hackertarget", []string{"used", "fresh"}, func(r *http.Request) (int, string) {
		if r.Header.Get("X-API-Key") == "used" {
			return http.StatusOK, "API count exceeded"
		}
		return http.StatusOK, "a.example.com,192.0.2.2"
	})
	if err != nil || !slices.Equal(hosts, []string{"a.example.com"}) {
		t.Errorf("got %v, %v", hosts, err)
	}
}

// has_more is false for any search under 10,000 scans, whatever is left to read.
func TestURLScanReadsToTotal(t *testing.T) {
	calls := 0
	hosts, err := askSource(t, "urlscan", nil, func(*http.Request) (int, string) {
		calls++
		return http.StatusOK, fmt.Sprintf(`{"results":[{"page":{"domain":"h%d.example.com"},"sort":[%d]}],"total":2,"has_more":false}`, calls, calls)
	})
	if err != nil || len(hosts) != 2 || calls != 2 {
		t.Errorf("got %v, %v after %d calls", hosts, err, calls)
	}
}

func resetCommonCrawl(t *testing.T) {
	reset := func() { commonCrawl.indexes, commonCrawl.listed, commonCrawl.refusal = nil, time.Time{}, nil }
	reset()
	t.Cleanup(reset)
}

func TestCommonCrawlStopsAtRefusal(t *testing.T) {
	resetCommonCrawl(t)
	calls := 0
	year := time.Now().Year()
	_, err := askSource(t, "commoncrawl", nil, func(r *http.Request) (int, string) {
		if strings.HasSuffix(r.URL.Path, "collinfo.json") {
			return http.StatusOK, fmt.Sprintf(`[{"id":"CC-MAIN-%d-1","cdx-api":"https://i/a"},{"id":"CC-MAIN-%d-1","cdx-api":"https://i/b"}]`, year, year-1)
		}
		calls++
		return http.StatusServiceUnavailable, ""
	})
	if err == nil || calls != 1 {
		t.Errorf("err %v after %d index requests, want one", err, calls)
	}
}

// The list is reported as it arrives, whole wherever it is cut into parts, and an
// answer that breaks off keeps its hosts and is an error.
func TestEmitArchivedStreams(t *testing.T) {
	var list strings.Builder
	want := map[string]bool{}
	for i := 0; list.Len() < 1<<20; i++ {
		h := fmt.Sprintf("h%d.example.com", i)
		want[h] = true
		_, _ = fmt.Fprintf(&list, "https://%s/%s?u=%%2541\n", h, strings.Repeat("x", i%300))
	}
	for _, broken := range []error{nil, io.ErrUnexpectedEOF} {
		pr, pw := io.Pipe()
		early := make(chan struct{})
		go func() {
			half := list.Len() / 2
			_, _ = io.WriteString(pw, list.String()[:half])
			select {
			case <-early:
			case <-time.After(10 * time.Second):
				t.Error("nothing was reported before the end of the answer")
			}
			_, _ = io.WriteString(pw, list.String()[half:])
			_ = pw.CloseWithError(broken)
		}()
		got := map[string]bool{}
		q := &sourceQuery{domain: "example.com", pace: &pacer{}, emit: func(h string) {
			if len(got) == 0 {
				close(early)
			}
			got[h] = true
		}, http: &http.Client{Transport: bodyOf{pr}}}
		tail, err := q.emitArchived(t.Context(), "https://archive.example/")
		if !errors.Is(err, broken) || !maps.Equal(got, want) || !strings.HasSuffix(list.String(), string(tail)) {
			t.Errorf("broken = %v: %d of %d hosts, error %v", broken, len(got), len(want), err)
		}
	}
}

type bodyOf struct{ io.ReadCloser }

func (b bodyOf) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: b.ReadCloser, Request: r}, nil
}

func FuzzDecodeEscapes(f *testing.F) {
	for _, s := range []string{"", "%", "%4", "%zz%41", "%25%32%35%2541%", "a%2Fb%252Fc%25252Fd%2525252F", "%%34%31", "\xff%c3%A9 100%"} {
		f.Add(s)
	}
	escape := regexp.MustCompile(`%[0-9a-fA-F]{2}`)
	f.Fuzz(func(t *testing.T, text string) {
		want := text
		for range 3 {
			want = escape.ReplaceAllStringFunc(want, func(e string) string {
				b, _ := strconv.ParseUint(e[1:], 16, 8)
				return string([]byte{byte(b)})
			})
		}
		if got := decodeEscapes(text); got != want {
			t.Errorf("decodeEscapes(%q) = %q, want %q", text, got, want)
		}
	})
}

// Common Crawl gets one request at a time, whatever the number of domains, lists
// its indexes once, and is left alone after a refusal.
func TestCommonCrawlShared(t *testing.T) {
	resetCommonCrawl(t)
	var running, lists, asked atomic.Int32
	var refuse atomic.Bool
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (int, string) {
		if running.Add(1) > 1 {
			t.Error("parallel requests")
		}
		defer running.Add(-1)
		time.Sleep(time.Millisecond)
		if strings.HasSuffix(r.URL.Path, "collinfo.json") {
			lists.Add(1)
			return http.StatusOK, fmt.Sprintf(`[{"id":"CC-MAIN-%d-1","cdx-api":"https://i/a"}]`, time.Now().Year())
		}
		asked.Add(1)
		if refuse.Load() {
			return http.StatusServiceUnavailable, ""
		}
		return http.StatusOK, `{"url":"https://a.example.com/"}`
	})}
	run := func() (failed int32) {
		var wg sync.WaitGroup
		var n atomic.Int32
		for range 4 {
			wg.Go(func() {
				if err := fetchCommonCrawl(t.Context(), &sourceQuery{domain: "example.com", pace: &pacer{}, http: client, emit: func(string) {}}); err != nil {
					n.Add(1)
				}
			})
		}
		wg.Wait()
		return n.Load()
	}
	if failed := run(); failed != 0 || lists.Load() != 1 || asked.Load() != 4 {
		t.Errorf("%d failed, %d lists, %d searches", failed, lists.Load(), asked.Load())
	}
	refuse.Store(true)
	if failed := run(); failed != 4 || asked.Load() != 5 {
		t.Errorf("after a refusal: %d failed, %d searches", failed, asked.Load()-4)
	}
}

func TestNumberedPages(t *testing.T) {
	read := func(end int) (pages []int, err error) {
		var mu sync.Mutex
		err = (&sourceQuery{}).numberedPages(2, 5, errMorePages(5), func(_ *sourceQuery, page int) (int, error) {
			mu.Lock()
			defer mu.Unlock()
			pages = append(pages, page)
			if page == end {
				return 0, errDone
			}
			return 9, nil
		})
		slices.Sort(pages)
		return pages, err
	}
	if pages, err := read(0); !slices.Equal(pages, []int{1, 2, 3, 4, 5}) || err == nil || !strings.Contains(err.Error(), "more results") {
		t.Errorf("pages %v, error %v", pages, err)
	}
	if pages, err := read(1); len(pages) != 1 || err != nil {
		t.Errorf("empty first page: pages %v, error %v", pages, err)
	}
}

// The next domain does not ask for the list that the key's plan lacks.
func TestSecurityTrailsRemembersPlan(t *testing.T) {
	securityTrailsNoList.Clear()
	lists := 0
	for range 2 {
		got, err := askSource(t, "securitytrails", []string{"plan"}, func(r *http.Request) (int, string) {
			if r.Method == http.MethodPost {
				lists++
				return http.StatusForbidden, ""
			}
			return http.StatusOK, `{"subdomains":["a"]}`
		})
		if err != nil || !slices.Equal(got, []string{"a.example.com"}) {
			t.Errorf("got %v, %v", got, err)
		}
	}
	if lists != 1 {
		t.Errorf("asked for the list %d times", lists)
	}
}

func BenchmarkDecodeEscapes(b *testing.B) {
	text := strings.Repeat("https://a.example.com/a/path%20with/some?query=1&u=https%253A%252F%252Fq.example.com\n", 10000)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	for b.Loop() {
		decodeEscapes(text)
	}
}

// One address that times out does not keep the others from being asked.
func TestRobtexTimeoutGoesOn(t *testing.T) {
	var asked atomic.Int32
	client := &http.Client{Timeout: 50 * time.Millisecond, Transport: slowPath{"/reverse/192.0.2.9", roundTrip(func(r *http.Request) (int, string) {
		if strings.Contains(r.URL.Path, "/forward/") {
			var b strings.Builder
			for i := range 10 {
				_, _ = fmt.Fprintf(&b, `{"rrdata":"192.0.2.%d","rrtype":"A","time_last":%d}`+"\n", i, i)
			}
			return http.StatusOK, b.String()
		}
		asked.Add(1)
		return http.StatusOK, "[]"
	})}}
	err := fetchRobtex(t.Context(), &sourceQuery{domain: "example.com", keys: []string{"k"}, pace: &pacer{}, http: client, emit: func(string) {}})
	if asked.Load() != 9 || err == nil {
		t.Errorf("%d other addresses asked, error %v", asked.Load(), err)
	}
}

// slowPath never answers a request for path.
type slowPath struct {
	path string
	next http.RoundTripper
}

func (s slowPath) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.Contains(r.URL.Path, s.path) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	}
	return s.next.RoundTrip(r)
}
