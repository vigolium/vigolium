package harvester

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/pkg/utils"
)

func harvest(h *Harvester, domains ...string) []string {
	var urls []string
	for u := range h.Harvest(context.Background(), domains) {
		urls = append(urls, u)
	}
	slices.Sort(urls)
	return urls
}

func reconOptions() Options {
	return Options{PerShape: -1, MaxURLs: -1, CDXMaxRows: -1, CCCollections: -1, OnlyDomain: true, Exhaustive: true}
}

func TestGroupDomains(t *testing.T) {
	assert.Equal(t, []group{
		{domain: "a.test", below: []string{"x.y.a.test", "y.a.test"}},
		{domain: "w.b.test"},
		{domain: "nota.test"},
	}, groupDomains([]string{"x.y.a.test", "w.b.test", "a.test", "nota.test", "y.a.test"}))
}

func TestPathExtension(t *testing.T) {
	for _, p := range []string{"", "/", "/a", "/a.js", "/a.b/c", "/a.b/c.PNG", "/a.tar.gz", "/a.", "/a..js", "/a.js/", "/a.js?x=1.css",
		"/a.js#x", "/a.é", "/.git", "/v1.2/x.min.js", "https://a.test", "https://a.test/x.php?y", "/a.b-c.css", "/a.js;v=1", "/a.\n"} {
		assert.Equal(t, utils.GetExtensionOfPath(p), pathExtension(p), "%q", p)
	}
}

func FuzzPathExtension(f *testing.F) {
	f.Add("/a.b/c.tar.gz?x.y#z")
	f.Fuzz(func(t *testing.T, p string) {
		if want, got := utils.GetExtensionOfPath(p), pathExtension(p); want != got {
			t.Errorf("%q: %q, want %q", p, got, want)
		}
	})
}

// cdxArchive answers index, robots.txt and replay requests for a few hosts, as
// the Wayback Machine does, and counts the index queries by domain.
type cdxArchive struct {
	hosts   map[string]int // pages
	order   []string       // of the hosts in the index
	cut     int            // when set, answers end without a key after so many rows
	mu      sync.Mutex
	asked   []string
	history []string
}

func (s *cdxArchive) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	switch host, robots := strings.CutSuffix(target, "/robots.txt"); {
	case strings.Contains(r.URL.Path, "id_/"):
		_, name, _ := strings.Cut(r.URL.Path, "id_/")
		_, _ = fmt.Fprintf(w, "Disallow: /hidden\nfetch('/api/of-%s')", strings.NewReplacer("https:", "", "/", "", ".", "-").Replace(name))
	case robots:
		s.mu.Lock()
		s.history = append(s.history, host)
		s.mu.Unlock()
		if s.hosts[host] > 0 && host != "b.example.com" {
			_, _ = fmt.Fprintf(w, "https://%s/robots.txt 2020\n", host)
		}
	default:
		domain := strings.TrimSuffix(strings.TrimPrefix(target, "*."), "/*")
		s.mu.Lock()
		s.asked = append(s.asked, domain)
		s.mu.Unlock()
		n := 0
		for _, h := range s.order {
			if !underDomain(h, domain) {
				continue
			}
			for i := range s.hosts[h] {
				if n++; s.cut > 0 && n > s.cut {
					return
				}
				_, _ = fmt.Fprintf(w, "https://%s/p%d.js 2020 application/javascript 200\n", h, i)
			}
			if h != "b.example.com" {
				_, _ = fmt.Fprintf(w, "https://%s/robots.txt 2020 text/plain 200\n", h)
			}
		}
	}
}

// unpaced takes the waits for the service's rate limits out of h.
func unpaced(h *Harvester) *Harvester {
	c := h.sources[0].(*WaybackSource).client
	c.queries, c.replays = nil, nil
	return h
}

func waybackAt(url string) *WaybackSource {
	s := NewWaybackSource()
	s.client.baseURL = url
	s.client.retryDelay, s.client.maxBackoff = time.Millisecond, time.Millisecond
	return s
}

// Names below an asked domain take part in its query, unless the index may have
// ended before them. Either way everything asked for one by one is there.
func TestWayback_OneQueryForAGroup(t *testing.T) {
	names := []string{"b.example.com", "example.com", "x.c.example.com", "a.example.com", "c.example.com"}
	for _, tt := range []struct {
		name  string
		cut   int
		asked []string
	}{
		{"whole index", 0, []string{"example.com", "c.example.com", "x.c.example.com"}},
		{"index cut short", 45, []string{"example.com", "b.example.com", "c.example.com", "x.c.example.com"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			archive := &cdxArchive{cut: tt.cut, order: []string{"example.com", "a.example.com", "b.example.com", "c.example.com"},
				hosts: map[string]int{"example.com": 30, "a.example.com": 10, "b.example.com": 5, "c.example.com": 3}}
			at := serve(t, archive.ServeHTTP)

			alone := &cdxArchive{order: archive.order, hosts: archive.hosts}
			aloneAt := serve(t, alone.ServeHTTP)
			var want []string
			for _, n := range names {
				want = append(want, harvest(unpaced(New([]Source{waybackAt(aloneAt)}, time.Minute).WithOptions(reconOptions())), n)...)
			}
			slices.Sort(want)

			h := unpaced(New([]Source{waybackAt(at)}, time.Minute).WithOptions(reconOptions()))
			got := harvest(h, names...)
			assert.Equal(t, slices.Compact(want), got)
			assert.Empty(t, h.Stats().SourceErrors)
			slices.SortFunc(archive.asked, func(a, b string) int { return strings.Compare(indexOrder(a), indexOrder(b)) })
			assert.Equal(t, tt.asked, archive.asked)
			if tt.cut == 0 {
				assert.NotContains(t, archive.history, "b.example.com", "the index has no robots.txt of it")
			}
		})
	}
}

// Common Crawl hears one request at a time, however many domains are asked about.
func TestCommonCrawl_OneRequestAtATime(t *testing.T) {
	var now, most, lists, queries atomic.Int32
	base := ""
	base = serve(t, func(w http.ResponseWriter, r *http.Request) {
		if n := now.Add(1); n > most.Load() {
			most.Store(n)
		}
		defer now.Add(-1)
		time.Sleep(2 * time.Millisecond)
		if r.URL.Path == "/info" {
			lists.Add(1)
			_, _ = fmt.Fprintf(w, `[{"id":"CC-MAIN-1","cdx-api":"%s/a"},{"id":"CC-MAIN-0","cdx-api":"%s/b"}]`, base, base)
			return
		}
		queries.Add(1)
		domain := strings.TrimPrefix(r.URL.Query().Get("url"), "*.")
		if r.URL.Path == "/b" && domain == "0.test" {
			w.WriteHeader(http.StatusBadGateway) // so x.0.test is asked about itself
			return
		}
		_, _ = fmt.Fprintf(w, `{"url":"https://%s%s"}`+"\n", domain, r.URL.Path)
	})
	s := NewCommonCrawlSource()
	s.indexURL = base + "/info"
	domains := []string{"x.0.test"}
	for i := range 10 {
		domains = append(domains, strconv.Itoa(i)+".test")
	}
	h := New([]Source{s}, time.Minute).WithOptions(reconOptions())
	got := harvest(h, domains...)
	assert.EqualValues(t, 1, most.Load())
	assert.EqualValues(t, 1, lists.Load())
	assert.EqualValues(t, 2*10+(retryAttempts-1)+1, queries.Load())
	assert.Len(t, got, 2*10)
	assert.Contains(t, got, "https://x.0.test/b")
	assert.Len(t, h.Stats().SourceErrors, 1)
}

func TestArquivoAndURLScan_AskBelowWhenPartial(t *testing.T) {
	for _, partial := range []bool{false, true} {
		var mu sync.Mutex
		var asked []string
		at := serve(t, func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			domain := strings.TrimPrefix(q.Get("q"), "page.domain:")
			if cdx := q.Get("url"); cdx != "" {
				domain = strings.TrimSuffix(strings.TrimPrefix(cdx, "*."), "/*")
			}
			mu.Lock()
			asked = append(asked, domain)
			mu.Unlock()
			if partial && domain == "example.com" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if q.Get("q") != "" {
				_, _ = fmt.Fprintf(w, `{"results":[{"page":{"url":"https://a.example.com/u"},"sort":[1]}],"total":1}`)
				return
			}
			_, _ = fmt.Fprintln(w, `{"url":"https://a.example.com/q"}`)
		})
		aq, us := NewArquivoSource(), NewURLScanSource("")
		aq.baseURL, us.baseURL = at, at
		h := New([]Source{aq, us}, time.Minute).WithOptions(reconOptions())
		got := harvest(h, "a.example.com", "example.com")
		assert.Equal(t, []string{"https://a.example.com/q", "https://a.example.com/u"}, got)
		slices.Sort(asked)
		if partial {
			assert.Equal(t, []string{"a.example.com", "a.example.com", "example.com", "example.com"}, asked)
			assert.Len(t, h.Stats().SourceErrors, 2)
		} else {
			assert.Equal(t, []string{"example.com", "example.com"}, asked)
		}
	}
}

func TestAlienVault_PagesAtOnce(t *testing.T) {
	const pages = 9 // the count names 7 of them
	var now, most atomic.Int32
	s := NewAlienVaultSource("k")
	s.baseURL = serve(t, func(w http.ResponseWriter, r *http.Request) {
		if n := now.Add(1); n > most.Load() {
			most.Store(n)
		}
		defer now.Add(-1)
		time.Sleep(10 * time.Millisecond)
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		_, _ = fmt.Fprintf(w, `{"url_list":[{"url":"https://example.com/%d"}],"has_next":%v,"full_size":%d}`, page, page < pages, 7*alienvaultPageSize)
	})
	urls, errs := drain(s.Run(context.Background(), "example.com"))
	assert.Empty(t, errs)
	assert.Len(t, urls, pages)
	assert.Greater(t, most.Load(), int32(1))
	assert.LessOrEqual(t, most.Load(), int32(alienvaultPagesAtOnce))
}

// endless is a source that never runs out of URLs for a host.
type endless struct{ failWith error }

func (endless) Name() string   { return "endless" }
func (endless) NeedsKey() bool { return false }
func (s endless) Run(ctx context.Context, domain string) <-chan Result {
	return stream(func(results chan<- Result) {
		if s.failWith != nil {
			emit(ctx, results, Result{Source: "endless", Error: s.failWith})
			return
		}
		for i := 0; ctx.Err() == nil; i++ {
			emit(ctx, results, Result{Source: "endless", URL: fmt.Sprintf("https://%s/%d", domain, i)})
		}
	})
}

// A full domain ends its sources, but only once those below it are full too.
func TestHarvest_StopsWhenFull(t *testing.T) {
	o := reconOptions()
	o.MaxURLs = 20
	h := New([]Source{endless{}}, 30*time.Second).WithOptions(o)
	start := time.Now()
	got := harvest(h, "example.com", "a.example.com")
	assert.Less(t, time.Since(start), 20*time.Second)
	assert.Len(t, got, 40)
	assert.Equal(t, []string{LimitMaxURLs}, h.Stats().Limits)
	assert.Empty(t, h.Stats().SourceErrors)
}

func TestHarvest_ReportsTimeLimit(t *testing.T) {
	h := New([]Source{endless{}}, 50*time.Millisecond).WithOptions(reconOptions())
	assert.NotEmpty(t, harvest(h, "a.test", "b.test"))
	st := h.Stats()
	require.Len(t, st.SourceErrors, 1)
	assert.Contains(t, st.SourceErrors[0].Error, "time limit of 50ms")
	assert.Contains(t, st.SourceErrors[0].Error, "1 more domain")
}

func TestHarvest_StopsAskingAnUnreachableSource(t *testing.T) {
	_, dialErr := (&http.Client{Timeout: time.Second}).Get("http://127.0.0.1:1/")
	require.Error(t, dialErr)
	var domains []string
	for i := range 30 {
		domains = append(domains, strconv.Itoa(i)+".test")
	}
	h := New([]Source{endless{failWith: fmt.Errorf("wrapped: %w", dialErr)}}, time.Minute).WithOptions(reconOptions())
	harvest(h, domains...)
	errs := h.Stats().SourceErrors
	require.Len(t, errs, 30, "every domain is accounted for")
	notAsked := 0
	for _, e := range errs {
		if strings.HasPrefix(e.Error, "not asked") {
			notAsked++
		}
	}
	assert.GreaterOrEqual(t, notAsked, 30-maxUnreachable-lanes)

	h = New([]Source{endless{failWith: errors.New("status 403")}}, time.Minute).WithOptions(reconOptions())
	harvest(h, domains...)
	for _, e := range h.Stats().SourceErrors {
		assert.Equal(t, "status 403", e.Error)
	}
}

func TestPacer(t *testing.T) {
	p := &pacer{n: 3, period: 100 * time.Millisecond}
	start := time.Now()
	for range 7 {
		require.NoError(t, p.wait(context.Background(), true))
	}
	assert.GreaterOrEqual(t, time.Since(start), 200*time.Millisecond)

	p.pause(time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	assert.Error(t, p.wait(ctx, false))
}

// The stream client gives up on silence, not on length.
func TestStreamClient(t *testing.T) {
	at := serve(t, func(w http.ResponseWriter, r *http.Request) {
		for range 6 {
			_, _ = fmt.Fprintln(w, "x")
			w.(http.Flusher).Flush()
			time.Sleep(50 * time.Millisecond)
		}
		if r.URL.Path == "/silent" {
			<-r.Context().Done()
		}
	})
	read := func(path string) (int, error) {
		resp, err := newStreamClient(200*time.Millisecond, "").Get(at + path)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		n := 0
		for buf := make([]byte, 64); ; {
			m, err := resp.Body.Read(buf)
			n += m
			if err != nil {
				return n, err
			}
		}
	}
	n, err := read("/")
	assert.Equal(t, 12, n)
	assert.EqualError(t, err, "EOF")
	n, err = read("/silent")
	assert.Equal(t, 12, n)
	assert.ErrorIs(t, err, errStalled)
}

func BenchmarkShaper(b *testing.B) {
	urls := make([]string, 10000)
	for i := range urls {
		urls[i] = fmt.Sprintf("https://www.example.com/section%d/article-%d/index.html?ref=%d&utm_source=x", i%100, i, i)
	}
	for _, perShape := range []int{0, 3} {
		b.Run(fmt.Sprintf("per_shape=%d", perShape), func(b *testing.B) {
			b.ReportAllocs()
			s := newShaper(Options{PerShape: perShape, OnlyDomain: true})
			for i := range b.N {
				s.admit("example.com", urls[i%len(urls)])
			}
		})
	}
}
