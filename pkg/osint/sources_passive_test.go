package osint

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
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
		{"plan without the list", "securitytrails", []string{"k"}, []reply{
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

func TestCommonCrawlStopsAtRefusal(t *testing.T) {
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
