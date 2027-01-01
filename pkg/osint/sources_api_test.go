package osint

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
)

// route answers by the first path (or, with a leading "?", query) fragment in
// the request URL, and with 418 when none matches.
func route(pairs ...string) roundTrip {
	return func(r *http.Request) (int, string) {
		for i := 0; i+1 < len(pairs); i += 2 {
			if strings.Contains(r.URL.String(), pairs[i]) {
				return http.StatusOK, pairs[i+1]
			}
		}
		return http.StatusTeapot, ""
	}
}

func requestBody(r *http.Request) string {
	b, _ := io.ReadAll(r.Body)
	return string(b)
}

func repeated(n int, item string) string {
	return strings.TrimSuffix(strings.Repeat(item+",", n), ",")
}

func TestAPISourceAnswers(t *testing.T) {
	const key = "k"
	for _, tc := range []struct {
		name, key string
		answer    roundTrip
		want      string
		err       string
	}{
		{"apisguru", "", route(
			"/v2/example.com.json", `{"apis":{
				"example.com:a":{"preferred":"1","versions":{"1":{"info":{"contact":{"url":"https://dev.example.com"}},"swaggerUrl":"https://api.apis.guru/v2/specs/example.com/a/1/openapi.json"}}},
				"example.com:b":{"swaggerUrl":"https://spec.example.com/openapi.json"}}}`,
			"/v2/specs/example.com/a", `{"servers":[{"url":"https://{region}.api.example.com/v1"}]}`), "api dev spec", ""},
		{"apisguru", "", func(*http.Request) (int, string) { return 404, "<html>" }, "", ""},
		{"apisguru", "", route("", `<html>`), "", "invalid character"},
		{"arquivo", "", route("", `{"url": "http://old.example.com/x"}`+"\n"+`{"url": "https://www.example.com/"}`+"\n"), "old www", ""},
		{"arquivo", "", route("", ""), "", ""},
		{"arquivo", "", route("", "<!DOCTYPE html>too busy"), "", "not a capture list"},
		{"criminalip", key, route(
			"/v1/domain/reports", `{"status":200,"data":{"reports":[{"scan_id":12,"url":"https://app.example.com"},{"scan_id":13,"url":"https://other.net"}]}}`,
			"/v2/domain/report/12", `{"status":200,"data":{"links":[{"url":"https://login.example.com/x"}],"cookies":[{"domain":".example.com"}]}}`), "app login", ""},
		{"criminalip", key, route("", `{"status":403,"message":"check access failed","data":{}}`), "", "check access failed"},
		{"hunter", key, route("", `{"data":{"emails":[{"value":"a@mail.example.com","sources":[{"domain":"blog.example.com","uri":"http://blog.example.com/x"}]}]}}`), "blog mail", ""},
		{"hunter", key, route("", `{}`), "", "no data"},
		{"hunterhow", key, route("", `{"code":200,"data":{"total":1,"list":[{"domain":"a.example.com"}]}}`), "a", ""},
		{"hunterhow", key, route("", `{"code":401,"data":null,"message":"Token expired"}`), "", "Token expired"},
		{"jsmon", key, route("page=1", `{"page":1,"total_pages":2,"subdomains":["a.example.com"]}`, "page=2", `{"page":2,"total_pages":2,"subdomains":["b.example.com"]}`), "a b", ""},
		{"jsmon", key, func(*http.Request) (int, string) { return 404, "" }, "", ""},
		{"jsmon", key, func(r *http.Request) (int, string) {
			if strings.HasSuffix(r.URL.RawQuery, "=1") {
				return 200, `{"page":1,"total_pages":2,"subdomains":["a.example.com"]}`
			}
			return 403, ""
		}, "a", "quota"},
		{"otilabs", key, route("p.rapidapi.com", `{"subdomains":["a.example.com"],"live":[{"host":"b.example.com"}],"count":1,"returned":1}`), "a b", ""},
		{"otilabs", "oti_x", route("//oti-labs.com", `{"subdomains":["a.example.com"],"count":9,"returned":1}`), "a", "there are more"},
		{"otilabs", key, route("", `{"subdomains":[],"sources_used":["ct: enriching"]}`), "", "ask again later"},
		{"securityscorecard", key, func(r *http.Request) (int, string) {
			if strings.Contains(requestBody(r), `"page":0`) {
				return 200, `{"entries":[` + repeated(50, `{"domain":"a.example.com"}`) + `]}`
			}
			return 200, `{"entries":[{"domain":"b.example.com"}]}`
		}, "a b", ""},
		{"securityscorecard", key, route("", `{"entries":[`+repeated(50, `{"domain":"a.example.com"}`)+`]}`), "a", "repeats"},
		{"securityscorecard", key, route("", `{"error":{}}`), "", "no domain list"},
		{"sherlockeye", key, route("", `{"success":true,"data":{"results":[{"attributes":{"domain":"a.example.com"}},{"attributes":{"link":"https://b.example.com/x"}}]}}`), "a b", ""},
		{"sherlockeye", key, route("", `{"success":false,"message":"no balance"}`), "", "no balance"},
		{"subdomainapi", "", route("", `{"domain":"example.com","count":1,"total":1,"subdomains":["a.example.com"]}`), "a", ""},
		{"subdomainapi", "", route("", `{"count":1,"total":5,"subdomains":["a.example.com"]}`), "a", "there are more"},
		{"subdomainapi", "", route("", `{"error":"slow down"}`), "", "no subdomain list"},
		{"tomba", "id:secret", route("", `{"data":{"emails":[{"email":"a@example.com","sources":[{"website_url":"careers.example.com"}]}]}}`), "careers", ""},
		{"tomba", key, route("", ""), "", "<key>:<secret>"},

		{"netlas", key, route("domains_count", `{"count":1}`, "download", `[{"data":{"domain":"a.example.com"}}]`), "a", ""},
		{"netlas", key, route("domains_count", `{"count":0}`), "", ""},
		{"netlas", key, route("domains_count", `{"detail":"x"}`), "", "no count"},
		{"onyphe", key, func(r *http.Request) (int, string) {
			if strings.Contains(r.URL.RawQuery, "resolver") {
				return 200, `{"error":0,"results":[{"hostname":["a.example.com","b.example.com"]}],"max_page":"1"}`
			}
			return 200, `{"error":0,"results":[{"subject":{"altname":["c.example.com"]}}],"max_page":1}`
		}, "a b c", ""},
		{"onyphe", key, route("", `{"error":7,"text":"rate limit reached","results":[]}`), "", "rate limit reached"},
		{"shodan", key, route(
			"/dns/domain/", `{"domain":"example.com","subdomains":["a","_dmarc"],"data":[{"type":"CNAME","value":"lb.example.com"}],"more":false}`,
			"query=hostname", `{"total":1,"matches":[{"hostnames":["b.example.com"]}]}`,
			"query=ssl", `{"total":1,"matches":[{"ssl":{"cert":{"subject":{"CN":"*.c.example.com"}}}}]}`), "_dmarc a b c lb", ""},
		{"shodan", key, func(*http.Request) (int, string) { return 401, "" }, "", "HTTP 401"},
		{"whoisxmlapi", key, route("searchAfter=n1", `{"result":{"records":[{"domain":"b.example.com"}],"nextPageSearchAfter":""}}`,
			"", `{"result":{"records":[{"domain":"a.example.com"}],"nextPageSearchAfter":"n1"}}`), "a b", ""},
		{"whoisxmlapi", key, route("", `{"code":403,"messages":"x"}`), "", "no result"},
		{"zoomeyeapi", "zoomeye.ai:k", route("//api.zoomeye.ai/", `{"code":60000,"total":1,"data":[{"domain":"example.com","hostname":"a.example.com","ssl":"DNS:b.example.com, DNS:c.example.com"}]}`), "a b c", ""},
		{"zoomeyeapi", "zoomeye.ai:k", route("", `{"code":50000,"message":"no credits"}`), "", "no credits"},
		{"zoomeyeapi", key, route("", ""), "", "<host>:<key>"},
	} {
		var keys []string
		if tc.key != "" {
			keys = []string{tc.key}
		}
		got, err := askSource(t, tc.name, keys, tc.answer)
		var want []string
		for _, h := range strings.Fields(tc.want) {
			want = append(want, h+".example.com")
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: hosts = %v, want %v", tc.name, got, want)
		}
		if (tc.err == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.err)
		}
	}
}

// Every one of these sources must report a refusal, not an empty result.
func TestAPISourcesReportRefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, s := range apiSources {
			for _, code := range []int{401, 403, 429, 503} {
				got, err := askSource(t, s.name, []string{"a:b"}, func(*http.Request) (int, string) { return code, `{"error":"no"}` })
				if err == nil || len(got) > 0 {
					t.Errorf("%s: HTTP %d gave %v, %v", s.name, code, got, err)
				}
			}
		}
	})
}

func TestHarvesterKeysStayOutOfTheURL(t *testing.T) {
	inURL := []string{"hunterhow", "shodan", "whoisxmlapi"} // their APIs take it nowhere else
	for _, s := range apiSources {
		_, _ = askSource(t, s.name, []string{"ident:sekret"}, func(r *http.Request) (int, string) {
			if strings.Contains(r.URL.String(), "sekret") != slices.Contains(inURL, s.name) {
				t.Errorf("%s asks %s", s.name, r.URL)
			}
			return 500, ""
		})
	}
}

// A full page is a hidden rest: the next round leaves out the hosts seen.
func TestArquivoExcludesSeenHosts(t *testing.T) {
	var filters []string
	got, err := askSource(t, "arquivo", nil, func(r *http.Request) (int, string) {
		filters = append(filters, r.URL.Query().Get("filter"))
		if len(filters) == 1 {
			return 200, strings.Repeat(`{"url":"https://www.example.com/"}`+"\n", 10000)
		}
		return 200, `{"url":"https://z.example.com/"}`
	})
	if err != nil || !slices.Equal(got, []string{"www.example.com", "z.example.com"}) {
		t.Fatalf("got %v, %v", got, err)
	}
	if want := []string{`!~url:^https?://(example[.]com)[/:]`, `!~url:^https?://(example[.]com|www[.]example[.]com)[/:]`}; !slices.Equal(filters, want) {
		t.Errorf("filters = %q", filters)
	}
}

func TestCensysSendsPageToken(t *testing.T) {
	got, err := askSource(t, "censys", []string{"pat:org"}, func(r *http.Request) (int, string) {
		if r.Header.Get("Authorization") != "Bearer pat" || r.Header.Get("X-Organization-ID") != "org" {
			t.Errorf("headers = %v", r.Header)
		}
		var in map[string]any
		_ = json.Unmarshal([]byte(requestBody(r)), &in)
		page := func(host, next string) (int, string) {
			return 200, fmt.Sprintf(`{"result":{"hits":[{"certificate_v1":{"resource":{"names":[%q]}}}],"next_page_token":%q}}`, host, next)
		}
		if in["page_token"] == "t2" {
			return page("*.b.example.com", "")
		}
		return page("a.example.com", "t2")
	})
	if err != nil || !slices.Equal(got, []string{"a.example.com", "b.example.com"}) {
		t.Errorf("got %v, %v", got, err)
	}
}

// Free plans refuse a large page: ask for the small one, then say what is missing.
func TestFreePlanFallbacks(t *testing.T) {
	got, err := askSource(t, "hunter", []string{"k"}, func(r *http.Request) (int, string) {
		if v := r.URL.Query(); v.Get("limit") != "10" || v.Get("offset") != "0" {
			return 400, `{"errors":[{"id":"pagination_error"}]}`
		}
		return 200, `{"data":{"emails":[` + repeated(10, `{"sources":[{"domain":"a.example.com"}]}`) + `]}}`
	})
	if !slices.Equal(got, []string{"a.example.com"}) || statusCode(err) != 400 {
		t.Errorf("hunter: %v, %v", got, err)
	}
	got, err = askSource(t, "netlas", []string{"k"}, func(r *http.Request) (int, string) {
		switch {
		case r.Method == http.MethodGet:
			return 200, `{"count":5000}`
		case !strings.Contains(requestBody(r), `"size":200`):
			return 403, ""
		}
		return 200, `[{"data":{"domain":"a.example.com"}}]`
	})
	if !slices.Equal(got, []string{"a.example.com"}) || err == nil || err.Error() != "read 200 of 5000 names" {
		t.Errorf("netlas: %v, %v", got, err)
	}
}

func TestScanMalware(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		shed := 0
		got, err := askSource(t, "scanmalware", nil, func(r *http.Request) (int, string) {
			switch {
			case strings.Contains(r.URL.Path, "/ct/dns/"):
				if shed++; shed == 1 {
					return 200, `{"subdomains":[],"degraded":true,"degraded_reason":"back_pressure"}`
				}
				return 200, `{"subdomains":["a.example.com"],"subdomains_unresolved":["b.example.com"],"nameserver_hosts":["ns.example.com"]}`
			case strings.Contains(r.URL.Path, "/hosts/"):
				return 200, `{"subdomains":["c.example.com"],"truncated":{"observed":true}}`
			}
			return 200, `{"results":[{"url":"https://d.example.com/","final_url":"https://example.net/"}]}`
		})
		want := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "ns.example.com"}
		if !slices.Equal(got, want) || err == nil || !strings.Contains(err.Error(), "there are more") || shed != 2 {
			t.Errorf("got %v, %v after %d asks", got, err, shed)
		}
	})
}
