package osint

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGitHubSource(t *testing.T) {
	item := func(repo, sha, fragment string) string {
		return fmt.Sprintf(`{"sha":%q,"html_url":"https://github.com/%s/blob/abc/dir/f%%20x.js","text_matches":[{"fragment":%q}]}`, sha, repo, fragment)
	}
	var (
		mu       sync.Mutex
		searches []string
		files    []string
	)
	got, err := askSource(t, "github", []string{"t1,t2"}, func(r *http.Request) (int, string) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Host == "raw.githubusercontent.com" {
			if r.Header.Get("Authorization") != "" {
				t.Error("token sent to the file host")
			}
			files = append(files, r.URL.EscapedPath())
			return http.StatusOK, `var u = "https%3A%2F%2Fraw.example.com%2F", v = "\u002funi.example.com"`
		}
		v := r.URL.Query()
		searches = append(searches, r.Header.Get("Authorization")+" "+v.Get("q")+" "+v.Get("order")+" "+v.Get("page"))
		if v.Get("q") != `"example.com"` {
			return http.StatusOK, `{"total_count":1,"items":[` + item("o/copy", "s1", "lang.example.com") + `]}`
		}
		if v.Get("page") == "11" {
			t.Error("asked past 1,000 results")
		}
		return http.StatusOK, `{"total_count":5000,"items":[` + item("o/r", "s1", "x\na.example.com") + `]}`
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a.example.com", "lang.example.com", "raw.example.com", "uni.example.com"}; !slices.Equal(got, want) {
		t.Errorf("hosts = %v, want %v", got, want)
	}
	if want := []string{"/o/r/abc/dir/f%20x.js"}; !slices.Equal(files, want) {
		t.Errorf("files read = %v, want one copy: %v", files, want)
	}
	// 10 pages in each of three orders, 20 languages and 7 words.
	if len(searches) != 10*3+20+7 {
		t.Errorf("%d searches", len(searches))
	}
	if searches[0] != `Bearer t1 "example.com"  1` || searches[1] != `Bearer t2 "example.com" language:JavaScript  1` ||
		!slices.ContainsFunc(searches, func(s string) bool { return strings.HasSuffix(s, `"example.com" language:C++  1`) }) {
		t.Errorf("searches = %q", searches[:3])
	}
}

// githubAnswer is one answer with headers, which roundTrip cannot give.
type githubAnswer func(token string) (int, string, map[string]string)

func (f githubAnswer) RoundTrip(r *http.Request) (*http.Response, error) {
	code, body, headers := f(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	h := http.Header{}
	for k, v := range headers {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func TestGitHubTokens(t *testing.T) {
	ask := func(keys []string, f githubAnswer) (hosts []string, err error) {
		clear(githubTokens)
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		err = fetchGitHub(ctx, &sourceQuery{domain: "example.com", keys: keys, pace: &pacer{}, http: &http.Client{Transport: f},
			emit: func(h string) { hosts = append(hosts, h) }})
		return hosts, err
	}
	const found = `{"total_count":1,"items":[{"text_matches":[{"fragment":"a.example.com"}]}]}`

	// A revoked token and a limited one give way to the third.
	var sent []string
	hosts, err := ask([]string{"revoked", "limited", "good"}, func(token string) (int, string, map[string]string) {
		sent = append(sent, token)
		switch token {
		case "revoked":
			return http.StatusUnauthorized, `{"message":"Bad credentials"}`, nil
		case "limited":
			return http.StatusForbidden, `{"message":"You have exceeded a secondary rate limit"}`, nil
		}
		return http.StatusOK, found, nil
	})
	if err != nil || !slices.Equal(hosts, []string{"a.example.com"}) || len(sent) != 3 {
		t.Errorf("hosts = %v, error = %v, tokens = %v", hosts, err, sent)
	}

	// Every token limited past the deadline: an error at once, no waiting.
	calls := 0
	_, err = ask([]string{"a", "b"}, func(string) (int, string, map[string]string) {
		calls++
		return http.StatusForbidden, `{}`, map[string]string{"X-Ratelimit-Remaining": "0",
			"X-Ratelimit-Reset": strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)}
	})
	if !errors.Is(err, errGitHubLimit) || calls != 2 {
		t.Errorf("error = %v after %d calls", err, calls)
	}

	if _, err = ask([]string{"a"}, func(string) (int, string, map[string]string) {
		return http.StatusUnauthorized, `{}`, nil
	}); err == nil || !strings.Contains(err.Error(), "refused every token") {
		t.Errorf("error = %v", err)
	}
	if _, err = ask([]string{"a"}, func(string) (int, string, map[string]string) {
		return http.StatusForbidden, `{"message":"Resource not accessible"}`, nil
	}); statusCode(err) != http.StatusForbidden || !strings.Contains(err.Error(), "not accessible") {
		t.Errorf("error = %v", err)
	}
}

// A token that one domain found used up or revoked is not tried for the next.
func TestGitHubTokensShared(t *testing.T) {
	clear(githubTokens)
	reset := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	sent := map[string]int{}
	for range 2 {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		err := fetchGitHub(ctx, &sourceQuery{domain: "example.com", keys: []string{"revoked", "used", "good"}, pace: &pacer{}, emit: func(string) {},
			http: &http.Client{Transport: githubAnswer(func(token string) (int, string, map[string]string) {
				sent[token]++
				switch token {
				case "revoked":
					return http.StatusUnauthorized, `{}`, nil
				case "used":
					return http.StatusForbidden, `{}`, map[string]string{"X-Ratelimit-Remaining": "0", "X-Ratelimit-Reset": reset}
				}
				return http.StatusOK, `{"total_count":0,"items":[]}`, nil
			})}})
		cancel()
		if err != nil {
			t.Error(err)
		}
	}
	if sent["revoked"] != 1 || sent["used"] != 1 || sent["good"] != 2 {
		t.Errorf("requests by token = %v", sent)
	}
}

func TestGitHubTokenRest(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tok := &githubToken{}
	for _, tt := range []struct {
		headers map[string]string
		limited bool
		want    time.Duration
	}{
		{map[string]string{"Retry-After": "30"}, true, 30 * time.Second},
		{map[string]string{"X-Ratelimit-Remaining": "0", "X-Ratelimit-Reset": "1800000050"}, false, 51 * time.Second},
		{nil, true, time.Minute},
		{nil, true, 2 * time.Minute},
	} {
		h := http.Header{}
		for k, v := range tt.headers {
			h.Set(k, v)
		}
		if tok.rest(h, tt.limited, now); tok.resting.Sub(now) != tt.want {
			t.Errorf("%v: rests %v, want %v", tt.headers, tok.resting.Sub(now), tt.want)
		}
	}
}
