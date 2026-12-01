package redact

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestEndpointURL(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string   // exact result when non-empty
		keep    []string // substrings the result must contain
		dropped []string // substrings the result must not contain
	}{
		{
			name:    "path query fragment and userinfo",
			in:      "https://FAKE-USER:FAKE-PASS-0001@hooks.example.test/api/webhooks/1/FAKE-HOOK-TOKEN-0001?wait=true&key=FAKE-KEY-0001#FAKE-FRAGMENT",
			keep:    []string{"https://", "hooks.example.test"},
			dropped: []string{"FAKE-USER", "FAKE-PASS-0001", "webhooks", "FAKE-HOOK-TOKEN-0001", "wait=true", "FAKE-KEY-0001", "FAKE-FRAGMENT"},
		},
		{
			name:    "port is kept",
			in:      "http://127.0.0.1:8443/botFAKE-BOT-TOKEN-0001/sendMessage",
			keep:    []string{"http://", "127.0.0.1:8443"},
			dropped: []string{"FAKE-BOT-TOKEN-0001", "sendMessage"},
		},
		{
			name:    "query only",
			in:      "https://api.example.test/report?apikey=FAKE-VT-KEY-0001&domain=example.com",
			keep:    []string{"api.example.test"},
			dropped: []string{"FAKE-VT-KEY-0001", "apikey", "report"},
		},
		{name: "not a url", in: "not a url", want: "<redacted-url>"},
		{name: "empty", in: "", want: "<redacted-url>"},
		{name: "unparseable", in: "http://[::1/api/webhooks/1/FAKE-HOOK-TOKEN-0001", want: "<redacted-url>"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EndpointURL(tt.in)
			if tt.want != "" && got != tt.want {
				t.Errorf("EndpointURL(%q) = %q, want %q", tt.in, got, tt.want)
			}
			for _, s := range tt.keep {
				if !strings.Contains(got, s) {
					t.Errorf("EndpointURL(%q) = %q, missing %q", tt.in, got, s)
				}
			}
			for _, s := range tt.dropped {
				if strings.Contains(got, s) {
					t.Errorf("EndpointURL(%q) = %q, still contains %q", tt.in, got, s)
				}
			}
		})
	}
}

func TestURLError(t *testing.T) {
	const rawURL = "https://hooks.example.test/api/webhooks/1/FAKE-HOOK-TOKEN-0001?wait=true"
	newURLError := func(inner error) *url.Error {
		return &url.Error{Op: "Post", URL: rawURL, Err: inner}
	}

	assertRedacted := func(t *testing.T, got error) {
		t.Helper()
		if got == nil {
			t.Fatal("URLError returned nil for a non-nil error")
		}
		msg := got.Error()
		for _, want := range []string{"hooks.example.test", "refused"} {
			if !strings.Contains(msg, want) {
				t.Errorf("message %q is missing %q", msg, want)
			}
		}
		for _, secret := range []string{"FAKE-HOOK-TOKEN-0001", "wait=true"} {
			if strings.Contains(msg, secret) {
				t.Errorf("message %q still contains %q", msg, secret)
			}
		}
	}

	t.Run("nil stays nil", func(t *testing.T) {
		if got := URLError(nil); got != nil {
			t.Errorf("URLError(nil) = %v, want nil", got)
		}
	})

	t.Run("error without a url.Error is returned as is", func(t *testing.T) {
		plain := errors.New("boom")
		if got := URLError(plain); got != plain { //nolint:errorlint // identity check: must be plain itself, not a copy or wrapper
			t.Errorf("URLError(plain) = %v, want the same error value", got)
		}
	})

	t.Run("url.Error is redacted", func(t *testing.T) {
		assertRedacted(t, URLError(newURLError(errors.New("dial tcp: refused"))))
	})

	t.Run("wrapped url.Error is redacted", func(t *testing.T) {
		wrapped := fmt.Errorf("telebot: %w", newURLError(errors.New("dial tcp: refused")))
		assertRedacted(t, URLError(wrapped))
	})

	t.Run("the inner error stays in the chain", func(t *testing.T) {
		got := URLError(newURLError(context.DeadlineExceeded))
		if !errors.Is(got, context.DeadlineExceeded) {
			t.Errorf("errors.Is(%v, context.DeadlineExceeded) = false, want true", got)
		}
		if strings.Contains(got.Error(), "FAKE-HOOK-TOKEN-0001") {
			t.Errorf("message %q still contains the token", got.Error())
		}
	})

	t.Run("the original error is not modified", func(t *testing.T) {
		orig := newURLError(errors.New("dial tcp: refused"))
		_ = URLError(orig)
		if orig.URL != rawURL {
			t.Errorf("original url.Error was rewritten in place: %q", orig.URL)
		}
	})
}
