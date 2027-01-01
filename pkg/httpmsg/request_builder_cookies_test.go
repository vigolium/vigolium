package httpmsg

import (
	"bytes"
	"testing"
)

// ==================== COOKIE OPERATIONS TESTS ====================

// TestSetCookie tests setting or updating a cookie
func TestSetCookie(t *testing.T) {
	tests := []struct {
		name        string
		request     []byte
		cookieName  string
		cookieValue string
		checkFunc   func([]byte) bool
		wantErr     bool
	}{
		{
			name:        "add cookie to request without cookies",
			request:     []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
			cookieName:  "session",
			cookieValue: "abc123",
			checkFunc: func(result []byte) bool {
				return bytes.Contains(result, []byte("Cookie: session=abc123"))
			},
			wantErr: false,
		},
		{
			name:        "update existing cookie",
			request:     []byte("GET / HTTP/1.1\r\nCookie: session=old\r\n\r\n"),
			cookieName:  "session",
			cookieValue: "new",
			checkFunc: func(result []byte) bool {
				return bytes.Contains(result, []byte("session=new")) &&
					!bytes.Contains(result, []byte("session=old"))
			},
			wantErr: false,
		},
		{
			name:        "add cookie to request with other cookies",
			request:     []byte("GET / HTTP/1.1\r\nCookie: user=john\r\n\r\n"),
			cookieName:  "session",
			cookieValue: "abc123",
			checkFunc: func(result []byte) bool {
				return bytes.Contains(result, []byte("session=abc123")) &&
					bytes.Contains(result, []byte("user=john"))
			},
			wantErr: false,
		},
		{
			name:        "set cookie with URL-encoded value",
			request:     []byte("GET / HTTP/1.1\r\n\r\n"),
			cookieName:  "data",
			cookieValue: "hello%20world",
			checkFunc: func(result []byte) bool {
				// Values are written as-is without double-encoding
				// If value is "hello%20world", it's written as "data=hello%20world"
				return bytes.Contains(result, []byte("data=hello%20world"))
			},
			wantErr: false,
		},
		{
			name:        "set cookie with empty value",
			request:     []byte("GET / HTTP/1.1\r\n\r\n"),
			cookieName:  "empty",
			cookieValue: "",
			checkFunc: func(result []byte) bool {
				return bytes.Contains(result, []byte("empty="))
			},
			wantErr: false,
		},
		{
			name:        "set cookie with special characters",
			request:     []byte("GET / HTTP/1.1\r\n\r\n"),
			cookieName:  "special",
			cookieValue: "a+b=c",
			checkFunc: func(result []byte) bool {
				// Values are written as-is without encoding
				// User must pre-encode values if needed
				return bytes.Contains(result, []byte("special=a+b=c"))
			},
			wantErr: false,
		},
		{
			name:        "malformed request",
			request:     []byte("invalid"),
			cookieName:  "session",
			cookieValue: "abc",
			checkFunc:   nil,
			wantErr:     false, // Returns nil without error
		},
		{
			name:        "nil request",
			request:     nil,
			cookieName:  "session",
			cookieValue: "abc",
			checkFunc:   nil,
			wantErr:     false, // Returns nil without error
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := SetCookie(tt.request, tt.cookieName, tt.cookieValue)
			if (err != nil) != tt.wantErr {
				t.Errorf("SetCookie() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr && tt.checkFunc != nil && !tt.checkFunc(got) {
				t.Errorf("SetCookie() result validation failed\nGot: %s", string(got))
			}
		})
	}
}

// ==================== BENCHMARKS ====================

func BenchmarkSetCookie(b *testing.B) {
	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\nCookie: session=old\r\n\r\n")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = SetCookie(request, "session", "new")
	}
}
