package httpmsg

import "testing"

// TestParseRawRequestSchemeInference locks in how ParseRawRequest resolves the
// scheme for origin-form request lines (no scheme on the request line): explicit
// request-line scheme > well-known Host port > same-origin Origin/Referer header
// > https default.
func TestParseRawRequestSchemeInference(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		wantURL  string
		wantPort int
	}{
		{
			// The reported bug: an http service on a non-standard port whose only
			// scheme signal is a same-origin Referer must not be upgraded to https.
			name:     "referer pins http on non-standard port",
			raw:      "GET /rest/products/search?q=a HTTP/1.1\r\nHost: localhost:3000\r\nReferer: http://localhost:3000/\r\n\r\n",
			wantURL:  "http://localhost:3000/rest/products/search?q=a",
			wantPort: 3000,
		},
		{
			name:     "origin pins http on non-standard port",
			raw:      "GET /api HTTP/1.1\r\nHost: localhost:3000\r\nOrigin: http://localhost:3000\r\n\r\n",
			wantURL:  "http://localhost:3000/api",
			wantPort: 3000,
		},
		{
			// No Origin/Referer signal → keep the https default (unchanged behavior).
			name:     "no origin or referer keeps https default",
			raw:      "GET /api HTTP/1.1\r\nHost: localhost:3000\r\n\r\n",
			wantURL:  "https://localhost:3000/api",
			wantPort: 3000,
		},
		{
			// A Referer to a different host (CORS / external referrer) must be
			// ignored so it can't mislead the scheme.
			name:     "cross-origin referer ignored keeps https default",
			raw:      "GET /api HTTP/1.1\r\nHost: localhost:3000\r\nReferer: http://evil.example/\r\n\r\n",
			wantURL:  "https://localhost:3000/api",
			wantPort: 3000,
		},
		{
			name:     "origin preferred over conflicting referer",
			raw:      "GET /api HTTP/1.1\r\nHost: localhost:3000\r\nReferer: https://localhost:3000/\r\nOrigin: http://localhost:3000\r\n\r\n",
			wantURL:  "http://localhost:3000/api",
			wantPort: 3000,
		},
		{
			name:     "well-known port 80 stays http regardless of referer",
			raw:      "GET /x HTTP/1.1\r\nHost: acme.example:80\r\n\r\n",
			wantURL:  "http://acme.example/x",
			wantPort: 80,
		},
		{
			name:     "well-known port 443 stays https",
			raw:      "GET /x HTTP/1.1\r\nHost: acme.example:443\r\n\r\n",
			wantURL:  "https://acme.example/x",
			wantPort: 443,
		},
		{
			// Non-loopback host, https Referer, non-standard port → https (and the
			// http-service-on-non-standard-port improvement also helps remote hosts).
			name:     "https referer pins https on non-standard port",
			raw:      "GET /x HTTP/1.1\r\nHost: acme.example:8443\r\nReferer: https://acme.example:8443/\r\n\r\n",
			wantURL:  "https://acme.example:8443/x",
			wantPort: 8443,
		},
		{
			// No port on Host + http Referer → default port must follow the scheme.
			name:     "http referer with no host port defaults to port 80",
			raw:      "GET /x HTTP/1.1\r\nHost: acme.example\r\nReferer: http://acme.example/\r\n\r\n",
			wantURL:  "http://acme.example/x",
			wantPort: 80,
		},
		{
			name:     "no signal at all keeps https default",
			raw:      "GET /x HTTP/1.1\r\nHost: acme.example\r\n\r\n",
			wantURL:  "https://acme.example/x",
			wantPort: 443,
		},
		{
			// Opaque origin ("null") must not crash and must not change the default.
			name:     "opaque null origin keeps https default",
			raw:      "POST /x HTTP/1.1\r\nHost: localhost:3000\r\nOrigin: null\r\n\r\n",
			wantURL:  "https://localhost:3000/x",
			wantPort: 3000,
		},
		{
			// Same host but a DIFFERENT port (a :3000 frontend Origin on a request to
			// an :8443 API): the cross-port Origin must be ignored so an HTTPS service
			// on 8443 is not downgraded to http.
			name:     "cross-port origin ignored keeps https default",
			raw:      "GET /x HTTP/1.1\r\nHost: api.example:8443\r\nOrigin: http://api.example:3000\r\n\r\n",
			wantURL:  "https://api.example:8443/x",
			wantPort: 8443,
		},
		{
			name:     "cross-port referer ignored keeps https default",
			raw:      "GET /x HTTP/1.1\r\nHost: api.example:8443\r\nReferer: http://api.example:3000/\r\n\r\n",
			wantURL:  "https://api.example:8443/x",
			wantPort: 8443,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rr, err := ParseRawRequest(tt.raw)
			if err != nil {
				t.Fatalf("ParseRawRequest: %v", err)
			}
			if got := rr.Target(); got != tt.wantURL {
				t.Errorf("Target() = %q, want %q", got, tt.wantURL)
			}
			if svc := rr.Service(); svc == nil {
				t.Fatal("Service() is nil")
			} else if svc.Port() != tt.wantPort {
				t.Errorf("Service().Port() = %d, want %d", svc.Port(), tt.wantPort)
			}
		})
	}
}

// The target of a raw request is its Host header, found by name: not whatever
// header happens to come second, and with or without a space after the colon.
func TestParseRawRequestFindsHostHeaderByName(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		wantHost string
		wantPort int
		wantURL  string
	}{
		{
			name:     "host first (unchanged)",
			raw:      "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantHost: "example.com", wantPort: 443, wantURL: "https://example.com/a",
		},
		{
			name:     "another header before host",
			raw:      "GET /a HTTP/1.1\r\nX-Forwarded-For: 10.0.0.1\r\nHost: example.com\r\n\r\n",
			wantHost: "example.com", wantPort: 443, wantURL: "https://example.com/a",
		},
		{
			name:     "accept before host",
			raw:      "GET /a HTTP/1.1\r\nAccept: */*\r\nUser-Agent: x\r\nHost: example.com:8443\r\n\r\n",
			wantHost: "example.com", wantPort: 8443, wantURL: "https://example.com:8443/a",
		},
		{
			name:     "no space after the colon",
			raw:      "GET /a HTTP/1.1\r\nHost:example.com\r\n\r\n",
			wantHost: "example.com", wantPort: 443, wantURL: "https://example.com/a",
		},
		{
			name:     "extra whitespace around the value",
			raw:      "GET /a HTTP/1.1\r\nHost:  example.com \r\n\r\n",
			wantHost: "example.com", wantPort: 443, wantURL: "https://example.com/a",
		},
		{
			// Whitespace before the colon is not valid HTTP, but an operator may feed
			// the scanner exactly such a request, and it was always accepted.
			name:     "space before the colon",
			raw:      "GET /a HTTP/1.1\r\nHost : example.com\r\n\r\n",
			wantHost: "example.com", wantPort: 443, wantURL: "https://example.com/a",
		},
		{
			name:     "tab before the colon",
			raw:      "GET /a HTTP/1.1\r\nHost\t: example.com\r\n\r\n",
			wantHost: "example.com", wantPort: 443, wantURL: "https://example.com/a",
		},
		{
			name:     "lower-case header name",
			raw:      "GET /a HTTP/1.1\r\nhost: example.com:8443\r\n\r\n",
			wantHost: "example.com", wantPort: 8443, wantURL: "https://example.com:8443/a",
		},
		{
			name:     "a header that only ends in host is not the host",
			raw:      "GET /a HTTP/1.1\r\nX-Host: no.example\r\nHost: yes.example\r\n\r\n",
			wantHost: "yes.example", wantPort: 443, wantURL: "https://yes.example/a",
		},
		{
			name:     "a Host-looking line in the body is not a header",
			raw:      "POST /a HTTP/1.1\r\nContent-Length: 14\r\nHost: example.com\r\n\r\nHost: evil.tld",
			wantHost: "example.com", wantPort: 443, wantURL: "https://example.com/a",
		},
		{
			name:     "LF-only line endings",
			raw:      "GET /a HTTP/1.1\nHost: example.com\n\n",
			wantHost: "example.com", wantPort: 443, wantURL: "https://example.com/a",
		},
		{
			name:     "IPv6 literal with port",
			raw:      "GET /a HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n",
			wantHost: "::1", wantPort: 8080, wantURL: "https://[::1]:8080/a",
		},
		{
			name:     "IPv6 literal without port",
			raw:      "GET /a?x=1 HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n",
			wantHost: "2001:db8::1", wantPort: 443, wantURL: "https://[2001:db8::1]/a?x=1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rr, err := ParseRawRequest(tt.raw)
			if err != nil {
				t.Fatalf("ParseRawRequest() error = %v", err)
			}
			svc := rr.Service()
			if svc == nil {
				t.Fatal("no service")
			}
			if svc.Host() != tt.wantHost || svc.Port() != tt.wantPort {
				t.Errorf("service = %s:%d, want %s:%d", svc.Host(), svc.Port(), tt.wantHost, tt.wantPort)
			}
			u, err := rr.URL()
			if err != nil {
				t.Fatalf("URL() error = %v", err)
			}
			if u.String() != tt.wantURL {
				t.Errorf("URL = %q, want %q", u.String(), tt.wantURL)
			}
		})
	}
}

// A request with no Host header is refused with the error it always produced
// when its second line was unusable.
func TestParseRawRequestWithoutHostHeader(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{"request line only", "GET /a HTTP/1.1", "failed to read host line: EOF"},
		{"blank line after request line", "GET /a HTTP/1.1\r\n\r\n", "invalid host line: "},
		{"pseudo-header dump", "GET /a HTTP/1.1\r\n:authority: example.com\r\n\r\n", "invalid host line: :authority: example.com"},
		{"headers but no host", "GET /a HTTP/1.1\r\nAccept: */*\r\n\r\n", "invalid host line: Accept: */*"},
		{"empty host value", "GET /a HTTP/1.1\r\nHost:\r\n\r\n", "invalid host line: Host:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseRawRequest(tt.raw)
			if err == nil {
				t.Fatal("ParseRawRequest() error = nil, want an error")
			}
			if err.Error() != tt.wantErr {
				t.Errorf("error = %q, want %q", err.Error(), tt.wantErr)
			}
		})
	}
}
