package jstangle

import (
	"encoding/json"
	"testing"
	"time"
)

func TestScanResult_HasRequests(t *testing.T) {
	tests := []struct {
		name   string
		result *ScanResult
		want   bool
	}{
		{
			name:   "nil requests",
			result: &ScanResult{Requests: nil},
			want:   false,
		},
		{
			name:   "empty requests",
			result: &ScanResult{Requests: []ExtractedRequest{}},
			want:   false,
		},
		{
			name: "with requests",
			result: &ScanResult{
				Requests: []ExtractedRequest{
					{URL: "/api/test", Method: "GET"},
				},
			},
			want: true,
		},
		{
			name: "multiple requests",
			result: &ScanResult{
				Requests: []ExtractedRequest{
					{URL: "/api/v1", Method: "GET"},
					{URL: "/api/v2", Method: "POST"},
				},
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.result.HasRequests(); got != tt.want {
				t.Errorf("HasRequests() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestScanResult_HasCode(t *testing.T) {
	tests := []struct {
		name   string
		result *ScanResult
		want   bool
	}{
		{
			name:   "nil code",
			result: &ScanResult{Code: nil},
			want:   false,
		},
		{
			name: "with code",
			result: &ScanResult{
				Code: &CodeRecord{
					Filename: "test.js",
					Content:  "function test() {}",
				},
			},
			want: true,
		},
		{
			name: "empty code content",
			result: &ScanResult{
				Code: &CodeRecord{
					Filename: "",
					Content:  "",
				},
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.result.HasCode(); got != tt.want {
				t.Errorf("HasCode() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if cfg == nil {
		t.Fatal("DefaultConfig() returned nil")
	}

	if cfg.CacheDir != "" {
		t.Errorf("DefaultConfig().CacheDir = %q, want empty string", cfg.CacheDir)
	}
}

func TestExtractedRequest_Fields(t *testing.T) {
	req := ExtractedRequest{
		URL:     "/api/users",
		Method:  "POST",
		Params:  "page=1&limit=10",
		Body:    `{"name":"test"}`,
		Headers: []string{"Content-Type: application/json", "Authorization: Bearer token"},
		Cookies: []string{"session=abc123"},
	}

	if req.URL != "/api/users" {
		t.Errorf("URL = %q, want /api/users", req.URL)
	}
	if req.Method != "POST" {
		t.Errorf("Method = %q, want POST", req.Method)
	}
	if req.Params != "page=1&limit=10" {
		t.Errorf("Params = %q, want page=1&limit=10", req.Params)
	}
	if req.Body != `{"name":"test"}` {
		t.Errorf("Body = %q, want {\"name\":\"test\"}", req.Body)
	}
	if len(req.Headers) != 2 {
		t.Errorf("len(Headers) = %d, want 2", len(req.Headers))
	}
	if len(req.Cookies) != 1 {
		t.Errorf("len(Cookies) = %d, want 1", len(req.Cookies))
	}
}

func TestCodeRecord_Fields(t *testing.T) {
	code := CodeRecord{
		Filename: "bundle.js",
		Content:  "var x = 1;",
	}

	if code.Filename != "bundle.js" {
		t.Errorf("Filename = %q, want bundle.js", code.Filename)
	}
	if code.Content != "var x = 1;" {
		t.Errorf("Content = %q, want var x = 1;", code.Content)
	}
}

func TestCachedBinary_Fields(t *testing.T) {
	now := time.Now()
	cached := CachedBinary{
		Path:        "/tmp/jstangle",
		Checksum:    "abc123def456",
		ExtractedAt: now,
	}

	if cached.Path != "/tmp/jstangle" {
		t.Errorf("Path = %q, want /tmp/jstangle", cached.Path)
	}
	if cached.Checksum != "abc123def456" {
		t.Errorf("Checksum = %q, want abc123def456", cached.Checksum)
	}
	if !cached.ExtractedAt.Equal(now) {
		t.Errorf("ExtractedAt = %v, want %v", cached.ExtractedAt, now)
	}
}

func TestScanResult_AllFields(t *testing.T) {
	result := ScanResult{
		Requests: []ExtractedRequest{
			{URL: "/api/test", Method: "GET"},
		},
		Code: &CodeRecord{
			Filename: "test.js",
			Content:  "code",
		},
		ScanDuration: 100 * time.Millisecond,
		BytesScanned: 1024,
	}

	if len(result.Requests) != 1 {
		t.Errorf("len(Requests) = %d, want 1", len(result.Requests))
	}
	if result.Code == nil {
		t.Error("Code is nil, want non-nil")
	}
	if result.ScanDuration != 100*time.Millisecond {
		t.Errorf("ScanDuration = %v, want 100ms", result.ScanDuration)
	}
	if result.BytesScanned != 1024 {
		t.Errorf("BytesScanned = %d, want 1024", result.BytesScanned)
	}
}

func TestErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "ErrBinaryNotFound",
			err:  ErrBinaryNotFound,
			want: "jstangle binary not found",
		},
		{
			name: "ErrExtractionFailed",
			err:  ErrExtractionFailed,
			want: "failed to extract jstangle binary",
		},
		{
			name: "ErrScanFailed",
			err:  ErrScanFailed,
			want: "jstangle scan failed",
		},
		{
			name: "ErrUnsupportedPlatform",
			err:  ErrUnsupportedPlatform,
			want: "unsupported platform for jstangle",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}

// The helper attaches a source location to some diagnostics; the Go type used
// to drop it.
func TestDiagnosticDecodesLocation(t *testing.T) {
	const record = `{"type":"diagnostic","severity":"warning","stage":"parse","code":"x","message":"m","recoverable":true,"location":{"line":3,"column":7,"offset":42}}`
	var diagnostic Diagnostic
	if !decodeStrict(t, "diagnostic", []byte(record), &diagnostic) {
		return
	}
	location := diagnostic.Location
	if location == nil || location.Line != 3 || location.Column != 7 || location.Offset != 42 {
		t.Fatalf("location = %+v, want line 3, column 7, offset 42", location)
	}
}

func TestNormalizeConfidence(t *testing.T) {
	tests := []struct{ value, want string }{
		{"high", "high"},
		{"medium", "medium"},
		{"low", "low"},
		// A level this client does not know must never rank above "low".
		{"certain", "low"},
		{"HIGH", "low"},
		{"", "low"},
	}
	for _, tt := range tests {
		if got := NormalizeConfidence(tt.value); got != tt.want {
			t.Errorf("NormalizeConfidence(%q) = %q, want %q", tt.value, got, tt.want)
		}
	}
}

// Discovery replays any request fact whose confidence is neither "low" nor
// "medium" at its most trusted tier, so a level added by a newer helper has to
// arrive as "low". Other kinds keep an absent confidence absent.
func TestAppendAnalysisRecordTreatsUnknownConfidenceAsLow(t *testing.T) {
	httpRequest := func(provenance string) string {
		return `{"kind":"httpRequest","id":"http-1","url":{"rendered":"/api/v3/things","static":true,"variables":[]},"method":{"rendered":"GET","static":true,"variables":[]},"query":[],"headers":[],"cookies":[],"client":"axios","provenance":` + provenance + `}`
	}
	clientRoute := func(provenance string) string {
		return `{"kind":"clientRoute","id":"route-1","path":{"rendered":"reports","static":true,"variables":[]},"routeType":"page","provenance":` + provenance + `}`
	}
	result := &ScanResult{}
	for _, record := range []string{
		httpRequest(`{"extractor":"axios","confidence":"certain"}`),
		httpRequest(`{"extractor":"axios"}`),
		httpRequest(`{"extractor":"axios","confidence":"high"}`),
		clientRoute(`{"extractor":"router-config","confidence":"certain"}`),
		clientRoute(`{"extractor":"router-config"}`),
	} {
		appendAnalysisRecord(result, json.RawMessage(record))
	}
	if result.UnknownRecords != 0 || result.MalformedRecords != 0 {
		t.Fatalf("unknown=%d malformed=%d", result.UnknownRecords, result.MalformedRecords)
	}
	if len(result.RequestFacts) != 3 || len(result.ClientRoutes) != 2 {
		t.Fatalf("requests=%d routes=%d, want 3 and 2", len(result.RequestFacts), len(result.ClientRoutes))
	}
	for i, want := range []string{"low", "low", "high"} {
		if got := result.RequestFacts[i].Provenance.Confidence; got != want {
			t.Errorf("request fact %d confidence = %q, want %q", i, got, want)
		}
	}
	for i, want := range []string{"low", ""} {
		if got := result.ClientRoutes[i].Provenance.Confidence; got != want {
			t.Errorf("client route %d confidence = %q, want %q", i, got, want)
		}
	}
}
