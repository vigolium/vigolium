package modkit_test

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/pkg/modules/modkit"
	"github.com/vigolium/vigolium/pkg/modules/modtest"
)

// hexSHA256 is the fingerprint's hash form: lowercase hex SHA-256 of the body.
func hexSHA256(body string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
}

// TestNotFoundFingerprintMatches pins the soft-404 rule the exposure modules
// share: an identical body, or a length strictly within 5 % of a non-empty
// not-found page. Exactly 5 % is not a match.
func TestNotFoundFingerprintMatches(t *testing.T) {
	t.Parallel()

	notFound := strings.Repeat("x", 100)
	fp := &modkit.NotFoundFingerprint{BodyHash: hexSHA256(notFound), BodyLen: len(notFound)}

	tests := []struct {
		name string
		body string
		want bool
	}{
		{name: "same body", body: notFound, want: true},
		{name: "different body of the same length", body: strings.Repeat("y", 100), want: true},
		{name: "104 bytes is 4 percent longer", body: strings.Repeat("y", 104), want: true},
		{name: "105 bytes is exactly 5 percent longer", body: strings.Repeat("y", 105), want: false},
		{name: "96 bytes is 4 percent shorter", body: strings.Repeat("y", 96), want: true},
		{name: "95 bytes is exactly 5 percent shorter", body: strings.Repeat("y", 95), want: false},
		{name: "300 bytes is far off", body: strings.Repeat("y", 300), want: false},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, fp.Matches(tc.body))
		})
	}

	t.Run("empty not-found page matches only an empty body", func(t *testing.T) {
		t.Parallel()
		empty := &modkit.NotFoundFingerprint{BodyHash: hexSHA256(""), BodyLen: 0}
		assert.True(t, empty.Matches(""), "the same empty body is the not-found page")
		assert.False(t, empty.Matches("x"), "the length rule must not apply to an empty not-found page")
	})

	t.Run("nil fingerprint matches nothing", func(t *testing.T) {
		t.Parallel()
		var none *modkit.NotFoundFingerprint
		assert.False(t, none.Matches(""))
		assert.False(t, none.Matches("x"))
		assert.False(t, none.Matches(notFound))
	})
}

// TestFingerprintNotFound verifies the fetch: one GET for the prefix plus eight
// random characters, fingerprinted by body hash and length whatever the status.
func TestFingerprintNotFound(t *testing.T) {
	t.Parallel()

	const prefix = "/vigolium-test-404-"

	var (
		mu       sync.Mutex
		recorded []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		recorded = append(recorded, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("nope"))
	}))
	defer srv.Close()

	client := modtest.Requester(t)
	rr := modtest.Request(t, srv.URL+"/app")

	fp := modkit.FingerprintNotFound(rr, client, prefix)
	require.NotNil(t, fp, "a 404 answer is still a fingerprint")
	assert.Equal(t, 4, fp.BodyLen)
	assert.Equal(t, hexSHA256("nope"), fp.BodyHash)

	mu.Lock()
	got := append([]string(nil), recorded...)
	mu.Unlock()

	require.Len(t, got, 1, "the fingerprint must cost exactly one request")
	method, path, ok := strings.Cut(got[0], " ")
	require.True(t, ok, "recorded entry must be \"METHOD path\", got %q", got[0])
	assert.Equal(t, http.MethodGet, method)
	assert.True(t, strings.HasPrefix(path, prefix), "path must start with the caller's prefix, got %q", path)
	assert.Len(t, path, len(prefix)+8, "path must be the prefix plus eight random characters, got %q", path)
}

// TestFingerprintNotFound_TransportErrorIsNil verifies the helper fails open: a
// host that cannot be reached yields no fingerprint, and a nil fingerprint
// matches nothing, so the failed fetch never hides a finding.
func TestFingerprintNotFound_TransportErrorIsNil(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	closedURL := srv.URL
	srv.Close()

	client := modtest.Requester(t)
	rr := modtest.Request(t, closedURL+"/app")

	fp := modkit.FingerprintNotFound(rr, client, "/vigolium-test-404-")
	assert.Nil(t, fp)
	assert.False(t, fp.Matches("anything"))
}
