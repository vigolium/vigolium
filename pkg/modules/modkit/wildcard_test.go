package modkit_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/pkg/modules/modkit"
	"github.com/vigolium/vigolium/pkg/modules/modtest"
)

// TestWildcardProbe_KeyedByOrigin verifies the soft-404 verdict is cached per
// origin, not per hostname: both servers listen on 127.0.0.1, so a hostname key
// would hand the second server the first server's "wildcard" verdict.
func TestWildcardProbe_KeyedByOrigin(t *testing.T) {
	t.Parallel()

	// Answers every path with the same 200 HTML shell (an SPA catch-all).
	shell := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!DOCTYPE html><html><body><div id=\"app\"></div></body></html>"))
	}))
	defer shell.Close()

	// Answers every path 404 (an API that knows its routes).
	strict := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer strict.Close()

	sc := &modkit.ScanContext{}
	client := modtest.Requester(t)

	first, err := sc.WildcardProbe(modtest.Request(t, shell.URL+"/"), client)
	require.NoError(t, err)
	assert.True(t, first.IsWildcard(), "a server answering every path 200 with a body is a wildcard origin")

	second, err := sc.WildcardProbe(modtest.Request(t, strict.URL+"/"), client)
	require.NoError(t, err)
	assert.False(t, second.IsWildcard(),
		"another port of the same hostname is another origin and must get its own verdict")
}
