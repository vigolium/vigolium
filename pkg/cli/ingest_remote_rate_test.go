package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/internal/config"
)

// A remote ingest that sends nothing to a target runs without the default
// --rate-limit; a typed value, --fetch-responses and VIGOLIUM_RATE_CEILING keep
// their cap. Every record is submitted either way.
func TestRemoteIngestRateLimit(t *testing.T) {
	const urls = 30
	list := filepath.Join(t.TempDir(), "urls.txt")
	var sb strings.Builder
	for i := range urls {
		fmt.Fprintf(&sb, "http://app.invalid/item/%d\n", i)
	}
	require.NoError(t, os.WriteFile(list, []byte(sb.String()), 0o600))

	savedOpts, savedKnob, savedRate := *ingestOpts, *rateLimitKnob, globalRateLimit
	savedInput, savedFetch, savedNoFetch := globalInput, ingestFetchResponses, globalDisableFetchResponse
	t.Cleanup(func() {
		*ingestOpts, *rateLimitKnob, globalRateLimit = savedOpts, savedKnob, savedRate
		globalInput, ingestFetchResponses, globalDisableFetchResponse = savedInput, savedFetch, savedNoFetch
	})

	for _, tc := range []struct {
		name           string
		typed          []string // --rate-limit occurrences
		fetch, noFetch bool
		ceiling        string
		want           int
		wantFailures   int
	}{
		{name: "default", want: 0, wantFailures: defaultRateLimit},
		{name: "typed", typed: []string{"200"}, want: 200},
		{name: "typed at the default value", typed: []string{"100"}, want: 100},
		{name: "typed unlimited", typed: []string{"0"}, want: 0},
		{name: "another phase only", typed: []string{"discovery=5"}, want: 0, wantFailures: defaultRateLimit},
		{name: "fetching", fetch: true, want: defaultRateLimit},
		{name: "fetching, typed", fetch: true, typed: []string{"200"}, want: 200},
		{name: "fetch refused", fetch: true, noFetch: true, want: 0, wantFailures: defaultRateLimit},
		{name: "ceiling", ceiling: "50", want: 50},
		{name: "ceiling above the default", ceiling: "500", want: defaultRateLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got, fetching atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					FetchResponses bool `json:"fetch_responses"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				got.Add(1)
				if body.FetchResponses {
					fetching.Add(1)
				}
				_, _ = w.Write([]byte(`{"status":"ok"}`))
			}))
			defer srv.Close()

			t.Setenv("VIGOLIUM_API_KEY", "k")
			t.Setenv(config.RateCeilingEnv, tc.ceiling)
			globalRateLimit = defaultRateLimit
			require.NoError(t, rateLimitKnob.Replace(tc.typed))
			require.NoError(t, applyRateCeilingToFlags(ingestCmd))
			globalInput, ingestFetchResponses, globalDisableFetchResponse = list, tc.fetch, tc.noFetch
			ingestOpts.ServerURL = srv.URL

			require.NoError(t, runIngestCmd(ingestCmd, nil))
			assert.Equal(t, tc.want, ingestOpts.RateLimit)
			assert.Equal(t, tc.wantFailures, ingestOpts.FailureRateLimit)
			assert.EqualValues(t, urls, got.Load())
			if tc.want == 0 {
				assert.Zero(t, fetching.Load(), "an uncapped ingest must not ask the server to contact targets")
			}
		})
	}
}
