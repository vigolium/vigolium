//go:build e2e

package e2eexpect

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/internal/runner"
	"github.com/vigolium/vigolium/pkg/database"
)

// --ports turns a bare host into one target per open port, each with the scheme
// it speaks; the policy of an answer is stored as a host fact; --deep-top reads
// further on the ranked origins only.
func TestProbe_PortsPolicyAndDeepTop(t *testing.T) {
	l := newLab(t)
	page := func(title, policy string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			if policy != "" {
				w.Header().Set("Content-Security-Policy", policy)
			}
			_, _ = w.Write([]byte("<title>" + title + "</title>" + title))
		})
	}
	plain := l.Serve("plain", page("Plain", "default-src 'self' https://api.acme.test"))
	secure := l.ServeTLS("secure", page("Secure", ""))
	portOf := func(raw string) string {
		u, err := url.Parse(raw)
		require.NoError(t, err)
		return u.Port()
	}

	opts := scanOptions("127.0.0.1")
	opts.OnlyPhase = "probe"
	opts.ProbePorts = portOf(plain.URL) + "," + portOf(secure.URL) + ",1"
	opts.ProbeDeepTop = 1
	opts.FingerprintDepth = "light"
	require.NoError(t, runner.ApplyNativePhaseSelection(opts, nil))
	sr := runScan(t, opts, time.Minute)
	require.NoError(t, sr.err)

	ctx := context.Background()
	byURL := func(source string) map[string]int {
		recs, err := database.NewQueryBuilder(sr.db, database.QueryFilters{Source: source, Limit: 1000}).OmitBodies().Execute(ctx)
		require.NoError(t, err)
		out := map[string]int{}
		for _, r := range recs {
			u, err := url.Parse(r.URL)
			require.NoError(t, err)
			out[u.Scheme+"://"+u.Host]++
		}
		return out
	}
	assert.Equal(t, map[string]int{plain.URL: 1, secure.URL: 1}, byURL(database.RecordSourceProbe), "one page per open port")
	deep := byURL(database.RecordSourceFingerprint)
	assert.Len(t, deep, 1, "--deep-top 1 reads one origin further")

	rows, _, err := sr.repo.ListHostObservationsWithCount(ctx, database.HostObservationQuery{Has: "csp"})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, []string{"api.acme.test"}, rows[0].CSP.FQDNs)
	rows, _, err = sr.repo.ListHostObservationsWithCount(ctx, database.HostObservationQuery{Has: "fingerprint"})
	require.NoError(t, err)
	assert.Len(t, rows, 1)
	requireQuiesced(t, l)
}
