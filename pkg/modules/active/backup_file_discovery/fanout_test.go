package backup_file_discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/pkg/modules/modkit"
	"github.com/vigolium/vigolium/pkg/modules/modtest"
	"github.com/vigolium/vigolium/pkg/output"
)

// probeLog records what one scan sent: the fixed probe paths and the peak number
// in flight. Random canary paths differ per run and are left out.
type probeLog struct {
	mu        sync.Mutex
	paths     []string
	cur, peak int
}

func (l *probeLog) wrap(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		if !strings.Contains(r.URL.Path, "vigolium-") {
			l.paths = append(l.paths, r.URL.Path)
		}
		l.cur++
		l.peak = max(l.peak, l.cur)
		l.mu.Unlock()
		time.Sleep(time.Millisecond)
		h(w, r)
		l.mu.Lock()
		l.cur--
		l.mu.Unlock()
	}
}

// exposedFindings is how many findings serveExposed's archives produce.
const exposedFindings = 4

func serveExposed(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/backup.zip", "/www.zip", "/app/archive.zip":
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(validZip())
	case "/app/dump.sql":
		w.Header().Set("Content-Type", "application/sql")
		_, _ = w.Write([]byte(strings.Repeat("INSERT INTO users VALUES (1, 'a');\n", 50)))
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("Not Found"))
	}
}

// The fan-out must be invisible in the output: same requests, same findings in
// the same order as with one request in flight.
func TestScanPerHostFanOutMatchesSequential(t *testing.T) {
	t.Parallel()
	run := func(maxPerHost int) (*probeLog, []string) {
		l := &probeLog{}
		srv := httptest.NewServer(l.wrap(serveExposed))
		defer srv.Close()
		rr := modtest.Response(modtest.Request(t, srv.URL+"/app/home"), "text/html", "<html><body>app</body></html>")
		res, err := New().ScanPerHost(rr, modtest.RequesterMaxPerHost(t, maxPerHost), &modkit.ScanContext{})
		require.NoError(t, err)
		slices.Sort(l.paths)
		return l, describe(res, srv.URL)
	}
	seqLog, seq := run(1)
	fanLog, fan := run(40)

	require.Len(t, seq, exposedFindings)
	assert.Equal(t, seq, fan)
	assert.Equal(t, seqLog.paths, fanLog.paths)
	assert.Equal(t, 1, seqLog.peak, "--max-per-host 1 must stay sequential")
	assert.Greater(t, fanLog.peak, 4)
	assert.LessOrEqual(t, fanLog.peak, 14, "one lane plus a third of --max-per-host")
}

// Cancelling the scan aborts the probes in flight and sends no more.
func TestScanPerHostFanOutCancel(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := &probeLog{}
	srv := httptest.NewServer(l.wrap(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		n := len(l.paths)
		l.mu.Unlock()
		if n >= 50 { // from here on the server hangs
			cancel()
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	rr := modtest.Response(modtest.Request(t, srv.URL+"/app/home"), "text/html", "<html><body>app</body></html>")
	start := time.Now()
	_, err := New().ScanPerHost(rr, modtest.RequesterMaxPerHost(t, 40).WithContext(ctx), &modkit.ScanContext{})
	require.NoError(t, err)
	assert.Less(t, time.Since(start), 20*time.Second)
	l.mu.Lock()
	defer l.mu.Unlock()
	assert.LessOrEqual(t, len(l.paths), 50+14)
}

func describe(res []*output.ResultEvent, base string) []string {
	var out []string
	for _, r := range res {
		out = append(out, strings.ReplaceAll(fmt.Sprintf("%s|%s|%s|%v|%v|%s", r.Info.Name, r.Matched, r.Info.Description, r.Info.Severity, r.ExtractedResults, r.Request), base[len("http://"):], "HOST"))
	}
	return out
}
