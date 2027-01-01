package harness

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/test/e2e-expect/lab"
)

func TestWaitForEndpointWhile_StopsWhenPortKeepsRefusing(t *testing.T) {
	t.Parallel()
	start := time.Now()
	err := waitForEndpointWhile(lab.DeadURL()+"/", time.Minute, refusedFor(0))
	require.ErrorIs(t, err, syscall.ECONNREFUSED)
	require.Less(t, time.Since(start), 30*time.Second, "must not wait for the full timeout")
}

func TestWaitForEndpointWhile_AsksAliveOnlyUntilReady(t *testing.T) {
	t.Parallel()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls++; calls == 1 {
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	asked := 0
	require.NoError(t, waitForEndpointWhile(srv.URL, time.Minute, func(reqErr error) error {
		asked++
		return reqErr // nil: the server answered, just not ready yet
	}))
	require.Equal(t, 1, asked)
}

func TestRefusedFor_OtherErrorsRestartTheGrace(t *testing.T) {
	t.Parallel()
	alive := refusedFor(time.Hour)
	require.NoError(t, alive(syscall.ECONNREFUSED))
	require.NoError(t, alive(errors.New("timeout")))
	require.NoError(t, alive(nil))
	require.NoError(t, alive(syscall.ECONNREFUSED))
}
