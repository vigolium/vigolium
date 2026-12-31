package osint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/vigolium/vigolium/pkg/httpmsg"
)

// maxBody bounds one answer read into memory.
const maxBody = 64 << 20

// statusError is an answer other than 200.
type statusError struct {
	host string
	code int
	// retryAfter is how long the server asked to wait, when it said.
	retryAfter time.Duration
}

func (e statusError) Error() string {
	if e.code == http.StatusTooManyRequests {
		return "rate limited by " + e.host + " (HTTP 429)"
	}
	return fmt.Sprintf("%s answered HTTP %d", e.host, e.code)
}

// statusCode is the HTTP status behind err: 200 without one, 0 for a failure
// that is not an answer.
func statusCode(err error) int {
	if err == nil {
		return http.StatusOK
	}
	var se statusError
	if errors.As(err, &se) {
		return se.code
	}
	return 0
}

// get reads at most limit bytes of rawURL. The body of an answer other than 200
// comes with a statusError.
func get(ctx context.Context, client *http.Client, rawURL string, headers map[string]string, limit int64) ([]byte, error) {
	body, _, err := getWithHeader(ctx, client, rawURL, headers, limit)
	return body, err
}

// getWithHeader is get for the services that put paging or rate limits in the
// answer's headers.
func getWithHeader(ctx context.Context, client *http.Client, rawURL string, headers map[string]string, limit int64) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return do(client, req, limit)
}

// do sends req and reads the answer as get does.
func do(client *http.Client, req *http.Request, limit int64) ([]byte, http.Header, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err == nil && resp.StatusCode != http.StatusOK {
		se := statusError{host: req.URL.Host, code: resp.StatusCode}
		if d, ok := httpmsg.ParseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok && d > 0 {
			se.retryAfter = d
		}
		err = se
	}
	return body, resp.Header, err
}

// getJSON fetches rawURL and decodes a 200 answer.
func getJSON(ctx context.Context, client *http.Client, rawURL string, headers map[string]string, out any) error {
	body, err := get(ctx, client, rawURL, headers, maxBody)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

// retryPolicy is when getJSONRetry asks again. The waits grow with the attempts.
type retryPolicy struct {
	attempts int
	// limitWait follows a 429 that does not say how long to wait.
	limitWait time.Duration
	// errorWait follows a server error; zero does not retry those.
	errorWait time.Duration
}

func getJSONRetry(ctx context.Context, client *http.Client, rawURL string, headers map[string]string, out any, p retryPolicy) error {
	for attempt := 1; ; attempt++ {
		err := getJSON(ctx, client, rawURL, headers, out)
		var se statusError
		if attempt >= p.attempts || !errors.As(err, &se) {
			return err
		}
		var wait time.Duration
		switch {
		case se.code == http.StatusTooManyRequests:
			wait = time.Duration(attempt) * p.limitWait
			if se.retryAfter > 0 && se.retryAfter <= time.Minute {
				wait = se.retryAfter
			}
		case se.code >= http.StatusInternalServerError:
			wait = time.Duration(attempt) * p.errorWait
		}
		if wait == 0 {
			return err
		}
		if !sleep(ctx, wait) {
			return ctx.Err()
		}
	}
}

// sleep waits d, or reports false when ctx ends first.
func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}
