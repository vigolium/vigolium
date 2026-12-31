package http

import (
	nethttp "net/http"

	"github.com/vigolium/vigolium/pkg/httpmsg"
)

// IsSuccessStatus returns true for HTTP success status codes (2xx).
func IsSuccessStatus(statusCode int) bool {
	return statusCode >= 200 && statusCode < 300
}

// IsRedirectStatus reports whether a status code names a redirect destination.
// Delegates so this package's status helpers and every other layer that asks
// share one answer; see httpmsg.IsRedirectStatus for why 304 is excluded.
func IsRedirectStatus(statusCode int) bool {
	return httpmsg.IsRedirectStatus(statusCode)
}

// IsUnauthorized returns true for 401 Unauthorized or 403 Forbidden.
func IsUnauthorized(statusCode int) bool {
	return statusCode == nethttp.StatusUnauthorized || statusCode == nethttp.StatusForbidden
}
