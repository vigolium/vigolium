package httpmsg

// request_builder_cookies.go - Cookie operations

// ==================== COOKIE OPERATIONS ====================

// SetCookie sets or updates a cookie.
//
// Parameters:
//   - request: HTTP request bytes
//   - name: Cookie name
//   - value: Cookie value
//
// Returns:
//   - Modified request with cookie set
//   - Error if request malformed
//
// Example:
//
//	modified, _ := SetCookie(request, "session", "abc123")
func SetCookie(request []byte, name, value string) ([]byte, error) {
	param := BuildParameter(name, value, ParamCookie)
	return UpdateParameter(request, param)
}
