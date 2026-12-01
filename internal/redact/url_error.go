package redact

import (
	"errors"
	"net/url"
)

// URLError returns err with the *url.Error in its chain (the error net/http
// returns for a failed request or an unparseable URL) replaced by one whose URL
// keeps only scheme and host. Webhook tokens, bot tokens and API keys live in
// the path or query of the URL, and net/http puts the whole URL in the error
// text. An error with no *url.Error in its chain, and nil, are returned as is.
//
// The result is the rewritten *url.Error itself: wrappers above it in the
// chain are dropped, so callers wrap the result with their own context.
func URLError(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	return &url.Error{Op: ue.Op, URL: EndpointURL(ue.URL), Err: ue.Err}
}

// EndpointURL keeps scheme, host and port visible, so an operator can tell
// which upstream failed, and replaces path, query, fragment and userinfo with a
// placeholder. Input that is not a URL with a host becomes "<redacted-url>".
func EndpointURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "<redacted-url>"
	}
	u.Path = "/<redacted>"
	u.RawQuery = ""
	u.Fragment = ""
	u.User = nil
	return u.String()
}
