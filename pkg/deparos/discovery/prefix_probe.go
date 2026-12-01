package discovery

import (
	"net/url"
	"strings"
)

// prefixAnswersAnything reports whether dir's host serves a random,
// nonexistent sibling under prefixPath the way it serves dir — the evidence
// the wildcard module needs before it blocks a whole prefix. Sibling
// directories that merely share a name prefix (/wp-admin/, /wp-content/,
// /wp-includes/) fail it: the random /wp-<random>/ is a 404.
//
// Two probes, sent once per candidate prefix: a random sibling WITH the prefix
// must answer like dir, and a random sibling WITHOUT it must not. The second
// keeps a host that answers every path alike (an SPA fallback, a login wall,
// a soft-404 page) from reading as a prefix catch-all. As in the virtual-route
// check, only a 2xx or 3xx answer counts as a hit.
//
// ok is false when a request could not be made; the caller asks again later.
func (e *Engine) prefixAnswersAnything(dir *url.URL, prefixPath string) (wildcard bool, ok bool) {
	slash := strings.LastIndex(prefixPath, "/")
	if e.httpClient == nil || dir == nil || slash < 0 {
		return false, false
	}
	own, ok := e.answerRoute(dir)
	if !ok {
		return false, false
	}
	if own.status < 200 || own.status >= 400 {
		return false, true
	}
	withPrefix, ok1 := randomSegment()
	without, ok2 := randomSegment()
	if !ok1 || !ok2 {
		return false, false
	}
	sibling := url.URL{Scheme: dir.Scheme, Host: dir.Host, Path: prefixPath + withPrefix + "/"}
	answer, ok := e.answerRoute(&sibling)
	if !ok {
		return false, false
	}
	if !sameKind(own, answer, "") {
		return false, true
	}
	control := url.URL{Scheme: dir.Scheme, Host: dir.Host, Path: prefixPath[:slash+1] + without + "/"}
	answer, ok = e.answerRoute(&control)
	if !ok {
		return false, false
	}
	return !sameKind(own, answer, ""), true
}
