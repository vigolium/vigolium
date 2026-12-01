package discovery

import (
	"crypto/rand"
	"encoding/hex"
	"mime"
	"net/url"
	"strings"

	pkghttp "github.com/vigolium/vigolium/pkg/deparos/http"
	"go.uber.org/zap"
)

// routeAnswer is the part of a response that tells a route apart: its status,
// its media type and, for a redirect, where it points.
type routeAnswer struct {
	status    int
	mediaType string
	location  *url.URL
}

// isPathIndependentRoute reports whether dir is a virtual route rather than a
// directory: the application answers /<random>/<dir path> with the same kind of
// hit, so the route works under any parent. WordPress does this for feed/,
// rss/ and atom/ (/<anything>/feed/ is a 200 feed, /<anything>/rss/ a 301 to
// /<anything>/feed/, /<anything>/feed/atom/ a 200 feed again) and for canonical
// redirects (/<anything>/sample-page/ → /sample-page/). Recursing into such a
// route brute-forces a path that does not exist and finds the same route again
// one level down, without end.
//
// The random segment goes at the root, ahead of the whole path, so a chain of
// rewrites (feed/atom/) is caught at any depth, while a real nested directory
// (/wp-includes/js/) is a miss there.
//
// Only a 2xx or 3xx answer can be ruled virtual. A directory that answers 401
// or 403 is always explored: its listing is refused, yet a concrete file inside
// it may be served. Any failure to probe keeps the directory.
func (e *Engine) isPathIndependentRoute(dir *url.URL) bool {
	if e.httpClient == nil || strings.Trim(dir.Path, "/") == "" {
		return false // the root has no parent to vary
	}
	own, ok := e.answerRoute(dir)
	if !ok || own.status < 200 || own.status >= 400 {
		return false
	}
	token, ok := randomSegment()
	if !ok {
		return false
	}
	path := dir.Path
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	prefix := "/" + token
	probe := *dir
	probe.Path = prefix + path
	probe.RawPath = ""
	probe.RawQuery = ""
	other, ok := e.answerRoute(&probe)
	if !ok {
		return false
	}

	virtual := sameKind(own, other, prefix)
	// The probe only proves something when the host does not answer every
	// directory that way: on an SPA or catch-all host /<random>/admin/ is the
	// same 200 text/html as any path, real directory or not.
	if virtual && e.answersAnyDirectory(dir, own) {
		logger.Debug("Host answers any directory like this one; keeping it",
			zap.String("path", dir.String()),
			zap.Int("status", own.status))
		return false
	}
	if virtual {
		logger.Debug("Directory answers the same under any parent; not recursing into a virtual route",
			zap.String("path", dir.String()),
			zap.String("probe", probe.Path),
			zap.Int("status", own.status))
	}
	return virtual
}

// sameKind reports whether other is the same kind of hit as own: a 2xx with
// the same media type, or a 3xx that is the same redirect rule (see
// sameRedirect; prefix is the extra leading segment other was requested under).
func sameKind(own, other routeAnswer, prefix string) bool {
	if own.status < 300 {
		return other.status >= 200 && other.status < 300 && other.mediaType == own.mediaType
	}
	return other.status >= 300 && other.status < 400 && sameRedirect(own.location, other.location, prefix)
}

// maxDirControlAttempts bounds how often a host's random-directory control is
// fetched again after a failed fetch. A failed control keeps the one directory
// that asked for it; it must not switch the virtual-route check off for the
// whole host, and a host that never answers the control must not cost one
// doomed request per directory either.
const maxDirControlAttempts = 3

// dirControl is a host's answer to a random directory; ok is false when it
// could not be fetched. path is the control's own request path (/<r1>/<r2>/)
// and failures counts the fetches that failed so far (meaningful only while
// ok is false).
type dirControl struct {
	answer   routeAnswer
	path     string
	ok       bool
	failures int
}

// answersAnyDirectory reports whether dir's host answers a random,
// nonexistent directory /<r1>/<r2>/ the same way it answers dir, which makes
// the virtual-route probe uninformative. "The same way" is either the same
// kind of hit (a 2xx with the same media type, a redirect to the same fixed
// target) or a redirect made by the same rule that carries the request path
// (see sameRedirectRule): a host that strips the trailing slash sends every
// directory to its own slashless path.
//
// A control that was fetched is remembered, so a host is asked once. A control
// that could not be fetched counts as uninformative too, so the directory that
// met the failure is kept, but the failure is not remembered as the host's
// answer: the next directory asks again, up to maxDirControlAttempts failed
// fetches in all. After that the host is not asked any more and its
// directories are kept.
func (e *Engine) answersAnyDirectory(dir *url.URL, own routeAnswer) bool {
	key := dir.Scheme + "://" + dir.Host
	e.dirCatchAllMu.Lock()
	c, cached := e.dirCatchAll[key]
	e.dirCatchAllMu.Unlock()
	if !cached || (!c.ok && c.failures < maxDirControlAttempts) {
		fresh := e.fetchDirControl(dir)
		if !fresh.ok {
			fresh.failures = c.failures + 1
		}
		e.dirCatchAllMu.Lock()
		if e.dirCatchAll == nil {
			e.dirCatchAll = make(map[string]dirControl)
		}
		e.dirCatchAll[key] = fresh
		e.dirCatchAllMu.Unlock()
		c = fresh
	}
	return !c.ok || sameKind(own, c.answer, "") || sameRedirectRule(dir.Path, own, c.path, c.answer)
}

func (e *Engine) fetchDirControl(dir *url.URL) dirControl {
	a, ok1 := randomSegment()
	b, ok2 := randomSegment()
	if !ok1 || !ok2 {
		return dirControl{}
	}
	control := url.URL{Scheme: dir.Scheme, Host: dir.Host, Path: "/" + a + "/" + b + "/"}
	answer, ok := e.answerRoute(&control)
	return dirControl{answer: answer, path: control.Path, ok: ok}
}

// sameRedirect reports whether two redirects are the same rule: both point to
// one canonical target, or the probe's Location is the directory's own Location
// under the probe's extra prefix (P/rss/ → P/feed/ and /<r>P/rss/ → /<r>P/feed/).
func sameRedirect(own, other *url.URL, prefix string) bool {
	if own == nil || other == nil || own.Host != other.Host || own.RawQuery != other.RawQuery {
		return false
	}
	return own.Path == other.Path || other.Path == prefix+own.Path
}

// sameRedirectRule reports whether the control was redirected by the same
// path-preserving rule as the directory: each Location is its own request path
// put through one transformation. A host that strips the trailing slash sends
// /admin/ to /admin and /<r1>/<r2>/ to /<r1>/<r2>. Such a rule fires for any
// directory, real or not, so it says nothing about this one.
func sameRedirectRule(ownPath string, own routeAnswer, controlPath string, control routeAnswer) bool {
	if own.status < 300 || own.status >= 400 || control.status < 300 || control.status >= 400 {
		return false
	}
	if own.location == nil || control.location == nil ||
		own.location.Host != control.location.Host || own.location.RawQuery != control.location.RawQuery {
		return false
	}
	ownRule, ownCarries := redirectRule(ownPath, own.location.Path)
	controlRule, controlCarries := redirectRule(controlPath, control.location.Path)
	return ownCarries && controlCarries && ownRule == controlRule
}

// redirectRule replaces the request path inside a Location path with a
// placeholder and reports whether the Location carried the request path at
// all. /admin/ → /admin and /x/y/ → /x/y both reduce to "/\x00".
func redirectRule(requestPath, locationPath string) (string, bool) {
	segment := strings.Trim(requestPath, "/")
	if segment == "" {
		return locationPath, false
	}
	i := strings.Index(locationPath, segment)
	if i < 0 {
		return locationPath, false
	}
	return locationPath[:i] + "\x00" + locationPath[i+len(segment):], true
}

// answerRoute sends one GET (redirects are not followed by the engine client)
// and reduces the response to a routeAnswer.
func (e *Engine) answerRoute(u *url.URL) (routeAnswer, bool) {
	req, err := pkghttp.NewRequest(u.String()).Headers(e.config.Engine.CustomHeaders).Build()
	if err != nil {
		return routeAnswer{}, false
	}
	rc, err := e.httpClient.Send(e.ctx, req)
	if err != nil {
		return routeAnswer{}, false
	}
	defer rc.Close()
	resp := rc.Response()
	if resp == nil {
		return routeAnswer{}, false
	}
	a := routeAnswer{status: resp.StatusCode}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err == nil {
		a.mediaType = mt
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		if l, err := u.Parse(loc); err == nil {
			a.location = l
		}
	}
	return a, true
}

func randomSegment() (string, bool) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", false
	}
	return "vg" + hex.EncodeToString(b), true
}
