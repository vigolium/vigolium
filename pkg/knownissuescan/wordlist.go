package knownissuescan

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"go.uber.org/zap"
	"golang.org/x/time/rate"
)

// WordPress wordlist gating.
//
// Two informational templates enumerate every known WordPress plugin and theme
// (about 125,000 requests per target, nine tenths of a full-severity run) and
// can only match under a WordPress install. nuclei's CLI skips them through its
// ignore list; the library does not see that list, and applying all of it would
// also drop critical and high templates.
//
// So only these two are gated, per target, on a handful of live requests and on
// what the project already stores about the target. The check fails open: the
// templates are skipped only when every WordPress path is plainly missing and
// nothing stored points at WordPress. Anything else (an error, a block, a login
// wall, a check that ran out of time) runs them.

// wordpressWordlistIDs are the gated templates, stored as http/fuzzing/<id>.yaml.
var wordpressWordlistIDs = []string{"wordpress-plugins-detect", "wordpress-themes-detect"}

// wordpressWordlistTags are the tags those templates carry.
var wordpressWordlistTags = []string{"fuzz", "wordpress", "fuzzing", "vuln"}

// wordpressProbePaths ship with every WordPress install and survive a theme or
// plugin that hides WordPress from the rendered pages. Security plugins tend to
// hide one kind of file, so each entry is a different kind.
var wordpressProbePaths = []string{
	"wp-content/plugins/index.php",
	"xmlrpc.php",
	"wp-content/plugins/akismet/readme.txt",
	"wp-includes/css/dashicons.min.css",
	"wp-login.php",
}

// wordpressMarkers appear in the headers or body of a page WordPress rendered.
var wordpressMarkers = [][]byte{
	[]byte("wp-content"), []byte("wp-includes"), []byte("wp-json"),
	[]byte("xmlrpc.php"), []byte("wordpress"),
}

// Page is one response read through the scan's shared requester, redirects not
// followed.
type Page struct {
	Status  int
	Header  http.Header
	Body    []byte
	Blocked bool // classified as a WAF/CDN block
}

// PageFetch sends one GET.
type PageFetch func(ctx context.Context, rawURL string) (Page, error)

// StoredWordPress returns which targets something already stored for them points
// at WordPress.
type StoredWordPress func(ctx context.Context, targets []string) (map[string]bool, error)

// wordlistCheckShare caps the whole check at this fraction of the phase's time,
// so a slow target cannot use up the budget of the templates that matter more.
const wordlistCheckShare = 10

// WordlistSkip reports the wordlist templates left out of the scan.
type WordlistSkip struct {
	TemplateIDs []string
	Skipped     int // targets without any sign of WordPress
	Targets     int // targets checked
}

// gateWordlists removes the WordPress wordlists from every target that shows no
// sign of WordPress. A pass whose targets all do is left as it was; in a mixed
// pass the wordlists move to a pass of their own over the WordPress targets.
func gateWordlists(ctx context.Context, cfg Config, passes []scanPass) []scanPass {
	ids := gatedWordlists(cfg)
	if len(ids) == 0 {
		return passes
	}
	var targets []string
	for _, ps := range passes {
		targets = append(targets, ps.targets...)
	}
	checkCtx, cancel := context.WithTimeout(ctx, cfg.Timeout/wordlistCheckShare)
	defer cancel()
	wordpress := wordpressTargets(checkCtx, cfg, targets)

	skip := WordlistSkip{TemplateIDs: ids, Targets: len(targets)}
	out := make([]scanPass, 0, len(passes)+1)
	for _, ps := range passes {
		var hits []string
		for _, t := range ps.targets {
			if wordpress[t] {
				hits = append(hits, t)
			}
		}
		if len(hits) == len(ps.targets) {
			out = append(out, ps)
			continue
		}
		skip.Skipped += len(ps.targets) - len(hits)
		out = append(out, scanPass{targets: ps.targets, excludeIDs: slices.Concat(ps.excludeIDs, ids)})
		if len(hits) > 0 {
			out = append(out, scanPass{targets: hits, onlyIDs: ids})
		}
	}
	if skip.Skipped > 0 {
		zap.L().Info("KnownIssueScan: WordPress wordlist templates skipped on targets with no sign of WordPress",
			zap.Strings("templates", ids), zap.Int("skipped_targets", skip.Skipped), zap.Int("targets", skip.Targets))
		if cfg.OnWordlistSkip != nil {
			cfg.OnWordlistSkip(skip)
		}
	}
	return out
}

// gatedWordlists returns the wordlist templates this scan would load and may
// gate. An explicit tag or template selection is the operator's and is never
// narrowed; a filter that already drops the templates leaves nothing to check.
func gatedWordlists(cfg Config) []string {
	if !cfg.GateWordlists || cfg.Edge.Fetch == nil || len(cfg.Tags) > 0 || len(cfg.Templates) > 0 {
		return nil
	}
	if len(cfg.Severities) > 0 && !containsFold(cfg.Severities, "info") {
		return nil
	}
	for _, tag := range wordpressWordlistTags {
		if containsFold(cfg.ExcludeTags, tag) {
			return nil
		}
	}
	dir, err := TemplatesDir(cfg.TemplatesDir)
	if err != nil {
		return nil
	}
	var ids []string
	for _, id := range wordpressWordlistIDs {
		if _, err := os.Stat(filepath.Join(dir, "http", "fuzzing", id+".yaml")); err == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

func containsFold(list []string, want string) bool {
	return slices.ContainsFunc(list, func(s string) bool {
		return strings.EqualFold(strings.TrimSpace(s), want)
	})
}

// wordpressTargets returns the targets that may be a WordPress install. The
// requests keep to the phase's own rate and concurrency; the shared requester
// adds the per-host slots.
func wordpressTargets(ctx context.Context, cfg Config, targets []string) map[string]bool {
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		out     = make(map[string]bool, len(targets))
		sem     = make(chan struct{}, max(1, min(preflightConcurrency, cfg.Concurrency)))
		limiter = rate.NewLimiter(rate.Limit(cfg.RateLimit), 1)
	)
	fetch := func(ctx context.Context, rawURL string) (Page, error) {
		if err := limiter.Wait(ctx); err != nil {
			return Page{}, err
		}
		return cfg.Edge.Fetch(ctx, rawURL)
	}
	for _, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			hit := maybeWordPress(ctx, t, fetch)
			mu.Lock()
			out[t] = hit
			mu.Unlock()
		}()
	}
	wg.Wait()

	clear := slices.DeleteFunc(slices.Clone(targets), func(t string) bool { return out[t] })
	if cfg.StoredWordPress == nil || len(clear) == 0 {
		return out
	}
	stored, err := cfg.StoredWordPress(ctx, clear)
	if err != nil {
		zap.L().Debug("KnownIssueScan: stored WordPress evidence unavailable; wordlists not skipped", zap.Error(err))
	}
	for _, t := range clear {
		out[t] = err != nil || stored[t]
	}
	return out
}

// maybeWordPress reports whether target could be a WordPress install: its own
// page or its not-found page names WordPress, or a WordPress path is answered
// differently from a random path with the same extension. True on any
// inconclusive answer.
func maybeWordPress(ctx context.Context, target string, fetch PageFetch) bool {
	base := strings.TrimRight(target, "/") + "/"
	home, err := fetch(ctx, base)
	if err != nil || home.Blocked || (!isRedirect(home) && !isPlain(home)) || namesWordPress(home) {
		return true
	}
	controls := map[string]Page{}
	for _, p := range wordpressProbePaths {
		ext := path.Ext(p)
		control, ok := controls[ext]
		if !ok {
			missing := base + randomName() + "/" + randomName() + ext
			control, err = fetch(ctx, missing)
			if err != nil || control.Blocked || (!isPlain(control) && !movesWholeSite(control, missing)) || namesWordPress(control) {
				return true
			}
			controls[ext] = control
		}
		page, err := fetch(ctx, base+p)
		if err != nil || page.Blocked || page.Status != control.Status {
			return true
		}
		// An app that answers every path with its shell sends the same body.
		if page.Status == http.StatusOK && !bytes.Equal(page.Body, control.Body) {
			return true
		}
	}
	return false
}

// isPlain reports a found or not-found answer. Every other status (401, 403,
// 429, 5xx, a 202 challenge) may come from something in front of the site.
func isPlain(p Page) bool {
	return p.Status == http.StatusOK || p.Status == http.StatusNotFound || p.Status == http.StatusGone
}

func isRedirect(p Page) bool { return p.Status >= 300 && p.Status < 400 }

// movesWholeSite reports a redirect that keeps the requested path, such as http
// to https. One that drops it may be a login wall.
func movesWholeSite(p Page, rawURL string) bool {
	from, err := url.Parse(rawURL)
	if err != nil || !isRedirect(p) {
		return false
	}
	to, err := url.Parse(p.Header.Get("Location"))
	return err == nil && strings.HasSuffix(to.Path, from.Path)
}

func namesWordPress(p Page) bool {
	var text bytes.Buffer
	_ = p.Header.Write(&text)
	text.Write(p.Body)
	lower := bytes.ToLower(text.Bytes())
	return slices.ContainsFunc(wordpressMarkers, func(m []byte) bool { return bytes.Contains(lower, m) })
}

func randomName() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "x" + hex.EncodeToString(b[:])
}
