package knownissuescan

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"go.uber.org/zap"
)

// WordPress wordlist gating.
//
// Two informational templates enumerate every known WordPress plugin and theme
// (about 125,000 requests per target, nine tenths of a full-severity run) and
// can only match under a WordPress install. nuclei's CLI skips them through its
// ignore list; the library does not see that list, and applying all of it would
// also drop critical and high templates.
//
// So only these two are gated, per target, on a handful of live requests. The
// check fails open: the templates are skipped only when every WordPress path is
// answered the way a random path is. Anything else, an error included, runs
// them.

// wordpressWordlistIDs are the gated templates, stored as http/fuzzing/<id>.yaml.
var wordpressWordlistIDs = []string{"wordpress-plugins-detect", "wordpress-themes-detect"}

// wordpressWordlistTags are the tags those templates carry.
var wordpressWordlistTags = []string{"fuzz", "wordpress", "fuzzing", "vuln"}

// wordpressProbePaths ship with every WordPress install and survive a theme or
// plugin that hides WordPress from the rendered pages. The first ones live in
// the directories the wordlists enumerate.
var wordpressProbePaths = []string{
	"wp-content/plugins/index.php",
	"wp-content/themes/index.php",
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
	wordpress := wordpressTargets(ctx, targets, cfg.Edge.Fetch)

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

// wordpressTargets returns the targets that may be a WordPress install.
func wordpressTargets(ctx context.Context, targets []string, fetch PageFetch) map[string]bool {
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out = make(map[string]bool, len(targets))
		sem = make(chan struct{}, preflightConcurrency)
	)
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
	return out
}

// maybeWordPress reports whether target could be a WordPress install: its own
// page names WordPress, or a WordPress path is answered differently from a
// random path with the same extension. True on any inconclusive answer.
func maybeWordPress(ctx context.Context, target string, fetch PageFetch) bool {
	base := strings.TrimRight(target, "/") + "/"
	home, err := fetch(ctx, base)
	if err != nil || inconclusive(home) || namesWordPress(home) {
		return true
	}
	controls := map[string]Page{}
	for _, p := range wordpressProbePaths {
		ext := path.Ext(p)
		control, ok := controls[ext]
		if !ok {
			control, err = fetch(ctx, base+randomName()+"/"+randomName()+ext)
			if err != nil || inconclusive(control) {
				return true
			}
			controls[ext] = control
		}
		page, err := fetch(ctx, base+p)
		if err != nil || inconclusive(page) || !answersLikeMissing(page, control) {
			return true
		}
	}
	return false
}

// inconclusive reports an answer that says nothing about the path.
func inconclusive(p Page) bool {
	return p.Blocked || p.Status < 200 || p.Status >= 500 ||
		p.Status == http.StatusTooManyRequests || p.Status == http.StatusRequestTimeout
}

// answersLikeMissing reports whether page is what the host sends for a path
// that does not exist: a plain not-found, or the control's own status. A 2xx
// must also carry the control's body, so an app that answers every path with
// its shell is told apart from a real file.
func answersLikeMissing(page, control Page) bool {
	if page.Status == http.StatusNotFound || page.Status == http.StatusGone {
		return true
	}
	if page.Status != control.Status {
		return false
	}
	return page.Status >= 300 || bytes.Equal(page.Body, control.Body)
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
