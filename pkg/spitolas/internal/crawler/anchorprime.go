package crawler

import (
	"context"
	"net/url"
	"sort"
	"strings"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/action"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/browser"
	"go.uber.org/zap"
)

// anchorLinkDiscoverScript enumerates same-origin <a href> links in the live,
// post-render DOM that carry a query string, and returns them (absolute,
// deduped) as a JSON array of {href, label} objects. label is what the link
// reads as on the page (its text, aria-label and title), so the
// destructive-control guard can judge the link as it would a click. It targets
// parameterized links a framework renders client-side — e.g. ginandjuice's
// React category filter mounts <a href="/catalog?category=Books"> into
// #react-container — which the served HTML never contained. Path-only links
// are left to the ordinary interaction crawl; only query-bearing links
// (category/filter/pagination/detail) are primed here. No backticks: embedded
// as a Go raw string.
const anchorLinkDiscoverScript = `(() => {
  const out = [];
  const seen = new Set();
  let anchors;
  try { anchors = document.querySelectorAll('a[href]'); } catch (e) { anchors = []; }
  for (const a of anchors) {
    const raw = a.getAttribute('href');
    if (!raw) continue;
    if (raw.startsWith('#') || raw.startsWith('javascript:') ||
        raw.startsWith('mailto:') || raw.startsWith('tel:')) continue;
    let u;
    try { u = new URL(raw, location.href); } catch (e) { continue; }
    if (u.origin !== location.origin) continue;
    if (!u.search || u.search === '?') continue;   // only parameterized links
    const href = u.href;
    if (seen.has(href)) continue;
    seen.add(href);
    // What the link reads as, for the destructive-control guard: a link
    // labelled "Delete" must not be fetched because its href looks neutral.
    const label = ((a.textContent || '') + ' ' + (a.getAttribute('aria-label') || '') + ' ' +
                   (a.getAttribute('title') || '')).replace(/\s+/g, ' ').trim().slice(0, 200);
    out.push({href: href, label: label});
  }
  return JSON.stringify(out);
})()`

// primeAnchorLinks harvests the same-origin, query-bearing <a href> links in the
// live DOM and fetches the new ones in-page so the browser's network capture
// records them. This makes client-rendered parameterized links discoverable
// deterministically, rather than depending on the bounded interaction budget
// happening to click each one. Best-effort: any failure (eval error, timeout,
// context cancellation) is logged at debug and the crawl continues. Deduped and
// per-shape capped across the whole crawl so an id-indexed link set cannot flood
// the target.
func (c *Crawler) primeAnchorLinks(ctx context.Context, page *browser.Page) {
	if page == nil || c.config == nil || !c.config.AnchorLinkPriming {
		return
	}
	if ctx.Err() != nil {
		return
	}

	raw, err := page.EvalReadOnly(anchorLinkDiscoverScript)
	if err != nil {
		zap.L().Debug("Anchor-link discovery failed", zap.Error(err))
		return
	}
	jsonStr, ok := raw.(string)
	if !ok || jsonStr == "" || jsonStr == "<nil>" {
		return
	}
	discovered := c.undeniedLinks(parseLabelledURLs(jsonStr), action.PageURLOnce(page))
	if len(discovered) == 0 {
		return
	}

	toFetch := c.selectUnprimedLinks(discovered, c.config.AnchorLinkMaxAssets, c.config.MaxParamValueVariants)
	c.fetchURLsInPage(ctx, page, toFetch, "anchor-link")
}

// selectUnprimedLinks returns the URLs from in that have not been primed yet this
// crawl, marking them primed. It enforces two caps: a per-shape cap (at most
// perShape distinct value-variants of one path+param-name set — mirrors the
// capture's variant cap so priming never fetches more than the capture keeps) and
// a crawl-wide total cap on the SIZE of the shared primed set (maxTotal, <=0
// disables). Safe for concurrent use.
func (c *Crawler) selectUnprimedLinks(in []string, maxTotal, perShape int) []string {
	return c.selectUnprimed(in, perShape, func(taken int) bool {
		return maxTotal > 0 && len(c.primedLinks) >= maxTotal
	})
}

// selectUnprimedLinksBudgeted returns up to maxNew URLs from in that have not
// been primed yet this crawl, marking them primed and honouring the same
// per-shape variant cap.
//
// It differs from selectUnprimedLinks in what the cap counts. That one bounds the
// size of the shared primed set, which is right for the anchor primer (its budget
// is the crawl's total priming allowance) but wrong for any second source: the
// two would then compete for one number, and whichever primer ran first would
// silently consume the other's budget. This bounds how many NEW URLs this call
// contributes, so a caller gets its own allowance while still sharing the dedup
// set — a URL reachable both as a link and as a scraped string is fetched once.
func (c *Crawler) selectUnprimedLinksBudgeted(in []string, maxNew, perShape int) []string {
	out := c.selectUnprimed(in, perShape, func(taken int) bool {
		return maxNew > 0 && taken >= maxNew
	})
	return out
}

// selectUnprimed is the shared body of the two selectors: dedup against the
// crawl-wide primed set, cap distinct value-variants per endpoint shape, and stop
// when atCap reports the caller's budget is spent. atCap is called with the
// number taken so far and runs under primedLinksMu, so it may read the shared
// maps. Safe for concurrent use.
func (c *Crawler) selectUnprimed(in []string, perShape int, atCap func(taken int) bool) []string {
	c.primedLinksMu.Lock()
	defer c.primedLinksMu.Unlock()
	if c.primedLinks == nil {
		c.primedLinks = make(map[string]bool)
	}
	if c.primedLinkShapes == nil {
		c.primedLinkShapes = make(map[string]int)
	}
	if perShape < 1 {
		perShape = 1
	}
	out := make([]string, 0, len(in))
	for _, u := range in {
		if atCap(len(out)) {
			break
		}
		if c.primedLinks[u] {
			continue
		}
		shape := linkShapeKey(u)
		if c.primedLinkShapes[shape] >= perShape {
			// Enough distinct value-variants of this shape already primed; skip so
			// an id sweep (?productId=1..N) does not fetch every value.
			continue
		}
		c.primedLinks[u] = true
		c.primedLinkShapes[shape]++
		out = append(out, u)
	}
	return out
}

// linkShapeKey collapses a URL to its value-blind endpoint shape: path plus the
// sorted set of query-parameter NAMES. Two links that differ only in a parameter
// value share a shape, so the per-shape cap in selectUnprimedLinks bounds how many
// value-variants of one endpoint are primed. Mirrors the capture's shape hash.
func linkShapeKey(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	names := make([]string, 0)
	for k := range u.Query() {
		names = append(names, k)
	}
	sort.Strings(names)
	return u.Path + "?" + strings.Join(names, ",")
}
