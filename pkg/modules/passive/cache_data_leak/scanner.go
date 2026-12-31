package cache_data_leak

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/pkg/errors"
	"github.com/vigolium/vigolium/pkg/dedup"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/modules/modkit"
	"github.com/vigolium/vigolium/pkg/modules/shared/jsframework"
	"github.com/vigolium/vigolium/pkg/output"
	"github.com/vigolium/vigolium/pkg/regexgate"
	"github.com/vigolium/vigolium/pkg/types/severity"
	"github.com/vigolium/vigolium/pkg/utils"
)

var (
	// Pattern 1: getStaticProps with auth-scoped data.
	//
	// getStaticPropsDefRe requires an actual getStaticProps *definition*
	// (`function getStaticProps`, `export … getStaticProps`, `getStaticProps =`),
	// not a bare reference. The Next.js framework runtime bundle (main-*.js) ships
	// the string "getStaticProps" as machinery on every Next.js site, so a bare
	// match there is meaningless.
	//
	// staticAuthRe requires a call-shaped server auth/session accessor
	// (getServerSession(...), cookies(), headers(), getToken(...)) rather than the
	// loose tokens session/cookies/Authorization — those match sessionStorage,
	// document.cookie and any fetch that sets an Authorization header, so pairing
	// them with a framework "getStaticProps" string fired on every bundled site.
	getStaticPropsDefRe = regexgate.MustCompile(`(?:async\s+function|function|export|const|let|var)\s+getStaticProps\b|getStaticProps\s*[:=]`)
	staticAuthRe        = regexgate.MustCompile(`getServerSession\s*\(|getSession\s*\(|\bcookies\s*\(\s*\)|\bheaders\s*\(\s*\)|getToken\s*\(|req\.session`)

	// Pattern 2: force-static with auth imports
	forceStaticRe     = regexgate.MustCompile(`dynamic\s*=\s*['"]force-static['"]`)
	forceStaticAuthRe = regexgate.MustCompile(`getSession|auth|currentUser`)

	// Pattern 3: unstable_cache without user key
	unstableCacheRe = regexgate.MustCompile(`unstable_cache\s*\(`)
	cacheUserKeyRe  = regexp.MustCompile(`userId|sessionId|user`)
	cacheAuthBodyRe = regexgate.MustCompile(`session|cookies|auth`)

	// Pattern 4: Server fetch without no-store
	fetchWithAuthRe  = regexgate.MustCompile(`fetch\s*\([\s\S]{0,200}?(?:Authorization|cookies\(\)|headers\(\))`)
	noStoreRe        = regexp.MustCompile(`cache\s*:\s*['"]no-store['"]`)
	revalidateZeroRe = regexp.MustCompile(`revalidate\s*:\s*0`)
)

// cacheIssue represents a single detected caching issue.
type cacheIssue struct {
	name     string
	desc     string
	severity severity.Severity
}

// Module implements the cache data leak passive scanner.
type Module struct {
	modkit.BasePassiveModule
	ds dedup.Lazy[dedup.DiskSet]
}

// New creates a new Cache Data Leak module.
func New() *Module {
	m := &Module{
		BasePassiveModule: modkit.NewBasePassiveModule(
			ModuleID,
			ModuleName,
			ModuleDesc,
			ModuleShort,
			ModuleConfirmation,
			ModuleSeverity,
			ModuleConfidence,
			modkit.ScanScopeRequest,
			modkit.PassiveScanScopeResponse,
		),
		ds: dedup.LazyDiskSet("cache_data_leak"),
	}
	m.ModuleTags = ModuleTags
	return m
}

// CanProcess accepts JS/TS content types or URL paths ending in JS/TS extensions.
func (m *Module) CanProcess(ctx *httpmsg.HttpRequestResponse) bool {
	if ctx == nil || ctx.Response() == nil {
		return false
	}
	if len(ctx.Response().Body()) == 0 {
		return false
	}

	if modkit.IsJSOrTSContentType(ctx.Response().Header("Content-Type")) {
		return true
	}

	if u, err := ctx.URL(); err == nil {
		if modkit.HasJSExtension(strings.ToLower(u.Path)) {
			return true
		}
	}

	return false
}

// ScanPerRequest scans for caching patterns that may leak user data.
func (m *Module) ScanPerRequest(ctx *httpmsg.HttpRequestResponse, scanCtx *modkit.ScanContext) ([]*output.ResultEvent, error) {
	if !ctx.HasResponse() {
		return nil, nil
	}

	urlx, err := ctx.URL()
	if err != nil {
		return nil, errors.Wrap(err, "failed to get URL")
	}

	// Skip compiled client build artifacts. getStaticProps / getServerSideProps /
	// unstable_cache / server-side fetch are SERVER-only constructs; a bundler
	// (Next.js `/_next/static/`, Nuxt `/_nuxt/`) strips them out of the client
	// chunk it ships, so any match in one of these immutable build directories is
	// a framework-string coincidence, not a real server caching bug. This is the
	// systematic false positive where the Next.js runtime bundle
	// (`_next/static/chunks/main-*.js`, identical hash across every Next.js site)
	// was reported once per host. Genuine issues live in server source, which is
	// never served from these paths.
	if jsframework.IsClientBuildArtifact(urlx.Path) {
		return nil, nil
	}

	// Dedup by host+path
	var diskSet *dedup.DiskSet
	if scanCtx != nil {
		diskSet = m.ds.Get(scanCtx.DedupMgr())
	}
	dedupKey := utils.Sha1(fmt.Sprintf("%s%s", urlx.Host, urlx.Path))
	if diskSet != nil && diskSet.IsSeen(dedupKey) {
		return nil, nil
	}

	body := ctx.Response().BodyToString()
	text := ctx.Response().BodyText()

	var issues []cacheIssue

	// Pattern 1: getStaticProps combined with auth patterns
	if getStaticPropsDefRe.MatchText(text) && staticAuthRe.MatchText(text) {
		issues = append(issues, cacheIssue{
			name:     "Static Generation with Auth Data",
			desc:     "getStaticProps fetches authentication-scoped data; static pages are shared across all users",
			severity: severity.Medium,
		})
	}

	// Pattern 2: force-static page with auth imports
	if forceStaticRe.MatchText(text) && forceStaticAuthRe.MatchText(text) {
		issues = append(issues, cacheIssue{
			name:     "Force-Static Page with Auth",
			desc:     "Page is forced to static rendering (dynamic = 'force-static') but imports authentication utilities",
			severity: severity.Medium,
		})
	}

	// Pattern 3: unstable_cache without user-scoped key
	if loc := unstableCacheRe.FindTextIndex(text); loc != nil {
		// Check a window after the unstable_cache call for key patterns
		end := loc[1] + 200
		if end > len(body) {
			end = len(body)
		}
		cacheContext := body[loc[0]:end]

		hasUserKey := cacheUserKeyRe.MatchString(cacheContext)
		hasAuthBody := cacheAuthBodyRe.MatchText(text)

		if !hasUserKey && hasAuthBody {
			issues = append(issues, cacheIssue{
				name:     "Cache Without User-Scoped Key",
				desc:     "unstable_cache is used without userId/sessionId in the cache key, but the function accesses auth-scoped data",
				severity: severity.Medium,
			})
		}
	}

	// Pattern 4: Server fetch with auth but without no-store
	// Only applies to server components (no "use client" directive)
	if fetchWithAuthRe.MatchText(text) && !jsframework.UseClientDirectiveRe.MatchString(body) {
		if !noStoreRe.MatchString(body) && !revalidateZeroRe.MatchString(body) {
			issues = append(issues, cacheIssue{
				name:     "Server Fetch Without no-store",
				desc:     "Server component fetches data with auth headers/cookies but does not set cache: 'no-store' or revalidate: 0",
				severity: severity.Medium,
			})
		}
	}

	if len(issues) == 0 {
		return nil, nil
	}

	var results []*output.ResultEvent
	for _, issue := range issues {
		results = append(results, &output.ResultEvent{
			ModuleID:      ModuleID,
			RecordKind:    output.RecordKindCandidate,
			EvidenceGrade: output.EvidenceGradeCandidate,
			Host:          urlx.Host,
			URL:           urlx.String(),
			Matched:       urlx.String(),
			ExtractedResults: []string{
				fmt.Sprintf("Issue: %s", issue.name),
				issue.desc,
			},
			Info: output.Info{
				Name:        fmt.Sprintf("Cache Data-Flow Candidate: %s", issue.name),
				Description: fmt.Sprintf("%s at %s. This file-level pattern does not prove that authenticated data reaches the shared cache or that another user receives it.", issue.desc, urlx.Path),
				Severity:    issue.severity,
				Confidence:  severity.Tentative,
				Tags:        []string{"caching", "information-disclosure", "nextjs", "source-analysis"},
				Reference:   []string{"https://cwe.mitre.org/data/definitions/524.html"},
			},
			Metadata: map[string]any{
				"cwe":                   "CWE-524",
				"pattern":               issue.name,
				"connected_flow_proven": false,
				"cross_user_replay":     false,
			},
		})
	}

	return results, nil
}
