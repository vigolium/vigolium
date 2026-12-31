package error_message_detect

import (
	"fmt"
	"strings"

	"github.com/pkg/errors"
	"github.com/vigolium/vigolium/pkg/dedup"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/modules/modkit"
	"github.com/vigolium/vigolium/pkg/output"
	"github.com/vigolium/vigolium/pkg/regexgate"
	"github.com/vigolium/vigolium/pkg/types/severity"
	"github.com/vigolium/vigolium/pkg/utils"
)

type errorSignature struct {
	name          string
	severity      severity.Severity
	confidence    severity.Confidence
	priority      int
	primary       []*regexgate.Regexp
	corroborating []*regexgate.Regexp
}

var errorSignatures = []errorSignature{
	{
		name:       "SQL Error",
		severity:   severity.Low,
		confidence: severity.Firm,
		priority:   5,
		primary: []*regexgate.Regexp{
			regexgate.MustCompile(`(?i)You have an error in your SQL syntax`),
			regexgate.MustCompile(`(?i)\bSQLSTATE(?:\[[0-9A-Z]+\])?`),
			regexgate.MustCompile(`(?i)\bORA-[0-9]{5}\b`),
			regexgate.MustCompile(`(?i)(?:PSQLException|MySqlClient\.|Npgsql\.|SQLiteException|DB2 SQL error|Dynamic SQL Error)`),
			regexgate.MustCompile(`(?i)(?:Unclosed quotation mark|Unknown column|relation ["'][^"']+["'] does not exist)`),
			// Node.js / ORM error leaks (Express+Sequelize, NestJS, Strapi, Ghost).
			// These emit the driver error code and the Sequelize exception class
			// verbatim rather than the classic MySQL/Oracle phrasings above.
			regexgate.MustCompile(`\bSQLITE_ERROR\b`),
			regexgate.MustCompile(`\bSequelize[A-Za-z]*Error\b`),
			regexgate.MustCompile(`\bsqlite3\.[A-Za-z]*Error\b`),
			regexgate.MustCompile(`(?i)\bunrecognized token:`),
			regexgate.MustCompile(`\bPG::[A-Za-z]+Error\b`),
		},
		corroborating: []*regexgate.Regexp{
			regexgate.MustCompile(`(?i)\b(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|JOIN|query|column|table|relation)\b`),
			regexgate.MustCompile(`(?i)\b(?:syntax|database|driver|statement|constraint)\b`),
			regexgate.MustCompile(`(?i)(?:\.php on line [0-9]+|\.(?:java|cs|rb|py):?[0-9]+)`),
		},
	},
	{
		name:       "Java Error",
		severity:   severity.Info,
		confidence: severity.Firm,
		priority:   4,
		primary: []*regexgate.Regexp{
			regexgate.MustCompile(`\bjava\.(?:lang|io|util)\.[A-Za-z0-9_$]*(?:Exception|Error)\b`),
			regexgate.MustCompile(`\borg\.[A-Za-z0-9_.$]+\.(?:Exception|Error)\b`),
		},
		corroborating: []*regexgate.Regexp{
			regexgate.MustCompile(`\bat\s+[A-Za-z0-9_.$]+\([^\n)]*\.java:[0-9]+\)`),
			regexgate.MustCompile(`\.java:[0-9]+`),
			regexgate.MustCompile(`(?i)(?:Caused by:|nested exception|Unknown Source)`),
		},
	},
	{
		name:       "ASP.NET Error",
		severity:   severity.Info,
		confidence: severity.Firm,
		priority:   4,
		primary: []*regexgate.Regexp{
			regexgate.MustCompile(`(?i)Server Error in (?:'[^']*'|Application)`),
			regexgate.MustCompile(`(?i)(?:System\.[A-Za-z0-9_.]+Exception|Microsoft OLE DB Provider)`),
		},
		corroborating: []*regexgate.Regexp{
			regexgate.MustCompile(`(?i)End of inner exception stack trace`),
			regexgate.MustCompile(`(?i)in [A-Za-z]:\\[^\r\n]+\.cs:line [0-9]+`),
			regexgate.MustCompile(`(?i)at [A-Za-z0-9_.]+\([^\r\n]*\)`),
		},
	},
	{
		name:       "Debug Page",
		severity:   severity.Low,
		confidence: severity.Firm,
		priority:   3,
		primary: []*regexgate.Regexp{
			regexgate.MustCompile(`(?i)\bDEBUG\s*[=:]\s*True\b`),
			regexgate.MustCompile(`(?i)(?:Application-Trace|Routing Error|phpinfo\s*\(|Microsoft \.NET Framework)`),
			regexgate.MustCompile(`(?i)Traceback \(most recent call last\):`),
		},
		corroborating: []*regexgate.Regexp{
			regexgate.MustCompile(`(?i)(?:stack trace:|Caused by:|Exception of type|Fatal error:)`),
			regexgate.MustCompile(`(?i)File ["'][^"']+["'], line [0-9]+`),
			regexgate.MustCompile(`(?i)(?:\.php on line [0-9]+|/[A-Za-z0-9_./-]+\.(?:py|rb|go|js|ts):[0-9]+)`),
		},
	},
	{
		name:       "Apache Error",
		severity:   severity.Info,
		confidence: severity.Firm,
		priority:   2,
		primary: []*regexgate.Regexp{
			regexgate.MustCompile(`\bAH[0-9]{5}:?\b`),
		},
		corroborating: []*regexgate.Regexp{
			regexgate.MustCompile(`(?i)\b(?:Apache|request|server|configuration|module|limit|proxy)\b`),
			regexgate.MustCompile(`\bmod_[A-Za-z0-9_]+:`),
		},
	},
	{
		name:       "Runtime Error",
		severity:   severity.Info,
		confidence: severity.Firm,
		priority:   1,
		primary: []*regexgate.Regexp{
			regexgate.MustCompile(`\b(?:TypeError|ReferenceError|NameError|ImportError|IndentationError|UnhandledPromiseRejectionWarning):`),
			regexgate.MustCompile(`(?i)\bFatal error:`),
		},
		corroborating: []*regexgate.Regexp{
			regexgate.MustCompile(`(?m)\bat\s+[^\r\n]+\.(?:js|ts|mjs|cjs):[0-9]+(?::[0-9]+)?`),
			regexgate.MustCompile(`(?i)File ["'][^"']+["'], line [0-9]+`),
			regexgate.MustCompile(`(?i)\.(?:php|rb|groovy|scala)\b[^\r\n]*\bline?\s*[0-9]+`),
		},
	},
}

var structuredStackTracePatterns = []*regexgate.Regexp{
	regexgate.MustCompile(`(?s)Traceback \(most recent call last\):.*File "[^"]+", line [0-9]+`),
	regexgate.MustCompile(`(?m)(?:^\s*at\s+[A-Za-z0-9_.$<>]+\([^\n)]*\.(?:java|js|ts|cs):[0-9]+[^\n]*\)\s*$\n?){2,}`),
	regexgate.MustCompile(`(?m)(?:^\s*#\d+\s+/[^\n]+\.php\([0-9]+\):[^\n]+$\n?){2,}`),
	regexgate.MustCompile("(?m)(?:^/[^\\n]+\\.rb:[0-9]+:in `[^']+'$\\n?){2,}"),
}

type signatureMatch struct {
	signature errorSignature
	evidence  []string
	score     int
}

// Module implements the Error Message Detect passive scanner.
type Module struct {
	modkit.BasePassiveModule
	ds dedup.Lazy[dedup.DiskSet]
}

func New() *Module {
	m := &Module{
		BasePassiveModule: modkit.NewBasePassiveModule(
			ModuleID, ModuleName, ModuleDesc, ModuleShort, ModuleConfirmation,
			ModuleSeverity, ModuleConfidence,
			modkit.ScanScopeRequest, modkit.PassiveScanScopeResponse,
		),
		ds: dedup.LazyDiskSet("passive_error_message_detect"),
	}
	m.ModuleTags = ModuleTags
	return m
}

// ScanPerRequest requires a semantic error response plus independent error
// anchors. Single tokens such as TypeError:, ReferenceError:, Caused by:, or
// "on line N" can occur in ordinary page text and never trigger alone.
func (m *Module) ScanPerRequest(ctx *httpmsg.HttpRequestResponse, scanCtx *modkit.ScanContext) ([]*output.ResultEvent, error) {
	urlx, err := ctx.URL()
	if err != nil {
		return nil, errors.Wrap(err, "failed to get URL")
	}
	if utils.IsMediaAndJSURL(urlx.Path) || ctx.Response() == nil || modkit.IsStaticAssetContentType(ctx.Response().Header("Content-Type")) || modkit.IsEdgeBlockedResponse(ctx.Response()) {
		return nil, nil
	}
	body := ctx.Response().BodyText()
	if body.String() == "" || looksLikeStructuredStackTrace(body) {
		// The verbose_error_stacktrace module owns structured multi-frame traces,
		// preventing duplicate results from the two module families.
		return nil, nil
	}

	status := ctx.Response().StatusCode()
	isErrorStatus := status >= 400 && status <= 599
	best := bestSignatureMatch(body, isErrorStatus)
	if best == nil {
		return nil, nil
	}

	diskSet := m.ds.Get(scanCtx.DedupMgr())
	dedupKey := utils.Sha1(fmt.Sprintf("%s%s", urlx.Host, urlx.Path))
	if diskSet != nil && diskSet.IsSeen(dedupKey) {
		return nil, nil
	}

	extracted := []string{fmt.Sprintf("Category: %s", best.signature.name), fmt.Sprintf("HTTP status: %d", status)}
	for _, evidence := range best.evidence {
		extracted = append(extracted, "Matched: "+evidence)
	}

	return []*output.ResultEvent{{
		ModuleID:         ModuleID,
		RecordKind:       output.RecordKindObservation,
		EvidenceGrade:    output.EvidenceGradeObservation,
		Host:             urlx.Host,
		URL:              urlx.String(),
		Matched:          urlx.String(),
		Request:          string(ctx.Request().Raw()),
		ExtractedResults: extracted,
		Info: output.Info{
			Name:        best.signature.name + " in Error Response",
			Description: fmt.Sprintf("The response contains multiple independent %s anchors in an error context. This is an information-disclosure observation; it does not by itself establish an underlying injection vulnerability.", strings.ToLower(best.signature.name)),
			Severity:    best.signature.severity,
			Confidence:  best.signature.confidence,
			Tags:        []string{"passive", "error", "information-disclosure", strings.ToLower(strings.ReplaceAll(best.signature.name, " ", "-"))},
		},
		Metadata: map[string]any{"status_code": status, "anchor_count": len(best.evidence), "structured_stacktrace": false},
	}}, nil
}

func bestSignatureMatch(body regexgate.Text, isErrorStatus bool) *signatureMatch {
	var best *signatureMatch
	for _, signature := range errorSignatures {
		primary := uniquePatternMatches(signature.primary, body)
		if len(primary) == 0 {
			continue
		}
		corroborating := uniquePatternMatches(signature.corroborating, body)
		if len(corroborating) == 0 {
			continue
		}
		evidence := append(primary, corroborating...)
		// A successful response needs at least three distinct anchors to overcome
		// the likelihood of documentation, examples, or ordinary application copy.
		if !isErrorStatus && len(evidence) < 3 {
			continue
		}
		candidate := &signatureMatch{signature: signature, evidence: evidence, score: signature.priority*100 + len(evidence)}
		if best == nil || candidate.score > best.score {
			best = candidate
		}
	}
	return best
}

func uniquePatternMatches(patterns []*regexgate.Regexp, body regexgate.Text) []string {
	seen := make(map[string]bool)
	var matches []string
	for _, pattern := range patterns {
		match := strings.TrimSpace(pattern.FindText(body))
		if match == "" {
			continue
		}
		match = modkit.Truncate(match, 140)
		key := strings.ToLower(match)
		if seen[key] {
			continue
		}
		seen[key] = true
		matches = append(matches, match)
	}
	return matches
}

func looksLikeStructuredStackTrace(body regexgate.Text) bool {
	for _, pattern := range structuredStackTracePatterns {
		if pattern.MatchText(body) {
			return true
		}
	}
	return false
}
