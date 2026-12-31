package harvester

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// CaptureFilter limits a harvest to captures by when they were made and what the
// site answered. The zero value keeps everything.
type CaptureFilter struct {
	// From and To bound the capture time, inclusive: YYYY, YYYYMM or YYYYMMDD.
	From, To string
	// MatchStatus and DropStatus are HTTP status codes; MatchMIME and DropMIME
	// media types, where a trailing "*" matches any ending ("image/*").
	MatchStatus, DropStatus []string
	MatchMIME, DropMIME     []string
}

// filterableSource is implemented by the sources whose records carry what a
// CaptureFilter looks at.
type filterableSource interface {
	setFilter(CaptureFilter)
}

// CanFilter reports whether s can apply a CaptureFilter. The others do not say
// when, or with what answer, a URL was seen.
func CanFilter(s Source) bool {
	_, ok := s.(filterableSource)
	return ok
}

var (
	captureDate   = regexp.MustCompile(`^\d{4}((0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])?)?$`)
	captureStatus = regexp.MustCompile(`^[1-5]\d\d$`)
	captureMIME   = regexp.MustCompile(`^[a-z0-9.+-]+/([a-z0-9.+-]*\*|[a-z0-9.+-]+)$`)
)

// Active reports whether f leaves anything out.
func (f CaptureFilter) Active() bool {
	return f.From != "" || f.To != "" || len(f.MatchStatus)+len(f.DropStatus)+len(f.MatchMIME)+len(f.DropMIME) > 0
}

// Validate refuses values the archives would misread.
func (f CaptureFilter) Validate() error {
	for _, d := range []string{f.From, f.To} {
		if d != "" && !captureDate.MatchString(d) {
			return fmt.Errorf("bad date %q (want YYYY, YYYYMM or YYYYMMDD)", d)
		}
	}
	if n := min(len(f.From), len(f.To)); n > 0 && f.From[:n] > f.To[:n] {
		return fmt.Errorf("date range %s to %s is empty", f.From, f.To)
	}
	for _, s := range slices.Concat(f.MatchStatus, f.DropStatus) {
		if !captureStatus.MatchString(s) {
			return fmt.Errorf("bad status code %q", s)
		}
	}
	for _, m := range slices.Concat(f.MatchMIME, f.DropMIME) {
		if !captureMIME.MatchString(m) {
			return fmt.Errorf("bad media type %q (want type/subtype or type/*)", m)
		}
	}
	return nil
}

// cdxDialect is how one archive's index spells a filter.
type cdxDialect struct {
	status, mime string
	// regex goes before the field name to ask for a regular expression.
	regex string
}

var (
	waybackCDX = cdxDialect{status: "statuscode", mime: "mimetype"}
	// pywbCDX is the server behind Common Crawl and Arquivo.pt.
	pywbCDX = cdxDialect{status: "status", mime: "mime", regex: "~"}
)

// query renders f as index query parameters, each with its leading "&". Values
// of one kind are alternatives, so they share one filter: the servers require
// every filter to match.
func (f CaptureFilter) query(d cdxDialect) string {
	var b strings.Builder
	add := func(name, value string) {
		if value != "" {
			b.WriteString("&" + name + "=" + url.QueryEscape(value))
		}
	}
	add("from", f.From)
	add("to", f.To)
	for _, x := range []struct {
		not, field string
		values     []string
	}{{"", d.status, f.MatchStatus}, {"!", d.status, f.DropStatus}, {"", d.mime, f.MatchMIME}, {"!", d.mime, f.DropMIME}} {
		if len(x.values) > 0 {
			add("filter", x.not+d.regex+x.field+":"+alternatives(x.values))
		}
	}
	return b.String()
}

// alternatives is a regular expression for any one of values and nothing more.
func alternatives(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = strings.ReplaceAll(regexp.QuoteMeta(v), `\*`, ".*")
	}
	return "(" + strings.Join(quoted, "|") + ")$"
}

// inRange reports whether a capture time, or any part of a period that starts at
// from and ends at to, is within the dates. Times are compared by their digits.
func (f CaptureFilter) inRange(from, to string) bool {
	return (f.From == "" || digitsPrefix(to, len(f.From)) >= f.From) &&
		(f.To == "" || digitsPrefix(from, len(f.To)) <= f.To)
}

func digitsPrefix(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < '0' || r > '9' {
			return -1
		}
		return r
	}, s)
	return s[:min(n, len(s))]
}

// keeps applies f to one record, for sources that cannot filter themselves.
func (f CaptureFilter) keeps(when, status, mime string) bool {
	matches := func(values []string, v string) bool {
		return slices.ContainsFunc(values, func(want string) bool {
			prefix, open := strings.CutSuffix(want, "*")
			return v == want || (open && strings.HasPrefix(v, prefix))
		})
	}
	return f.inRange(when, when) &&
		(len(f.MatchStatus) == 0 || matches(f.MatchStatus, status)) &&
		(len(f.DropStatus) == 0 || !matches(f.DropStatus, status)) &&
		(len(f.MatchMIME) == 0 || matches(f.MatchMIME, mime)) &&
		(len(f.DropMIME) == 0 || !matches(f.DropMIME, mime))
}
