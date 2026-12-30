// Package regexgate wraps regexp with a literal prefilter for patterns that are
// run over whole response bodies.
//
// Go's regexp falls back to a rune-at-a-time automaton whenever a pattern has no
// case-sensitive literal prefix, which is every `(?i)` or `\b` pattern: roughly
// 10 to 60 MB/s. Almost all detector patterns also contain some literal text that
// must be present for them to match ("sqlstate", "traceback ("), and a substring
// search runs at several GB/s. MustCompile derives those literals from the parsed
// pattern, and the *Text methods skip the automaton when the text cannot match.
//
// The gate only ever answers "cannot match" or "might match"; the regexp decides
// everything else, so results are identical to the plain regexp. A pattern whose
// required literals cannot be proven simply always runs.
package regexgate

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync/atomic"
	"unicode"
)

// Regexp is a regexp.Regexp that additionally knows which literals any match has
// to contain. The embedded string methods stay available and are never gated.
type Regexp struct {
	*regexp.Regexp

	// need is a conjunction of disjunctions over folded text: a match requires,
	// for every set, that at least one of its literals is present. Empty means
	// nothing could be proven and the regexp always runs.
	need []litSet
}

// litSet is a list of folded ASCII literals of which at least one is required.
type litSet []string

const (
	// maxLits bounds the size of one set. Past this the substring searches start
	// to cost as much as the automaton they are meant to avoid.
	maxLits = 48
	// maxClassLits is the largest character class expanded into alternatives.
	maxClassLits = 8
	// minLit is the shortest literal worth searching for.
	minLit = 2
	// maxSets is how many required sets are kept, most selective first.
	maxSets = 4
)

// MustCompile is regexp.MustCompile plus derivation of the literal gate.
func MustCompile(expr string) *Regexp {
	r := &Regexp{Regexp: regexp.MustCompile(expr)}
	// Same flags as regexp.Compile, so this is the tree that was compiled.
	if tree, err := syntax.Parse(expr, syntax.Perl); err == nil {
		r.need = required(tree)
		slices.SortStableFunc(r.need, func(a, b litSet) int { return b.score() - a.score() })
		if len(r.need) > maxSets {
			r.need = r.need[:maxSets]
		}
	}
	return r
}

// bypass makes every pattern run ungated; see SetBypassForTest.
var bypass atomic.Bool

// SetBypassForTest turns the literal gate off (true) or back on (false) for the
// whole process, so a test can compare gated output with plain regexp output.
func SetBypassForTest(off bool) { bypass.Store(off) }

// CanMatch reports whether the pattern might match t. False is a proof that it
// does not; true says nothing.
func (r *Regexp) CanMatch(t Text) bool {
	if bypass.Load() {
		return true
	}
	for _, set := range r.need {
		if !slices.ContainsFunc(set, func(lit string) bool { return strings.Contains(t.folded, lit) }) {
			return false
		}
	}
	return true
}

// MatchText is the gated MatchString.
func (r *Regexp) MatchText(t Text) bool {
	return r.CanMatch(t) && r.MatchString(t.raw)
}

// FindText is the gated FindString.
func (r *Regexp) FindText(t Text) string {
	if !r.CanMatch(t) {
		return ""
	}
	return r.FindString(t.raw)
}

// FindTextIndex is the gated FindStringIndex.
func (r *Regexp) FindTextIndex(t Text) []int {
	if !r.CanMatch(t) {
		return nil
	}
	return r.FindStringIndex(t.raw)
}

// FindTextSubmatch is the gated FindStringSubmatch.
func (r *Regexp) FindTextSubmatch(t Text) []string {
	if !r.CanMatch(t) {
		return nil
	}
	return r.FindStringSubmatch(t.raw)
}

// FindAllText is the gated FindAllString.
func (r *Regexp) FindAllText(t Text, n int) []string {
	if !r.CanMatch(t) {
		return nil
	}
	return r.FindAllString(t.raw, n)
}

// FindAllTextIndex is the gated FindAllStringIndex.
func (r *Regexp) FindAllTextIndex(t Text, n int) [][]int {
	if !r.CanMatch(t) {
		return nil
	}
	return r.FindAllStringIndex(t.raw, n)
}

// FindAllTextSubmatch is the gated FindAllStringSubmatch.
func (r *Regexp) FindAllTextSubmatch(t Text, n int) [][]string {
	if !r.CanMatch(t) {
		return nil
	}
	return r.FindAllStringSubmatch(t.raw, n)
}

// FindAllTextSubmatchIndex is the gated FindAllStringSubmatchIndex.
func (r *Regexp) FindAllTextSubmatchIndex(t Text, n int) [][]int {
	if !r.CanMatch(t) {
		return nil
	}
	return r.FindAllStringSubmatchIndex(t.raw, n)
}

// foldRune maps a rune to the ASCII byte that stands for it in folded text, or
// reports false when it has none. Text folding and literal derivation must agree
// on this mapping; see Text.
func foldRune(r rune) (byte, bool) {
	switch {
	case r == kelvinSign:
		return 'k', true
	case r == longS:
		return 's', true
	case 'A' <= r && r <= 'Z':
		return byte(r) + 'a' - 'A', true
	case 0 <= r && r <= unicode.MaxASCII:
		return byte(r), true
	}
	return 0, false
}

// foldLiteral returns the folded form of a literal, or false when it contains a
// rune that folded text does not preserve.
func foldLiteral(re *syntax.Regexp) (string, bool) {
	out := make([]byte, 0, len(re.Rune))
	for _, r := range re.Rune {
		b, ok := foldRune(r)
		if !ok {
			return "", false
		}
		if re.Flags&syntax.FoldCase != 0 {
			// The literal matches the rune's whole simple-folding orbit, so every
			// member has to fold to the same byte.
			for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
				if fb, ok := foldRune(f); !ok || fb != b {
					return "", false
				}
			}
		}
		out = append(out, b)
	}
	return string(out), true
}

// exact returns the folded form of every string re can match, or nil when that
// set is unbounded, too large, or not expressible in folded ASCII.
func exact(re *syntax.Regexp) litSet {
	switch re.Op {
	case syntax.OpLiteral:
		if s, ok := foldLiteral(re); ok {
			return litSet{s}
		}
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		// Zero width: the neighbours stay adjacent in the text.
		return litSet{""}
	case syntax.OpCapture:
		return exact(re.Sub[0])
	case syntax.OpCharClass:
		return exactClass(re.Rune)
	case syntax.OpQuest:
		if sub := exact(re.Sub[0]); sub != nil {
			return append(litSet{""}, sub...)
		}
	case syntax.OpAlternate:
		var out litSet
		for _, sub := range re.Sub {
			e := exact(sub)
			if e == nil || len(out)+len(e) > maxLits {
				return nil
			}
			out = append(out, e...)
		}
		return out
	case syntax.OpConcat:
		out := litSet{""}
		for _, sub := range re.Sub {
			if out = cross(out, exact(sub)); out == nil {
				return nil
			}
		}
		return out
	}
	return nil
}

// exactClass expands a small character class given as lo,hi rune pairs.
func exactClass(pairs []rune) litSet {
	var out litSet
	for i := 0; i+1 < len(pairs); i += 2 {
		for r := pairs[i]; r <= pairs[i+1]; r++ {
			b, ok := foldRune(r)
			if !ok {
				return nil
			}
			if s := string(rune(b)); !slices.Contains(out, s) {
				if len(out) == maxClassLits {
					return nil
				}
				out = append(out, s)
			}
		}
	}
	return out
}

// cross returns every concatenation of one element of a with one of b, or nil
// when either is unknown or the product is too large.
func cross(a, b litSet) litSet {
	if len(a) == 0 || len(b) == 0 || len(a)*len(b) > maxLits {
		return nil
	}
	out := make(litSet, 0, len(a)*len(b))
	for _, x := range a {
		for _, y := range b {
			out = append(out, x+y)
		}
	}
	return out
}

// required returns sets that are each necessary for re to match.
func required(re *syntax.Regexp) []litSet {
	if e := exact(re); e != nil {
		return usable(e)
	}
	switch re.Op {
	case syntax.OpCapture, syntax.OpPlus:
		return required(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return required(re.Sub[0])
		}
	case syntax.OpAlternate:
		// Some branch matches, so the union of one required set per branch is
		// required. A branch with nothing provable makes the whole unprovable.
		var union litSet
		for _, sub := range re.Sub {
			best := mostSelective(required(sub))
			if best == nil || len(union)+len(best) > maxLits {
				return nil
			}
			union = append(union, best...)
		}
		return usable(union)
	case syntax.OpConcat:
		// All parts match, so all their sets are required. Adjacent parts with
		// known text are joined first, since longer literals are rarer.
		var out []litSet
		run := litSet{""}
		for _, sub := range re.Sub {
			e := exact(sub)
			if joined := cross(run, e); joined != nil {
				run = joined
				continue
			}
			out = append(out, usable(run)...)
			if e != nil {
				run = e
				continue
			}
			run = litSet{""}
			out = append(out, required(sub)...)
		}
		return append(out, usable(run)...)
	}
	return nil
}

// usable wraps a set for use in Regexp.need, dropping literals implied by a
// shorter one. It returns nil when the set holds a literal too short to filter
// on; dropping only that literal would be unsound.
func usable(set litSet) []litSet {
	if set.score() < 0 {
		return nil
	}
	var out litSet
	for i, lit := range set {
		implied := func(j int) bool {
			other := set[j]
			return j != i && strings.Contains(lit, other) && (len(other) < len(lit) || j < i)
		}
		redundant := false
		for j := range set {
			if implied(j) {
				redundant = true
				break
			}
		}
		if !redundant {
			out = append(out, lit)
		}
	}
	return []litSet{out}
}

func mostSelective(sets []litSet) litSet {
	var best litSet
	for _, s := range sets {
		if best == nil || s.score() > best.score() {
			best = s
		}
	}
	return best
}

// score orders sets by expected selectivity: longer shortest literal first, then
// fewer literals. It is negative for a set that cannot be used at all.
func (s litSet) score() int {
	if len(s) == 0 {
		return -1
	}
	shortest := len(s[0])
	for _, lit := range s {
		shortest = min(shortest, len(lit))
	}
	if shortest < minLit {
		return -1
	}
	return min(shortest, 8)*(maxLits+1) - len(s)
}
