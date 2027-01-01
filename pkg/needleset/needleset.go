// Package needleset answers "which of these literals does this body contain"
// for a few hundred literals in one pass.
//
// The usual spelling is a lowercased copy of the body and one strings.Contains
// per literal, which allocates the body again and reads it once per literal. A
// Set is an Aho-Corasick automaton compiled to a dense table: every byte is one
// lookup however many literals there are, and ASCII case is folded by the table,
// so the body is read where it lies and nothing is allocated.
package needleset

import (
	"fmt"
	"math/bits"
	"slices"
)

// Set is a compiled group of literals. It is immutable and safe for concurrent
// use.
type Set struct {
	class [256]uint8 // byte -> column, ASCII case folded
	shift uint       // log2 of the row width
	next  []uint16   // state<<shift | column -> state
	// States that end a literal are numbered from accept up, so the scan tests
	// for a match with one compare. out is indexed by state-accept.
	accept uint16
	out    [][]uint16
	words  int
}

// Hits is the set of literal numbers a scan found.
type Hits []uint64

// NewHits returns the set of the given literal numbers, for a Set of that many
// Words.
func NewHits(words int, ids []int) Hits {
	h := make(Hits, words)
	for _, id := range ids {
		h.Add(id)
	}
	return h
}

// Has reports whether literal i was found.
func (h Hits) Has(i int) bool { return h[i>>6]&(1<<(i&63)) != 0 }

// Any reports whether h and mask share a literal.
func (h Hits) Any(mask Hits) bool {
	for i, w := range mask {
		if h[i]&w != 0 {
			return true
		}
	}
	return false
}

// All reports whether h shares a literal with every one of groups.
func (h Hits) All(groups []Hits) bool {
	for _, g := range groups {
		if !h.Any(g) {
			return false
		}
	}
	return true
}

// Add marks literal i.
func (h Hits) Add(i int) { h[i>>6] |= 1 << (i & 63) }

// MustCompile compiles literals, which are numbered by their position. It panics
// on an empty, uppercase or repeated literal, or on more states than the table
// can number: the literals are program constants.
func MustCompile(literals []string) *Set {
	s := &Set{words: (len(literals) + 63) / 64}
	listed := make(map[string]bool, len(literals))
	columns := 1 // column 0 is every byte no literal uses
	for _, l := range literals {
		if l == "" {
			panic("needleset: empty literal")
		}
		if listed[l] {
			panic(fmt.Sprintf("needleset: literal %q is listed twice", l))
		}
		listed[l] = true
		for _, c := range []byte(l) {
			if c >= 'A' && c <= 'Z' {
				panic(fmt.Sprintf("needleset: literal %q is not lowercase", l))
			}
			if s.class[c] == 0 {
				if columns > 255 {
					panic("needleset: too many distinct bytes")
				}
				s.class[c] = uint8(columns)
				columns++
			}
		}
	}
	for c := byte('a'); c <= 'z'; c++ {
		s.class[c-'a'+'A'] = s.class[c]
	}
	s.shift = uint(bits.Len(uint(columns - 1)))
	width := 1 << s.shift

	// Trie, then breadth-first failure links resolved straight into the table.
	trie := [][]int32{make([]int32, width)}
	ends := [][]uint16{nil}
	for i, l := range literals {
		at := int32(0)
		for _, c := range []byte(l) {
			col := s.class[c]
			if trie[at][col] == 0 {
				trie = append(trie, make([]int32, width))
				ends = append(ends, nil)
				trie[at][col] = int32(len(trie) - 1)
			}
			at = trie[at][col]
		}
		ends[at] = append(ends[at], uint16(i))
	}
	if len(trie) > 1<<16 {
		panic("needleset: too many states")
	}
	fail := make([]int32, len(trie))
	order := make([]int32, 0, len(trie))
	order = append(order, 0)
	for q := 0; q < len(order); q++ {
		at := order[q]
		for col := range width {
			child := trie[at][col]
			if child == 0 {
				if at != 0 {
					trie[at][col] = trie[fail[at]][col]
				}
				continue
			}
			if at != 0 {
				fail[child] = trie[fail[at]][col]
			}
			ends[child] = append(ends[child], ends[fail[child]]...)
			order = append(order, child)
		}
	}

	// Number the states breadth first, the ones that end a literal last: a scan
	// spends nearly all its time in the shallow states, which then share cache
	// lines.
	slices.SortStableFunc(order, func(a, b int32) int {
		return boolInt(len(ends[a]) > 0) - boolInt(len(ends[b]) > 0)
	})
	number := make([]uint16, len(order))
	s.accept = uint16(len(order) - 1)
	for i, at := range order {
		number[at] = uint16(i)
		if len(ends[at]) > 0 {
			s.accept = min(s.accept, uint16(i))
			s.out = append(s.out, ends[at])
		}
	}
	s.next = make([]uint16, len(order)<<s.shift)
	for i, at := range order {
		for col, to := range trie[at] {
			s.next[i<<s.shift|col] = number[to]
		}
	}
	return s
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Words is the length a Hits for this set must have.
func (s *Set) Words() int { return s.words }

// Scan adds every literal found in body to hits, whose length must be Words(),
// and returns how many times literal 0 occurs: the one the caller wants counted
// rather than merely seen.
func (s *Set) Scan(body []byte, hits Hits) (count int) {
	next, shift, accept := s.next, s.shift, s.accept
	var state uint16
	for _, c := range body {
		state = next[int(state)<<shift|int(s.class[c])]
		if state >= accept {
			for _, i := range s.out[state-accept] {
				hits.Add(int(i))
				if i == 0 {
					count++
				}
			}
		}
	}
	return count
}
