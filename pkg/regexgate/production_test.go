package regexgate

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math/rand"
	"path/filepath"
	"regexp/syntax"
	"strconv"
	"strings"
	"testing"
)

type productionPattern struct {
	pos   string
	expr  string
	gated bool // compiled with regexgate rather than regexp
}

// productionPatterns evaluates the argument of every regexp.MustCompile and
// regexgate.MustCompile call in the module tree. A regexgate call whose pattern
// is not a constant expression fails the test: it would otherwise ship unchecked.
func productionPatterns(t *testing.T) []productionPattern {
	t.Helper()
	fset := token.NewFileSet()
	var out []productionPattern
	err := filepath.WalkDir("../modules", func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		names, err := filepath.Glob(filepath.Join(path, "*.go"))
		if err != nil {
			return err
		}
		var files []*ast.File
		consts := map[string]ast.Expr{}
		for _, name := range names {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(fset, name, nil, 0)
			if err != nil {
				return err
			}
			files = append(files, file)
			for _, decl := range file.Decls {
				gen, ok := decl.(*ast.GenDecl)
				if !ok || gen.Tok != token.CONST {
					continue
				}
				for _, spec := range gen.Specs {
					vs := spec.(*ast.ValueSpec)
					for i, v := range vs.Values {
						consts[vs.Names[i].Name] = v
					}
				}
			}
		}
		for _, file := range files {
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) != 1 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "MustCompile" {
					return true
				}
				pkg, ok := sel.X.(*ast.Ident)
				if !ok || pkg.Name != "regexp" && pkg.Name != "regexgate" {
					return true
				}
				p := productionPattern{pos: fset.Position(call.Pos()).String(), gated: pkg.Name == "regexgate"}
				if p.expr, ok = constString(call.Args[0], consts); ok {
					out = append(out, p)
				} else if p.gated {
					t.Errorf("%s: regexgate pattern is not a constant expression, so it is not covered here", p.pos)
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func constString(e ast.Expr, consts map[string]ast.Expr) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		s, err := strconv.Unquote(e.Value)
		return s, err == nil && e.Kind == token.STRING
	case *ast.ParenExpr:
		return constString(e.X, consts)
	case *ast.Ident:
		if v, ok := consts[e.Name]; ok {
			return constString(v, consts)
		}
	case *ast.BinaryExpr:
		x, okX := constString(e.X, consts)
		y, okY := constString(e.Y, consts)
		return x + y, okX && okY && e.Op == token.ADD
	}
	return "", false
}

// Differential test of the gate against plain regexp. Beyond the patterns that
// use it, every other pattern in the module tree serves as extra input.
func TestProductionPatternsAgreeWithRegexp(t *testing.T) {
	patterns := productionPatterns(t)

	// Text that appears near other patterns' matches: one sample of each gated
	// pattern, so partial and cross-pattern hits are exercised too.
	rng := rand.New(rand.NewSource(1))
	var page strings.Builder
	for _, p := range patterns {
		if tree, err := syntax.Parse(p.expr, syntax.Perl); err == nil && p.gated {
			sample(rng, tree, &page)
			page.WriteString("\n")
		}
	}

	gated, unmatched := 0, 0
	for _, p := range patterns {
		rounds := 2
		if p.gated {
			gated++
			rounds = 20
			g := MustCompile(p.expr)
			checkSame(t, g, page.String())
			if len(g.need) == 0 {
				t.Errorf("%s: no literal is provable for %q; use plain regexp", p.pos, p.expr)
			}
		}
		if checkPattern(t, rng, p.expr, rounds) == 0 && p.gated {
			unmatched++
			t.Logf("%s: no generated input matched %q", p.pos, p.expr)
		}
	}
	t.Logf("%d gated patterns, %d in total", gated, len(patterns))
	if gated < 100 {
		t.Errorf("found only %d gated patterns; is the source walk broken?", gated)
	}
	// Without inputs that match, agreement would prove nothing.
	if unmatched > 0 {
		t.Errorf("%d gated patterns were never matched by generated input", unmatched)
	}
}

// Ordinary markup contains none of the gated patterns' error and vendor
// literals, so it must not reach the automaton for almost all of them. Counting
// that keeps the speedup from regressing without timing anything.
func TestGateRejectsOrdinaryMarkup(t *testing.T) {
	page := NewText(strings.Repeat(`<div class="card" data-id="12"><a href="/product/12?ref=list">Shoes 12</a><p>Lorem ipsum dolor sit amet, price $12.99</p></div>`+"\n", 100))
	total, ran := 0, 0
	for _, p := range productionPatterns(t) {
		if !p.gated {
			continue
		}
		total++
		if MustCompile(p.expr).CanMatch(page) {
			ran++
			t.Logf("runs: %s", p.expr)
		}
	}
	if ran*20 > total {
		t.Errorf("%d of %d gated patterns still run on ordinary markup, want at most 5%%", ran, total)
	}
}

func BenchmarkFindText(b *testing.B) {
	page := NewText(strings.Repeat(`<div class="card"><a href="/product/12">Shoes</a> ordinary text</div>`+"\n", 4000))
	re := MustCompile(`(?i)(?:PSQLException|MySqlClient\.|Npgsql\.|SQLiteException|DB2 SQL error|Dynamic SQL Error)`)
	b.Run("regexp", func(b *testing.B) {
		b.SetBytes(int64(len(page.raw)))
		for b.Loop() {
			re.FindString(page.raw)
		}
	})
	b.Run("gated", func(b *testing.B) {
		b.SetBytes(int64(len(page.raw)))
		for b.Loop() {
			re.FindText(page)
		}
	})
}
