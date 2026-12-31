package graphqlx

import (
	"fmt"
	"testing"
)

// layeredInputSchema is a query whose required argument nests four input types,
// each with width required fields of the next one, so rendering it in full
// takes width^4 values.
func layeredInputSchema(width int) *Schema {
	required := func(name string) *TypeRef {
		return &TypeRef{Kind: KindNonNull, OfType: &TypeRef{Name: name}}
	}
	s := &Schema{QueryType: "Q", Types: []*Type{{
		Kind: KindObject, Name: "Q",
		Fields: []*Field{{Name: "f", Args: []*InputValue{{Name: "a", Type: required("I0")}}, Type: &TypeRef{Name: "String"}}},
	}}}
	for level := range 4 {
		next := fmt.Sprintf("I%d", level+1)
		if level == 3 {
			next = "String"
		}
		in := &Type{Kind: KindInputObject, Name: fmt.Sprintf("I%d", level)}
		for i := range width {
			in.InputFields = append(in.InputFields, &InputValue{Name: fmt.Sprintf("f%d", i), Type: required(next)})
		}
		s.Types = append(s.Types, in)
	}
	return s
}

// A 40 KB schema from a hostile server used to expand into gigabytes.
func TestBuildOperationsBoundsWideInputTypes(t *testing.T) {
	if ops := BuildOperations(layeredInputSchema(100), BuildOptions{}); len(ops) != 0 {
		t.Fatalf("built an operation of %d bytes", len(ops[0].Query))
	}
	if ops := BuildOperations(layeredInputSchema(3), BuildOptions{}); len(ops) != 1 {
		t.Fatalf("an ordinary nested input built %d operations, want 1", len(ops))
	}
}
