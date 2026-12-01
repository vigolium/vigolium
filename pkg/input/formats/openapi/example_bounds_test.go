package openapi

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A spec is target-controlled input: discovery parses the ones it finds in
// target responses. These tests feed the example generator schemas whose
// declared sizes, or whose shared sub-schemas, used to size an allocation or an
// expansion without bound.

func typedSchema(typ string) *openapi3.Schema {
	return &openapi3.Schema{Type: &openapi3.Types{typ}}
}

// expandedValues counts the values v expands to when serialized, giving up
// once the count passes limit. A shared sub-example is counted every time it
// appears, which is what a serializer pays; the early exit keeps a regression
// a fast failure instead of an exhausted test binary.
func expandedValues(v any, limit int) int {
	count := 0
	var walk func(any)
	walk = func(v any) {
		if count > limit {
			return
		}
		count++
		switch typed := v.(type) {
		case map[string]any:
			for _, child := range typed {
				walk(child)
			}
		case []any:
			for _, child := range typed {
				walk(child)
			}
		}
	}
	walk(v)
	return count
}

func TestExample_HugeMinLengthIsClamped(t *testing.T) {
	schema := typedSchema("string")
	schema.MinLength = 1 << 40

	example, err := generateExampleFromSchema(schema, nil)
	require.NoError(t, err)
	text, ok := example.(string)
	require.True(t, ok, "string schema must produce a string, got %T", example)
	assert.GreaterOrEqual(t, len(text), maxExampleStringLen, "padding still reaches the clamp")
	assert.LessOrEqual(t, len(text), 2*maxExampleStringLen)
}

func TestExample_HugeMinItemsIsClamped(t *testing.T) {
	schema := typedSchema("array")
	schema.MinItems = 1 << 40
	schema.Items = &openapi3.SchemaRef{Value: typedSchema("string")}

	example, err := generateExampleFromSchema(schema, nil)
	require.NoError(t, err)
	items, ok := example.([]any)
	require.True(t, ok, "array schema must produce a slice, got %T", example)
	assert.Len(t, items, maxExampleArrayItems)
}

func TestExample_NestedArraysAreBudgeted(t *testing.T) {
	// 30 nested arrays of minItems 8: within the per-array clamp at every
	// level, yet 8^30 values when expanded. Only the node budget stops it.
	schema := typedSchema("string")
	for range 30 {
		outer := typedSchema("array")
		outer.MinItems = 8
		outer.Items = &openapi3.SchemaRef{Value: schema}
		schema = outer
	}

	example, err := generateExampleFromSchema(schema, nil)
	require.NoError(t, err)
	require.LessOrEqual(t, expandedValues(example, maxExampleNodes), maxExampleNodes)

	encoded, err := json.Marshal(example)
	require.NoError(t, err)
	assert.Less(t, len(encoded), 4<<20)
	assert.Greater(t, len(encoded), 1<<10, "the budget trims the example, it does not empty it")
}

func TestExample_SharedSchemaFanOutIsBudgeted(t *testing.T) {
	// 12 object layers, each with 10 properties that all point at the SAME
	// next-layer schema. The generator caches one example per schema pointer,
	// so this is a few dozen maps in memory and 10^12 values once serialized.
	layer := typedSchema("string")
	for range 12 {
		properties := openapi3.Schemas{}
		for i := range 10 {
			properties[fmt.Sprintf("p%d", i)] = &openapi3.SchemaRef{Value: layer}
		}
		outer := typedSchema("object")
		outer.Properties = properties
		layer = outer
	}

	example, err := generateExampleFromSchema(layer, nil)
	require.NoError(t, err)
	object, ok := example.(map[string]any)
	require.True(t, ok, "object schema must produce a map, got %T", example)
	require.NotEmpty(t, object, "the budget trims the example, it does not empty it")
	require.LessOrEqual(t, expandedValues(example, maxExampleNodes), maxExampleNodes)

	encoded, err := json.Marshal(example)
	require.NoError(t, err)
	assert.Less(t, len(encoded), 4<<20)
}

func TestExample_SmallSchemaUnchanged(t *testing.T) {
	// Well under every bound: the output is exactly what it was before them.
	text := typedSchema("string")
	text.MinLength = 10
	example, err := generateExampleFromSchema(text, nil)
	require.NoError(t, err)
	require.Equal(t, "stringstring", example)
	assert.GreaterOrEqual(t, uint64(len(example.(string))), text.MinLength)

	list := typedSchema("array")
	list.MinItems = 3
	list.Items = &openapi3.SchemaRef{Value: typedSchema("string")}
	example, err = generateExampleFromSchema(list, nil)
	require.NoError(t, err)
	require.Equal(t, []any{"string", "string", "string"}, example)
	assert.GreaterOrEqual(t, uint64(len(example.([]any))), list.MinItems)
}
