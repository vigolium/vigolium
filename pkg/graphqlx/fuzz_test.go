package graphqlx

import "testing"

func FuzzParseSchema(f *testing.F) {
	for _, s := range []string{
		"",
		`{"data":{"__schema":{"queryType":{"name":"Q"},"types":[{"kind":"OBJECT","name":"Q","fields":[{"name":"q","args":[{"name":"a","type":{"kind":"NON_NULL","ofType":{"kind":"INPUT_OBJECT","name":"I"}}}],"type":{"kind":"OBJECT","name":"Q"}}]},{"kind":"INPUT_OBJECT","name":"I","inputFields":[{"name":"i","type":{"kind":"INPUT_OBJECT","name":"I"}}]}]}}}`,
		`{"data":{"__schema":{"types":[null]}}}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		_, _ = LooksLikeGraphQLResponse(body), ConfirmsTypename(body)
		if s, ok := ParseSchema(body); ok {
			if s == nil {
				t.Fatal("ok without a schema")
			}
			_ = BuildOperations(s, BuildOptions{})
			_, _ = s.DepthProbe(5)
			for _, l := range s.IDLookupFields() {
				_ = l.IDArgType()
				_, _ = s.RenderProbe(l.Field, l.IDArg, `"1"`, 5)
			}
		}
	})
}
