package mutation

import "testing"

func FuzzClassify(f *testing.F) {
	for _, s := range []string{
		"", "0", "9223372036854775808", "1e309", "0000-00-00", "true", "550e8400-e29b-41d4-a716-446655440000", "a@b", "::1",
		"INV-99999999999999999999", "eyJhbGciOiJub25lIn0.eyJhIjoxfQ.", "YWJjZA==", "4111111111111111", `{"a":[1]}`, "\xff\u023a",
	} {
		f.Add(s, "id", "integer")
	}
	f.Fuzz(func(t *testing.T, value, name, typ string) {
		_ = Classify(value, nil).String()
		_ = Classify(value, &SchemaHint{ParamName: name, Type: typ, Format: name, Enum: []string{name}})
	})
}
