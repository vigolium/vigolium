package cli

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestJSTextValue(t *testing.T) {
	cases := []struct {
		name  string
		input string // the JSON text the VM returns
		want  string
	}{
		{"plain", "\"hello\"", "hello"},
		{"newline", "\"a\\nb\"", "a\nb"},
		{"quote", "\"say \\\"hi\\\"\"", `say "hi"`},
		{"unicode escape", "\"caf\\u00e9\"", "café"},
		{"empty string", "\"\"", ""},
		{"object", "{\"a\":1}", "{\"a\":1}"},
		{"number", "42", "42"},
		{"not JSON, starts with a quote", "\"abc", "\"abc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, jsTextValue(tc.input))
		})
	}
}
