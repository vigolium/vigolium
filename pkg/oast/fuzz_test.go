package oast

import (
	"strings"
	"testing"
)

func FuzzParseCallbacks(f *testing.F) {
	for _, s := range []string{
		"", `{"protocol":"http","unique-id":"x","full-id":"x.y","raw-request":"GET / HTTP/1.1\r\nHost: x\r\n\r\n","timestamp":"2024-01-01T00:00:00Z"}`,
		`[{"type":"dns","interaction_id":"x","time_stamp":1e99,"client_ip":null}]`, "2024-01-01 1.2.3.4 GET /abc\n\xff\u023a", `{"a":`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		for _, format := range IngestFormats() {
			_, _ = ParseCallbacks(strings.NewReader(in), format, ParseOptions{})
		}
	})
}
