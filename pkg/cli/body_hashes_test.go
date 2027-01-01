package cli

import (
	"testing"

	"github.com/vigolium/vigolium/pkg/database"
)

// hash and response_lines cover the body alone, and appear only when --fields
// names them.
func TestRecordViewBodyHashes(t *testing.T) {
	view := func(date string, fields ...string) map[string]any {
		return compactRecordView(&database.HTTPRecord{UUID: "u", HasResponse: true,
			RawResponse: []byte("HTTP/1.1 200 OK\r\nDate: " + date + "\r\n\r\nhello\nworld")},
			agentViewOptions{fields: fields, noBodies: true})
	}
	a, b := view("Mon", "hash", "lines"), view("Tue", "hash", "lines")
	want := bodyHashes{BodyMD5: "9195d0beb2a889e1be05ed6bb1954837",
		BodySHA256: "26c60a61d01db5836ca70fefd44a6a016620413c8ef5f259a6c5612d4f79d3b8"}
	if a["hash"] != any(want) || a["hash"] != b["hash"] || a["lines"] != 2 {
		t.Errorf("a = %v, b = %v, want %v", a, b, want)
	}
	if m := view("Mon"); m["hash"] != nil || m["response_lines"] != nil {
		t.Errorf("unasked: %v", m)
	}
	if bodyLines(nil) != 0 || bodyLines([]byte("a\n")) != 2 {
		t.Error("bodyLines")
	}
}
