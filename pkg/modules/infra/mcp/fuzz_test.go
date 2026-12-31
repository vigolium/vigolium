package mcp

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// One SSE event of 600,000 data lines (4 MiB) used to take minutes to parse.
func TestParseSSEManyDataLinesIsLinear(t *testing.T) {
	const lines = 600_000
	start := time.Now()
	events := ParseSSE(strings.Repeat("data:x\n", lines))
	if len(events) != 1 || len(events[0].Data) != 2*lines-1 {
		t.Fatalf("got %d events", len(events))
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestParseSSEDataLines(t *testing.T) {
	got := ParseSSE("data:\ndata: a\ndata:\ndata: b\n\nid: 1\n\ndata: c")
	want := []SSEEvent{{Data: "a\n\nb"}, {ID: "1"}, {Data: "c"}}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("event %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func FuzzParseResponses(f *testing.F) {
	for _, s := range []string{
		"",
		"event: endpoint\ndata: {\"url\":\"/m\"}\n\ndata:\ndata: [1]\r\n",
		`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"x","tools":[{"name":"t","inputSchema":{"type":"object","properties":{"a":{"type":"array","items":{"type":"object","enum":[]}}}}}]}}`,
		`{"error":{"code":1e9}}`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		_ = ExtractEndpointFromSSE(body)
		_ = ExtractJSONFromSSE(body)
		_, _ = ParseInitializeResponse(body)
		_, _ = ParseToolsListResponse(body)
		_, _ = ParseToolsCallResponse(body)
		_, _ = ParseResourcesListResponse(body)
		_, _ = ParsePromptsGetResponse(body)
		_ = DetectFromParts(map[string]string{"Accept": body}, body, map[string]string{"Content-Type": body}, body)
		var schema JSONSchema
		if json.Unmarshal([]byte(body), &schema) == nil {
			_ = SampleValue("a", schema)
		}
	})
}
