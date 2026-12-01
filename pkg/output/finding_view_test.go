package output

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// countingEnvelope is an export item that reports its type through
// EnvelopeTyper and counts how often a renderer marshals it.
type countingEnvelope struct {
	typ      string
	data     map[string]any
	marshals *int
}

func (c countingEnvelope) EnvelopeType() string { return c.typ }
func (c countingEnvelope) MarshalJSON() ([]byte, error) {
	*c.marshals++
	return json.Marshal(map[string]any{"type": c.typ, "data": c.data})
}

// countingItems is three http_record envelopes and one finding, all counting
// their marshals into the same counter.
func countingItems(marshals *int) []any {
	items := make([]any, 0, 4)
	for i := 0; i < 3; i++ {
		items = append(items, countingEnvelope{typ: "http_record", data: map[string]any{}, marshals: marshals})
	}
	return append(items, countingEnvelope{
		typ:      "finding",
		data:     map[string]any{"id": 1, "severity": "high", "module_id": "m"},
		marshals: marshals,
	})
}

func TestCollectFindingViewsSkipsTypedNonFindingsWithoutMarshal(t *testing.T) {
	var marshals int
	views := collectFindingViews(countingItems(&marshals))

	require.Len(t, views, 1)
	require.Equal(t, "m", views[0].ModuleID)
	require.Equal(t, 1, marshals, "only the finding should be marshaled")
}

func TestBuildReportDataCountsTypedRecordsWithoutMarshal(t *testing.T) {
	var marshals int
	rd := buildReportData(countingItems(&marshals), "t", HTMLReportMeta{})

	require.Equal(t, 3, rd.TotalRequests)
	require.Equal(t, 1, rd.TotalFindings)
	require.Equal(t, 1, marshals, "only the finding should be marshaled")
}

// Items that do not implement EnvelopeTyper still reach the marshal-and-switch
// path and are counted there.
func TestBuildReportDataUntypedRecordsStillCounted(t *testing.T) {
	items := []any{
		map[string]any{"type": "http_record", "data": map[string]any{}},
		map[string]any{"type": "http_record", "data": map[string]any{}},
	}
	rd := buildReportData(items, "t", HTMLReportMeta{})

	require.Equal(t, 2, rd.TotalRequests)
}
