package severity

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSeverityString(t *testing.T) {
	cases := []struct {
		sev  Severity
		want string
	}{
		{Info, "info"},
		{Suspect, "suspect"},
		{Low, "low"},
		{Medium, "medium"},
		{High, "high"},
		{Critical, "critical"},
		// Undefined and out-of-range values map to "" (no mapping entry).
		{Undefined, ""},
		{Severity(999), ""},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, tc.sev.String(), "Severity(%d).String()", int(tc.sev))
	}
}

func TestAllNames(t *testing.T) {
	got := AllNames()
	want := []string{"info", "suspect", "low", "medium", "high", "critical"}
	assert.Equal(t, want, got)
	// Ordering is least-to-most-severe and matches the underlying enum order.
	assert.Equal(t, Info.String(), got[0])
	assert.Equal(t, Critical.String(), got[len(got)-1])
}

func TestToSeverity(t *testing.T) {
	cases := []struct {
		in      string
		want    Severity
		wantErr bool
	}{
		{"info", Info, false},
		{"INFO", Info, false},     // normalized to lowercase
		{"  high  ", High, false}, // trimmed
		{"critical", Critical, false},
		{"unknown", -1, true},
		{"", -1, true},
	}
	for _, tc := range cases {
		got, err := toSeverity(tc.in)
		if tc.wantErr {
			require.Error(t, err, "input %q", tc.in)
			continue
		}
		require.NoError(t, err, "input %q", tc.in)
		assert.Equal(t, tc.want, got)
	}
}

func TestSeverityMarshalJSON(t *testing.T) {
	for _, sev := range []Severity{Info, Suspect, Low, Medium, High, Critical} {
		data, err := sev.MarshalJSON()
		require.NoError(t, err)
		var s string
		require.NoError(t, json.Unmarshal(data, &s))
		assert.Equal(t, sev.String(), s)
	}
}

func TestConfidenceString(t *testing.T) {
	assert.Equal(t, "tentative", Tentative.String())
	assert.Equal(t, "firm", Firm.String())
	assert.Equal(t, "certain", Certain.String())
	// Undefined / unknown falls back to "firm".
	assert.Equal(t, "firm", ConfidenceUndefined.String())
	assert.Equal(t, "firm", Confidence(99).String())
}

func TestConfidenceMarshalJSON(t *testing.T) {
	data, err := Certain.MarshalJSON()
	require.NoError(t, err)
	var s string
	require.NoError(t, json.Unmarshal(data, &s))
	assert.Equal(t, "certain", s)
}

func TestToConfidence(t *testing.T) {
	cases := []struct {
		in   string
		want Confidence
	}{
		{"certain", Certain},
		{"CERTAIN", Certain},
		{"  firm ", Firm},
		{"tentative", Tentative},
		{"", ConfidenceUndefined},
		{"unknown", ConfidenceUndefined},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, ToConfidence(tc.in), "input %q", tc.in)
	}
}
