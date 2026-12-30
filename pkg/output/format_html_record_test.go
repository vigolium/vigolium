package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// handoverRecord hands over its bodies and must not be marshaled whole.
type handoverRecord struct {
	fields    string
	req, resp []byte
	err       error
}

func (r handoverRecord) ReportJSON() ([]byte, []byte, []byte, error) {
	return []byte(r.fields), r.req, r.resp, r.err
}

func (handoverRecord) MarshalJSON() ([]byte, error) {
	return nil, errors.New("the whole record was marshaled")
}

type handoverEnvelope struct {
	Type string `json:"type"`
	Data any    `json:"data"`
}

func (e handoverEnvelope) EnvelopeType() string { return e.Type }
func (e handoverEnvelope) EnvelopeData() any    { return e.Data }

// The report never base64-encodes a record's raw messages or its untrimmed
// bodies, and still caps, labels and redacts what it embeds.
func TestReportRecordIsNotMarshaledWhole(t *testing.T) {
	big := []byte(strings.Repeat("A", 2*htmlReportMaxBodyBytes))
	var buf bytes.Buffer
	aw := newReportArrayWriter(&buf, HTMLReportMeta{})
	require.NoError(t, aw.add(handoverEnvelope{"http_record", handoverRecord{
		fields: `{"url":"https://x/?token=SECRET","response_content_type":"text/html"}`,
		req:    []byte("a=1"),
		resp:   big,
	}}))
	require.NoError(t, aw.close())

	var items []struct {
		Type string
		Data map[string]json.RawMessage
	}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &items))
	require.Len(t, items, 1)
	require.Equal(t, "http_record", items[0].Type)
	data := items[0].Data
	require.NotContains(t, buf.String(), "SECRET")
	require.Len(t, decodeBodyField(t, data, "response_body"), htmlReportMaxBodyBytes)
	require.Contains(t, string(data["response_body_note"]), "truncated")
	require.Equal(t, "a=1", string(decodeBodyField(t, data, "request_body")))
	require.NotContains(t, data, "request_body_trimmed")
	require.Equal(t, 1, aw.stats.bodiesTruncated)

	failed := errors.New("no fields")
	require.ErrorIs(t, aw.add(handoverEnvelope{"http_record", handoverRecord{err: failed}}), failed)
}
