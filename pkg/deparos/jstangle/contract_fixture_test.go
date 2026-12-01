package jstangle

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

// contractFixturePath is the analysis result envelope the TypeScript engine
// produces for platform/jstangle/testdata/contract/input.js. It is written and
// compared by platform/jstangle/src/protocol/test/contractFixture.test.ts, so
// the same bytes are checked on both sides of the protocol.
const contractFixturePath = "../../../platform/jstangle/testdata/contract/analysis-result.v2.json"

const contractFixtureRegenerate = "cd platform/jstangle && UPDATE_CONTRACT_FIXTURE=1 bunx vitest run src/protocol/test/contractFixture.test.ts"

// contractRecordKinds are the record kinds the fixture must exercise.
var contractRecordKinds = []string{
	"httpRequest", "domFlow", "assetReference", "graphqlOperation", "websocket",
	"eventSource", "clientRoute", "browserSecurityFlow", "pathLiteral",
}

// decodeStrict decodes data into target and reports any field the Go type does
// not declare. json.Unmarshal drops such fields silently, which is how a field
// added or renamed by the helper goes missing without a failing test.
func decodeStrict(t *testing.T, what string, data []byte, target any) bool {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		t.Errorf("%s does not decode strictly: %v", what, err)
		return false
	}
	return true
}

// contractRecordTarget returns a fresh value of the Go struct for a record
// kind, or nil for a kind this client does not decode.
func contractRecordTarget(kind string) any {
	switch kind {
	case "httpRequest":
		return &HTTPRequestFact{}
	case "domFlow":
		return &DomFlowFact{}
	case "assetReference":
		return &AssetReferenceFact{}
	case "graphqlOperation":
		return &GraphQLOperationFact{}
	case "websocket":
		return &WebSocketFact{}
	case "eventSource":
		return &EventSourceFact{}
	case "clientRoute":
		return &ClientRouteFact{}
	case "browserSecurityFlow":
		return &BrowserSecurityFlowFact{}
	case "pathLiteral":
		return &PathLiteralFact{}
	}
	return nil
}

// contractProvenance returns the provenance of a value from contractRecordTarget.
func contractProvenance(fact any) Provenance {
	switch fact := fact.(type) {
	case *HTTPRequestFact:
		return fact.Provenance
	case *DomFlowFact:
		return fact.Provenance
	case *AssetReferenceFact:
		return fact.Provenance
	case *GraphQLOperationFact:
		return fact.Provenance
	case *WebSocketFact:
		return fact.Provenance
	case *EventSourceFact:
		return fact.Provenance
	case *ClientRouteFact:
		return fact.Provenance
	case *BrowserSecurityFlowFact:
		return fact.Provenance
	case *PathLiteralFact:
		return fact.Provenance
	}
	return Provenance{}
}

// The helper and this client define the result envelope separately. This test
// decodes an envelope the helper really produced and fails on any field the Go
// structs lack, so drift between the two shows up here instead of as silently
// empty facts in a scan.
func TestContractFixtureDecodesStrictly(t *testing.T) {
	data, err := os.ReadFile(contractFixturePath)
	if err != nil {
		t.Fatalf("read contract fixture: %v\nregenerate with: %s", err, contractFixtureRegenerate)
	}

	var envelope AnalysisResultV2
	if !decodeStrict(t, "envelope", data, &envelope) {
		// Keep going leniently so record-level drift is reported in the same run.
		envelope = AnalysisResultV2{}
		if err := json.Unmarshal(data, &envelope); err != nil {
			t.Fatalf("contract fixture is not an analysis result envelope: %v", err)
		}
	}
	if envelope.Type != "analysisResult" || envelope.SchemaVersion != 2 {
		t.Fatalf("envelope type=%q schemaVersion=%d, want analysisResult/2", envelope.Type, envelope.SchemaVersion)
	}

	seen := map[string]int{}
	for i, record := range envelope.Records {
		var head struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(record, &head); err != nil {
			t.Errorf("record %d has no readable kind: %v", i, err)
			continue
		}
		target := contractRecordTarget(head.Kind)
		if target == nil {
			t.Errorf("record %d has kind %q, which this client does not decode", i, head.Kind)
			continue
		}
		seen[head.Kind]++
		if !decodeStrict(t, "record "+head.Kind, record, target) {
			continue
		}
		switch confidence := contractProvenance(target).Confidence; confidence {
		case "high", "medium", "low":
		default:
			t.Errorf("record %d (%s) has provenance confidence %q, want high, medium or low", i, head.Kind, confidence)
		}
	}
	for _, kind := range contractRecordKinds {
		if seen[kind] == 0 {
			t.Errorf("fixture has no %s record; every kind must be exercised", kind)
		}
	}

	result := scanResultFromAnalysis(&envelope, &ScanCompletion{})
	if result.UnknownRecords != 0 || result.MalformedRecords != 0 {
		t.Errorf("unknown=%d malformed=%d, want 0/0", result.UnknownRecords, result.MalformedRecords)
	}
	decoded := map[string]int{
		"httpRequest":         len(result.RequestFacts),
		"domFlow":             len(result.DomFlowFacts),
		"assetReference":      len(result.AssetFacts),
		"graphqlOperation":    len(result.GraphQLOperations),
		"websocket":           len(result.WebSockets),
		"eventSource":         len(result.EventSources),
		"clientRoute":         len(result.ClientRoutes),
		"browserSecurityFlow": len(result.BrowserFlows),
		"pathLiteral":         len(result.PathLiterals),
	}
	for _, kind := range contractRecordKinds {
		if decoded[kind] != seen[kind] {
			t.Errorf("scanResultFromAnalysis kept %d %s facts, fixture has %d", decoded[kind], kind, seen[kind])
		}
	}
}
