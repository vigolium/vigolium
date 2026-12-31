package requesttransform

import (
	"encoding/json"
	"os"
	"testing"
)

func FuzzParseAndApply(f *testing.F) {
	for _, s := range []string{
		"", "{}", `[{"match":{"host":"h"},"ops":[]}]`,
	} {
		f.Add([]byte(s), "http://h/a?b=%zz&&c", "x")
	}
	if vectors, err := os.ReadFile("testdata/request-transform.json"); err == nil {
		var doc struct {
			Vectors []struct {
				Transform json.RawMessage `json:"transform"`
			} `json:"vectors"`
		}
		if err := json.Unmarshal(vectors, &doc); err != nil {
			f.Fatal(err)
		}
		for _, v := range doc.Vectors {
			f.Add([]byte(v.Transform), "http://h/a?b=c", "\u023a")
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, rawURL, name string) {
		_ = SplitURL(rawURL)
		_, _ = QueryValue(rawURL, name)
		_ = PercentEncode(name)
		set, err := Parse(data, map[string]string{"k": name})
		if err != nil {
			return
		}
		_, _, _ = set.Apply(Request{Method: "POST", URL: rawURL, Body: &name})
	})
}
