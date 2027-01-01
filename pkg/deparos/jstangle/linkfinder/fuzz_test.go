package linkfinder

import "testing"

func FuzzExtractPaths(f *testing.F) {
	for _, s := range []string{
		"",
		"fetch(\"/api/v1/\" + id + '/x');a=`/b/${c}/d?e=${f}`",
		`"/{a/{b}}/${"x"}/:id/[id]/<id>"`,
		"'/\xff\u023a/a'\x00\"//h/..//\"",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 1<<14 {
			return
		}
		_ = ExtractPaths(body)
		_ = NormalizePathTemplates(string(body))
		_, _ = IsSpamURL(string(body)), PathHasQuery(string(body))
	})
}
