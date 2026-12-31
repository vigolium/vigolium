package yamlext

import (
	"testing"

	"github.com/vigolium/vigolium/pkg/httpmsg"
)

func FuzzLintAndMatch(f *testing.F) {
	resp := "HTTP/1.1 200 OK\r\nServer: x\r\n\r\nbody"
	for _, s := range []string{
		"", "id: a\ntype: active\nname: x\nseverity: high\npayloads: [\"{{rand 5}}\"]\nmatchers:\n- type: body\n  regex: \"(\"\n",
		"id: a\ntype: passive\nrules: [{match: {body: [~]}}]\n", "a: &a [*a]", "- 1", "hooks: {pre: ~}",
	} {
		f.Add(s, "{{ .x }}{{base64 {{y}}", resp)
	}
	f.Fuzz(func(t *testing.T, source, tmpl, raw string) {
		_ = LintYAML(source, "x.vgm.yaml")
		_ = Render(tmpl, &TemplateContext{})
		_ = Render(tmpl, nil)
		r := httpmsg.NewHttpResponse([]byte(raw))
		for _, typ := range []string{"body", "header", "status", "", tmpl} {
			_, _ = EvalMatcher(&MatcherDef{Type: typ}, r, nil)
		}
	})
}
