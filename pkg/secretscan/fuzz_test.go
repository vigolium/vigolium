package secretscan

import "testing"

func FuzzDetect(f *testing.F) {
	for _, s := range []string{
		"",
		"aws_access_key_id = AKIAIOSFODNN7EXAMPLQ\naws_secret_access_key = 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",
		"\u023a\u212a\xff token: ghp_0123456789abcdefghijABCDEFGHIJ012345",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIE\n",
	} {
		f.Add([]byte(s))
	}
	d, err := Default()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<14 {
			return
		}
		for _, m := range d.detect(data) {
			if m.Start < 0 || m.End > len(data) || m.Start >= m.End || string(data[m.Start:m.End]) != m.Secret {
				t.Fatalf("%s: span [%d:%d] does not hold the secret %q", m.RuleID, m.Start, m.End, m.Secret)
			}
		}
	})
}
