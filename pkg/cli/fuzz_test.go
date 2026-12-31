package cli

import (
	"strings"
	"testing"
)

// FuzzExplainArgv resolves arbitrary command lines, one argument per line,
// against the real command tree without running them. The tool shims (ffuf,
// nuclei, katana, gau, arjun) are part of the tree.
func FuzzExplainArgv(f *testing.F) {
	for _, line := range []string{
		"scan-url\nhttps://app.example.com/\n--include-stored",
		"run\ndast\n-t\nhttps://app.example.com",
		"ffuf\n-u\nhttps://app.example.com/FUZZ\n-w\nwords.txt:W\n-mc\nall\n-H\nX: 1",
		"ffuf\n-u\nhttps://app.example.com/a?b=FUZZ&c=ȺFUZZ\n-w\n:\n-p\n0.1-2\n-t",
		"nuclei\n-u\nhttps://app.example.com\n-severity\nhigh,critical\n-tags\n,\n-rl\n-1",
		"katana\n-u\nhttps://app.example.com\n-d\n99999999999999999999\n-ct\n1e9",
		"gau\napp.example.com\n--subs\n--dry-run",
		"arjun\n-u\nhttps://app.example.com\n-m\nGET\n--include\n{",
		"-j\n--\nscan\n-t\n\xff",
		"db\nls\n--\n--",
		"ffuf\n-\n--\n---\n=\n-=\n--=x",
		"",
	} {
		f.Add(line)
	}
	prepareCommandTree(rootCmd)
	f.Fuzz(func(t *testing.T, line string) {
		if strings.Count(line, "\n") > 64 {
			t.Skip()
		}
		argv := strings.Split(line, "\n")
		first := explainArgv(rootCmd, argv)
		if first.Parses && first.Error != "" {
			t.Fatalf("%q parses and carries an error: %s", argv, first.Error)
		}
		// Explaining a line must leave the tree as it was.
		if second := explainArgv(rootCmd, argv); second.Parses != first.Parses || second.Command != first.Command ||
			second.Reach != first.Reach || len(second.Targets) != len(first.Targets) {
			t.Fatalf("%q resolves differently the second time:\n%+v\n%+v", argv, first, second)
		}
	})
}
