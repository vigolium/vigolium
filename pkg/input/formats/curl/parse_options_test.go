package curl

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vigolium/vigolium/pkg/httpmsg"
)

// localFileMarker is the content of the file the commands below name. It is
// made of unreserved URL characters only, so --data-urlencode would leave it
// unchanged and a body that carried it could not hide it.
const localFileMarker = "VIGOLIUM-LOCAL-FILE-MARKER-5d1c9e"

// writeMarkerFile creates secret.txt holding localFileMarker and returns its
// path.
func writeMarkerFile(t *testing.T) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "secret.txt")
	require.NoError(t, os.WriteFile(file, []byte(localFileMarker), 0o600))
	return file
}

// With NoLocalFiles no flag that names a file reads it: the request carries
// the placeholder where the file's contents would have gone.
func TestNoLocalFiles_FileReferencesBecomePlaceholders(t *testing.T) {
	file := writeMarkerFile(t)

	const placeholder = "<contents of secret.txt>"
	// --data-urlencode encodes the placeholder exactly as it would have
	// encoded the file's contents.
	const encoded = "%3Ccontents+of+secret.txt%3E"

	cases := []struct {
		name string
		args string
		want []string
	}{
		{"data", `-d '@` + file + `'`, []string{placeholder}},
		{"data-binary", `--data-binary '@` + file + `'`, []string{placeholder}},
		{"data-urlencode @file", `--data-urlencode '@` + file + `'`, []string{encoded}},
		{"data-urlencode name@file", `--data-urlencode 'n@` + file + `'`, []string{"n=" + encoded}},
		// An upload part keeps its filename; only the contents are withheld.
		{"form upload", `-F 'f=@` + file + `'`, []string{placeholder, `filename="secret.txt"`}},
		{"form file value", `-F 'f=<` + file + `'`, []string{placeholder}},
		{"upload-file", `-T '` + file + `'`, []string{placeholder}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr, _, err := ParseSingleCommandWithOptions(
				`curl `+tc.args+` https://target.test/api`, ParseOptions{NoLocalFiles: true})
			require.NoError(t, err)

			raw := string(rr.Request().Raw())
			assert.NotContains(t, raw, localFileMarker)
			for _, want := range tc.want {
				assert.Contains(t, raw, want)
			}
		})
	}
}

// A file that does not exist is not an error under NoLocalFiles, where by
// default it is fatal (TestMissingDataFileIsFatal): nothing tries to open it.
func TestNoLocalFiles_MissingFileIsNotAnError(t *testing.T) {
	rr, _, err := ParseSingleCommandWithOptions(
		`curl -d @/definitely/not/here.json https://target.test/api`, ParseOptions{NoLocalFiles: true})
	require.NoError(t, err)
	assert.Contains(t, string(rr.Request().Raw()), "<contents of here.json>")
}

// The default must not change: a command parsed for a local caller still
// reads the files it names.
func TestParseSingleCommand_StillReadsLocalFiles(t *testing.T) {
	file := writeMarkerFile(t)

	for _, args := range []string{`-d '@` + file + `'`, `-F 'f=@` + file + `'`} {
		rr, err := ParseSingleCommand(`curl ` + args + ` https://target.test/api`)
		require.NoError(t, err, args)

		raw := string(rr.Request().Raw())
		assert.Contains(t, raw, localFileMarker, args)
		assert.NotContains(t, raw, "contents of", args)
	}
}

// Format.Parse applies Options.NoLocalFiles to the commands of a file.
func TestFormat_NoLocalFiles(t *testing.T) {
	file := writeMarkerFile(t)
	commands := filepath.Join(t.TempDir(), "commands.txt")
	require.NoError(t, writeFile(commands, "curl -d '@"+file+"' https://target.test/api\n"))

	f := New()
	f.SetCurlOptions(Options{NoLocalFiles: true})

	var raws []string
	err := f.Parse(commands, func(rr *httpmsg.HttpRequestResponse) bool {
		raws = append(raws, string(rr.Request().Raw()))
		return true
	})
	require.NoError(t, err)
	require.Len(t, raws, 1)
	assert.NotContains(t, raws[0], localFileMarker)
	assert.Contains(t, raws[0], "<contents of secret.txt>")
}
