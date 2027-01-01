package dbimport

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/vigolium/vigolium/pkg/database"
)

// FuzzImportJSONL imports arbitrary export lines. A bad line is counted and
// skipped; it must not panic the import or hide the valid line after it.
func FuzzImportJSONL(f *testing.F) {
	for _, s := range []string{
		`{"type":"http_record","data":null}`,
		`{"type":"http_record","data":{"uuid":"a","hostname":"\u0000","raw_request":"AA==","sent_at":"0001-01-01T00:00:00Z"}}`,
		`{"type":"finding","data":null}`,
		`{"type":"finding","data":{"module_id":"x","severity":"nope","matched_at":[null],"http_record_uuids":[""],"evidence":null}}`,
		`{"type":"scan","data":{"uuid":"s","started_at":"9999-12-31T23:59:59Z","phase_outcomes":[null]}}`,
		`{"type":"oast_interaction","data":{"full_id":"\ud800"}}`,
		`{"type":"scope","data":null}`,
		"null\n[]\n{}\n\xff\n\"",
	} {
		f.Add([]byte(s))
	}
	good := `{"type":"http_record","data":{"uuid":"tail","scheme":"https","hostname":"app.example.com","port":443,"method":"GET","path":"/","url":"https://app.example.com/"}}`
	f.Fuzz(func(t *testing.T, data []byte) {
		repo := newTestRepo(t)
		in := append(bytes.Clone(data), "\n"+good+"\n"...)
		if _, err := ImportJSONL(context.Background(), repo, bytes.NewReader(in), database.DefaultProjectUUID, Options{ImportScopes: true, RedactCredentials: true}); err != nil {
			return // refused as a whole, with a reason
		}
		if rec, err := repo.GetRecordByUUID(context.Background(), "tail"); err != nil || rec == nil {
			t.Fatalf("import reported success but lost the valid last line: %v", err)
		}
	})
}

// An archive of "." starts with a "./" entry, which is the destination itself.
func TestExtractTarGzOfCurrentDirectory(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "x.tar.gz")
	cmd := exec.Command("tar", "-C", src, "-czf", archive, ".")
	cmd.Env = append(os.Environ(), "COPYFILE_DISABLE=1") // no ._* entries from macOS tar
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("tar: %v %s", err, out)
	}
	if n, err := ExtractTarGz(archive, dst, false); err != nil || n != 1 {
		t.Fatalf("extracted %d files, err %v", n, err)
	}
}
