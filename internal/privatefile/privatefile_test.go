package privatefile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// modeOf returns the permission bits of path.
func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return info.Mode().Perm()
}

// skipWithoutPOSIXModes skips a test whose assertions are about permission
// bits on a platform that does not have them.
func skipWithoutPOSIXModes(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
}

func TestMkdirAllCreatesOwnerOnly(t *testing.T) {
	skipWithoutPOSIXModes(t)
	root := t.TempDir()
	if err := MkdirAll(filepath.Join(root, "a", "b", "c")); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	for _, rel := range []string{"a", filepath.Join("a", "b"), filepath.Join("a", "b", "c")} {
		if got := modeOf(t, filepath.Join(root, rel)); got != 0o700 {
			t.Errorf("mode of %s = %o, want 700", rel, got)
		}
	}
}

func TestMkdirAllLeavesExistingDirMode(t *testing.T) {
	skipWithoutPOSIXModes(t)
	d := filepath.Join(t.TempDir(), "existing")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	// Pin the starting mode: a restrictive umask would otherwise make the
	// "unchanged" assertion below pass for the wrong reason.
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := MkdirAll(d); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if got := modeOf(t, d); got != 0o755 {
		t.Errorf("mode of a pre-existing dir = %o, want it left at 755", got)
	}
}

func TestWriteFileCreatesOwnerOnly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret.yaml")
	want := []byte("payload")
	if err := WriteFile(p, want); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(got) != string(want) {
		t.Errorf("content = %q, want %q", got, want)
	}
	skipWithoutPOSIXModes(t)
	if mode := modeOf(t, p); mode != 0o600 {
		t.Errorf("mode = %o, want 600", mode)
	}
}

func TestWriteFileTightensExistingFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret.yaml")
	if err := os.WriteFile(p, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(p, []byte("new")); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(got) != "new" {
		t.Errorf("content = %q, want %q", got, "new")
	}
	skipWithoutPOSIXModes(t)
	if mode := modeOf(t, p); mode != 0o600 {
		t.Errorf("mode of a rewritten 644 file = %o, want 600", mode)
	}
}

func TestOpenAppendCreatesAndAppends(t *testing.T) {
	t.Run("creates then appends", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "transcript.jsonl")
		for _, chunk := range []string{"a", "b"} {
			f, err := OpenAppend(p)
			if err != nil {
				t.Fatalf("OpenAppend: %v", err)
			}
			if _, err := f.WriteString(chunk); err != nil {
				t.Fatalf("write %q: %v", chunk, err)
			}
			if err := f.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read back: %v", err)
		}
		if string(got) != "ab" {
			t.Errorf("content = %q, want %q", got, "ab")
		}
		skipWithoutPOSIXModes(t)
		if mode := modeOf(t, p); mode != 0o600 {
			t.Errorf("mode = %o, want 600", mode)
		}
	})

	t.Run("tightens an existing file", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "transcript.jsonl")
		if err := os.WriteFile(p, []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := OpenAppend(p)
		if err != nil {
			t.Fatalf("OpenAppend: %v", err)
		}
		if _, err := f.WriteString("+new"); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read back: %v", err)
		}
		if string(got) != "old+new" {
			t.Errorf("content = %q, want %q", got, "old+new")
		}
		skipWithoutPOSIXModes(t)
		if mode := modeOf(t, p); mode != 0o600 {
			t.Errorf("mode of a reopened 644 file = %o, want 600", mode)
		}
	})
}
