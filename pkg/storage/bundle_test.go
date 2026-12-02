package storage

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// Characterization tests for the folder bundling behind `vigolium import
// --upload` and BundleAndUploadResults: they pin what BundleFolder,
// createTarGz and createZip do today. A test whose comment starts with "CHARACTERIZATION:" pins behaviour
// that looks wrong; a later fix should change that test on purpose.

const archiveSourceDirName = "source-tree"

var (
	archiveTextBody   = []byte("alpha")
	archiveBinaryBody = []byte{0x00, 0x01, 0xff, 0xfe, 0x00, 'z', 0xff}
	archiveScriptBody = []byte("#!/bin/sh\necho placeholder\n")
)

// archiveFixture builds the tree every archive test bundles:
//
//	a.txt      text
//	sub/b.bin  bytes including 0x00 and 0xff
//	empty/     an empty directory
//	run.sh     mode 0755
//
// The tree sits in a directory with a recognisable name, so a test can check
// that the name does not leak into the entry names.
func archiveFixture(t *testing.T) string {
	t.Helper()
	src := filepath.Join(t.TempDir(), archiveSourceDirName)
	for _, dir := range []string{src, filepath.Join(src, "sub"), filepath.Join(src, "empty")} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	archiveWriteFile(t, filepath.Join(src, "a.txt"), archiveTextBody, 0o644)
	archiveWriteFile(t, filepath.Join(src, "sub", "b.bin"), archiveBinaryBody, 0o644)
	archiveWriteFile(t, filepath.Join(src, "run.sh"), archiveScriptBody, 0o755)
	return src
}

// archiveWriteFile writes body and then sets mode explicitly, so the
// permission bits do not depend on the process umask.
func archiveWriteFile(t *testing.T, path string, body []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, body, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

type archiveEntry struct {
	isDir bool
	mode  os.FileMode
	body  []byte
}

// readTarGzArchive returns the entry names in archive order and the entries
// by name.
func readTarGzArchive(t *testing.T, path string) ([]string, map[string]archiveEntry) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer func() { _ = f.Close() }()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip reader for %s: %v", path, err)
	}
	defer func() { _ = gr.Close() }()

	var names []string
	entries := map[string]archiveEntry{}
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read tar entry in %s: %v", path, err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read body of %s: %v", hdr.Name, err)
		}
		names = append(names, hdr.Name)
		entries[hdr.Name] = archiveEntry{
			isDir: hdr.Typeflag == tar.TypeDir,
			mode:  hdr.FileInfo().Mode(),
			body:  body,
		}
	}
	return names, entries
}

// readZipArchive returns the entry names in archive order, the entries by
// name, and the compression method of each entry.
func readZipArchive(t *testing.T, path string) ([]string, map[string]archiveEntry, map[string]uint16) {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("open zip %s: %v", path, err)
	}
	defer func() { _ = zr.Close() }()

	var names []string
	entries := map[string]archiveEntry{}
	methods := map[string]uint16{}
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			t.Fatalf("open zip entry %s: %v", zf.Name, err)
		}
		body, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read zip entry %s: %v", zf.Name, err)
		}
		names = append(names, zf.Name)
		entries[zf.Name] = archiveEntry{isDir: zf.FileInfo().IsDir(), mode: zf.Mode(), body: body}
		methods[zf.Name] = zf.Method
	}
	return names, entries, methods
}

// wantArchiveNames checks the exact entry set and that every name is a
// relative, slash-separated path that does not mention the source directory.
func wantArchiveNames(t *testing.T, got []string, want ...string) {
	t.Helper()
	sorted := slices.Clone(got)
	slices.Sort(sorted)
	if !slices.Equal(sorted, want) {
		t.Errorf("entry names = %q, want %q", sorted, want)
	}
	for _, name := range got {
		if strings.HasPrefix(name, "./") || strings.HasPrefix(name, "/") {
			t.Errorf("entry %q must be relative with no leading ./ or /", name)
		}
		if strings.Contains(name, `\`) {
			t.Errorf("entry %q must use forward slashes", name)
		}
		if strings.Contains(name, archiveSourceDirName) {
			t.Errorf("entry %q must not include the source directory name", name)
		}
	}
}

func wantArchiveBody(t *testing.T, entries map[string]archiveEntry, name string, want []byte) {
	t.Helper()
	e, ok := entries[name]
	if !ok {
		t.Errorf("entry %q is missing", name)
		return
	}
	if !bytes.Equal(e.body, want) {
		t.Errorf("entry %q holds %q, want %q", name, e.body, want)
	}
}

func archiveMagic(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if len(raw) < 2 {
		t.Fatalf("%s is %d bytes, too short to hold an archive header", path, len(raw))
	}
	return raw[:2]
}

func TestStorageArchive_TarGzRoundTrip(t *testing.T) {
	src := archiveFixture(t)
	out := filepath.Join(t.TempDir(), "bundle.tar.gz")

	if err := createTarGz(src, out); err != nil {
		t.Fatalf("createTarGz: %v", err)
	}

	names, entries := readTarGzArchive(t, out)
	// Directories carry no trailing slash in the tar entry name.
	wantArchiveNames(t, names, "a.txt", "empty", "run.sh", "sub", "sub/b.bin")
	wantArchiveBody(t, entries, "a.txt", archiveTextBody)
	wantArchiveBody(t, entries, "sub/b.bin", archiveBinaryBody)
	wantArchiveBody(t, entries, "run.sh", archiveScriptBody)
	for _, dir := range []string{"empty", "sub"} {
		if !entries[dir].isDir {
			t.Errorf("entry %q must be a directory entry", dir)
		}
	}
	for _, file := range []string{"a.txt", "run.sh", "sub/b.bin"} {
		if entries[file].isDir {
			t.Errorf("entry %q must be a file entry", file)
		}
	}
	if runtime.GOOS != "windows" {
		if got := entries["run.sh"].mode.Perm(); got != 0o755 {
			t.Errorf("run.sh mode in the archive = %o, want 755 (the executable bit is kept)", got)
		}
		if got := entries["a.txt"].mode.Perm(); got != 0o644 {
			t.Errorf("a.txt mode in the archive = %o, want 644", got)
		}
	}
}

func TestStorageArchive_ZipRoundTrip(t *testing.T) {
	src := archiveFixture(t)
	out := filepath.Join(t.TempDir(), "bundle.zip")

	if err := createZip(src, out); err != nil {
		t.Fatalf("createZip: %v", err)
	}

	names, entries, methods := readZipArchive(t, out)
	// Directories carry a trailing slash in the zip entry name.
	wantArchiveNames(t, names, "a.txt", "empty/", "run.sh", "sub/", "sub/b.bin")
	wantArchiveBody(t, entries, "a.txt", archiveTextBody)
	wantArchiveBody(t, entries, "sub/b.bin", archiveBinaryBody)
	wantArchiveBody(t, entries, "run.sh", archiveScriptBody)
	for _, dir := range []string{"empty/", "sub/"} {
		if !entries[dir].isDir {
			t.Errorf("entry %q must be a directory entry", dir)
		}
	}
	for _, file := range []string{"a.txt", "run.sh", "sub/b.bin"} {
		if methods[file] != zip.Deflate {
			t.Errorf("entry %q uses method %d, want zip.Deflate (%d)", file, methods[file], zip.Deflate)
		}
	}
	if runtime.GOOS != "windows" {
		if got := entries["run.sh"].mode.Perm(); got != 0o755 {
			t.Errorf("run.sh mode in the archive = %o, want 755 (the executable bit is kept)", got)
		}
	}
}

func TestStorageArchive_BundlePicksFormatByExtension(t *testing.T) {
	src := archiveFixture(t)
	zipMagic := []byte("PK")
	gzipMagic := []byte{0x1f, 0x8b}

	cases := []struct {
		fileName string
		want     []byte
		format   string
	}{
		{"x.zip", zipMagic, "zip"},
		{"x.ZIP", zipMagic, "zip"}, // the extension check ignores case
		{"x.tar.gz", gzipMagic, "tar.gz"},
		{"x.bundle", gzipMagic, "tar.gz"}, // anything that is not .zip
		{"x.zip.bak", gzipMagic, "tar.gz"},
	}
	for _, tc := range cases {
		t.Run(tc.fileName, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), tc.fileName)
			if err := BundleFolder(src, out); err != nil {
				t.Fatalf("BundleFolder: %v", err)
			}
			if got := archiveMagic(t, out); !bytes.Equal(got, tc.want) {
				t.Errorf("%s starts with % x, want % x (%s)", tc.fileName, got, tc.want, tc.format)
			}
		})
	}
}

// CHARACTERIZATION: both helpers create the output file before they look at
// the source directory. A source that does not exist is reported as an error,
// but a well-formed archive with no entries is left behind at the output
// path.
func TestStorageArchive_MissingSourceDir(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-dir")

	t.Run("tar.gz", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "bundle.tar.gz")

		err := createTarGz(missing, out)
		if err == nil {
			t.Fatal("a missing source directory must be an error")
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("error = %v, want os.ErrNotExist", err)
		}
		if _, statErr := os.Stat(out); statErr != nil {
			t.Fatalf("the output file is created anyway today, stat: %v", statErr)
		}
		if names, _ := readTarGzArchive(t, out); len(names) != 0 {
			t.Errorf("leftover archive holds %q, want no entries", names)
		}
	})

	t.Run("zip", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "bundle.zip")

		err := createZip(missing, out)
		if err == nil {
			t.Fatal("a missing source directory must be an error")
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("error = %v, want os.ErrNotExist", err)
		}
		if _, statErr := os.Stat(out); statErr != nil {
			t.Fatalf("the output file is created anyway today, stat: %v", statErr)
		}
		if names, _, _ := readZipArchive(t, out); len(names) != 0 {
			t.Errorf("leftover archive holds %q, want no entries", names)
		}
	})
}

// A symbolic link is left out of both bundle formats rather than followed:
// the bundle succeeds, the link has no entry, and the regular files beside it
// are stored as usual. A link that points outside the source directory does
// not pull the outside file into the bundle.
func TestStorageArchive_Symlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs extra privileges on Windows")
	}
	src := archiveFixture(t)
	if err := os.Symlink("a.txt", filepath.Join(src, "link.txt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	outsideBody := []byte("OUTSIDE-TREE-FIXTURE")
	outside := filepath.Join(t.TempDir(), "outside.txt")
	archiveWriteFile(t, outside, outsideBody, 0o600)
	if err := os.Symlink(outside, filepath.Join(src, "outside")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	t.Run("tar.gz skips the links", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "bundle.tar.gz")

		if err := createTarGz(src, out); err != nil {
			t.Fatalf("createTarGz: %v", err)
		}
		names, entries := readTarGzArchive(t, out)
		wantArchiveNames(t, names, "a.txt", "empty", "run.sh", "sub", "sub/b.bin")
		wantArchiveBody(t, entries, "a.txt", archiveTextBody)
		for name, e := range entries {
			if bytes.Contains(e.body, outsideBody) {
				t.Errorf("entry %q holds the outside file's content", name)
			}
		}
	})

	t.Run("zip skips the links", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "bundle.zip")

		if err := createZip(src, out); err != nil {
			t.Fatalf("createZip: %v", err)
		}
		names, entries, _ := readZipArchive(t, out)
		wantArchiveNames(t, names, "a.txt", "empty/", "run.sh", "sub/", "sub/b.bin")
		wantArchiveBody(t, entries, "a.txt", archiveTextBody)
		for name, e := range entries {
			if bytes.Contains(e.body, outsideBody) {
				t.Errorf("entry %q holds the outside file's content", name)
			}
		}
	})
}

// A link that points outside the source directory is not followed, so the
// bundle never holds data from outside the folder the operator asked to
// upload.
func TestStorageArchive_SymlinkOutOfSourceDirIsNotFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs extra privileges on Windows")
	}
	src := archiveFixture(t)
	outsideBody := []byte("OUTSIDE-TREE-FIXTURE")
	outside := filepath.Join(t.TempDir(), "outside.txt")
	archiveWriteFile(t, outside, outsideBody, 0o600)
	if err := os.Symlink(outside, filepath.Join(src, "leak.txt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	zipOut := filepath.Join(t.TempDir(), "bundle.zip")
	if err := createZip(src, zipOut); err != nil {
		t.Fatalf("createZip: %v", err)
	}
	zipNames, zipEntries, _ := readZipArchive(t, zipOut)
	wantArchiveNames(t, zipNames, "a.txt", "empty/", "run.sh", "sub/", "sub/b.bin")
	for name, e := range zipEntries {
		if bytes.Contains(e.body, outsideBody) {
			t.Errorf("zip entry %q holds the outside file's content", name)
		}
	}

	tarOut := filepath.Join(t.TempDir(), "bundle.tar.gz")
	if err := createTarGz(src, tarOut); err != nil {
		t.Fatalf("createTarGz: %v", err)
	}
	tarNames, _ := readTarGzArchive(t, tarOut)
	wantArchiveNames(t, tarNames, "a.txt", "empty", "run.sh", "sub", "sub/b.bin")
	// The whole decompressed stream, headers included, must not carry the
	// outside bytes.
	raw, err := os.ReadFile(tarOut)
	if err != nil {
		t.Fatalf("read %s: %v", tarOut, err)
	}
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	unpacked, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("decompress %s: %v", tarOut, err)
	}
	if bytes.Contains(unpacked, outsideBody) {
		t.Error("the tar.gz must not hold the outside file's content")
	}
}

type fakeCloser struct {
	err    error
	closed *[]string
	name   string
}

func (f fakeCloser) Close() error {
	*f.closed = append(*f.closed, f.name)
	return f.err
}

// closeInOrder closes every closer in order even after one fails, and keeps
// the first close error unless the body already failed. This is what makes a
// failed tar/gzip trailer or file close fail BundleAndUploadResults and
// BundleAndUploadFiles instead of uploading a truncated archive.
func TestCloseInOrder(t *testing.T) {
	errTrailer := errors.New("trailer write failed")
	errFile := errors.New("file close failed")
	errBody := errors.New("walk failed")

	t.Run("first close error is returned", func(t *testing.T) {
		var closed []string
		var err error
		closeInOrder(&err,
			fakeCloser{nil, &closed, "tar"},
			fakeCloser{errTrailer, &closed, "gzip"},
			fakeCloser{errFile, &closed, "file"})
		if !errors.Is(err, errTrailer) {
			t.Errorf("err = %v, want %v", err, errTrailer)
		}
		if !slices.Equal(closed, []string{"tar", "gzip", "file"}) {
			t.Errorf("closed = %q, want every closer in order", closed)
		}
	})

	t.Run("body error is kept", func(t *testing.T) {
		var closed []string
		err := errBody
		closeInOrder(&err, fakeCloser{errTrailer, &closed, "tar"})
		if !errors.Is(err, errBody) {
			t.Errorf("err = %v, want the body error %v", err, errBody)
		}
	})
}

// createFilesTarGz (behind BundleAndUploadFiles) stores each named file under
// its entry name, skips a file that is missing, and reports a failure to
// create the archive.
func TestCreateFilesTarGz(t *testing.T) {
	dir := t.TempDir()
	report := filepath.Join(dir, "report.jsonl")
	archiveWriteFile(t, report, archiveTextBody, 0o644)
	out := filepath.Join(t.TempDir(), "results.tar.gz")

	err := createFilesTarGz(out, map[string]string{
		"report.jsonl": report,
		"runtime.log":  filepath.Join(dir, "missing.log"),
	})
	if err != nil {
		t.Fatalf("createFilesTarGz: %v", err)
	}
	names, entries := readTarGzArchive(t, out)
	wantArchiveNames(t, names, "report.jsonl")
	wantArchiveBody(t, entries, "report.jsonl", archiveTextBody)

	bad := filepath.Join(t.TempDir(), "no-such-dir", "results.tar.gz")
	if err := createFilesTarGz(bad, map[string]string{"report.jsonl": report}); err == nil {
		t.Error("an archive that cannot be created must be an error")
	}
}
