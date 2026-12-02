package storage

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"

	"go.uber.org/zap"
)

// BundleFolder writes srcDir into archivePath. Format is chosen by the
// archivePath extension: .zip → zip, anything else → tar.gz. Symlinks and
// special files are left out (see bundleable).
func BundleFolder(srcDir, archivePath string) error {
	if strings.HasSuffix(strings.ToLower(archivePath), ".zip") {
		return createZip(srcDir, archivePath)
	}
	return createTarGz(srcDir, archivePath)
}

func createTarGz(srcDir, archivePath string) (err error) {
	out, err := os.Create(archivePath)
	if err != nil {
		return err
	}
	gw := gzip.NewWriter(out)
	tw := tar.NewWriter(gw)
	// The trailers are written on Close; a full disk there must not read as a
	// finished archive.
	defer closeInOrder(&err, tw, gw, out)

	return filepath.Walk(srcDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		if rel == "." || !bundleable(info) {
			return nil
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		// Tar names always use forward slashes: a bundle built on Windows
		// otherwise extracts elsewhere as flat files with backslashed names.
		hdr.Name = filepath.ToSlash(rel)
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		_, err = io.Copy(tw, f)
		return err
	})
}

func createZip(srcDir, archivePath string) (err error) {
	out, err := os.Create(archivePath)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(out)
	// The central directory is written on Close; a full disk there must not
	// read as a finished archive.
	defer closeInOrder(&err, zw, out)

	return filepath.Walk(srcDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		if rel == "." || !bundleable(info) {
			return nil
		}
		hdr, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if info.IsDir() {
			hdr.Name += "/"
		} else {
			hdr.Method = zip.Deflate
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		_, err = io.Copy(w, f)
		return err
	})
}

// createFilesTarGz writes the named files into a tar.gz at archivePath.
// filePaths maps an entry name to a local path. A file that cannot be opened,
// or is not a regular file, is skipped with a warning; a write or close error
// fails the archive.
func createFilesTarGz(archivePath string, filePaths map[string]string) (err error) {
	out, err := os.Create(archivePath)
	if err != nil {
		return err
	}
	gw := gzip.NewWriter(out)
	tw := tar.NewWriter(gw)
	defer closeInOrder(&err, tw, gw, out)

	for arcName, localPath := range filePaths {
		if err := addFileToTar(tw, arcName, localPath); err != nil {
			return err
		}
	}
	return nil
}

func addFileToTar(tw *tar.Writer, arcName, localPath string) error {
	f, err := os.Open(localPath)
	if err != nil {
		zap.L().Warn("storage: skipping file for bundle", zap.String("file", localPath), zap.Error(err))
		return nil
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		zap.L().Warn("storage: skipping non-regular file for bundle", zap.String("file", localPath), zap.Error(err))
		return nil
	}
	hdr := &tar.Header{
		Typeflag: tar.TypeReg,
		Name:     arcName,
		Size:     info.Size(),
		Mode:     int64(info.Mode().Perm()),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

// closeInOrder closes each closer in order, all of them even after a failure,
// and stores the first close error in *err unless *err already holds one. Used
// deferred, it makes a failed trailer write fail the archive.
func closeInOrder(err *error, closers ...io.Closer) {
	for _, c := range closers {
		if cerr := c.Close(); cerr != nil && *err == nil {
			*err = cerr
		}
	}
}

// bundleable reports whether a walked entry goes into a folder bundle:
// directories and regular files only. A symlink is left out rather than
// followed — following it could pull a file from outside the folder into an
// upload — and devices, sockets and pipes have no content to store.
func bundleable(info os.FileInfo) bool {
	return info.IsDir() || info.Mode().IsRegular()
}
