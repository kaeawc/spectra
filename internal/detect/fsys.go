package detect

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/kaeawc/spectra/internal/fsutil"
)

// FS is the read-only filesystem bundle inspection reads. Production reads
// the real one; contract tests swap in a fixture tree (SetFSForTest) so
// sizes and layout do not depend on the machine that runs them.
type FS interface {
	fsutil.ReadFS
	// Open opens a regular file for streaming.
	Open(path string) (File, error)
}

// File is an open file a marker scan streams.
type File interface {
	io.Reader
	io.ReaderAt
	io.Closer
}

type osFS struct{ fsutil.ReadFS }

func (osFS) Open(path string) (File, error) { return os.Open(path) } // #nosec G304 -- callers inspect user-named bundles

// fsys is the filesystem every detection reads.
var fsys FS = osFS{fsutil.OS}

// realFS reports whether fsys is the real filesystem, the only one the
// platform bulk reader (getattrlistbulk) and raw lstat can serve.
func realFS() bool {
	_, ok := fsys.(osFS)
	return ok
}

// SetFSForTest makes detection read f instead of the real filesystem until
// the returned restore runs. Not safe to call while a detection runs.
func SetFSForTest(f FS) (restore func()) {
	orig := fsys
	fsys = f
	return func() { fsys = orig }
}

// walkDir is filepath.WalkDir over fsys.
func walkDir(root string, fn fs.WalkDirFunc) error {
	if realFS() {
		return filepath.WalkDir(root, fn)
	}
	info, err := fsys.Lstat(root)
	if err != nil {
		err = fn(root, nil, err)
	} else {
		err = walkDirEntry(root, fs.FileInfoToDirEntry(info), fn)
	}
	if errors.Is(err, filepath.SkipDir) || errors.Is(err, filepath.SkipAll) {
		return nil
	}
	return err
}

// walkDirEntry is filepath's walkDir: visit path, then (for a directory)
// its entries sorted by name.
func walkDirEntry(path string, d fs.DirEntry, fn fs.WalkDirFunc) error {
	if err := fn(path, d, nil); err != nil || !d.IsDir() {
		if errors.Is(err, filepath.SkipDir) && d.IsDir() {
			err = nil
		}
		return err
	}
	dirs, err := fsys.ReadDir(path)
	if err != nil {
		err = fn(path, d, err)
		if err != nil {
			if errors.Is(err, filepath.SkipDir) && d.IsDir() {
				err = nil
			}
			return err
		}
	}
	for _, d1 := range dirs {
		if err := walkDirEntry(filepath.Join(path, d1.Name()), d1, fn); err != nil {
			if errors.Is(err, filepath.SkipDir) {
				break
			}
			return err
		}
	}
	return nil
}
