package fsutil

import (
	"io/fs"
	"os"
	"path/filepath"
)

// DirHandle is the part of an open directory a tree walk reads.
type DirHandle interface {
	ReadDir(n int) ([]fs.DirEntry, error)
	Close() error
}

// ReadFS is the read-only filesystem surface the disk walkers use. OS reads
// the real one; contract tests supply a fixture tree, so sizes, inode
// identity and times do not depend on the machine that runs them.
type ReadFS interface {
	// Lstat does not follow a final symlink.
	Lstat(path string) (os.FileInfo, error)
	// Stat follows symlinks.
	Stat(path string) (os.FileInfo, error)
	OpenDir(path string) (DirHandle, error)
	ReadFile(path string) ([]byte, error)
	// ReadDir lists a whole directory sorted by name, like os.ReadDir.
	ReadDir(path string) ([]os.DirEntry, error)
	// EvalSymlinks is filepath.EvalSymlinks.
	EvalSymlinks(path string) (string, error)
	// Getwd is os.Getwd.
	Getwd() (string, error)
}

// OS is the real filesystem.
var OS ReadFS = osFS{}

type osFS struct{}

func (osFS) Lstat(path string) (os.FileInfo, error) { return os.Lstat(path) }
func (osFS) Stat(path string) (os.FileInfo, error)  { return os.Stat(path) }
func (osFS) OpenDir(path string) (DirHandle, error) { return os.Open(path) }     // #nosec G304 -- callers walk user-named trees
func (osFS) ReadFile(path string) ([]byte, error)   { return os.ReadFile(path) } // #nosec G304 -- callers read fixed system paths
func (osFS) ReadDir(path string) ([]os.DirEntry, error) {
	return os.ReadDir(path)
}
func (osFS) EvalSymlinks(path string) (string, error) { return filepath.EvalSymlinks(path) }
func (osFS) Getwd() (string, error)                   { return os.Getwd() }

// IsOS reports whether f is the real filesystem, the only one the
// platform bulk readers (getattrlistbulk) can serve.
func IsOS(f ReadFS) bool {
	_, ok := f.(osFS)
	return f == nil || ok
}
