package fsutil

import (
	"errors"
	"io/fs"
	"path/filepath"
)

// WalkDir is filepath.WalkDir over fsys: the same visiting order, error
// reporting (a second call for a directory that cannot be read) and
// SkipDir/SkipAll handling.
func WalkDir(fsys ReadFS, root string, fn fs.WalkDirFunc) error {
	info, err := fsys.Lstat(root)
	if err != nil {
		err = fn(root, nil, err)
	} else {
		err = walkDirEntry(fsys, root, fs.FileInfoToDirEntry(info), fn)
	}
	if errors.Is(err, fs.SkipDir) || errors.Is(err, fs.SkipAll) {
		return nil
	}
	return err
}

func walkDirEntry(fsys ReadFS, path string, d fs.DirEntry, fn fs.WalkDirFunc) error {
	if err := fn(path, d, nil); err != nil || !d.IsDir() {
		if errors.Is(err, fs.SkipDir) && d.IsDir() {
			err = nil
		}
		return err
	}
	dirs, err := fsys.ReadDir(path)
	if err != nil {
		err = fn(path, d, err)
		if err != nil {
			if errors.Is(err, fs.SkipDir) && d.IsDir() {
				err = nil
			}
			return err
		}
	}
	for _, d1 := range dirs {
		if err := walkDirEntry(fsys, filepath.Join(path, d1.Name()), d1, fn); err != nil {
			if errors.Is(err, fs.SkipDir) {
				break
			}
			return err
		}
	}
	return nil
}
