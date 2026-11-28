package fsutil

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// WalkDir over OS visits what filepath.WalkDir visits, in the same order, and
// honours SkipDir and SkipAll the same way.
func TestWalkDirMatchesFilepathWalkDir(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"b/z", "b/y/x", "a", "c/skip/me", "d"} {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "b"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	visit := func(out *[]string) fs.WalkDirFunc {
		return func(path string, d fs.DirEntry, err error) error {
			*out = append(*out, path)
			switch filepath.Base(path) {
			case "skip":
				return fs.SkipDir
			case "d":
				return fs.SkipAll
			}
			return err
		}
	}
	var want, got []string
	if err := filepath.WalkDir(root, visit(&want)); err != nil {
		t.Fatal(err)
	}
	if err := WalkDir(OS, root, visit(&got)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("WalkDir visited\n%v\nwant\n%v", got, want)
	}
	if err := WalkDir(OS, filepath.Join(root, "missing"), func(string, fs.DirEntry, error) error { return fs.ErrNotExist }); err == nil {
		t.Error("a root that cannot be stat'ed should fail")
	}
}
