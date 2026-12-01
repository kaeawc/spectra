//go:build !darwin

package detect

import (
	"os"
	"reflect"
)

// diskBytes is the apparent size off Darwin, except for a fixture tree
// (SetFSForTest), whose stat carries the allocated blocks the recorded
// Darwin case reports.
func diskBytes(fi os.FileInfo) int64 {
	if !realFS() {
		if v := reflect.ValueOf(fi.Sys()); v.Kind() == reflect.Pointer && !v.IsNil() {
			if b := v.Elem().FieldByName("Blocks"); b.IsValid() && b.CanInt() {
				return b.Int() * 512
			}
		}
	}
	return fi.Size()
}

// statBuf matches the darwin signature; unused off darwin.
type statBuf struct{}

// lstatRegular reports whether path is a regular file and its sizes.
func lstatRegular(path string, _ *statBuf) (regular bool, actual, apparent int64, ok bool) {
	fi, err := fsys.Lstat(path)
	if err != nil {
		return false, 0, 0, false
	}
	return fi.Mode().IsRegular(), diskBytes(fi), fi.Size(), true
}
