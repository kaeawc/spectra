package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/fsutil"
)

// The host group's fixtures are the ones the CLI cases already recorded
// (contract/cases/<kind>/<name>): a case copies the files it needs into its own
// directory, because the Rust replay reads only its own, and runs the real Go
// package functions over them.

// ctHostCLI is the CLI case whose fixtures a case reuses.
func ctHostCLI(t testing.TB, kind, name string) contracttest.Case {
	t.Helper()
	c := contracttest.New(t, kind, name)
	if _, err := os.Stat(c.Dir); err != nil {
		t.Fatalf("CLI fixture %s/%s: %v", kind, name, err)
	}
	return c
}

// ctHostInput is the CLI case's case.json, keyed by field.
func ctHostInput(t testing.TB, c contracttest.Case) map[string]json.RawMessage {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(c.Dir, "case.json")) // #nosec G304 -- path is under contract/cases
	if err != nil {
		t.Fatal(err)
	}
	var in map[string]json.RawMessage
	if err := json.Unmarshal(b, &in); err != nil {
		t.Fatal(err)
	}
	return in
}

// ctHostField decodes one field of a CLI case's case.json into v.
func ctHostField(t testing.TB, in map[string]json.RawMessage, key string, v any) {
	t.Helper()
	raw, ok := in[key]
	if !ok {
		return
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("case.json %s: %v", key, err)
	}
}

// ctHostWrite writes (or, without -contract-update, checks) one file of a case.
func ctHostWrite(t testing.TB, dst string, content []byte, mode os.FileMode) {
	t.Helper()
	if *contracttest.Update {
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, content, mode); err != nil { // #nosec G306 -- fixture
			t.Fatal(err)
		}
		if err := os.Chmod(dst, mode); err != nil { // #nosec G302 -- fixture executable bit
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(dst) // #nosec G304 -- path is under contract/cases
	if err != nil {
		t.Fatalf("%s: %v (write it with -contract-update)", dst, err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("%s no longer matches the fixture; rewrite it with -contract-update", dst)
	}
	if fi, err := os.Stat(dst); err != nil || fi.Mode().Perm()&0o111 != mode&0o111 {
		t.Fatalf("%s: executable bit differs (rewrite it with -contract-update)", dst)
	}
}

// ctHostJSON writes a case's JSON file (env.json, tree.json).
func ctHostJSON(t testing.TB, c contracttest.Case, name string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	ctHostWrite(t, filepath.Join(c.Dir, name), append(b, '\n'), 0o644)
}

// ctHostCopy copies files or trees (symlinks and executable bits kept) of the
// CLI case from into case to; a name may be a file or a directory.
func ctHostCopy(t testing.TB, from, to contracttest.Case, names ...string) {
	t.Helper()
	for _, name := range names {
		src := filepath.Join(from.Dir, name)
		if _, err := os.Lstat(src); errors.Is(err, fs.ErrNotExist) {
			continue // a CLI case with nothing to read under root/ has none
		}
		err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(from.Dir, p)
			dst := filepath.Join(to.Dir, rel)
			switch {
			case d.IsDir():
				return nil
			case d.Type()&fs.ModeSymlink != 0:
				target, err := os.Readlink(p)
				if err != nil {
					return err
				}
				if *contracttest.Update {
					if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
						return err
					}
					_ = os.Remove(dst)
					return os.Symlink(target, dst)
				}
				if got, err := os.Readlink(dst); err != nil || got != target {
					t.Fatalf("%s: symlink differs from its fixture (rewrite it with -contract-update)", dst)
				}
			default:
				b, err := os.ReadFile(p) // #nosec G304 -- path is under contract/cases
				if err != nil {
					return err
				}
				mode := os.FileMode(0o644)
				if fi, err := os.Stat(p); err == nil && fi.Mode()&0o111 != 0 {
					mode = 0o755
				}
				ctHostWrite(t, dst, b, mode)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("copy %s: %v", src, err)
		}
	}
}

// ctHostSaveCalls writes the calls a recorder saw, sorted so that concurrent
// collectors record the same file every time.
func ctHostSaveCalls(t testing.TB, rec *contracttest.Recorder, c contracttest.Case) {
	t.Helper()
	rec.SaveSorted(t, c)
}

// --- a fixture tree as a fsutil.ReadFS ----------------------------------------

// ctHostNode is one path of a tree.json manifest, as the CLI cases write it
// (and spectra_contract::TreeFs reads it).
type ctHostNode struct {
	Path      string `json:"path"`
	Type      string `json:"type"` // dir | file | symlink
	Size      int64  `json:"size,omitempty"`
	Blocks    int64  `json:"blocks,omitempty"`
	Nlink     int64  `json:"nlink,omitempty"`
	Dev       int64  `json:"dev,omitempty"`
	Ino       int64  `json:"ino,omitempty"`
	MTime     int64  `json:"mtime,omitempty"`
	MTimeNsec int64  `json:"mtime_nsec,omitempty"`
	Target    string `json:"target,omitempty"`
	Denied    bool   `json:"denied,omitempty"`
}

// ctHostTree is a tree.json manifest over a root/ directory that holds the
// bytes of the files that are read.
type ctHostTree struct {
	Cwd   string       `json:"cwd"`
	Nodes []ctHostNode `json:"nodes"`
	root  string
	index map[string]*ctHostNode
}

// ctHostLoadTree reads dir's tree.json; content comes from dir/root.
func ctHostLoadTree(t testing.TB, dir string) *ctHostTree {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "tree.json")) // #nosec G304 -- path is under contract/cases
	if err != nil {
		t.Fatal(err)
	}
	var tr ctHostTree
	if err := json.Unmarshal(b, &tr); err != nil {
		t.Fatal(err)
	}
	tr.root = filepath.Join(dir, "root")
	tr.reindex()
	return &tr
}

func (tr *ctHostTree) reindex() {
	sort.Slice(tr.Nodes, func(i, j int) bool { return tr.Nodes[i].Path < tr.Nodes[j].Path })
	tr.index = make(map[string]*ctHostNode, len(tr.Nodes))
	for i := range tr.Nodes {
		tr.index[tr.Nodes[i].Path] = &tr.Nodes[i]
	}
}

// ctHostFS serves a ctHostTree.
type ctHostFS struct{ t *ctHostTree }

func (f ctHostFS) abs(p string) string {
	if strings.HasPrefix(p, "/") {
		return path.Clean(p)
	}
	return path.Join(f.t.Cwd, p)
}

func ctHostPathErr(op, p string, errno syscall.Errno) error {
	return &fs.PathError{Op: op, Path: p, Err: errno}
}

func (f ctHostFS) Lstat(p string) (os.FileInfo, error) {
	n, ok := f.t.index[f.abs(p)]
	if !ok {
		return nil, ctHostPathErr("lstat", p, syscall.ENOENT)
	}
	return ctHostInfo{n}, nil
}

func (f ctHostFS) follow(p string) (*ctHostNode, bool) {
	cur := f.abs(p)
	for range 40 {
		n, ok := f.t.index[cur]
		if !ok {
			return nil, false
		}
		if n.Type != "symlink" {
			return n, true
		}
		cur = n.Target
	}
	return nil, false
}

func (f ctHostFS) Stat(p string) (os.FileInfo, error) {
	n, ok := f.follow(p)
	if !ok {
		return nil, ctHostPathErr("stat", p, syscall.ENOENT)
	}
	return ctHostInfo{n}, nil
}

func (f ctHostFS) ReadFile(p string) ([]byte, error) {
	if n, ok := f.t.index[path.Clean(p)]; ok && n.Denied && n.Type == "file" {
		return nil, ctHostPathErr("open", p, syscall.EACCES)
	}
	b, err := os.ReadFile(filepath.Join(f.t.root, filepath.FromSlash(path.Clean(p)))) // #nosec G304 -- under contract/cases
	if err != nil {
		return nil, ctHostPathErr("open", p, syscall.ENOENT)
	}
	return b, nil
}

func (f ctHostFS) entries(p string) ([]os.DirEntry, error) {
	n, ok := f.follow(p)
	if !ok {
		return nil, ctHostPathErr("open", p, syscall.ENOENT)
	}
	if n.Denied {
		return nil, ctHostPathErr("open", p, syscall.EACCES)
	}
	if n.Type != "dir" {
		return nil, ctHostPathErr("readdirent", p, syscall.ENOTDIR)
	}
	prefix := n.Path + "/"
	if n.Path == "/" {
		prefix = "/"
	}
	var out []os.DirEntry
	for name, c := range f.t.index {
		rest, ok := strings.CutPrefix(name, prefix)
		if ok && rest != "" && !strings.Contains(rest, "/") {
			out = append(out, fs.FileInfoToDirEntry(ctHostInfo{c}))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

func (f ctHostFS) ReadDir(p string) ([]os.DirEntry, error) { return f.entries(p) }

type ctHostDir struct {
	entries []os.DirEntry
	pos     int
}

func (d *ctHostDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if n <= 0 {
		out := d.entries[d.pos:]
		d.pos = len(d.entries)
		return out, nil
	}
	if d.pos >= len(d.entries) {
		return nil, io.EOF
	}
	end := min(d.pos+n, len(d.entries))
	out := d.entries[d.pos:end]
	d.pos = end
	return out, nil
}

func (*ctHostDir) Close() error { return nil }

func (f ctHostFS) OpenDir(p string) (fsutil.DirHandle, error) {
	entries, err := f.entries(p)
	if err != nil {
		return nil, err
	}
	return &ctHostDir{entries: entries}, nil
}

func (f ctHostFS) Getwd() (string, error) { return f.t.Cwd, nil }

// EvalSymlinks resolves the chain of symlinks of the manifest (their targets
// are absolute).
func (f ctHostFS) EvalSymlinks(p string) (string, error) {
	cur := f.abs(p)
	for range 40 {
		n, ok := f.t.index[cur]
		if !ok {
			return "", ctHostPathErr("lstat", cur, syscall.ENOENT)
		}
		if n.Type != "symlink" {
			return cur, nil
		}
		cur = n.Target
	}
	return "", errors.New("EvalSymlinks: too many links")
}

// ctHostInfo is a node as an os.FileInfo whose Sys carries the Stat_t the walkers read.
type ctHostInfo struct{ n *ctHostNode }

func (i ctHostInfo) Name() string {
	if i.n.Path == "/" {
		return "/"
	}
	return path.Base(i.n.Path)
}
func (i ctHostInfo) Size() int64 { return i.n.Size }
func (i ctHostInfo) Mode() fs.FileMode {
	switch i.n.Type {
	case "dir":
		return fs.ModeDir | 0o755
	case "symlink":
		return fs.ModeSymlink | 0o777
	}
	return 0o644
}
func (i ctHostInfo) ModTime() time.Time { return time.Unix(i.n.MTime, i.n.MTimeNsec) }
func (i ctHostInfo) IsDir() bool        { return i.n.Type == "dir" }
func (i ctHostInfo) Sys() any {
	var st syscall.Stat_t
	ctHostSetNum(&st.Blocks, i.n.Blocks)
	ctHostSetNum(&st.Nlink, max(i.n.Nlink, 1))
	ctHostSetNum(&st.Dev, i.n.Dev)
	ctHostSetNum(&st.Ino, i.n.Ino)
	return &st
}

// ctHostSetNum stores v in a Stat_t field whose width and signedness differ per OS.
func ctHostSetNum[T ~int16 | ~int32 | ~int64 | ~uint16 | ~uint32 | ~uint64](p *T, v int64) { *p = T(v) }
