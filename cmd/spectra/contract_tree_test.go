package main

import (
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
	"github.com/kaeawc/spectra/internal/hostos"
)

// ctNode is one path of a fixture tree. A git checkout cannot hold what a disk
// walk reports (a sparse file's blocks, a second hard link, an empty or
// unreadable directory, a time stamp), so a case's tree is a manifest
// (tree.json) that the Go collectors read through a fsutil.ReadFS and the Rust
// replay serves through spectra_contract::TreeFs.
type ctNode struct {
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
	// Denied is a directory that cannot be listed or a file that cannot be read.
	Denied bool `json:"denied,omitempty"`
	// Order places the entry in its directory's listing: entries come in
	// ascending order, then by name, so a case can list a directory out of
	// name order as a real readdir does.
	Order int64 `json:"order,omitempty"`
}

const ctMTime = 1_780_000_000

// ctTree is a fixture filesystem: the manifest, the working directory, and the
// bytes of the files that are read (not just sized).
type ctTree struct {
	cwd     string
	nodes   map[string]*ctNode
	content map[string]string
	nextIno int64
}

func newCtTree(cwd string) *ctTree {
	return &ctTree{cwd: cwd, nodes: map[string]*ctNode{}, content: map[string]string{}, nextIno: 100}
}

func (t *ctTree) add(n ctNode) *ctNode {
	n.Path = path.Clean(n.Path)
	if n.Dev == 0 {
		n.Dev = 1
	}
	if n.Ino == 0 {
		t.nextIno++
		n.Ino = t.nextIno
	}
	if n.MTime == 0 {
		n.MTime = ctMTime
	}
	t.ensureParents(n.Path)
	t.nodes[n.Path] = &n
	return &n
}

func (t *ctTree) ensureParents(p string) {
	for d := path.Dir(p); d != "/" && d != "."; d = path.Dir(d) {
		if _, ok := t.nodes[d]; ok {
			return
		}
		t.nextIno++
		t.nodes[d] = &ctNode{Path: d, Type: "dir", Blocks: 8, Dev: 1, Ino: t.nextIno, MTime: ctMTime}
	}
}

func (t *ctTree) dir(p string) *ctNode { return t.add(ctNode{Path: p, Type: "dir", Blocks: 8}) }

// file adds a regular file whose allocation is its size rounded up to 4 KiB.
func (t *ctTree) file(p string, size int64) *ctNode {
	return t.add(ctNode{Path: p, Type: "file", Size: size, Blocks: (size + 4095) / 4096 * 8})
}

// sparse adds a file that allocates less than its length.
func (t *ctTree) sparse(p string, size, blocks int64) *ctNode {
	return t.add(ctNode{Path: p, Type: "file", Size: size, Blocks: blocks})
}

func (t *ctTree) link(p, target string) *ctNode {
	return t.add(ctNode{Path: p, Type: "symlink", Size: int64(len(target)), Target: target})
}

// hardlink adds a second name for the file at orig.
func (t *ctTree) hardlink(p, orig string) *ctNode {
	o := t.nodes[orig]
	o.Nlink = 2
	n := *o
	n.Path = p
	t.ensureParents(n.Path)
	t.nodes[n.Path] = &n
	return &n
}

// text adds a file whose content is read.
func (t *ctTree) text(p, content string) *ctNode {
	t.content[path.Clean(p)] = content
	return t.file(p, int64(len(content)))
}

// write stores the manifest as tree.json and the file contents under root/.
func (t *ctTree) write(tb *testing.T, c contracttest.Case) {
	tb.Helper()
	names := make([]string, 0, len(t.nodes))
	for name := range t.nodes {
		names = append(names, name)
	}
	sort.Strings(names)
	nodes := make([]ctNode, 0, len(names))
	for _, name := range names {
		nodes = append(nodes, *t.nodes[name])
	}
	b, err := json.MarshalIndent(map[string]any{"cwd": t.cwd, "nodes": nodes}, "", "  ")
	if err != nil {
		tb.Fatal(err)
	}
	caseFile(tb, c, "tree.json", append(b, '\n'))
	if len(t.content) > 0 {
		files := make(map[string]string, len(t.content))
		for p, s := range t.content {
			files[strings.TrimPrefix(p, "/")] = s
		}
		caseRoot(tb, c, files)
	}
}

// caseFile writes (or checks) one file of a case, following contracttest's
// -contract-update rule.
func caseFile(tb testing.TB, c contracttest.Case, name string, content []byte) {
	tb.Helper()
	p := filepath.Join(c.Dir, name)
	if *contracttest.Update {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			tb.Fatal(err)
		}
		if err := os.WriteFile(p, content, 0o600); err != nil {
			tb.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(p) // #nosec G304 -- path is under contract/cases
	if err != nil {
		tb.Fatalf("%s: %v (write it with -contract-update)", p, err)
	}
	if string(got) != string(content) {
		tb.Fatalf("%s no longer matches the Go build; rewrite it with -contract-update and port the change to Rust", p)
	}
}

// ctFS serves a ctTree as a fsutil.ReadFS.
type ctFS struct{ t *ctTree }

// abs resolves a relative path against the working directory, as the kernel does.
func (f ctFS) abs(p string) string {
	if strings.HasPrefix(p, "/") {
		return path.Clean(p)
	}
	return path.Join(f.t.cwd, p)
}

func (f ctFS) node(p string) (*ctNode, bool) {
	n, ok := f.t.nodes[f.abs(p)]
	return n, ok
}

func pathErr(op, p string, errno syscall.Errno) error {
	return &fs.PathError{Op: op, Path: p, Err: errno}
}

func (f ctFS) Lstat(p string) (os.FileInfo, error) {
	n, ok := f.node(p)
	if !ok {
		return nil, pathErr("lstat", p, syscall.ENOENT)
	}
	return ctInfo{n}, nil
}

// follow resolves symlinks (targets are absolute) as stat and open do.
func (f ctFS) follow(p string) (*ctNode, bool) {
	cur := f.abs(p)
	for range 40 {
		n, ok := f.t.nodes[cur]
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

func (f ctFS) Stat(p string) (os.FileInfo, error) {
	n, ok := f.follow(p)
	if !ok {
		return nil, pathErr("stat", p, syscall.ENOENT)
	}
	return ctInfo{n}, nil
}

func (f ctFS) ReadFile(p string) ([]byte, error) {
	if n, ok := f.t.nodes[path.Clean(p)]; ok && n.Denied && n.Type == "file" {
		return nil, pathErr("open", p, syscall.EACCES)
	}
	s, ok := f.t.content[path.Clean(p)]
	if !ok {
		return nil, pathErr("open", p, syscall.ENOENT)
	}
	return []byte(s), nil
}

func (f ctFS) entries(p string) ([]os.DirEntry, error) {
	n, ok := f.follow(p)
	if !ok {
		return nil, pathErr("open", p, syscall.ENOENT)
	}
	if n.Denied {
		return nil, pathErr("open", p, syscall.EACCES)
	}
	if n.Type != "dir" {
		return nil, pathErr("readdirent", p, syscall.ENOTDIR)
	}
	prefix := n.Path + "/"
	if n.Path == "/" {
		prefix = "/"
	}
	var kids []*ctNode
	for name, c := range f.t.nodes {
		rest, ok := strings.CutPrefix(name, prefix)
		if ok && rest != "" && !strings.Contains(rest, "/") {
			kids = append(kids, c)
		}
	}
	sort.Slice(kids, func(i, j int) bool {
		if kids[i].Order != kids[j].Order {
			return kids[i].Order < kids[j].Order
		}
		return kids[i].Path < kids[j].Path
	})
	out := make([]os.DirEntry, 0, len(kids))
	for _, c := range kids {
		out = append(out, fs.FileInfoToDirEntry(ctInfo{c}))
	}
	return out, nil
}

func (f ctFS) ReadDir(p string) ([]os.DirEntry, error) { return f.entries(p) }

type ctDir struct {
	entries []os.DirEntry
	pos     int
}

func (d *ctDir) ReadDir(n int) ([]fs.DirEntry, error) {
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

func (*ctDir) Close() error { return nil }

func (f ctFS) OpenDir(p string) (fsutil.DirHandle, error) {
	entries, err := f.entries(p)
	if err != nil {
		return nil, err
	}
	return &ctDir{entries: entries}, nil
}

func (f ctFS) Getwd() (string, error) { return f.t.cwd, nil }

// EvalSymlinks is filepath.EvalSymlinks over the tree (Go's walkSymlinks).
func (f ctFS) EvalSymlinks(p string) (string, error) {
	dest := ""
	if strings.HasPrefix(p, "/") {
		dest = "/"
	}
	links := 0
	for start, end := len(dest), 0; start < len(p); start = end {
		for start < len(p) && p[start] == '/' {
			start++
		}
		end = start
		for end < len(p) && p[end] != '/' {
			end++
		}
		comp := p[start:end]
		switch comp {
		case "":
			return path.Clean(dest), nil
		case ".":
		case "..":
			dest = ctParent(dest)
		default:
			if len(dest) > 0 && !strings.HasSuffix(dest, "/") {
				dest += "/"
			}
			dest += comp
			n, ok := f.node(dest)
			if !ok {
				return "", pathErr("lstat", dest, syscall.ENOENT)
			}
			if n.Type != "symlink" {
				if n.Type != "dir" && end < len(p) {
					return "", syscall.ENOTDIR
				}
				continue
			}
			if links++; links > 255 {
				return "", errors.New("EvalSymlinks: too many links")
			}
			p = n.Target + p[end:]
			if strings.HasPrefix(n.Target, "/") {
				dest = "/"
			} else if i := strings.LastIndex(dest, "/"); i > 0 {
				dest = dest[:i]
			} else if i == 0 {
				dest = "/"
			} else {
				dest = ""
			}
			end = 0
		}
	}
	return path.Clean(dest), nil
}

// ctParent drops the last element of a resolved path.
func ctParent(dest string) string {
	if i := strings.LastIndex(dest, "/"); i > 0 {
		return dest[:i]
	} else if i == 0 {
		return "/"
	}
	return ".."
}

// ctInfo is a node as an os.FileInfo whose Sys carries the Stat_t the walkers read.
type ctInfo struct{ n *ctNode }

func (i ctInfo) Name() string {
	if i.n.Path == "/" {
		return "/"
	}
	return path.Base(i.n.Path)
}
func (i ctInfo) Size() int64 { return i.n.Size }
func (i ctInfo) Mode() fs.FileMode {
	switch i.n.Type {
	case "dir":
		return fs.ModeDir | 0o755
	case "symlink":
		return fs.ModeSymlink | 0o777
	}
	return 0o644
}
func (i ctInfo) ModTime() time.Time { return time.Unix(i.n.MTime, i.n.MTimeNsec) }
func (i ctInfo) IsDir() bool        { return i.n.Type == "dir" }
func (i ctInfo) Sys() any {
	var st syscall.Stat_t
	setNum(&st.Blocks, i.n.Blocks)
	setNum(&st.Nlink, max(i.n.Nlink, 1))
	setNum(&st.Dev, i.n.Dev)
	setNum(&st.Ino, i.n.Ino)
	return &st
}

// setNum stores v in a Stat_t field whose width and signedness differ per OS.
func setNum[T ~int16 | ~int32 | ~int64 | ~uint16 | ~uint32 | ~uint64](p *T, v int64) { *p = T(v) }

// withContractLocal sets time.Local to the zone the contract cases render in.
func withContractLocal(tb testing.TB) func() {
	tb.Helper()
	orig := time.Local
	time.Local = time.FixedZone("TEST", contractProcTZ)
	return func() { time.Local = orig }
}

// withContractHostOS pins the host OS for a case.
func withContractHostOS(k hostos.Kind) func() { return hostos.SetForTest(k) }
