package main

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
)

const contractDUStepMS = 1234

// contractDUTree is a project directory with what a disk walk has to get right:
// sparse and compressed files (allocation below the length), a hard link, a
// symlink, an unreadable directory, a mount of another filesystem, a directory
// that is another's alias (same inode), an empty directory, and a symlink to
// the whole tree.
func contractDUTree() *ctTree {
	t := newCtTree("/work")
	t.dir("/work")
	t.dir("/work/proj")
	t.file("/work/proj/src/main.go", 5000)
	t.file("/work/proj/src/util.go", 1200)
	t.file("/work/proj/assets/big.bin", 3_000_000)
	t.sparse("/work/proj/assets/sparse.img", 1<<30, 2048)
	t.sparse("/work/proj/assets/compressed.dat", 100_000, 8)
	t.file("/work/proj/data/orig.bin", 50_000)
	t.hardlink("/work/proj/data/link.bin", "/work/proj/data/orig.bin")
	t.dir("/work/proj/data/empty")
	t.add(ctNode{Path: "/work/proj/locked", Type: "dir", Blocks: 8, Denied: true})
	t.add(ctNode{Path: "/work/proj/mnt", Type: "dir", Blocks: 8, Dev: 2})
	t.add(ctNode{Path: "/work/proj/mnt/inner.bin", Type: "file", Size: 20_000, Blocks: 40, Dev: 2})
	src := t.nodes["/work/proj/src"]
	t.add(ctNode{Path: "/work/proj/src-alias", Type: "dir", Blocks: 8, Dev: src.Dev, Ino: src.Ino})
	t.link("/work/proj/shortcut", "/work/proj/src")
	t.file("/work/proj/build.log", 1_000_000)
	t.link("/work/link", "/work/proj")
	t.file("/work/file.bin", 70_000)
	return t
}

// contractDURun records `spectra du args...` (args without the subcommand) on
// tree as case du/name. interrupted cancels the walk before it starts.
func contractDURun(t *testing.T, name string, tree *ctTree, args []string, interrupted bool) {
	t.Helper()
	c := contracttest.New(t, "du", name)
	defer withContractLocal(t)()
	origFS, origNow := duFS, duNow
	defer func() { duFS, duNow = origFS, origNow }()
	duFS = ctFS{tree}
	start := contractProcTime(t)
	calls := 0
	duNow = func() time.Time {
		at := start.Add(time.Duration(calls) * contractDUStepMS * time.Millisecond)
		calls++
		return at
	}
	input := map[string]any{
		"args": append([]string{"du"}, args...), "cwd": tree.cwd,
		"now": contractProcNow, "step_ms": contractDUStepMS, "interrupted": interrupted,
	}
	c.Input(t, input)
	tree.write(t, c)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if interrupted {
		cancel()
	}
	var stdout, stderr bytes.Buffer
	code := runDUContext(ctx, args, &stdout, &stderr)
	c.Expect(t, stdout.Bytes(), code)
	expectStderr(t, c, stderr.Bytes())
}

// TestContractDUCases records `spectra du`, JSON and text, on a fixture tree:
// allocated against apparent sizes, hard links, symlinks, unreadable and
// other-filesystem directories, depth, top and min-size limits, relative and
// symlinked roots, a file root and an interrupted walk, and its flag and usage
// errors. Replayed by crates/cli/tests/contract.rs.
func TestContractDUCases(t *testing.T) {
	scenarios := []struct {
		name string
		args []string
		int  bool
	}{
		{"tree", []string{"/work/proj"}, false},
		{"top2", []string{"--top", "2", "/work/proj"}, false},
		{"depth1", []string{"--depth", "1", "/work/proj"}, false},
		{"minsize", []string{"--min-size", "100K", "/work/proj"}, false},
		{"minsize-fraction", []string{"--min-size", "1.5M", "/work/proj"}, false},
		{"cross-mounts", []string{"--cross-mounts", "/work/proj"}, false},
		{"relative-root", []string{"proj"}, false},
		{"dot-root", []string{"."}, false},
		{"symlink-root", []string{"/work/link"}, false},
		{"file-root", []string{"/work/file.bin"}, false},
		{"partial", []string{"/work/proj"}, true},
	}
	for _, mode := range []string{"json", "text"} {
		for _, sc := range scenarios {
			args := sc.args
			if mode == "json" {
				args = append([]string{"--json"}, sc.args...)
			}
			contractDURun(t, mode+"-"+sc.name, contractDUTree(), args, sc.int)
		}
		// The directory lists orig.bin before link.bin, so the walk meets the
		// inode first as orig.bin and reports that name (#863).
		order := contractDUTree()
		order.nodes["/work/proj/data/link.bin"].Order = 1
		args := []string{"/work/proj"}
		if mode == "json" {
			args = append([]string{"--json"}, args...)
		}
		contractDURun(t, mode+"-hardlink-dir-order", order, args, false)
	}
	errors := []struct {
		name string
		args []string
	}{
		{"flag-help", []string{"-h"}},
		{"flag-unknown", []string{"--bogus", "/work/proj"}},
		{"flag-top-bad", []string{"--top", "many", "/work/proj"}},
		{"flag-json-bad-bool", []string{"--json=maybe", "/work/proj"}},
		{"usage-no-args", []string{}},
		{"usage-two-paths", []string{"/work/proj", "/work/file.bin"}},
		{"usage-top-zero", []string{"--top", "0", "/work/proj"}},
		{"usage-depth-negative", []string{"--depth", "-1", "/work/proj"}},
		{"min-size-invalid", []string{"--min-size", "12x", "/work/proj"}},
		{"min-size-negative", []string{"--min-size", "-5M", "/work/proj"}},
		{"missing-path", []string{"/work/nope"}},
		{"missing-path-json", []string{"--json", "/work/nope"}},
	}
	for _, e := range errors {
		contractDURun(t, e.name, contractDUTree(), e.args, false)
	}
}
