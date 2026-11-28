package main

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/fswatch"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/owner"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
)

const contractFswatchRoot = "/w/tree"

// contractFswatchEntry is one scripted directory entry in case.json.
type contractFswatchEntry struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"` // file, dir, symlink, other
	Size  int64  `json:"size"`
	MTime string `json:"mtime"` // RFC 3339; empty is the zero time
}

// contractFswatchListing is one directory's answer: its entries, or an errno.
type contractFswatchListing struct {
	Entries []contractFswatchEntry `json:"entries"`
	Errno   int                    `json:"errno,omitempty"`
}

// contractFswatchSnap is the tree as one poll sees it, by directory.
type contractFswatchSnap map[string]contractFswatchListing

// contractFswatchFS serves snapshots in order: each listing of the root moves
// to the next (the last repeats), and the listing numbered cancelAt is where
// Ctrl-C arrives.
type contractFswatchFS struct {
	root     string
	snaps    []contractFswatchSnap
	reads    int
	cancelAt int
	cancel   func()
}

func (f *contractFswatchFS) cur() contractFswatchSnap {
	return f.snaps[min(max(f.reads-1, 0), len(f.snaps)-1)]
}

func (f *contractFswatchFS) ReadDir(p string) ([]fswatch.Entry, error) {
	if p == f.root {
		f.reads++
		if f.reads == f.cancelAt {
			f.cancel()
		}
	}
	lst, ok := f.cur()[p]
	errno := syscall.ENOENT
	if ok && lst.Errno != 0 {
		errno = syscall.Errno(lst.Errno) // #nosec G115 -- small fixture errnos
	}
	if !ok || lst.Errno != 0 {
		return nil, fmt.Errorf("read dir %s: %w", p, &fs.PathError{Op: "open", Path: p, Err: errno})
	}
	out := make([]fswatch.Entry, 0, len(lst.Entries))
	for _, e := range lst.Entries {
		var mt time.Time
		if e.MTime != "" {
			var err error
			if mt, err = time.Parse(time.RFC3339Nano, e.MTime); err != nil {
				return nil, err
			}
		}
		out = append(out, fswatch.Entry{
			Name: e.Name, IsDir: e.Kind == "dir", IsSymlink: e.Kind == "symlink", IsOther: e.Kind == "other",
			Size: e.Size, ModTime: mt,
		})
	}
	return out, nil
}

// stat finds p in its parent's listing in the current snapshot.
func (f *contractFswatchFS) stat(p string) (contractFswatchEntry, bool) {
	lst, ok := f.cur()[filepath.Dir(p)]
	if !ok || lst.Errno != 0 {
		return contractFswatchEntry{}, false
	}
	for _, e := range lst.Entries {
		if e.Name == filepath.Base(p) {
			return e, true
		}
	}
	return contractFswatchEntry{}, false
}

// contractFswatchOwnerFS is owner's view of the scripted tree: Stat finds the
// busiest files, and nothing resolves through symlinks.
type contractFswatchOwnerFS struct{ tree *contractFswatchFS }

type contractFswatchInfo struct {
	os.FileInfo
	e contractFswatchEntry
}

func (i contractFswatchInfo) IsDir() bool { return i.e.Kind == "dir" }

func (o contractFswatchOwnerFS) Stat(p string) (os.FileInfo, error) {
	if e, ok := o.tree.stat(p); ok {
		return contractFswatchInfo{e: e}, nil
	}
	return nil, &fs.PathError{Op: "stat", Path: p, Err: syscall.ENOENT}
}

func (contractFswatchOwnerFS) EvalSymlinks(p string) (string, error) {
	return "", &fs.PathError{Op: "lstat", Path: "/w", Err: syscall.ENOENT}
}

func (contractFswatchOwnerFS) ReadDir(p string) ([]os.DirEntry, error) {
	return nil, &fs.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
}

func (contractFswatchOwnerFS) Readlink(p string) (string, error) {
	return "", &fs.PathError{Op: "readlink", Path: p, Err: syscall.ENOENT}
}

func (contractFswatchOwnerFS) ReadFile(p string) ([]byte, error) {
	return nil, &fs.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
}

func (contractFswatchOwnerFS) SameFile(a, b os.FileInfo) bool { return false }

// contractFswatchRun is one recorded watch.
type contractFswatchRun struct {
	snaps    []contractFswatchSnap
	cancelAt int
	lsof     map[string]proc.Response // lsof answers by path; others find nothing
	linux    bool
}

func contractFswatchRecord(t *testing.T, name string, r contractFswatchRun, args []string) {
	t.Helper()
	c := contracttest.New(t, "fswatch", name)
	tz := time.FixedZone("TEST", contractProcTZ)
	var env *contractProcEnv
	if r.linux {
		env = &contractProcEnv{
			os: hostos.Linux, rec: &contracttest.Recorder{Inner: proc.NewFake()},
			input: map[string]any{"os": "linux", "now": contractProcNow, "tz_offset": contractProcTZ, "page_size": 4096},
		}
	} else {
		rows := contractSpawnsBase().with(
			contractProcRow{400, 100, 2.0, 30000, 410000000, 501, "user", time.Hour, "/usr/local/bin/logger --out /w/tree/a.log", ""},
			contractProcRow{410, 100, 1.0, 9000, 405000000, 501, "user", time.Hour, "/usr/bin/tail -f /w/tree/sub/d.dat", ""},
		)
		env = contractProcDarwinEnv(t, rows, map[string]contractProcDetail{})
		listing, comm := contractProcPS(contractProcTime(t), rows)
		fake := proc.NewFake()
		fake.OnExact("ps", strings.Fields(contractProcPSArgs), proc.Response{Result: proc.Result{Stdout: []byte(listing)}})
		fake.OnExact("ps", strings.Fields(contractProcCommArgs), proc.Response{Result: proc.Result{Stdout: []byte(comm)}})
		for p, resp := range r.lsof {
			fake.OnExact("lsof", []string{"-nP", "-F", "pcLfatn", "--", p}, resp)
		}
		fake.On(proc.MatchPrefix("lsof", "-nP", "-F", "pcLfatn", "--"), proc.Response{Result: proc.Result{ExitCode: 1}})
		env.rec.Inner = fake
		env.opts.Runner = env.rec
	}
	origDeps, origCtx := newFswatchDeps, fswatchContext
	defer func() { newFswatchDeps, fswatchContext = origDeps, origCtx }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fswatchContext = func() (context.Context, context.CancelFunc) { return ctx, func() {} }
	tree := &contractFswatchFS{root: contractFswatchRoot, snaps: r.snaps, cancelAt: r.cancelAt, cancel: cancel}
	clk := clock.NewFake(contractProcTime(t).In(tz))
	newFswatchDeps = func() fswatchDeps {
		f := owner.Finder{
			OS: env.os, Runner: env.rec, FS: contractFswatchOwnerFS{tree},
			IsRoot: func() bool { return false }, UID: func() int { return 501 }, SelfPID: func() int { return 4242 },
			Now:   func() time.Time { return contractProcTime(t) },
			Procs: func(ctx context.Context) []process.Info { return process.CollectAll(ctx, env.opts) },
		}
		return fswatchDeps{
			fs: tree, clock: clk, holders: fswatchHoldersWith(f),
			sleep: func(sctx context.Context, d time.Duration) error {
				if err := sctx.Err(); err != nil {
					return err
				}
				clk.Advance(d)
				return nil
			},
		}
	}
	env.input["euid"] = 501
	env.input["self_pid"] = 4242
	env.input["cancel_at"] = r.cancelAt
	env.input["tree"] = map[string]any{"root": contractFswatchRoot, "snapshots": r.snaps}
	contractProcRun(t, c, env, args, func() (int, []byte, []byte) {
		var code int
		stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
		return code, stdout, stderr
	})
}

func contractFswatchAt(sec int) string {
	return time.Date(2026, 11, 23, 9, 0, sec, 123456789, time.UTC).Format(time.RFC3339Nano)
}

func contractFsFile(name string, size int64, sec int) contractFswatchEntry {
	return contractFswatchEntry{Name: name, Kind: "file", Size: size, MTime: contractFswatchAt(sec)}
}

func contractFsKind(name, kind string) contractFswatchEntry {
	return contractFswatchEntry{Name: name, Kind: kind, Size: 96, MTime: contractFswatchAt(0)}
}

func contractFsDir(entries ...contractFswatchEntry) contractFswatchListing {
	if entries == nil {
		entries = []contractFswatchEntry{}
	}
	return contractFswatchListing{Entries: entries}
}

const (
	contractFsSub   = contractFswatchRoot + "/sub"
	contractFsEmpty = contractFswatchRoot + "/empty"
)

// contractFswatchBusy is a tree that changes on every poll: a growing log, a
// temp file that comes and goes, a symlink that becomes a file, a
// subdirectory that is briefly unreadable, and entries of every kind.
func contractFswatchBusy() []contractFswatchSnap {
	return []contractFswatchSnap{
		{
			contractFswatchRoot: contractFsDir(contractFsFile("a.log", 100, 0), contractFsFile("b.txt", 5, 0), contractFsKind("sub", "dir"), contractFsKind("link", "symlink"), contractFsKind("sock", "other"), contractFsKind("empty", "dir")),
			contractFsSub:       contractFsDir(contractFsFile("c.dat", 10, 0)),
			contractFsEmpty:     contractFsDir(),
		},
		{
			contractFswatchRoot: contractFsDir(contractFsFile("a.log", 200, 1), contractFsFile("b.txt", 5, 0), contractFsKind("sub", "dir"), contractFsKind("link", "symlink"), contractFsKind("sock", "other"), contractFsKind("empty", "dir"), contractFsFile("new.tmp", 0, 1)),
			contractFsSub:       contractFsDir(contractFsFile("d.dat", 1, 1)),
			contractFsEmpty:     contractFsDir(),
		},
		{
			contractFswatchRoot: contractFsDir(contractFsFile("a.log", 300, 2), contractFsFile("b.txt", 5, 2), contractFsKind("sub", "dir"), contractFsFile("link", 7, 2), contractFsKind("sock", "other"), contractFsKind("empty", "dir")),
			contractFsSub:       {Errno: int(syscall.EACCES)},
			contractFsEmpty:     contractFsDir(),
		},
		{
			contractFswatchRoot:         contractFsDir(contractFsFile("a.log", 400, 3), contractFsFile("b.txt", 5, 2), contractFsKind("sub", "dir"), contractFsFile("link", 8, 3), contractFsKind("sock", "other"), contractFsKind("empty", "dir")),
			contractFsSub:               contractFsDir(contractFsFile("d.dat", 2, 3), contractFsFile("e.dat", 3, 3)),
			contractFsEmpty:             contractFsDir(contractFsKind("nested", "dir")),
			contractFsEmpty + "/nested": contractFsDir(),
		},
	}
}

func contractFswatchLsof() map[string]proc.Response {
	return map[string]proc.Response{
		contractFswatchRoot + "/a.log": {Result: proc.Result{Stdout: []byte("p400\ncpython3\nLuser\nf4\naw\ntREG\nn/w/tree/a.log\n")}},
		contractFsSub + "/d.dat":       {Result: proc.Result{Stdout: []byte("p410\nctail\nLuser\nf3\nar\ntREG\nn/w/tree/sub/d.dat\n")}},
		contractFswatchRoot + "/link":  {Result: proc.Result{ExitCode: 1, Stderr: []byte("lsof: WARNING: can't stat() nfs file system /w\n")}},
	}
}

// TestContractFswatchCases records `spectra fswatch` (JSON and text) over
// scripted tree snapshots, with holders named through recorded lsof answers on
// macOS: changes of every kind, unreadable and vanishing directories, a root
// that fails or disappears, truncation by --max-entries, --top, Ctrl-C, holder
// lookup on and off, and its usage errors. Replayed by
// crates/cli/tests/contract.rs.
func TestContractFswatchCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	busy := contractFswatchRun{snaps: contractFswatchBusy(), lsof: contractFswatchLsof()}
	gone := contractFswatchRun{snaps: append(contractFswatchBusy()[:2], contractFswatchSnap{})}
	blip := contractFswatchBusy()
	blip[2] = contractFswatchSnap{contractFswatchRoot: {Errno: int(syscall.EACCES)}}
	quiet := contractFswatchRun{snaps: contractFswatchBusy()[:1]}
	cancelled := contractFswatchRun{snaps: contractFswatchBusy(), cancelAt: 3, lsof: contractFswatchLsof()}
	runs := map[string]struct {
		run  contractFswatchRun
		args []string
	}{
		"busy":      {busy, []string{"--duration", "3s", contractFswatchRoot}},
		"top":       {busy, []string{contractFswatchRoot, "--duration", "3s", "--top", "1"}},
		"no-hold":   {busy, []string{"--duration", "3s", "--holders-timeout", "0", contractFswatchRoot}},
		"truncated": {busy, []string{"--duration", "3s", "--max-entries", "4", "--holders-timeout", "0", contractFswatchRoot}},
		"gone":      {gone, []string{"--duration", "10s", "--interval", "500ms", contractFswatchRoot}},
		"blip":      {contractFswatchRun{snaps: blip, lsof: contractFswatchLsof()}, []string{"--duration", "3s", contractFswatchRoot}},
		"quiet":     {quiet, []string{"--duration", "2s", "--interval", "750ms", contractFswatchRoot}},
		"cancel":    {cancelled, []string{"--duration", "1h", contractFswatchRoot}},
		"dotted":    {busy, []string{"--duration", "1s", "/w/./tree/sub/.."}},
		"missing":   {contractFswatchRun{snaps: []contractFswatchSnap{{}}}, []string{contractFswatchRoot}},
	}
	for name, tc := range runs {
		for _, mode := range []string{"json", "text"} {
			args := append([]string{"fswatch"}, tc.args...)
			if mode == "json" {
				args = append(args, "--json")
			}
			contractFswatchRecord(t, mode+"-darwin-"+name, tc.run, args)
		}
	}
	linux := contractFswatchRun{snaps: contractFswatchBusy(), linux: true}
	for _, mode := range []string{"json", "text"} {
		args := []string{"fswatch", "--duration", "3s", "--holders-timeout", "0", contractFswatchRoot}
		if mode == "json" {
			args = append(args, "--json")
		}
		contractFswatchRecord(t, mode+"-linux-busy", linux, args)
	}
	for name, args := range map[string][]string{
		"flag-help":          {"-h"},
		"flag-unknown":       {"--bogus", contractFswatchRoot},
		"flag-no-path":       {},
		"flag-two-paths":     {contractFswatchRoot, "/w/other"},
		"flag-duration-zero": {"--duration", "0s", contractFswatchRoot},
		"flag-interval-neg":  {"--interval", "-1s", contractFswatchRoot},
		"flag-top-zero":      {"--top", "0", contractFswatchRoot},
		"flag-max-entries":   {"--max-entries", "0", contractFswatchRoot},
		"flag-holders-neg":   {"--holders-timeout", "-1s", contractFswatchRoot},
		"flag-interval-long": {"--duration", "1s", "--interval", "2s", contractFswatchRoot},
		"flag-bad-duration":  {"--duration", "soon", contractFswatchRoot},
		"flag-dashdash":      {"--duration", "1s", "--", contractFswatchRoot},
	} {
		contractFswatchRecord(t, name, quiet, append([]string{"fswatch"}, args...))
	}
}
