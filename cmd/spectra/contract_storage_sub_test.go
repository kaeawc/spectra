package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/kaeawc/spectra/internal/cachetriage"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/fsutil"
)

// contractTriageTree is a cache root with each class of entry: safe build
// caches, a plain app cache, caches holding cookies, a database or LevelDB
// tables, an unreadable directory, an empty one, a stray file and a symlink.
func contractTriageTree() *ctTree {
	t := newCtTree("/")
	t.dir("/Users/user/Library/Caches")
	t.file("/Users/user/Library/Caches/go-build/a.o", 1000)
	t.file("/Users/user/Library/Caches/go-build/sub/b.o", 2000)
	t.file("/Users/user/Library/Caches/Homebrew/downloads/x.tar.gz", 5000)
	t.file("/Users/user/Library/Caches/com.corp.big/blob1", 5000)
	t.file("/Users/user/Library/Caches/com.corp.big/blob2", 5000)
	t.file("/Users/user/Library/Caches/com.corp.private/Cookies", 10)
	t.file("/Users/user/Library/Caches/com.corp.private/data.sqlite", 900)
	t.file("/Users/user/Library/Caches/Slack/leveldb/000003.ldb", 300)
	t.file("/Users/user/Library/Caches/Slack/Cache/data_0", 3000)
	t.add(ctNode{Path: "/Users/user/Library/Caches/guarded", Type: "dir", Blocks: 8, Denied: true})
	t.dir("/Users/user/Library/Caches/emptydir")
	t.file("/Users/user/Library/Caches/stray.txt", 77)
	t.link("/Users/user/Library/Caches/shortcut", "/Users/user/Library/Caches/go-build")
	t.dir("/Users/user/EmptyCaches")
	t.file("/Users/user/Plain/readme.txt", 5)
	return t
}

func contractTriageRun(t *testing.T, name string, tree *ctTree, env map[string]string, args []string) {
	t.Helper()
	c := contracttest.New(t, "storage-cache-triage", name)
	orig := cacheTriageDeps
	defer func() { cacheTriageDeps = orig }()
	cacheTriageDeps = func() cachetriage.Deps { return cachetriage.DepsFor(ctFS{tree}) }
	t.Setenv("SPECTRA_DEBUG", "")
	t.Setenv("HOME", env["HOME"])
	c.Input(t, map[string]any{"args": args, "env": env})
	tree.write(t, c)
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
}

// TestContractStorageCacheTriageCases records `spectra storage cache-triage`,
// JSON and text, over a fixture cache root: the default root under $HOME, an
// explicit root, an empty one, and its errors. Replayed by
// crates/cli/tests/contract.rs.
func TestContractStorageCacheTriageCases(t *testing.T) {
	home := map[string]string{"HOME": "/Users/user"}
	for _, mode := range []string{"json", "text"} {
		pre := []string{"storage", "cache-triage"}
		if mode == "json" {
			pre = append(pre, "--json")
		}
		with := func(extra ...string) []string { return append(append([]string{}, pre...), extra...) }
		contractTriageRun(t, mode+"-home", contractTriageTree(), home, with())
		contractTriageRun(t, mode+"-root-arg", contractTriageTree(), home, with("/Users/user/Library/Caches"))
		contractTriageRun(t, mode+"-empty-root", contractTriageTree(), home, with("/Users/user/EmptyCaches"))
		contractTriageRun(t, mode+"-no-subdirs", contractTriageTree(), home, with("/Users/user/Plain"))
	}
	contractTriageRun(t, "error-no-home", contractTriageTree(), map[string]string{}, []string{"storage", "cache-triage"})
	contractTriageRun(t, "error-missing-root", contractTriageTree(), home, []string{"storage", "cache-triage", "/nope"})
	contractTriageRun(t, "error-root-is-file", contractTriageTree(), home, []string{"storage", "cache-triage", "/Users/user/Plain/readme.txt"})
	contractTriageRun(t, "usage-two-roots", contractTriageTree(), home, []string{"storage", "cache-triage", "/a", "/b"})
	contractTriageRun(t, "flag-help", contractTriageTree(), home, []string{"storage", "cache-triage", "-h"})
	contractTriageRun(t, "flag-unknown", contractTriageTree(), home, []string{"storage", "cache-triage", "--bogus"})
}

const (
	growthSnapA      = `{"taken_at":"2026-01-01T00:00:00Z","storage":{"volumes":[{"mount_point":"/","used_bytes":1000},{"mount_point":"/data","used_bytes":5000}],"user_library_bytes":500,"app_caches_bytes":200,"user_footprint_as_of":"2026-01-01T00:00:00Z","largest_apps":[{"path":"/Applications/Foo.app","on_disk_bytes":100}]}}`
	growthSnapB      = `{"taken_at":"2026-01-03T17:30:00+05:30","storage":{"volumes":[{"mount_point":"/","used_bytes":1600},{"mount_point":"/data","used_bytes":4000}],"user_library_bytes":5500,"app_caches_bytes":900,"user_footprint_as_of":"2026-01-03T00:00:00Z","largest_apps":[{"path":"/Applications/Foo.app","on_disk_bytes":100},{"path":"/Applications/Bar.app","on_disk_bytes":3000000}]}}`
	growthSnapShrink = `{"taken_at":"2026-01-02T00:00:00Z","storage":{"volumes":[{"mount_point":"/","used_bytes":900}],"user_library_bytes":400,"app_caches_bytes":100}}`
	growthSnapMany   = `{"taken_at":"2026-02-01T06:00:00Z","storage":{"volumes":[{"mount_point":"/","used_bytes":9000000000},{"mount_point":"/data","used_bytes":9000},{"mount_point":"/b","used_bytes":9000}],"user_library_bytes":900000,"app_caches_bytes":90000000,"largest_apps":[{"path":"/Applications/A.app","on_disk_bytes":50},{"path":"/Applications/B.app","on_disk_bytes":50}]}}`
)

var growthFiles = map[string]string{
	"snap/a.json":            growthSnapA,
	"snap/b.json":            growthSnapB,
	"snap/shrink.json":       growthSnapShrink,
	"snap/many.json":         growthSnapMany,
	"snap/no-ts.json":        `{"storage":{}}`,
	"snap/null-ts.json":      `{"taken_at":null,"storage":{}}`,
	"snap/not-json.json":     "not json",
	"snap/empty.json":        "",
	"snap/array.json":        "[]",
	"snap/null.json":         "null",
	"snap/trailing.json":     `{"taken_at":"2026-01-01T00:00:00Z"} x`,
	"snap/truncated.json":    `{"taken_at":`,
	"snap/bad-time.json":     `{"taken_at":"yesterday"}`,
	"snap/type-int.json":     `{"taken_at":"2026-01-01T00:00:00Z","storage":{"user_library_bytes":"big"}}`,
	"snap/type-frac.json":    `{"taken_at":"2026-01-01T00:00:00Z","storage":{"user_library_bytes":1.5}}`,
	"snap/type-ts.json":      `{"taken_at":5}`,
	"snap/type-storage.json": `{"taken_at":"2026-01-01T00:00:00Z","storage":[]}`,
	"snap/type-vol.json":     `{"taken_at":"2026-01-01T00:00:00Z","storage":{"volumes":["x"]}}`,
	"snap/mixed-case.json":   `{"Taken_At":"2026-01-02T00:00:00Z","Storage":{"User_Library_Bytes":900}}`,
}

// growthTimeFiles are the time.Time spellings Go's UnmarshalJSON reads: it
// takes the string's raw bytes (an escaped Z fails), wants an upper-case Z,
// and accepts a one-digit hour and a comma before the fraction. They go only
// into the cases that read them.
var growthTimeFiles = map[string]string{
	"snap/esc-z.json":      `{"taken_at":"2026-01-01T00:00:00\u005a","storage":{}}`,
	"snap/lower-z.json":    `{"taken_at":"2026-01-01T00:00:00z","storage":{}}`,
	"snap/comma-frac.json": `{"taken_at":"2026-01-02T1:00:00,5Z","storage":{"user_library_bytes":900,"user_footprint_as_of":"2026-01-02T1:00:00,1234567891Z"}}`,
}

// growthWith is growthFiles plus extra.
func growthWith(extra map[string]string) map[string]string {
	files := make(map[string]string, len(growthFiles)+len(extra))
	for k, v := range growthFiles {
		files[k] = v
	}
	for k, v := range extra {
		files[k] = v
	}
	return files
}

// growthKeyFiles are the #860 inputs: duplicate keys differing only in case
// (the last wins), type errors in both orders (the first in document order
// wins), and a wrong type in a section the report never reads. They are kept
// out of growthFiles so the older cases' trees stay as recorded.
var growthKeyFiles = map[string]string{
	"snap/a.json":             growthSnapA,
	"snap/dup-case.json":      `{"taken_at":"2026-01-02T00:00:00Z","storage":{"user_library_bytes":100,"USER_LIBRARY_BYTES":900,"app_caches_bytes":300}}`,
	"snap/err-order.json":     `{"taken_at":"2026-01-01T00:00:00Z","storage":{"app_caches_bytes":"x","user_library_bytes":true}}`,
	"snap/err-order-rev.json": `{"taken_at":"2026-01-01T00:00:00Z","storage":{"user_library_bytes":true,"app_caches_bytes":"x"}}`,
	"snap/type-mounts.json":   `{"taken_at":"2026-01-01T00:00:00Z","storage":{"mounts":5}}`,
}

func contractGrowthRun(t *testing.T, name string, args []string) {
	t.Helper()
	contractGrowthRunFiles(t, name, args, growthFiles)
}

func contractGrowthRunFiles(t *testing.T, name string, args []string, files map[string]string) {
	t.Helper()
	c := contracttest.New(t, "storage-growth", name)
	defer withContractLocal(t)()
	t.Setenv("SPECTRA_DEBUG", "")
	root := caseRoot(t, c, files)
	orig := readSnapshotFile
	defer func() { readSnapshotFile = orig }()
	readSnapshotFile = func(p string) ([]byte, error) {
		b, err := os.ReadFile(filepath.Join(root, p)) // #nosec G304 -- fixture under contract/cases
		var pe *fs.PathError
		if errors.As(err, &pe) {
			return nil, &fs.PathError{Op: pe.Op, Path: p, Err: pe.Err}
		}
		return b, err
	}
	c.Input(t, map[string]any{"args": args, "tz_offset": contractProcTZ})
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
}

// TestContractStorageGrowthCases records `spectra storage growth`, JSON and
// text, on snapshot files: ranking and rates, a footprint measured on its own
// clock, shrinking and tied snapshots, --top, an offset time stamp, and every
// way a file or its content can be wrong. Replayed by
// crates/cli/tests/contract.rs.
func TestContractStorageGrowthCases(t *testing.T) {
	g := func(mode string, extra ...string) []string {
		args := []string{"storage", "growth"}
		if mode == "json" {
			args = append(args, "--json")
		}
		return append(args, extra...)
	}
	for _, mode := range []string{"json", "text"} {
		contractGrowthRun(t, mode+"-grew", g(mode, "/snap/a.json", "/snap/b.json"))
		contractGrowthRun(t, mode+"-top1", g(mode, "--top", "1", "/snap/a.json", "/snap/b.json"))
		contractGrowthRun(t, mode+"-top-all", g(mode, "--top", "0", "/snap/a.json", "/snap/many.json"))
		contractGrowthRun(t, mode+"-nothing-grew", g(mode, "/snap/a.json", "/snap/shrink.json"))
		contractGrowthRun(t, mode+"-same-snapshot", g(mode, "/snap/a.json", "/snap/a.json"))
		contractGrowthRun(t, mode+"-backwards", g(mode, "/snap/b.json", "/snap/a.json"))
		contractGrowthRun(t, mode+"-mixed-case", g(mode, "/snap/a.json", "/snap/mixed-case.json"))
		contractGrowthRunFiles(t, mode+"-dup-case", g(mode, "/snap/a.json", "/snap/dup-case.json"), growthKeyFiles)
	}
	bad := []struct{ name, file string }{
		{"error-missing", "/snap/nope.json"},
		{"error-directory", "/snap"},
		{"error-not-json", "/snap/not-json.json"},
		{"error-empty", "/snap/empty.json"},
		{"error-array", "/snap/array.json"},
		{"error-null", "/snap/null.json"},
		{"error-trailing", "/snap/trailing.json"},
		{"error-truncated", "/snap/truncated.json"},
		{"error-no-taken-at", "/snap/no-ts.json"},
		{"error-null-taken-at", "/snap/null-ts.json"},
		{"error-bad-time", "/snap/bad-time.json"},
		{"error-type-int", "/snap/type-int.json"},
		{"error-type-fraction", "/snap/type-frac.json"},
		{"error-type-taken-at", "/snap/type-ts.json"},
		{"error-type-storage", "/snap/type-storage.json"},
		{"error-type-volume", "/snap/type-vol.json"},
	}
	for _, b := range bad {
		contractGrowthRun(t, b.name+"-before", g("text", b.file, "/snap/a.json"))
		contractGrowthRun(t, b.name+"-after", g("text", "/snap/a.json", b.file))
	}
	for _, b := range []struct{ name, file string }{
		{"error-order", "/snap/err-order.json"},
		{"error-order-reversed", "/snap/err-order-rev.json"},
		{"error-type-mounts", "/snap/type-mounts.json"},
	} {
		contractGrowthRunFiles(t, b.name+"-before", g("text", b.file, "/snap/a.json"), growthKeyFiles)
		contractGrowthRunFiles(t, b.name+"-after", g("text", "/snap/a.json", b.file), growthKeyFiles)
	}
	for _, b := range []struct{ name, file string }{
		{"error-escaped-z", "/snap/esc-z.json"},
		{"error-lower-z", "/snap/lower-z.json"},
	} {
		contractGrowthRunFiles(t, b.name+"-before", g("text", b.file, "/snap/a.json"), growthWith(growthTimeFiles))
		contractGrowthRunFiles(t, b.name+"-after", g("text", "/snap/a.json", b.file), growthWith(growthTimeFiles))
	}
	for _, mode := range []string{"json", "text"} {
		contractGrowthRunFiles(t, mode+"-comma-fraction", g(mode, "/snap/a.json", "/snap/comma-frac.json"), growthWith(growthTimeFiles))
	}
	contractGrowthRun(t, "usage-none", g("text"))
	contractGrowthRun(t, "usage-one", g("text", "/snap/a.json"))
	contractGrowthRun(t, "usage-three", g("text", "/snap/a.json", "/snap/a.json", "/snap/a.json"))
	contractGrowthRun(t, "top-negative", g("text", "--top", "-1", "/snap/a.json", "/snap/b.json"))
	contractGrowthRun(t, "flag-top-bad", g("text", "--top", "x", "/snap/a.json", "/snap/b.json"))
	contractGrowthRun(t, "flag-help", g("text", "-h"))
	contractGrowthRun(t, "flag-unknown", g("text", "--bogus"))
}

var _ fsutil.ReadFS = ctFS{}
