package mcp

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/fsutil"
	"github.com/kaeawc/spectra/internal/process"
)

// The hosts the report tool cases run against: macOS ps/lsof answers and
// Linux /proc trees under a case's root/ (and before/, s0/, ... for the
// phases of a CPU window or a trace). They are the fixtures of the CLI cases
// of the same Go package functions (cmd/spectra/contract_*_test.go), copied
// because those are package main; the Rust replay (crates/mcp/tests/
// tools_report.rs) builds the same seams from case.json, root/ and calls.json.

const (
	ctReportPSArgs   = "-axwwo pid=,ppid=,pcpu=,rss=,vsz=,uid=,user=,lstart=,command="
	ctReportCommArgs = "-axwwo pid=,comm="
	ctReportMemBytes = 17179869184
	ctReportSelf     = 4242
	// ctReportBtime is the boot time of every Linux tree: start ticks 18000000
	// are 180000s later, which is reportNow, as in the CLI cases.
	ctReportBtime = 1794996000
)

// ctReportRow is one row of a synthetic macOS ps listing.
type ctReportRow struct {
	pid, ppid int
	cpu       float64
	rss, vsz  int64
	uid       int
	user      string
	ago       time.Duration // start time before the listing's now; 0 = unparseable lstart
	cmd       string
	comm      string // argv[0] for the comm listing; empty = not listed
}

func ctReportPS(now time.Time, rows []ctReportRow) (listing, comm string) {
	var ps, cm strings.Builder
	for _, r := range rows {
		lstart := "Xyz Nov 23 07:00:00 2026"
		if r.ago > 0 {
			lstart = now.Add(-r.ago).UTC().Format("Mon Jan _2 15:04:05 2006")
		}
		fmt.Fprintf(&ps, "%5d %5d %5.1f %8d %10d %5d %-14s %s %s\n", r.pid, r.ppid, r.cpu, r.rss, r.vsz, r.uid, r.user, lstart, r.cmd)
		if r.comm != "" {
			fmt.Fprintf(&cm, "%5d %s\n", r.pid, r.comm)
		}
	}
	ps.WriteString("  999 short row\n")
	return ps.String(), cm.String()
}

// ctReportLsof renders `lsof -a -d cwd -Fpn` output for cwds, pids ascending.
func ctReportLsof(cwds map[int]string) string {
	var b strings.Builder
	for _, pid := range ctReportSortedPIDs(cwds) {
		fmt.Fprintf(&b, "p%d\nn%s\n", pid, cwds[pid])
	}
	return b.String()
}

// ctReportLsofCwd renders `lsof -w -nP -a -d cwd -FpRcn` output.
func ctReportLsofCwd(cwds map[int]string, ppids map[int]int, cmds map[int]string) string {
	var b strings.Builder
	for _, pid := range ctReportSortedPIDs(cwds) {
		b.WriteString("p" + strconv.Itoa(pid) + "\n")
		if pp, ok := ppids[pid]; ok {
			b.WriteString("R" + strconv.Itoa(pp) + "\n")
		}
		if c, ok := cmds[pid]; ok {
			b.WriteString("c" + c + "\n")
		}
		b.WriteString("fcwd\nn" + cwds[pid] + "\n")
	}
	return b.String()
}

func ctReportSortedPIDs(m map[int]string) []int {
	pids := make([]int, 0, len(m))
	for pid := range m {
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	return pids
}

// ctReportDarwinLoadRows is a macOS table with two lanes under /Users/user/wts, a
// simulator and an emulator the first lane started, an Xcode build elsewhere
// and a shell with no readable cwd.
func ctReportDarwinLoadRows() ([]ctReportRow, map[int]string) {
	sim := "/Library/Developer/CoreSimulator/Devices/" + ctReportSimUDID
	rows := []ctReportRow{
		{1, 0, 0.6, 20480, 420000, 0, "root", 72 * time.Hour, "/sbin/launchd", "/sbin/launchd"},
		{650, 1, 1.1, 98000, 409000000, 501, "user", 48 * time.Hour, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", ""},
		{700, 650, 0.2, 6100, 408000000, 501, "user", 47 * time.Hour, "-zsh", "-zsh"},
		{710, 700, 80.5, 1800000, 440000000, 501, "user", 90 * time.Minute, "/usr/local/go/bin/go test ./...", ""},
		{720, 710, 31.25, 52000, 407000000, 501, "user", 2 * time.Minute, "/usr/bin/clang -c src/main.c -o build/main.o", ""},
		{730, 700, 45.2, 401000, 421000000, 501, "user", 26 * time.Hour, "/opt/homebrew/bin/node /Users/user/wts/lane2/cli.js", ""},
		{510, 1, 28.4, 302000, 412000000, 501, "user", 20 * time.Minute, "/Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild build -scheme App", ""},
		{600, 710, 3.3, 41000, 410000000, 501, "user", 3 * time.Minute, "/Library/Developer/CoreSimulator/Runtimes/iOS.simruntime/RuntimeRoot/sbin/launchd_sim " + sim + "/data/var/run/launchd_bootstrap.plist", ""},
		{610, 600, 18.1, 205000, 415000000, 501, "user", 170 * time.Second, "/Library/Developer/CoreSimulator/Runtimes/iOS.simruntime/RuntimeRoot/System/Library/CoreServices/SpringBoard.app/SpringBoard", ""},
		{800, 730, 1.5, 9000, 405000000, 501, "user", 2 * time.Hour, "/Users/user/Library/Android/sdk/emulator/emulator -avd Pixel_7 -no-window", ""},
		{801, 800, 62.75, 2900000, 450000000, 501, "user", 119 * time.Minute, "/Users/user/Library/Android/sdk/emulator/qemu/darwin-aarch64/qemu-system-aarch64 -avd Pixel_7", ""},
		{900, 1, 0.1, 5000, 404000000, 501, "user", 30 * time.Hour, "/usr/bin/ssh-agent", ""},
	}
	cwds := map[int]string{
		1: "/", 700: "/Users/user/wts/lane1", 710: "/Users/user/wts/lane1/pkg", 720: "/Users/user/wts/lane1/pkg/build",
		730: "/Users/user/wts/lane2", 510: "/Users/user/other/app", 650: "/Users/user", 800: "/", 801: "/",
	}
	return rows, cwds
}

const ctReportSimUDID = "0A1B2C3D-1111-2222-3333-444455556666"

// ctReportDetails is what libproc would add for lineage on macOS.
var ctReportDetails = map[int]process.Details{
	1:   {ThreadCount: 4, BSDName: "launchd", ExecutablePath: "/sbin/launchd"},
	710: {ThreadCount: 17, BSDName: "go", ExecutablePath: "/usr/local/go/bin/go"},
	730: {ThreadCount: 11, BSDName: "node", ExecutablePath: "/opt/homebrew/bin/node"},
}

// --- Linux /proc trees -----------------------------------------------------------------

// ctReportStat is a /proc/<pid>/stat line with the fields the collector reads;
// the rest are plausible constants.
func ctReportStat(pid int, comm, state string, ppid int, utime, stime int64, threads int, start, vsize, rss int64) string {
	return fmt.Sprintf("%d (%s) %s %d %d %d 0 -1 4194560 100 0 0 0 %d %d 0 0 20 0 %d 0 %d %d %d 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0\n",
		pid, comm, state, ppid, pid, pid, utime, stime, threads, start, vsize, rss)
}

func ctReportStatus(name string, uid int) string {
	return fmt.Sprintf("Name:\t%s\nState:\tS (sleeping)\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\n", name, uid, uid, uid, uid, uid, uid, uid, uid)
}

type ctReportProc struct {
	pid, ppid int
	comm      string
	cmdline   []string
	ticks     int64 // utime of the first sample
	more      int64 // extra ticks by the second sample
	start     int64
	uid       int
	cwd       string
}

// ctReportTree is a /proc tree plus /etc/passwd: files and symlinks relative
// to the tree's root. second adds each process's extra ticks.
func ctReportTree(table []ctReportProc, second bool, extra map[string]string) (files, links map[string]string) {
	files = map[string]string{
		"proc/stat":  fmt.Sprintf("cpu  1 2 3 4\nbtime %d\nprocesses 900\n", ctReportBtime),
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000:Fixture User:/home/user:/bin/bash\nrunner:x:1001:1001::/home/user:/bin/bash\n",
	}
	links = map[string]string{}
	for _, p := range table {
		ticks := p.ticks
		if second {
			ticks += p.more
		}
		base := fmt.Sprintf("proc/%d/", p.pid)
		files[base+"stat"] = ctReportStat(p.pid, p.comm, "S", p.ppid, ticks, 0, 1, p.start, 31000000, 24576)
		files[base+"cmdline"] = strings.Join(p.cmdline, "\x00") + "\x00"
		files[base+"status"] = ctReportStatus(p.comm, p.uid)
		if p.cwd != "" {
			links[base+"cwd"] = p.cwd
		}
	}
	for k, v := range extra {
		files[k] = v
	}
	return files, links
}

// ctReportLoadLinuxTable is a Linux host: two lanes under /home/user/wts and an
// emulator, a GitHub Actions runner, and a process whose cwd cannot be read.
func ctReportLoadLinuxTable() []ctReportProc {
	return []ctReportProc{
		{1, 0, "init", []string{"/sbin/init"}, 500, 0, 10, 0, "/"},
		{100, 1, "bash", []string{"-bash"}, 120, 1, 360000, 1000, "/home/user/wts/lane1"},
		{101, 100, "go", []string{"/usr/local/go/bin/go", "test", "./..."}, 9000000, 50, 14000000, 1000, "/home/user/wts/lane1/pkg"},
		{102, 100, "node", []string{"node", "/home/user/wts/lane2/cli.js"}, 3000000, 20, 15000000, 1000, "/home/user/wts/lane2"},
		{110, 101, "emulator", []string{"/opt/android/emulator/emulator", "-avd", "Pixel_7"}, 100, 2, 16000000, 1000, "/"},
		{111, 110, "qemu-system-x86_64", []string{"/opt/android/emulator/qemu/linux-x86_64/qemu-system-x86_64", "-avd", "Pixel_7"}, 4000000, 30, 16000010, 1000, "/"},
		{200, 1, "Runner.Worker", []string{"/home/user/actions-runner/bin/Runner.Worker", "spawnclient"}, 1000, 0, 17000000, 1001, "/home/user/actions-runner"},
		{201, 200, "swift-frontend", []string{"swift-frontend", "-c"}, 5000000, 40, 17000100, 1001, "/home/user/actions-runner/_work/app/app/Sources"},
		{300, 1, "mystery", []string{"/opt/mystery/bin/mystery"}, 2000, 0, 18000000, 1002, ""},
	}
}

// --- fixture files -----------------------------------------------------------------------

// ctReportWrite writes (or, when not updating, checks) files under dir.
func ctReportWrite(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if *contracttest.Update {
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := fsutil.WriteFileAtomic(path, []byte(files[name]), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path) // #nosec G304 -- path is under contract/cases
		if err != nil {
			t.Fatalf("%s: %v (write it with -contract-update)", path, err)
		}
		if string(got) != files[name] {
			t.Fatalf("%s no longer matches the test fixture; rewrite it with -contract-update", path)
		}
	}
}

// ctReportLinks writes (or checks) the symlinks of a tree.
func ctReportLinks(t *testing.T, dir string, links map[string]string) {
	t.Helper()
	names := make([]string, 0, len(links))
	for name := range links {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if *contracttest.Update {
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(path)
			if err := os.Symlink(links[name], path); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.Readlink(path)
		if err != nil {
			t.Fatalf("%s: %v (write it with -contract-update)", path, err)
		}
		if got != links[name] {
			t.Fatalf("%s points at %q, want %q; rewrite it with -contract-update", path, got, links[name])
		}
	}
}

// ctReportPasswd resolves uids from a passwd file the way Go's pure-Go
// os/user does: name:password:uid:..., comments and blank lines skipped.
func ctReportPasswd(path string) func(int) (string, error) {
	return func(uid int) (string, error) {
		data, err := os.ReadFile(path) // #nosec G304 -- fixture under contract/cases
		if err != nil {
			return "", err
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.Split(line, ":")
			if len(parts) >= 3 && parts[2] == strconv.Itoa(uid) {
				return parts[0], nil
			}
		}
		return "", fmt.Errorf("user: unknown userid %d", uid)
	}
}

// ctReportFS is owner.FS (and the stat/readlink seams of idle and orphans)
// over a tree, with errors naming the logical path, which is what the Rust
// replay's RootedFs reports.
type ctReportFS struct{ root string }

func (f ctReportFS) host(path string) string { return filepath.Join(f.root, filepath.FromSlash(path)) }

func ctReportPathErr(op, path string, err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return &fs.PathError{Op: op, Path: path, Err: err}
}

func (f ctReportFS) Stat(path string) (fs.FileInfo, error) {
	fi, err := os.Stat(f.host(path))
	if err != nil {
		return nil, ctReportPathErr("stat", path, err)
	}
	return fi, nil
}

func (f ctReportFS) ReadDir(path string) ([]os.DirEntry, error) {
	ents, err := os.ReadDir(f.host(path))
	if err != nil {
		return nil, ctReportPathErr("open", path, err)
	}
	return ents, nil
}

func (f ctReportFS) Readlink(path string) (string, error) {
	t, err := os.Readlink(f.host(path))
	if err != nil {
		return "", ctReportPathErr("readlink", path, err)
	}
	return t, nil
}

func (f ctReportFS) ReadFile(path string) ([]byte, error) {
	b, err := os.ReadFile(f.host(path)) // #nosec G304 -- fixture under contract/cases
	if err != nil {
		return nil, ctReportPathErr("open", path, err)
	}
	return b, nil
}

func (f ctReportFS) SameFile(a, b os.FileInfo) bool { return os.SameFile(a, b) }

func (f ctReportFS) EvalSymlinks(path string) (string, error) {
	root, err := filepath.EvalSymlinks(f.root)
	if err != nil {
		return "", err
	}
	got, err := filepath.EvalSymlinks(f.host(path))
	if err != nil {
		return "", ctReportPathErr("lstat", path, err)
	}
	rel, err := filepath.Rel(root, got)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("%s leaves the fixture root", path)
	}
	return "/" + filepath.ToSlash(rel), nil
}

// ctReportClock is the one clock of a recording; sleeps and polls move it.
type ctReportClock struct{ t time.Time }

func (c *ctReportClock) Now() time.Time { return c.t }
