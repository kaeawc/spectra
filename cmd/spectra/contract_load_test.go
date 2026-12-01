package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostload"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
)

const (
	contractLoadMem16G = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n" +
		"Pages free:                               %d.\n" +
		"Pages active:                             500000.\n" +
		"Pages inactive:                           %d.\n" +
		"Pages speculative:                        %d.\n" +
		"Pages wired down:                         300000.\n" +
		"Pages stored in compressor:               100000.\n"
	contractLoadPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Exclusions</key><array>
<string>/System/Volumes/Data/Users/user/excluded</string>
<string>/Volumes/Scratch</string>
</array>
</dict></plist>
`
	contractLoadPlistPath = "/System/Volumes/Data/.Spotlight-V100/VolumeConfiguration.plist"
	contractLoadDF        = "Filesystem   1024-blocks      Used Available Capacity  Mounted on\n/dev/disk3s5   971350180 521349168 410000000    56%    /System/Volumes/Data\n"
)

// contractLoadSize is the bounded walk a root's size answers with.
type contractLoadSize struct {
	Files   int64  `json:"files"`
	Bytes   uint64 `json:"bytes"`
	Partial bool   `json:"partial,omitempty"`
	Error   string `json:"error,omitempty"`
}

// contractLoadHost is the host one `spectra load` recording runs against. The
// fields a Rust replay needs beside calls.json and root/ go to case.json.
type contractLoadHost struct {
	os       hostos.Kind
	cpus     int
	cwd      string
	exists   []string // paths Lstat finds that the case tree cannot hold (.git, markers)
	links    map[string]string
	sizes    map[string]contractLoadSize
	window   bool // Linux: sample twice, before/ then root/
	darwin   contractLoadDarwin
	linux    contractLoadLinux
	files    map[string]string // extra files under root/
	dirLinks map[string]string // symlinks under root/ (relative path -> target)
}

type contractLoadDarwin struct {
	rows    []contractProcRow
	cwds    map[int]string
	loadavg string // "" fails
	vmstat  string // "" fails
	df      string // "" means contractLoadDF
	mdutil  string // "" means enabled
	mdFails bool
}

type contractLoadLinux struct {
	files map[string]string // proc/ tree before the sleep (window) or always
	after map[string]string // proc/ tree after the sleep; nil means the same
	links map[string]string
}

// contractLoadVMStat is vm_stat output with available pages = free + inactive + speculative.
func contractLoadVMStat(availGiB int) string {
	pages := availGiB * (1 << 30) / 16384
	return fmt.Sprintf(contractLoadMem16G, pages/2, pages/4, pages-pages/2-pages/4)
}

func contractLoadPSRows(rows ...contractProcRow) []contractProcRow { return rows }

// contractLoadDarwinRows is a macOS table with two lanes under /Users/user/wts, a
// simulator and an emulator the first lane started, an Xcode build elsewhere
// and a shell with no readable cwd.
func contractLoadDarwinRows() ([]contractProcRow, map[int]string) {
	sim := "/Library/Developer/CoreSimulator/Devices/" + contractProcSimUDID
	rows := contractLoadPSRows(
		contractProcRow{1, 0, 0.6, 20480, 420000, 0, "root", 72 * time.Hour, "/sbin/launchd", "/sbin/launchd"},
		contractProcRow{650, 1, 1.1, 98000, 409000000, 501, "user", 48 * time.Hour, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", ""},
		contractProcRow{700, 650, 0.2, 6100, 408000000, 501, "user", 47 * time.Hour, "-zsh", "-zsh"},
		contractProcRow{710, 700, 80.5, 1800000, 440000000, 501, "user", 90 * time.Minute, "/usr/local/go/bin/go test ./...", ""},
		contractProcRow{720, 710, 31.25, 52000, 407000000, 501, "user", 2 * time.Minute, "/usr/bin/clang -c src/main.c -o build/main.o", ""},
		contractProcRow{730, 700, 45.2, 401000, 421000000, 501, "user", 26 * time.Hour, "/opt/homebrew/bin/node /Users/user/wts/lane2/cli.js", ""},
		contractProcRow{510, 1, 28.4, 302000, 412000000, 501, "user", 20 * time.Minute, "/Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild build -scheme App", ""},
		contractProcRow{600, 710, 3.3, 41000, 410000000, 501, "user", 3 * time.Minute, "/Library/Developer/CoreSimulator/Runtimes/iOS.simruntime/RuntimeRoot/sbin/launchd_sim " + sim + "/data/var/run/launchd_bootstrap.plist", ""},
		contractProcRow{610, 600, 18.1, 205000, 415000000, 501, "user", 170 * time.Second, "/Library/Developer/CoreSimulator/Runtimes/iOS.simruntime/RuntimeRoot/System/Library/CoreServices/SpringBoard.app/SpringBoard", ""},
		contractProcRow{800, 730, 1.5, 9000, 405000000, 501, "user", 2 * time.Hour, "/Users/user/Library/Android/sdk/emulator/emulator -avd Pixel_7 -no-window", ""},
		contractProcRow{801, 800, 62.75, 2900000, 450000000, 501, "user", 119 * time.Minute, "/Users/user/Library/Android/sdk/emulator/qemu/darwin-aarch64/qemu-system-aarch64 -avd Pixel_7", ""},
		contractProcRow{900, 1, 0.1, 5000, 404000000, 501, "user", 30 * time.Hour, "/usr/bin/ssh-agent", ""},
	)
	cwds := map[int]string{
		1: "/", 700: "/Users/user/wts/lane1", 710: "/Users/user/wts/lane1/pkg", 720: "/Users/user/wts/lane1/pkg/build",
		730: "/Users/user/wts/lane2", 510: "/Users/user/other/app", 650: "/Users/user", 800: "/", 801: "/",
	}
	return rows, cwds
}

func contractLoadDarwinHost() contractLoadHost {
	rows, cwds := contractLoadDarwinRows()
	return contractLoadHost{
		os: hostos.Darwin, cpus: 8, cwd: "/Users/user/proj",
		exists: []string{"/Users/user/wts/lane1/.git", "/Users/user/wts/lane2/.git", "/Users/user/other/app/.git"},
		darwin: contractLoadDarwin{rows: rows, cwds: cwds, loadavg: "{ 3.25 2.80 2.10 }\n", vmstat: contractLoadVMStat(24)},
	}
}

// contractLoadLsof renders `lsof -a -d cwd -Fpn` output for cwds, pids ascending.
func contractLoadLsof(cwds map[int]string) string {
	var pids []int
	for pid := range cwds {
		pids = append(pids, pid)
	}
	for i := range pids {
		for j := i + 1; j < len(pids); j++ {
			if pids[j] < pids[i] {
				pids[i], pids[j] = pids[j], pids[i]
			}
		}
	}
	var b strings.Builder
	for _, pid := range pids {
		fmt.Fprintf(&b, "p%d\nn%s\n", pid, cwds[pid])
	}
	return b.String()
}

func contractLoadLinuxStat(pid int, comm string, ppid int, ticks, start int64) string {
	return contractProcStat(pid, comm, "S", ppid, ticks, 0, 1, start, 31000000, 24576)
}

type contractLoadLinuxProc struct {
	pid, ppid int
	comm      string
	cmdline   []string
	ticks     int64 // utime of the first sample
	more      int64 // extra ticks by the second sample
	start     int64
	uid       int
	cwd       string
}

// contractLoadLinuxTable is a Linux host: two lanes under /home/user/wts and an
// emulator, a GitHub Actions runner, and a process whose cwd cannot be read.
func contractLoadLinuxTable() []contractLoadLinuxProc {
	return []contractLoadLinuxProc{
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

func (h *contractLoadHost) linuxTree(table []contractLoadLinuxProc, second bool, loadavg, meminfo string, extra map[string]string) (files, links map[string]string) {
	files = map[string]string{
		"proc/stat":  "cpu  1 2 3 4\nbtime 1795248000\nprocesses 900\n",
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000:Fixture User:/home/user:/bin/bash\nrunner:x:1001:1001::/home/user:/bin/bash\n",
	}
	if loadavg != "" {
		files["proc/loadavg"] = loadavg
	}
	if meminfo != "" {
		files["proc/meminfo"] = meminfo
	}
	links = map[string]string{}
	for _, p := range table {
		ticks := p.ticks
		if second {
			ticks += p.more
		}
		base := fmt.Sprintf("proc/%d/", p.pid)
		files[base+"stat"] = contractLoadLinuxStat(p.pid, p.comm, p.ppid, ticks, p.start)
		files[base+"cmdline"] = strings.Join(p.cmdline, "\x00") + "\x00"
		files[base+"status"] = contractProcStatus(p.comm, p.uid)
		if p.cwd != "" {
			links[base+"cwd"] = p.cwd
		}
	}
	for k, v := range extra {
		files[k] = v
	}
	return files, links
}

// contractLoadKind and contractLoadVia let the daemon cases (contract_report_daemon_test.go)
// record the same host as case load-daemon/name with a scripted daemon.
var (
	contractLoadKind = "load"
	contractLoadVia  *ctReportScript
)

// contractLoadRun records `spectra load args...` on host as case load/name.
func contractLoadRun(t *testing.T, name string, host contractLoadHost, args []string) {
	t.Helper()
	c := contracttest.New(t, contractLoadKind, name)
	origDeps, origDaemon, origLocal := newLoadDeps, loadDaemon, time.Local
	defer func() { newLoadDeps, loadDaemon, time.Local = origDeps, origDaemon, origLocal }()
	time.Local = time.FixedZone("TEST", contractProcTZ)
	loadDaemon = nil
	if contractLoadVia != nil {
		loadDaemon = contractLoadVia.caller(t)
	}
	// runLoad builds its deps before parsing flags; a usage error never uses them
	// (they would panic on a nil Now), so none are needed for it.
	newLoadDeps = func() loadDeps { return loadDeps{} }
	input := map[string]any{"args": args, "os": "darwin", "now": contractProcNow, "tz_offset": contractProcTZ}
	if contractLoadVia != nil {
		input["daemon"] = contractLoadVia.input()
	}
	var rec *contracttest.Recorder
	if host.os != hostos.Unknown {
		rec = &contracttest.Recorder{Inner: proc.NewFake()}
		deps := contractLoadDeps(t, c, host, rec, input)
		newLoadDeps = func() loadDeps { return deps }
	}
	kind := host.os
	if kind == hostos.Unknown {
		kind = hostos.Darwin
	}
	defer hostos.SetForTest(kind)()
	c.Input(t, input)
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
	if rec != nil {
		rec.Save(t, c)
	}
}

func contractLoadDeps(t *testing.T, c contracttest.Case, host contractLoadHost, rec *contracttest.Recorder, input map[string]any) loadDeps {
	t.Helper()
	nowAt := contractProcTime(t).In(time.Local)
	clock := nowAt
	input["os"] = host.os.String()
	input["cpus"] = host.cpus
	input["cwd"] = host.cwd
	input["exists"] = host.exists
	if len(host.sizes) > 0 {
		input["sizes"] = host.sizes
	}
	exists := map[string]bool{}
	for _, p := range host.exists {
		exists[p] = true
	}
	deps := loadDeps{
		FS:  hostload.FS{Exists: func(p string) bool { return exists[p] }},
		Now: func() time.Time { return clock },
		Abs: func(p string) (string, error) {
			if filepath.IsAbs(p) {
				return filepath.Clean(p), nil
			}
			return filepath.Join(host.cwd, p), nil
		},
		EvalSymlinks: func(p string) (string, error) {
			if to, ok := host.links[p]; ok {
				return to, nil
			}
			return "", errors.New("lstat " + p + ": no such file or directory")
		},
	}
	if host.os == hostos.Linux {
		contractLoadLinuxDeps(t, c, host, rec, input, &deps, &clock)
	} else {
		contractLoadDarwinDeps(t, c, host, rec, input, &deps)
	}
	if len(host.dirLinks) > 0 {
		contractProcLinks(t, filepath.Join(c.Dir, "root"), host.dirLinks)
	}
	deps.Host.OS, deps.Host.Runner = host.os, rec
	deps.Host.NumCPU = func() int { return host.cpus }
	deps.Spotlight = hostload.SpotlightProbeFor(deps.Host, func(p string) bool { return exists[p] }, contractLoadReadFile(t, c, host), func(_ context.Context, p string) (hostload.RootSize, error) {
		s, ok := host.sizes[p]
		switch {
		case !ok:
			t.Errorf("no size recorded for %s", p)
			return hostload.RootSize{}, errors.New("no size recorded")
		case s.Error != "":
			return hostload.RootSize{}, errors.New(s.Error)
		}
		return hostload.RootSize{Files: s.Files, Bytes: s.Bytes, Partial: s.Partial}, nil
	})
	return deps
}

// contractLoadReadFile serves the Spotlight privacy list from the case tree.
func contractLoadReadFile(t *testing.T, c contracttest.Case, host contractLoadHost) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		if _, ok := host.files[strings.TrimPrefix(p, "/")]; !ok {
			return nil, os.ErrNotExist
		}
		return os.ReadFile(filepath.Join(c.Dir, "root", filepath.FromSlash(p))) // #nosec G304 -- fixture under contract/cases
	}
}

func contractLoadDarwinDeps(t *testing.T, c contracttest.Case, host contractLoadHost, rec *contracttest.Recorder, input map[string]any, deps *loadDeps) {
	t.Helper()
	d := host.darwin
	now := contractProcTime(t)
	listing, comm := contractProcPS(now, d.rows)
	fake := rec.Inner.(*proc.Fake)
	fake.OnExact("ps", strings.Fields(contractProcPSArgs), proc.Response{Result: proc.Result{Stdout: []byte(listing)}})
	fake.OnExact("ps", strings.Fields(contractProcCommArgs), proc.Response{Result: proc.Result{Stdout: []byte(comm)}})
	la := proc.Response{Result: proc.Result{ExitCode: 1, Stderr: []byte("sysctl: unknown oid 'vm.loadavg'\n")}}
	if d.loadavg != "" {
		la = proc.Response{Result: proc.Result{Stdout: []byte(d.loadavg)}}
	}
	fake.OnExact("sysctl", []string{"-n", "vm.loadavg"}, la)
	vm := proc.Response{Result: proc.Result{ExitCode: 1, Stderr: []byte("vm_stat: not permitted\n")}}
	if d.vmstat != "" {
		vm = proc.Response{Result: proc.Result{Stdout: []byte(d.vmstat)}}
	}
	fake.OnExact("vm_stat", nil, vm)
	lsof := contractLoadLsof(d.cwds)
	lsofResp := proc.Response{Result: proc.Result{Stdout: []byte(lsof), ExitCode: 1}} // lsof exits 1 when some pids are unreadable
	fake.OnExact("lsof", []string{"-a", "-d", "cwd", "-Fpn"}, lsofResp)
	df := d.df
	if df == "" {
		df = contractLoadDF
	}
	md := d.mdutil
	if md == "" {
		md = "/System/Volumes/Data:\n\tIndexing enabled. \n"
	}
	mdResp := proc.Response{Result: proc.Result{Stdout: []byte(md)}}
	if d.mdFails {
		mdResp = proc.Response{Result: proc.Result{ExitCode: 1, Stderr: []byte("mdutil: error\n")}}
	}
	fake.On(proc.MatchPrefix("df", "-Pk"), proc.Response{Result: proc.Result{Stdout: []byte(df)}})
	fake.On(proc.MatchPrefix("/usr/bin/mdutil", "-s"), mdResp)
	input["page_size"] = 4096
	input["memory_bytes"] = contractProcMemBytes
	files := map[string]string{}
	for k, v := range host.files {
		files[k] = v
	}
	if len(files) > 0 {
		caseRoot(t, c, files)
	}
	deps.Procs = func(ctx context.Context) []process.Info {
		return process.CollectAll(ctx, process.CollectOptions{
			Runner: rec, OS: hostos.Darwin, Now: deps.Now, MemoryBytes: func() uint64 { return contractProcMemBytes },
			DetailCollector: func([]process.Info) map[int]process.Details { return map[int]process.Details{} },
		})
	}
	deps.Sleep = func(context.Context, time.Duration) { t.Fatal("macOS does not sleep") }
}

func contractLoadLinuxDeps(t *testing.T, c contracttest.Case, host contractLoadHost, rec *contracttest.Recorder, input map[string]any, deps *loadDeps, clock *time.Time) {
	t.Helper()
	l := host.linux
	root := filepath.Join(c.Dir, "root")
	before := filepath.Join(c.Dir, "before")
	phase := root
	if host.window {
		contractLoadWrite(t, c, before, l.files, l.links)
	}
	contractLoadWrite(t, c, root, l.after, l.links)
	if l.after == nil {
		contractLoadWrite(t, c, root, l.files, l.links)
	}
	if host.window {
		phase = before
	}
	input["page_size"] = 4096
	input["window"] = host.window
	read := func(p string) ([]byte, error) {
		data, err := os.ReadFile(filepath.Join(phase, filepath.FromSlash(p))) // #nosec G304 -- fixture under contract/cases
		var pe *fs.PathError
		if errors.As(err, &pe) {
			pe.Path = p // the host's path, not the fixture's
		}
		return data, err
	}
	deps.Host.ReadFile = read
	deps.Host.Readlink = func(p string) (string, error) { return os.Readlink(filepath.Join(phase, filepath.FromSlash(p))) } // #nosec G304 -- fixture under contract/cases
	deps.Procs = func(ctx context.Context) []process.Info {
		return process.CollectAll(ctx, process.CollectOptions{
			Runner: rec, OS: hostos.Linux, Now: deps.Now, ProcFS: filepath.Join(phase, "proc"), PageSize: 4096,
			MemoryBytes: func() uint64 { return 0 },
			LookupUser:  contractProcPasswd(filepath.Join(phase, "etc", "passwd")),
			DetailCollector: func([]process.Info) map[int]process.Details {
				return map[int]process.Details{}
			},
		})
	}
	deps.Sleep = func(_ context.Context, d time.Duration) {
		phase = root
		*clock = clock.Add(d)
	}
}

// contractLoadWrite writes (or checks) files and symlinks under dir.
func contractLoadWrite(t *testing.T, c contracttest.Case, dir string, files, links map[string]string) {
	t.Helper()
	if files != nil {
		caseRootAt(t, dir, files)
	}
	contractProcLinks(t, dir, links)
}

// caseRootAt is caseRoot for a tree that is not the case's root/.
func caseRootAt(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	caseRoot(t, contracttest.Case{Dir: filepath.Dir(dir)}, renamedTree(dir, files))
}

// renamedTree maps files into a sibling of root/, since caseRoot always joins
// "root".
func renamedTree(dir string, files map[string]string) map[string]string {
	if filepath.Base(dir) == "root" {
		return files
	}
	out := make(map[string]string, len(files))
	for k, v := range files {
		out["../"+filepath.Base(dir)+"/"+k] = v
	}
	return out
}

func contractLoadArgs(mode string, extra ...string) []string {
	args := []string{"load"}
	if mode == "json" {
		args = append(args, "--json")
	}
	return append(args, extra...)
}

// TestContractLoadCases records `spectra load` (JSON and text) on a recorded
// macOS table and Linux /proc trees: verdicts, worktree attribution under
// --root, devices, CI runners, Spotlight state, cgroup limits, the CPU
// window, and its flag errors. Replayed by crates/cli/tests/contract.rs.
func TestContractLoadCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	t.Setenv("SPECTRA_NO_DAEMON", "")
	for _, mode := range []string{"json", "text"} {
		contractLoadDarwinCases(t, mode)
		contractLoadLinuxCases(t, mode)
	}
	contractLoadErrorCases(t)
}

func contractLoadDarwinCases(t *testing.T, mode string) {
	args := func(extra ...string) []string { return contractLoadArgs(mode, extra...) }
	base := contractLoadDarwinHost
	roots := []string{"--root", "/Users/user/wts"}

	contractLoadRun(t, mode+"-darwin-admit", base(), args())
	contractLoadRun(t, mode+"-darwin-roots", base(), args(roots...))
	contractLoadRun(t, mode+"-darwin-roots-two", base(), args("--top", "3", "--root", "/Users/user/wts", "--root", "/Users/user/other", "--boot-window", "10m"))

	hold := base()
	hold.darwin.loadavg = "{ 12.00 8.10 5.00 }\n"
	contractLoadRun(t, mode+"-darwin-hold-load", hold, args("--top", "2"))

	lowMem := base()
	lowMem.darwin.vmstat = contractLoadVMStat(6)
	contractLoadRun(t, mode+"-darwin-hold-memory", lowMem, args("--top", "2"))

	backoff := base()
	backoff.darwin.vmstat = contractLoadVMStat(2)
	contractLoadRun(t, mode+"-darwin-backoff", backoff, args("--top", "2", "--root", "/Users/user/wts"))

	blind := base()
	blind.darwin.vmstat = ""
	contractLoadRun(t, mode+"-darwin-memory-unreadable", blind, args("--top", "2"))

	limits := base()
	limits.darwin.loadavg = "{ 6.00 5.00 4.00 }\n"
	contractLoadRun(t, mode+"-darwin-flags", limits, args("--max-load-per-cpu", "0.5", "--min-free-gb", "20", "--backoff-free-gb", "1.5", "--sample", "2s", "--no-daemon"))

	rel := base()
	contractLoadRun(t, mode+"-darwin-relative-root", rel, args("--root", "../wts", "--root", ""))

	ci := base()
	ci.darwin.rows = contractLoadPSRows(
		contractProcRow{1, 0, 0.6, 20480, 420000, 0, "root", 72 * time.Hour, "/sbin/launchd", "/sbin/launchd"},
		contractProcRow{100, 1, 0.5, 40000, 400000000, 501, "user", 5 * time.Hour, "/Users/user/actions-runner/bin/Runner.Listener run", ""},
		contractProcRow{101, 100, 1.0, 90000, 401000000, 501, "user", 4 * time.Hour, "/Users/user/actions-runner/bin/Runner.Worker spawnclient 1 2", ""},
		contractProcRow{102, 101, 0.0, 6000, 402000000, 501, "user", 3 * time.Hour, "/bin/bash -e /Users/user/actions-runner/_work/_temp/step.sh", ""},
		contractProcRow{103, 102, 180.0, 800000, 403000000, 501, "user", 2 * time.Hour, "/usr/bin/swift-frontend -c Sources/main.swift", ""},
		contractProcRow{104, 102, 120.5, 700000, 404000000, 501, "user", time.Hour, "/usr/bin/swift-frontend -c Sources/util.swift", ""},
		contractProcRow{710, 1, 20.0, 1800000, 440000000, 501, "user", 90 * time.Minute, "/usr/local/go/bin/go test ./...", ""},
	)
	ci.darwin.cwds = map[int]string{
		100: "/Users/user/actions-runner", 101: "/Users/user/actions-runner", 102: "/Users/user/actions-runner/_work/app/app",
		103: "/Users/user/actions-runner/_work/app/app/Sources", 104: "/Users/user/actions-runner/_work/app/app", 710: "/Users/user/wts/lane1",
	}
	ci.exists = []string{"/Users/user/actions-runner/_work/app/app/.git", "/Users/user/wts/lane1/.git"}
	contractLoadRun(t, mode+"-darwin-ci-runner", ci, args(roots...))

	idle := base()
	idle.darwin.rows = contractLoadPSRows(
		contractProcRow{1, 0, 0.6, 20480, 420000, 0, "root", 72 * time.Hour, "/sbin/launchd", "/sbin/launchd"},
		contractProcRow{900, 1, 2.1, 5000, 404000000, 501, "user", 30 * time.Hour, "/usr/bin/ssh-agent", ""},
	)
	idle.darwin.cwds = map[int]string{}
	contractLoadRun(t, mode+"-darwin-idle", idle, args())

	indexing := base()
	indexing.darwin.rows = contractLoadPSRows(
		contractProcRow{1, 0, 0.6, 20480, 420000, 0, "root", 72 * time.Hour, "/sbin/launchd", "/sbin/launchd"},
		contractProcRow{50, 1, 85.5, 300000, 410000000, 0, "root", 71 * time.Hour, "/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Support/mds_stores", ""},
		contractProcRow{51, 1, 44.25, 120000, 410100000, 501, "user", 71 * time.Hour, "/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Versions/A/Support/mdworker_shared -s mdworker", ""},
		contractProcRow{710, 1, 5.0, 1800000, 440000000, 501, "user", 90 * time.Minute, "/usr/local/go/bin/go build ./...", ""},
	)
	indexing.darwin.cwds = map[int]string{710: "/Users/user/wts/lane1"}
	indexing.exists = []string{
		"/Users/user/wts/lane1/.git", "/Users/user/marked/.metadata_never_index",
	}
	indexing.links = map[string]string{"/tmp/wts": "/private/tmp/wts"}
	indexing.sizes = map[string]contractLoadSize{
		"/Users/user/wts":           {Files: 120000, Bytes: 3 << 30},
		"/Users/user/marked/sub":    {Files: 42, Bytes: 1 << 20, Partial: true},
		"/Users/user/excluded/lane": {Error: "size /Users/user/excluded/lane: permission denied"},
		"/private/tmp/wts":          {Error: "walk failed"},
	}
	indexing.files = map[string]string{strings.TrimPrefix(contractLoadPlistPath, "/"): contractLoadPlist, "private/tmp/wts/README": "a resolved root\n"}
	indexing.dirLinks = map[string]string{"tmp/wts": "/private/tmp/wts"}
	contractLoadRun(t, mode+"-darwin-indexing", indexing, args("--root", "/Users/user/wts", "--root", "/Users/user/marked/sub", "--root", "/Users/user/excluded/lane", "--root", "/tmp/wts"))

	noPrivacy := base()
	noPrivacy.darwin.rows = indexing.darwin.rows
	noPrivacy.darwin.cwds = indexing.darwin.cwds
	noPrivacy.exists = indexing.exists
	noPrivacy.sizes = indexing.sizes
	noPrivacy.darwin.mdutil = "/System/Volumes/Data:\n\tIndexing disabled.\n"
	contractLoadRun(t, mode+"-darwin-indexing-disabled", noPrivacy, args("--root", "/Users/user/wts"))

	mdFail := base()
	mdFail.darwin.rows = indexing.darwin.rows
	mdFail.darwin.cwds = indexing.darwin.cwds
	mdFail.exists = indexing.exists
	mdFail.sizes = indexing.sizes
	mdFail.darwin.mdFails = true
	contractLoadRun(t, mode+"-darwin-indexing-volume-error", mdFail, args("--root", "/Users/user/wts"))

	noNoIndex := base()
	noNoIndex.darwin.rows = indexing.darwin.rows
	noNoIndex.darwin.cwds = indexing.darwin.cwds
	noNoIndex.exists = []string{"/Users/user/wts/lane1/.git"}
	noNoIndex.sizes = map[string]contractLoadSize{"/Users/user/build.noindex/wts": {Files: 7, Bytes: 4096}}
	contractLoadRun(t, mode+"-darwin-indexing-noindex-dir", noNoIndex, args("--root", "/Users/user/build.noindex/wts"))

	down := base()
	down.darwin.loadavg = ""
	contractLoadRun(t, mode+"-darwin-loadavg-error", down, args())
}

func contractLoadLinuxCases(t *testing.T, mode string) {
	args := func(extra ...string) []string { return contractLoadArgs(mode, extra...) }
	roots := []string{"--root", "/home/user/wts"}
	cgV2 := map[string]string{
		"proc/self/cgroup": "0::/agent.slice/job.scope\n",
		"sys/fs/cgroup/agent.slice/job.scope/cgroup.controllers": "cpu memory\n",
		"sys/fs/cgroup/agent.slice/job.scope/cpu.max":            "200000 100000\n",
		"sys/fs/cgroup/agent.slice/job.scope/memory.max":         "max\n",
		"sys/fs/cgroup/agent.slice/job.scope/cpu.pressure":       "some avg10=12.50 avg60=1.00 avg300=0.50 total=9\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
		"sys/fs/cgroup/agent.slice/job.scope/memory.pressure":    "some avg10=0.25 avg60=0.00 avg300=0.00 total=1\n",
		"sys/fs/cgroup/agent.slice/memory.max":                   "8589934592\n",
		"sys/fs/cgroup/agent.slice/memory.high":                  "max\n",
		"sys/fs/cgroup/agent.slice/memory.current":               "6442450944\n",
		"sys/fs/cgroup/agent.slice/memory.stat":                  "anon 1\ninactive_file 2147483648\n",
		"sys/fs/cgroup/agent.slice/cpu.max":                      "max 100000\n",
	}
	cgV1 := map[string]string{
		"proc/self/cgroup": "12:memory:/ci/job\n4:cpu,cpuacct:/ci/job\n1:name=systemd:/ci/job\n",
		"sys/fs/cgroup/cpu,cpuacct/ci/job/cpu.cfs_quota_us":  "250000\n",
		"sys/fs/cgroup/cpu,cpuacct/ci/job/cpu.cfs_period_us": "100000\n",
		"sys/fs/cgroup/memory/ci/job/memory.limit_in_bytes":  "4294967296\n",
		"sys/fs/cgroup/memory/ci/job/memory.usage_in_bytes":  "3221225472\n",
		"sys/fs/cgroup/memory/ci/job/memory.stat":            "cache 5\ntotal_inactive_file 1073741824\n",
	}
	mk := func(loadavg, meminfo string, extra map[string]string) contractLoadHost {
		h := contractLoadHost{
			os: hostos.Linux, cpus: 8, cwd: "/home/user",
			exists: []string{"/home/user/wts/lane1/.git", "/home/user/wts/lane2/.git", "/home/user/actions-runner/_work/app/app/.git"},
		}
		table := contractLoadLinuxTable()
		files, links := h.linuxTree(table, false, loadavg, meminfo, extra)
		h.linux = contractLoadLinux{files: files, links: links}
		return h
	}
	const mem16, memLow, memTiny = "MemTotal: 32000000 kB\nMemAvailable: 16777216 kB\n", "MemTotal: 32000000 kB\nMemAvailable: 6291456 kB\n", "MemTotal: 32000000 kB\nMemAvailable: 2097152 kB\n"
	const load = "3.25 2.80 2.10 2/900 1234\n"

	contractLoadRun(t, mode+"-linux-admit", mk(load, mem16, nil), args(append([]string{"--sample", "0"}, roots...)...))
	contractLoadRun(t, mode+"-linux-hold-memory", mk(load, memLow, nil), args("--sample", "0", "--top", "2"))
	contractLoadRun(t, mode+"-linux-backoff", mk(load, memTiny, nil), args("--sample", "0", "--top", "2"))
	contractLoadRun(t, mode+"-linux-hold-load", mk("20.5 9 8 1/900 1\n", mem16, nil), args("--sample", "0", "--top", "2"))
	contractLoadRun(t, mode+"-linux-memory-unreadable", mk(load, "", nil), args("--sample", "0", "--top", "2"))
	contractLoadRun(t, mode+"-linux-cgroup-v2", mk(load, mem16, cgV2), args("--sample", "0", "--top", "2"))
	contractLoadRun(t, mode+"-linux-cgroup-v1", mk(load, mem16, cgV1), args("--sample", "0", "--top", "2"))
	contractLoadRun(t, mode+"-linux-spotlight-unsupported", func() contractLoadHost {
		h := mk(load, mem16, nil)
		// Only a Spotlight cause reports roots, and Linux indexers are tracker/baloo.
		h.linux.files["proc/102/stat"] = contractLoadLinuxStat(102, "tracker-miner-fs-3", 100, 3000000, 15000000)
		h.linux.files["proc/102/cmdline"] = "/usr/libexec/tracker-miner-fs-3\x00"
		h.linux.files["proc/101/stat"] = contractLoadLinuxStat(101, "go", 100, 90, 14000000)
		h.linux.files["proc/201/stat"] = contractLoadLinuxStat(201, "swift-frontend", 200, 90, 17000100)
		h.linux.files["proc/111/stat"] = contractLoadLinuxStat(111, "qemu-system-x86_64", 110, 90, 16000010)
		return h
	}(), args(append([]string{"--sample", "0"}, roots...)...))

	win := mk(load, mem16, cgV2)
	files2, _ := win.linuxTree(contractLoadLinuxTable(), true, load, mem16, cgV2)
	win.linux.after = files2
	win.window = true
	contractLoadRun(t, mode+"-linux-window", win, args(roots...))
	contractLoadRun(t, mode+"-linux-window-long", func() contractLoadHost {
		h := mk(load, mem16, nil)
		files2, _ := h.linuxTree(contractLoadLinuxTable(), true, load, mem16, nil)
		h.linux.after, h.window = files2, true
		return h
	}(), args("--sample", "1500ms", "--top", "4"))
	contractLoadRun(t, mode+"-linux-lifetime", mk(load, mem16, nil), args(append([]string{"--sample", "0s"}, roots...)...))
	contractLoadLinuxHostedCases(t, mode, load, mem16)
}

// contractLoadLinuxHostedTable is a GitHub-hosted Linux runner: the listener and
// worker under ~/actions-runner/cached/bin, and a job checked out in
// ~/work/<repo>/<repo>, which is not under actions-runner/_work.
func contractLoadLinuxHostedTable(runnerComm, childCwd string) ([]contractLoadLinuxProc, map[int]string) {
	const bin = "/home/runner/actions-runner/cached/bin/"
	table := []contractLoadLinuxProc{
		{1, 0, "systemd", []string{"/sbin/init"}, 500, 0, 10, 0, "/"},
		{1500, 1, runnerComm, []string{bin + "Runner.Listener", "run"}, 2000, 0, 17000000, 1001, "/home/runner/actions-runner/cached"},
		{1600, 1500, runnerComm, []string{bin + "Runner.Worker", "spawnclient", "115", "118"}, 1000, 0, 17000500, 1001, "/home/runner/actions-runner/cached"},
		{1700, 1600, "bash", []string{"/usr/bin/bash", "-e", "/home/runner/work/_temp/step.sh"}, 100, 0, 17001000, 1001, "/home/runner/work/app/app"},
		{1710, 1700, "cargo", []string{"cargo", "build"}, 6000000, 0, 17001100, 1001, "/home/runner/work/app/app"},
		{1720, 1710, "rustc", []string{"rustc", "--crate-name", "app"}, 5000000, 0, 17001200, 1001, childCwd},
	}
	exes := map[int]string{1500: bin + "Runner.Listener", 1600: bin + "Runner.Worker", 1710: "/home/runner/.cargo/bin/cargo"}
	return table, exes
}

// contractLoadLinuxHostedCases records the hosted-runner layout (#853): the
// runner found by comm, by the exe link alone, a job step whose cwd link
// cannot be read, and the runner as the cause when no --root is given.
func contractLoadLinuxHostedCases(t *testing.T, mode, loadavg, meminfo string) {
	roots := []string{"--root", "/home/runner/work"}
	for _, v := range []struct {
		name, comm, childCwd string
		roots                []string
	}{
		{"linux-ci-runner-hosted", "Runner.Worker", "/home/runner/work/app/app/crates/app", roots},
		{"linux-ci-runner-hosted-exe", "dotnet", "/home/runner/work/app/app/crates/app", roots},
		{"linux-ci-runner-hosted-no-cwd", "Runner.Worker", "", roots},
		{"linux-ci-runner-hosted-no-root", "dotnet", "", nil},
	} {
		h := contractLoadHost{os: hostos.Linux, cpus: 4, cwd: "/home/runner", exists: []string{"/home/runner/work/app/app/.git"}}
		table, exes := contractLoadLinuxHostedTable(v.comm, v.childCwd)
		files, links := h.linuxTree(table, false, loadavg, meminfo, nil)
		for pid, exe := range exes {
			links[fmt.Sprintf("proc/%d/exe", pid)] = exe
		}
		h.linux = contractLoadLinux{files: files, links: links}
		contractLoadRun(t, mode+"-"+v.name, h, contractLoadArgs(mode, append([]string{"--sample", "0"}, v.roots...)...))
	}
}

func contractLoadErrorCases(t *testing.T) {
	for name, a := range map[string][]string{
		"flag-help":              {"load", "-h"},
		"flag-unknown":           {"load", "--nope"},
		"flag-top-zero":          {"load", "--top", "0"},
		"flag-top-bad":           {"load", "--top", "many"},
		"flag-max-load-zero":     {"load", "--max-load-per-cpu", "0"},
		"flag-min-free-negative": {"load", "--min-free-gb=-1"},
		"flag-backoff-negative":  {"load", "--backoff-free-gb", "-0.5"},
		"flag-sample-negative":   {"load", "--sample", "-1s"},
		"flag-sample-bad":        {"load", "--sample", "soon"},
		"flag-boot-window-zero":  {"load", "--boot-window", "0s"},
		"flag-positional":        {"load", "extra"},
		"flag-json-bad-bool":     {"load", "--json=maybe"},
		"flag-root-missing-arg":  {"load", "--root"},
	} {
		contractLoadRun(t, name, contractLoadHost{}, a)
	}
}
