package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/idle"
	"github.com/kaeawc/spectra/internal/owner"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
)

const (
	contractIdleSelf = 4242
	contractIdleCwd  = "/Users/user/wts/lane1"
	// contractIdleClock is where the sampling clock starts: 100s before the ps
	// listing's own "now", so a child that ps dates a minute ago began inside the
	// window.
	contractIdleClock = "2026-11-23T09:58:20Z"
)

// contractSeq answers a command's calls in order (the last answer repeats),
// and every other command from inner: a process table or CPU times sampled
// twice with different answers.
type contractSeq struct {
	inner *proc.Fake
	mu    sync.Mutex
	seq   map[string][]proc.Response
	n     map[string]int
}

func newContractSeq(inner *proc.Fake) *contractSeq {
	return &contractSeq{inner: inner, seq: map[string][]proc.Response{}, n: map[string]int{}}
}

func contractSeqKey(name string, args []string) string {
	return name + "\x00" + strings.Join(args, "\x00")
}

func (s *contractSeq) on(name string, args []string, rs ...proc.Response) {
	s.seq[contractSeqKey(name, args)] = rs
}

func (s *contractSeq) Run(ctx context.Context, cmd proc.Cmd) (proc.Result, error) {
	key := contractSeqKey(cmd.Name, cmd.Args)
	s.mu.Lock()
	rs, ok := s.seq[key]
	i := min(s.n[key], len(rs)-1)
	s.n[key]++
	s.mu.Unlock()
	if ok {
		return rs[i].Result, rs[i].Err
	}
	return s.inner.Run(ctx, cmd)
}

func contractIdleRows() []contractProcRow {
	return []contractProcRow{
		{1, 0, 0.6, 20480, 420000, 0, "root", 72 * time.Hour, "/sbin/launchd", "/sbin/launchd"},
		{650, 1, 1.1, 98000, 409000000, 501, "user", 48 * time.Hour, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", ""},
		{700, 650, 0.2, 6100, 408000000, 501, "user", 47 * time.Hour, "-zsh", "-zsh"},
		{20, 1, 0.0, 9000, 405000000, 501, "user", 45 * time.Minute, "/usr/local/bin/slot run --lane 1", ""},
		{21, 20, 0.0, 4000, 404000000, 501, "user", 44 * time.Minute, "/usr/local/bin/slot waiter", ""},
		{30, 1, 0.0, 8000, 406000000, 501, "user", 40 * time.Minute, "/usr/bin/wrapper build", ""},
		{31, 30, 0.0, 7000, 407000000, 501, "user", 30 * time.Minute, "/usr/bin/javac -d out src/Main.java", ""},
		{40, 1, 0.0, 3000, 404000000, 501, "user", 5 * time.Minute, "/usr/bin/young-task", ""},
		{50, 1, 0.0, 3500, 404000000, 501, "user", time.Hour, "/usr/bin/unmeasured", ""},
		{70, 1, 0.0, 3600, 404000000, 501, "user", time.Hour, "/usr/bin/spawner", ""},
		{71, 70, 0.0, 3700, 404000000, 501, "user", 50 * time.Second, "/bin/sh -c step", ""},
		{80, 1, 0.0, 3800, 404000000, 501, "user", time.Hour, "/usr/bin/cwdless", ""},
		{90, 1, 0.0, 12000, 404000000, 501, "user", 2 * time.Hour, "/usr/local/bin/holder --keep " + strings.Repeat("x", 130), ""},
		{contractIdleSelf, 700, 0.5, 30000, 404000000, 501, "user", time.Minute, "spectra idle", ""},
	}
}

func contractIdleCwds() map[int]string {
	return map[int]string{
		1: "/", 650: "/", 700: "/Users/user", 20: "/Users/user/wts/lane1", 21: "/Users/user/wts/lane1/sub", 30: "/Users/user/wts/lane1",
		31: "/tmp", 40: "/Users/user/wts/lane1", 50: "/Users/user/wts/lane1", 70: "/Users/user/wts/lane1", 71: "/Users/user/wts/lane1",
		90: "/Users/user/wts/lane2", contractIdleSelf: "/Users/user/wts/lane1",
	}
}

func contractIdleFiles() map[string]string {
	return map[string]string{
		"Users/user/wts/lane1/sub/.keep": "",
		"Users/user/wts/lane2/.keep":     "",
		"Users/user/notdir":              "file\n",
		"srv/work/lane1/.keep":           "",
	}
}

type contractIdleHost struct {
	env   *contractProcEnv
	euid  int
	phase *string // Linux: the tree reads come from
	files string  // Linux: before/ tree dir
}

func contractIdleDarwin(t *testing.T, c contracttest.Case, psFails bool) contractIdleHost {
	t.Helper()
	caseRoot(t, c, contractIdleFiles())
	env := contractProcDarwinEnv(t, contractIdleRows(), contractProcDarwinDetails())
	ok := func(s string) proc.Response { return proc.Response{Result: proc.Result{Stdout: []byte(s)}} }
	seq := newContractSeq(env.rec.Inner.(*proc.Fake))
	pt := []string{"-axo", "pid=,time="}
	if psFails {
		seq.on("ps", pt, proc.Response{Result: proc.Result{ExitCode: 1, Stderr: []byte("ps: boom\n")}})
	} else {
		seq.on("ps", pt,
			ok("    1 5:00.00\n  650 0:30.00\n  700 0:10.00\n   20 0:01.00\n   21 0:02.00\n   30 1:00.00\n   31 0:05.00\n   40 0:00.00\n   70 0:03.00\n   90 0:10.00\n 4242 0:00.50\n"),
			ok("    1 5:00.01\n  650 0:30.00\n  700 0:10.00\n   20 0:01.00\n   21 0:02.01\n   30 1:00.00\n   31 0:09.00\n   40 0:00.00\n   70 0:03.00\n   71 0:00.10\n   90 0:10.00\n 4242 0:00.50\nbad row\n"))
	}
	seq.inner.OnExact("lsof", []string{"-w", "-nP", "-a", "-d", "cwd", "-FpRcn"}, ok(contractOwnerLsofCwd(contractIdleCwds(), nil, nil)))
	seq.inner.OnExact("lsof", []string{"-w", "-nP", "-p", "20,21,90", "-Fpn"}, proc.Response{Result: proc.Result{ExitCode: 1, Stdout: []byte(
		"p20\nfcwd\nn/Users/user/wts/lane1\nf5\nn/Users/user/wts/lane1/slot.lock\nf6\nn/Users/user/wts/lane1/slot.lock\np21\nf3\nn/usr/lib/libclock.dylib\np90\nf4\nn/Users/user/wts/lane2/.holder.lock\n")}})
	env.rec.Inner = seq
	env.opts.Runner = env.rec
	return contractIdleHost{env: env, euid: 501}
}

func contractIdleLinux(t *testing.T, c contracttest.Case) contractIdleHost {
	t.Helper()
	host := contractLoadHost{}
	table := []contractLoadLinuxProc{
		{1, 0, "init", []string{"/sbin/init"}, 500, 0, 10, 0, "/"},
		{100, 1, "bash", []string{"-bash"}, 120, 1, 360000, 1000, "/srv/work/lane1"},
		{110, 100, "slot", []string{"slot", "run"}, 1000, 0, 14000000, 1000, "/Users/user/wts/lane1"},
		{111, 110, "slot", []string{"slot", "wait"}, 500, 0, 14000100, 1000, "/Users/user/wts/lane1/sub"},
		{120, 100, "build", []string{"build", "all"}, 1000, 400, 14100000, 1000, "/Users/user/wts/lane1"},
		{130, 100, "young", []string{"young"}, 10, 0, 17999000, 1000, "/Users/user/wts/lane1"},
		{140, 100, "spawner", []string{"spawner"}, 200, 0, 14200000, 1000, "/Users/user/wts/lane1"},
		{141, 140, "sh", []string{"sh", "-c", "step"}, 1, 0, 17999600, 1000, "/Users/user/wts/lane1"},
		{contractIdleSelf, 100, "spectra", []string{"spectra", "idle"}, 10, 1, 17900000, 1000, "/Users/user/wts/lane1"},
	}
	extra := contractIdleFiles()
	extra["proc/110/wchan"] = "futex_wait_queue\n"
	extra["proc/111/wchan"] = "0"
	before, linksBefore := host.linuxTree(table, false, "", "", extra)
	after, linksAfter := host.linuxTree(table, true, "", "", extra)
	for _, l := range []map[string]string{linksBefore, linksAfter} {
		l["proc/110/fd/3"] = "/Users/user/wts/lane1/.slot.lock"
		l["proc/110/fd/4"] = "/Users/user/wts/lane1/build.log"
		l["proc/111/fd/0"] = "pipe:[1]"
	}
	contractLoadWrite(t, c, filepath.Join(c.Dir, "root"), after, linksAfter)
	beforeDir := filepath.Join(c.Dir, "before")
	contractLoadWrite(t, c, beforeDir, before, linksBefore)
	rec := &contracttest.Recorder{Inner: proc.NewFake()}
	phase := beforeDir
	env := &contractProcEnv{
		os:    hostos.Linux,
		rec:   rec,
		input: map[string]any{"os": "linux", "now": contractProcNow, "tz_offset": contractProcTZ, "page_size": 4096, "window": true},
	}
	return contractIdleHost{env: env, euid: 1000, phase: &phase, files: beforeDir}
}

// contractIdleVia lets the daemon cases (contract_report_daemon_test.go) record the same hosts
// with a scripted daemon.
var contractIdleVia *ctReportScript

func contractIdleRecord(t *testing.T, name string, h contractIdleHost, c contracttest.Case, args []string) {
	t.Helper()
	origDeps, origDaemon := newIdleDeps, idleDaemon
	defer func() { newIdleDeps, idleDaemon = origDeps, origDaemon }()
	idleDaemon = nil
	if contractIdleVia != nil {
		idleDaemon = contractIdleVia.caller(t)
		h.env.input["daemon"] = contractIdleVia.input()
	}
	env := h.env
	root := filepath.Join(c.Dir, "root")
	clock, err := time.Parse(time.RFC3339, contractIdleClock)
	if err != nil {
		t.Fatal(err)
	}
	if env.os == hostos.Linux {
		// Linux samples twice: the first reading sees before/, the rest root/. Its clock starts
		// 5s before the table's own "now", so a child ten seconds old began inside the window.
		clock = contractProcTime(t).Add(-5 * time.Second)
	}
	treeRoot := func() string {
		if h.phase != nil {
			return *h.phase
		}
		return root
	}
	collectOpts := func() process.CollectOptions {
		o := env.opts
		if env.os == hostos.Linux {
			o.ProcFS = filepath.Join(treeRoot(), "proc")
			o.Now = func() time.Time { return contractProcTime(t) }
		}
		return o
	}
	if env.os == hostos.Linux {
		env.opts = process.CollectOptions{
			OS: hostos.Linux, Runner: env.rec, PageSize: 4096, MemoryBytes: func() uint64 { return 0 },
			LookupUser: func(uid int) (string, error) { return contractProcPasswd(filepath.Join(h.files, "etc", "passwd"))(uid) },
		}
	}
	newIdleDeps = func() idleDeps {
		fsys := func() contractOwnerFS { return contractOwnerFS{contractProcFS{root: treeRoot()}} }
		finder := func() owner.Finder {
			return owner.Finder{OS: env.os, Runner: env.rec, FS: fsys(), IsRoot: func() bool { return h.euid == 0 }, UID: func() int { return h.euid }, SelfPID: func() int { return contractIdleSelf }}
		}
		sampler := idle.HostSampler{
			OS: env.os, Runner: env.rec,
			Collect: func(ctx context.Context) []process.Info { return process.CollectAll(ctx, collectOpts()) },
			Now:     func() time.Time { return clock },
			Sleep: func(_ context.Context, d time.Duration) {
				clock = clock.Add(d)
				if h.phase != nil {
					*h.phase = root
				}
			},
		}
		if env.os == hostos.Linux {
			sampler.ReadFile = func(p string) ([]byte, error) {
				return os.ReadFile(filepath.Join(treeRoot(), filepath.FromSlash(p))) // #nosec G304 -- fixture under contract/cases
			}
		}
		reader := idle.WaitReader{OS: env.os, Runner: env.rec}
		if env.os == hostos.Linux {
			f := fsys()
			reader.ReadFile, reader.ReadDir, reader.Readlink = f.ReadFile, f.ReadDir, f.Readlink
		}
		return idleDeps{
			Sample: sampler.Sample,
			Cwds: func(ctx context.Context, procs []process.Info) (map[int]string, bool, error) {
				return finder().Cwds(ctx, procs)
			},
			Waits: reader.Read,
			Under: func(cwd string, roots []string) bool { return finder().NewCwdMatcher().Under(cwd, roots) },
			Stat:  func(p string) (os.FileInfo, error) { return fsys().Stat(p) },
			Now:   func() time.Time { return clock },
			Pid:   func() int { return contractIdleSelf },
			Getwd: func() (string, error) { return contractIdleCwd, nil },
			Abs: func(p string) (string, error) {
				if filepath.IsAbs(p) {
					return filepath.Clean(p), nil
				}
				return filepath.Join(contractIdleCwd, p), nil
			},
			EvalSymlinks: func(p string) (string, error) { return fsys().EvalSymlinks(p) },
		}
	}
	env.input["cwd"], env.input["self_pid"], env.input["euid"] = contractIdleCwd, contractIdleSelf, h.euid
	env.input["now"] = clock.UTC().Format(time.RFC3339)
	contractProcRun(t, c, env, args, func() (int, []byte, []byte) {
		var code int
		stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
		return code, stdout, stderr
	})
}

func TestContractIdleCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	record := func(name string, mk func(c contracttest.Case) contractIdleHost, args ...string) {
		c := contracttest.New(t, "idle", name)
		contractIdleRecord(t, name, mk(c), c, append([]string{"idle"}, args...))
	}
	darwin := func(c contracttest.Case) contractIdleHost { return contractIdleDarwin(t, c, false) }
	linux := func(c contracttest.Case) contractIdleHost { return contractIdleLinux(t, c) }
	lanes := []string{"--root", "/Users/user/wts/lane1", "--root", "/Users/user/wts/lane2", "--min-age", "10m"}
	for _, mode := range []string{"json", "text"} {
		j := []string{}
		if mode == "json" {
			j = []string{"--json"}
		}
		with := func(extra ...string) []string { return append(append([]string{}, j...), extra...) }
		record(mode+"-darwin", darwin, with(lanes...)...)
		record(mode+"-darwin-default-root", darwin, with("--min-age", "10m")...)
		record(mode+"-darwin-pids", darwin, with("--pids", "20,31,555", "--min-age", "0s")...)
		record(mode+"-darwin-root-and-pids", darwin, with("--root", "/Users/user/wts/lane2", "--pids", "30", "--min-age", "1m", "--max-cpu", "5")...)
		record(mode+"-darwin-busy", darwin, with("--root", "/Users/user/wts/lane1", "--max-cpu", "0.05", "--window", "5s")...)
		record(mode+"-linux", linux, with("--root", "/Users/user/wts/lane1", "--window", "2s", "--min-age", "10m")...)
		record(mode+"-linux-pids", linux, with("--pids", "110,141", "--window", "2s", "--min-age", "0s")...)
	}
	for name, args := range map[string][]string{
		"flag-help":            {"-h"},
		"flag-unknown":         {"--nope"},
		"flag-extra-arg":       {"extra"},
		"flag-bad-pids":        {"--pids", "x"},
		"flag-zero-pid":        {"--pids", "0"},
		"flag-window-short":    {"--window", "1ms"},
		"flag-timeout-short":   {"--window", "5s", "--timeout", "1s"},
		"flag-max-cpu-zero":    {"--max-cpu", "0"},
		"flag-min-age-neg":     {"--min-age", "-1s"},
		"flag-min-age-invalid": {"--min-age", "soon"},
		"root-missing":         {"--root", "/Users/user/gone"},
		"root-not-dir":         {"--root", "/Users/user/notdir"},
	} {
		record(name, darwin, args...)
	}
	record("text-darwin-ps-error", func(c contracttest.Case) contractIdleHost { return contractIdleDarwin(t, c, true) }, "--root", "/Users/user/wts/lane1")
}
