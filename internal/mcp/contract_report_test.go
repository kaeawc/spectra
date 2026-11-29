package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/devices"
	"github.com/kaeawc/spectra/internal/hostload"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/idle"
	"github.com/kaeawc/spectra/internal/orphans"
	"github.com/kaeawc/spectra/internal/owner"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/spawnorigin"
	"github.com/kaeawc/spectra/internal/spawntrace"
)

// The report tools' cases (tool-report-*): load, orphans, lineage, devices,
// owner, spawns and idle answer with the document the CLI prints with --json,
// built by the same Go package functions. Each case feeds those functions
// replayed subprocess output (calls.json) and a fixture tree (root/, plus
// before/ or s0/... for the phases of a CPU window or a trace), so it records
// the same bytes on any host. crates/mcp/tests/tools_report.rs rebuilds the
// same seams from case.json, root/ and calls.json. Fixtures are those of the
// CLI cases (cmd/spectra/contract_*_test.go).

// ctReportInput is case.json's host: what the Rust replay needs beside the
// requests, root/ and calls.json.
type ctReportInput struct {
	OS          string                    `json:"os"`
	CPUs        int                       `json:"cpus,omitempty"`
	Cwd         string                    `json:"cwd,omitempty"`
	Exists      []string                  `json:"exists,omitempty"` // paths root/ cannot hold (.git)
	PageSize    int                       `json:"page_size,omitempty"`
	MemoryBytes uint64                    `json:"memory_bytes,omitempty"`
	Details     map[string]ctReportDetail `json:"details,omitempty"` // libproc's answers for lineage
	Euid        int                       `json:"euid,omitempty"`
	SelfPID     int                       `json:"self_pid,omitempty"`
	Env         map[string]string         `json:"env,omitempty"`
	// Window: Linux CPU windows read before/ until the first sleep, then root/.
	Window bool `json:"window,omitempty"`
	// Snapshots: a trace reads s0/, s1/, ... one per poll.
	Snapshots int `json:"snapshots,omitempty"`
	// StepMS is how far each poll moves the clock.
	StepMS  int64            `json:"step_ms,omitempty"`
	Origins *ctReportOrigins `json:"origins,omitempty"`
}

type ctReportDetail struct {
	ThreadCount    int    `json:"thread_count"`
	BSDName        string `json:"bsd_name"`
	ExecutablePath string `json:"executable_path"`
}

type ctReportOrigins struct {
	Response    json.RawMessage `json:"response"`
	Unavailable string          `json:"unavailable"`
}

func ctReportDetailsJSON(details map[int]process.Details) map[string]ctReportDetail {
	out := map[string]ctReportDetail{}
	for pid, d := range details {
		out[fmt.Sprint(pid)] = ctReportDetail{ThreadCount: d.ThreadCount, BSDName: d.BSDName, ExecutablePath: d.ExecutablePath}
	}
	return out
}

type ctReportSetup = func(t *testing.T, c contracttest.Case, cols *Collectors, srv *Server)

// ctReportUTC renders and parses local times in UTC for the case, whatever
// zone the recording machine is in (the Rust replay runs in UTC).
func ctReportUTC(t *testing.T) {
	t.Helper()
	orig := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = orig })
}

// ctReportRecorder replays fake and saves the calls it saw as calls.json once
// the case is done.
func ctReportRecorder(t *testing.T, c contracttest.Case, inner proc.Runner) *contracttest.Recorder {
	t.Helper()
	rec := &contracttest.Recorder{Inner: inner}
	t.Cleanup(func() { rec.Save(t, c) })
	return rec
}

func ctReportOK(s string) proc.Response { return proc.Response{Result: proc.Result{Stdout: []byte(s)}} }

func ctReportFail(code int, stderr string) proc.Response {
	return proc.Response{Result: proc.Result{ExitCode: code, Stderr: []byte(stderr)}}
}

// ctReportSeq answers a command's calls in order (the last answer repeats),
// and every other command from inner: a process table or CPU times sampled
// twice with different answers.
type ctReportSeq struct {
	inner *proc.Fake
	mu    sync.Mutex
	seq   map[string][]proc.Response
	n     map[string]int
}

func newCtReportSeq(inner *proc.Fake) *ctReportSeq {
	return &ctReportSeq{inner: inner, seq: map[string][]proc.Response{}, n: map[string]int{}}
}

func (s *ctReportSeq) on(name string, args []string, rs ...proc.Response) {
	s.seq[name+"\x00"+strings.Join(args, "\x00")] = rs
}

func (s *ctReportSeq) Run(ctx context.Context, cmd proc.Cmd) (proc.Result, error) {
	key := cmd.Name + "\x00" + strings.Join(cmd.Args, "\x00")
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

// ctReportDarwinOpts collects a macOS table through rec: libproc details
// only where the tool wants them.
func ctReportDarwinOpts(rec proc.Runner, now func() time.Time, details map[int]process.Details) process.CollectOptions {
	if details == nil {
		details = map[int]process.Details{}
	}
	return process.CollectOptions{
		OS: hostos.Darwin, Runner: rec, Now: now, MemoryBytes: func() uint64 { return ctReportMemBytes },
		DetailCollector: func([]process.Info) map[int]process.Details { return details },
	}
}

// ctReportLinuxOpts collects a /proc tree under dir (a func, so a CPU window
// can move from before/ to root/).
func ctReportLinuxOpts(rec proc.Runner, now func() time.Time, dir func() string) process.CollectOptions {
	return process.CollectOptions{
		OS: hostos.Linux, Runner: rec, Now: now, ProcFS: filepath.Join(dir(), "proc"), PageSize: 4096,
		MemoryBytes: func() uint64 { return 0 },
		LookupUser:  ctReportPasswd(filepath.Join(dir(), "etc", "passwd")),
		DetailCollector: func([]process.Info) map[int]process.Details {
			return map[int]process.Details{}
		},
	}
}

func ctReportAbs(cwd string) func(string) (string, error) {
	return func(p string) (string, error) {
		if filepath.IsAbs(p) {
			return filepath.Clean(p), nil
		}
		return filepath.Join(cwd, p), nil
	}
}

// --- the cases -----------------------------------------------------------------------------

func init() {
	ctReportLoadCases()
	ctReportOrphansCases()
	ctReportLineageCases()
	ctReportDevicesCases()
	ctReportOwnerCases()
	ctReportSpawnsCases()
	ctReportIdleCases()
	ctReportJobCases()
}

// ctReportCall is one tools/call line; the calls of a case are numbered from 1.
func ctReportCalls(tool string, args ...string) []string {
	lines := make([]string, len(args))
	for i, a := range args {
		lines[i] = ctMCPCall(i+1, tool, a)
	}
	return ctMCPSession(lines...)
}

// --- load ----------------------------------------------------------------------------------

const (
	ctReportVMStatFmt = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n" +
		"Pages free:                               %d.\n" +
		"Pages active:                             500000.\n" +
		"Pages inactive:                           %d.\n" +
		"Pages speculative:                        %d.\n" +
		"Pages wired down:                         300000.\n" +
		"Pages stored in compressor:               100000.\n"
	ctReportDF = "Filesystem   1024-blocks      Used Available Capacity  Mounted on\n/dev/disk3s5   971350180 521349168 410000000    56%    /System/Volumes/Data\n"
)

// ctReportVMStat is vm_stat output with availGiB of available pages.
func ctReportVMStat(availGiB int) string {
	pages := availGiB * (1 << 30) / 16384
	return fmt.Sprintf(ctReportVMStatFmt, pages/2, pages/4, pages-pages/2-pages/4)
}

func ctReportLoadCases() {
	exists := []string{"/Users/user/wts/lane1/.git", "/Users/user/wts/lane2/.git", "/Users/user/other/app/.git"}
	input := &ctReportInput{OS: "darwin", CPUs: 8, Cwd: "/Users/user/proj", Exists: exists, PageSize: 4096, MemoryBytes: ctReportMemBytes}
	ctMCPAddTool("tool-report-load-darwin", ctMCPSpec{
		// Admit on defaults; roots attribute the lanes; the limits arguments make it hold, then back off.
		Requests: ctReportCalls("load",
			`{}`,
			`{"roots":["/Users/user/wts"],"top":2}`,
			`{"roots":["/Users/user/wts","/Users/user/other"],"top":3,"max_load_per_cpu":0.25}`,
			`{"min_free_gb":30,"backoff_free_gb":2.5}`,
			`{"backoff_free_gb":30}`,
			`{"max_load_per_cpu":1e308}`),
		OS: hostos.Darwin, Host: input,
		Setup: ctReportLoadDarwin("{ 3.25 2.80 2.10 }\n", exists),
	})
	ctMCPAddTool("tool-report-load-darwin-down", ctMCPSpec{
		Requests: ctReportCalls("load", `{}`),
		OS:       hostos.Darwin, Host: input,
		Setup: ctReportLoadDarwin("", exists),
	})
	linux := &ctReportInput{OS: "linux", CPUs: 8, Cwd: "/home/user", PageSize: 4096, Window: true,
		Exists: []string{"/home/user/wts/lane1/.git", "/home/user/wts/lane2/.git", "/home/user/actions-runner/_work/app/app/.git"}}
	ctMCPAddTool("tool-report-load-linux-hold", ctMCPSpec{
		Requests: ctReportCalls("load", `{"roots":["/home/user/wts"],"top":3,"min_free_gb":20}`),
		Host:     linux, Setup: ctReportLoadLinux(linux.Exists),
	})
	ctMCPAddTool("tool-report-load-linux-backoff", ctMCPSpec{
		Requests: ctReportCalls("load", `{"top":2,"backoff_free_gb":17}`),
		Host:     linux, Setup: ctReportLoadLinux(linux.Exists),
	})
	ctMCPAddTool("tool-report-load-errors", ctMCPSpec{
		Requests: ctReportCalls("load",
			`{"top":0}`, `{"top":51}`, `{"min_free_gb":-1}`, `{"max_load_per_cpu":0}`, `{"backoff_free_gb":-0.5}`,
			`{"roots":["rel"]}`, `{"roots":["/ok","rel/x"]}`, ctReportManyRoots(33),
			`{"top":"x"}`, `{"top":1.5}`, `{"roots":"x"}`, `{"roots":[1]}`, `{"max_load_per_cpu":"1"}`, `[1]`, `"x"`),
		Setup: func(t *testing.T, _ contracttest.Case, cols *Collectors, _ *Server) {
			cols.Reports.Load = func() hostload.ReportDeps {
				t.Error("a rejected call must not collect")
				return hostload.ReportDeps{}
			}
		},
	})
}

func ctReportManyRoots(n int) string {
	roots := make([]string, n)
	for i := range roots {
		roots[i] = fmt.Sprintf("%q", fmt.Sprintf("/r%d", i))
	}
	return `{"roots":[` + strings.Join(roots, ",") + `]}`
}

func ctReportExistsFn(paths []string) func(string) bool {
	return func(p string) bool { return slices.Contains(paths, p) }
}

// ctReportSpotlight is the probe a case never reaches (Spotlight is only read
// when indexing is the cause); a size asked for is a missing fixture.
func ctReportSpotlight(t *testing.T, host hostload.Host, exists []string) hostload.SpotlightProbe {
	return hostload.SpotlightProbeFor(host, ctReportExistsFn(exists), func(string) ([]byte, error) { return nil, os.ErrNotExist },
		func(_ context.Context, p string) (hostload.RootSize, error) {
			t.Errorf("no size recorded for %s", p)
			return hostload.RootSize{}, errors.New("no size recorded")
		})
}

func ctReportLoadDarwin(loadavg string, exists []string) ctReportSetup {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		ctReportUTC(t)
		rows, cwds := ctReportDarwinLoadRows()
		listing, comm := ctReportPS(reportNow, rows)
		fake := proc.NewFake()
		fake.OnExact("ps", strings.Fields(ctReportPSArgs), ctReportOK(listing))
		fake.OnExact("ps", strings.Fields(ctReportCommArgs), ctReportOK(comm))
		la := ctReportFail(1, "sysctl: unknown oid 'vm.loadavg'\n")
		if loadavg != "" {
			la = ctReportOK(loadavg)
		}
		fake.OnExact("sysctl", []string{"-n", "vm.loadavg"}, la)
		fake.OnExact("vm_stat", nil, ctReportOK(ctReportVMStat(24)))
		// lsof exits 1 when some pids are unreadable, and prints the rest.
		fake.OnExact("lsof", []string{"-a", "-d", "cwd", "-Fpn"}, proc.Response{Result: proc.Result{Stdout: []byte(ctReportLsof(cwds)), ExitCode: 1}})
		fake.On(proc.MatchPrefix("df", "-Pk"), ctReportOK(ctReportDF))
		fake.On(proc.MatchPrefix("/usr/bin/mdutil", "-s"), ctReportOK("/System/Volumes/Data:\n\tIndexing enabled. \n"))
		rec := ctReportRecorder(t, c, fake)
		clk := &ctReportClock{reportNow}
		fsys := ctReportFS{root: filepath.Join(c.Dir, "root")}
		cols.Reports.Load = func() hostload.ReportDeps {
			host := hostload.Host{OS: hostos.Darwin, Runner: rec, NumCPU: func() int { return 8 }}
			return hostload.ReportDeps{
				Host: host,
				Procs: func(ctx context.Context) []process.Info {
					return process.CollectAll(ctx, ctReportDarwinOpts(rec, clk.Now, nil))
				},
				FS:           hostload.FS{Exists: ctReportExistsFn(exists)},
				Now:          clk.Now,
				Sleep:        func(context.Context, time.Duration) { t.Error("macOS does not sleep") },
				Abs:          ctReportAbs("/Users/user/proj"),
				EvalSymlinks: fsys.EvalSymlinks,
				Spotlight:    ctReportSpotlight(t, host, exists),
			}
		}
	}
}

// ctReportLoadLinux samples twice: the first reading sees before/, the one
// after the sleep root/, which holds the extra CPU ticks.
func ctReportLoadLinux(exists []string) ctReportSetup {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		ctReportUTC(t)
		const load, mem = "3.25 2.80 2.10 2/900 1234\n", "MemTotal: 32000000 kB\nMemAvailable: 16777216 kB\n"
		cgroup := map[string]string{
			"proc/loadavg":     load,
			"proc/meminfo":     mem,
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
		table := ctReportLoadLinuxTable()
		beforeDir, rootDir := filepath.Join(c.Dir, "before"), filepath.Join(c.Dir, "root")
		for dir, second := range map[string]bool{beforeDir: false, rootDir: true} {
			files, links := ctReportTree(table, second, cgroup)
			ctReportWrite(t, dir, files)
			ctReportLinks(t, dir, links)
		}
		rec := ctReportRecorder(t, c, proc.NewFake())
		clk := &ctReportClock{reportNow}
		var phase string
		cols.Reports.Load = func() hostload.ReportDeps {
			phase, clk.t = beforeDir, reportNow
			fsys := func() ctReportFS { return ctReportFS{root: phase} }
			host := hostload.Host{
				OS: hostos.Linux, Runner: rec, NumCPU: func() int { return 8 },
				ReadFile: func(p string) ([]byte, error) { return fsys().ReadFile(p) },
				Readlink: func(p string) (string, error) { return fsys().Readlink(p) },
			}
			return hostload.ReportDeps{
				Host: host,
				Procs: func(ctx context.Context) []process.Info {
					return process.CollectAll(ctx, ctReportLinuxOpts(rec, clk.Now, func() string { return phase }))
				},
				FS:  hostload.FS{Exists: ctReportExistsFn(exists)},
				Now: clk.Now,
				Sleep: func(_ context.Context, d time.Duration) {
					phase = rootDir
					clk.t = clk.t.Add(d)
				},
				Abs:          ctReportAbs("/home/user"),
				EvalSymlinks: func(p string) (string, error) { return fsys().EvalSymlinks(p) },
				Spotlight:    ctReportSpotlight(t, host, exists),
			}
		}
	}
}

// --- orphans -------------------------------------------------------------------------------

const ctReportOrphansCwd = "/Users/user/wts"

// ctReportOrphansRows is a macOS table of leftovers: a node tree, a removed
// worktree's test run, daemonize-by-design tools, a young process, one with an
// unreadable cwd, one with a missing cwd, a root daemon, a long command line,
// an agent and its former shell, and the process running spectra.
func ctReportOrphansRows() ([]ctReportRow, map[int]string) {
	long := "/usr/local/bin/long-running --config /Users/user/wts/lane1/config/production.yaml " + strings.Repeat("--flag=value ", 12)
	rows := []ctReportRow{
		{1, 0, 0.6, 20480, 420000, 0, "root", 72 * time.Hour, "/sbin/launchd", "/sbin/launchd"},
		{650, 1, 1.1, 98000, 409000000, 501, "user", 48 * time.Hour, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", ""},
		{700, 650, 0.2, 6100, 408000000, 501, "user", 47 * time.Hour, "-zsh", "-zsh"},
		{100, 1, 0.3, 80000, 410000000, 501, "user", 6 * time.Hour, "claude --resume", ""},
		{810, 1, 2.5, 120000, 411000000, 501, "user", 3 * time.Hour, "/opt/homebrew/bin/node server.js", ""},
		{811, 810, 1.5, 60000, 412000000, 501, "user", 3 * time.Hour, "/opt/homebrew/bin/node vite.js", ""},
		{812, 811, 0.5, 20000, 413000000, 501, "user", 2 * time.Hour, "/usr/local/bin/esbuild --service", ""},
		{820, 1, 40.25, 300000, 414000000, 501, "user", 5 * time.Hour, "/usr/local/go/bin/go test ./...", ""},
		{830, 1, 0.0, 9000, 405000000, 501, "user", 30 * time.Hour, "/opt/homebrew/bin/tmux new -s work", ""},
		{831, 1, 0.1, 700000, 450000000, 501, "user", 20 * time.Hour, "/usr/bin/java -cp gradle-launcher.jar org.gradle.launcher.daemon.bootstrap.GradleDaemon 8.10", ""},
		{840, 1, 0.0, 4000, 404000000, 501, "user", 10 * time.Second, "/usr/bin/sleep 600", ""},
		{850, 1, 0.0, 5000, 404000000, 501, "user", 4 * time.Hour, "/usr/bin/python3 worker.py", ""},
		{860, 1, 0.0, 6000, 404000000, 501, "user", 4 * time.Hour, "/bin/sleep 1000", ""},
		{870, 1, 0.0, 7000, 404000000, 501, "user", 2 * time.Hour, "/usr/bin/ruby cron.rb", ""},
		{880, 1, 0.0, 8000, 404000000, 0, "root", 2 * time.Hour, "/usr/sbin/cupsd", ""},
		{890, 1, 0.0, 10000, 404000000, 501, "user", 2 * time.Hour, long, ""},
		{ctReportSelf, 700, 0.5, 30000, 404000000, 501, "user", time.Minute, "spectra orphans", ""},
	}
	cwds := map[int]string{
		650: "/Users/user", 700: "/Users/user/wts/lane1", 100: "/Users/user/elsewhere",
		810: "/Users/user/wts/lane1/pkg", 811: "/Users/user/wts/lane1/pkg", 812: "/Users/user/wts/lane1/pkg/node_modules",
		820: "/Users/user/repo/.claude/worktrees/old/src", 830: "/Users/user/wts/lane1", 831: "/Users/user/wts/lane2",
		840: "/Users/user/wts/lane1", 860: "/Users/user/other", 870: "/Users/user/wts/lane2/deleted",
		880: "/Users/user/wts/lane1", 890: "/Users/user/wts/lane1", ctReportSelf: "/Users/user/wts/lane1",
	}
	return rows, cwds
}

var ctReportOrphansExists = []string{"/Users/user/wts/lane1/.git", "/Users/user/wts/lane2/.git", "/Users/user/repo/.git"}

func ctReportOrphansFiles() map[string]string {
	return map[string]string{
		"Users/user/wts/lane1/pkg/.keep":                  "",
		"Users/user/wts/lane1/pkg/node_modules/.keep":     "",
		"Users/user/wts/lane2/.keep":                      "",
		"Users/user/repo/.claude/worktrees/old/src/.keep": "",
		"Users/user/other/.keep":                          "",
	}
}

// ctReportOrphansStore replays what the daemon would have seen: the agent, a
// shell it ran, and the server the shell started before the shell exited.
func ctReportOrphansStore(now time.Time, rows []ctReportRow) spawnorigin.Response {
	s := spawnorigin.NewStore(spawnorigin.Options{UID: 501})
	start := func(ago time.Duration) time.Time { return now.Add(-ago).Truncate(time.Second) }
	agent := spawnorigin.Proc{PID: 100, PPID: 1, UID: 501, Comm: "claude", Start: start(6 * time.Hour)}
	shell := spawnorigin.Proc{PID: 200, PPID: 100, UID: 501, Comm: "zsh", Start: start(5 * time.Hour)}
	server := spawnorigin.Proc{PID: 810, PPID: 200, UID: 501, Comm: "node", Start: start(3 * time.Hour)}
	s.Observe(now.Add(-170*time.Minute), []spawnorigin.Proc{agent, shell, server})
	for _, k := range s.PendingDetail(10) {
		s.SetDetail(k, map[int]string{100: "claude --resume", 200: "/bin/zsh -c npm start"}[k.PID], "/Users/user/wts/lane1")
	}
	server.PPID = 1
	s.Observe(now.Add(-100*time.Minute), []spawnorigin.Proc{agent, server})
	var qs []spawnorigin.Query
	for _, r := range rows {
		if r.ago > 0 {
			qs = append(qs, spawnorigin.Query{PID: r.pid, StartTime: now.Add(-r.ago)})
		}
	}
	return s.Answer(qs)
}

func ctReportOrphansCases() {
	rows, _ := ctReportOrphansRows()
	resp := ctReportOrphansStore(reportNow, rows)
	wire, err := json.Marshal(resp)
	if err != nil {
		panic(err)
	}
	resp.Resolve()
	darwin := &ctReportInput{OS: "darwin", Cwd: ctReportOrphansCwd, Exists: ctReportOrphansExists, PageSize: 4096, MemoryBytes: ctReportMemBytes,
		SelfPID: ctReportSelf, Origins: &ctReportOrigins{Response: wire}}
	ctMCPAddTool("tool-report-orphans-darwin", ctMCPSpec{
		Requests: ctReportCalls("orphans",
			`{"roots":["/Users/user/wts"]}`,
			`{"roots":["/Users/user/wts/lane1","/Users/user/repo"],"min_age":"0s"}`,
			`{"roots":["/Users/user/wts/lane2/.."],"min_age":"1h30m","no_daemon":true}`,
			`{"roots":["/Users/user/other","/nowhere"]}`),
		OS: hostos.Darwin, Host: darwin,
		Setup: ctReportOrphansDarwin(orphans.OriginSource{Response: resp}),
	})
	unavailable := *darwin
	unavailable.Origins = &ctReportOrigins{Response: json.RawMessage("{}"), Unavailable: "daemon origin lookup failed: boom"}
	ctMCPAddTool("tool-report-orphans-darwin-unavailable", ctMCPSpec{
		Requests: ctReportCalls("orphans", `{"roots":["/Users/user"],"min_age":"2m"}`),
		OS:       hostos.Darwin, Host: &unavailable,
		Setup: ctReportOrphansDarwin(orphans.OriginSource{Unavailable: "daemon origin lookup failed: boom"}),
	})
	linux := &ctReportInput{OS: "linux", Cwd: ctReportOrphansCwd, PageSize: 4096, SelfPID: ctReportSelf, Exists: ctReportOrphansExists,
		Origins: &ctReportOrigins{Response: json.RawMessage("{}"), Unavailable: "daemon origin lookup failed: boom"}}
	ctMCPAddTool("tool-report-orphans-linux", ctMCPSpec{
		Requests: ctReportCalls("orphans", `{"roots":["/Users/user"]}`, `{"roots":["/Users/user/wts"],"min_age":"30s"}`),
		Host:     linux, Setup: ctReportOrphansLinux(),
	})
	ctMCPAddTool("tool-report-orphans-errors", ctMCPSpec{
		Requests: ctReportCalls("orphans",
			`{}`, `{"roots":[]}`, `{"roots":["rel"]}`, ctReportManyRoots(33), `{"roots":["/w"],"min_age":"soon"}`, `{"roots":["/w"],"min_age":"-1s"}`,
			`{"roots":["/w"],"min_age":"5"}`, `{"roots":["/w"],"min_age":"1x"}`, `{"roots":["/w"],"min_age":7}`, `{"roots":["/w"],"no_daemon":"yes"}`,
			`{"roots":"/w"}`, `[1]`),
		Setup: func(t *testing.T, _ contracttest.Case, cols *Collectors, _ *Server) {
			cols.Reports.Orphans = func() orphans.ReportDeps {
				t.Error("a rejected call must not collect")
				return orphans.ReportDeps{}
			}
		},
	})
}

func ctReportOrphansDeps(t *testing.T, c contracttest.Case, host hostload.Host, opts func() process.CollectOptions, origins orphans.OriginSource, clk *ctReportClock) func() orphans.ReportDeps {
	root := filepath.Join(c.Dir, "root")
	fsys := ctReportFS{root: root}
	return func() orphans.ReportDeps {
		return orphans.ReportDeps{
			Procs: func(ctx context.Context) []process.Info { return process.CollectAll(ctx, opts()) },
			Cwds:  host.CwdsRaw,
			Stat: func(p string) error {
				if slices.Contains(ctReportOrphansExists, p) {
					return nil
				}
				_, err := os.Lstat(filepath.Join(root, filepath.FromSlash(p)))
				return err
			},
			Now:          clk.Now,
			Getwd:        func() (string, error) { return ctReportOrphansCwd, nil },
			Pid:          func() int { return ctReportSelf },
			Abs:          ctReportAbs(ctReportOrphansCwd),
			EvalSymlinks: fsys.EvalSymlinks,
			Roles:        orphans.ArgvRoles,
			Origins:      func(context.Context, []spawnorigin.Query) orphans.OriginSource { return origins },
		}
	}
}

func ctReportOrphansDarwin(origins orphans.OriginSource) ctReportSetup {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		ctReportUTC(t)
		ctReportWrite(t, filepath.Join(c.Dir, "root"), ctReportOrphansFiles())
		rows, cwds := ctReportOrphansRows()
		listing, comm := ctReportPS(reportNow, rows)
		fake := proc.NewFake()
		fake.OnExact("ps", strings.Fields(ctReportPSArgs), ctReportOK(listing))
		fake.OnExact("ps", strings.Fields(ctReportCommArgs), ctReportOK(comm))
		fake.OnExact("lsof", []string{"-a", "-d", "cwd", "-Fpn"}, proc.Response{Result: proc.Result{Stdout: []byte(ctReportLsof(cwds)), ExitCode: 1}})
		rec := ctReportRecorder(t, c, fake)
		clk := &ctReportClock{reportNow}
		host := hostload.Host{OS: hostos.Darwin, Runner: rec}
		cols.Reports.Orphans = ctReportOrphansDeps(t, c, host, func() process.CollectOptions { return ctReportDarwinOpts(rec, clk.Now, nil) }, origins, clk)
	}
}

func ctReportOrphansLinux() ctReportSetup {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		ctReportUTC(t)
		table := []ctReportProc{
			{1, 0, "init", []string{"/sbin/init"}, 500, 0, 10, 0, "/"},
			{100, 1, "bash", []string{"-bash"}, 120, 1, 360000, 1000, "/srv/work/lane1"},
			{110, 1, "node", []string{"node", "/srv/work/lane1/server.js"}, 9000, 2, 14000000, 1000, "/Users/user/wts/lane1/pkg"},
			{111, 110, "esbuild", []string{"esbuild", "--service"}, 100, 0, 14000100, 1000, "/Users/user/wts/lane1/pkg"},
			{120, 1, "tmux: server", []string{"tmux", "new"}, 50, 0, 15000000, 1000, "/Users/user/wts/lane1"},
			{130, 1, "python3", []string{"python3", "job.py"}, 700, 0, 16000000, 1001, "/Users/user/wts/lane2 (deleted)"},
			{140, 1, "make", []string{"make", "all"}, 80, 0, 17000000, 1000, "/Users/user/wts/gone (deleted)"},
			{150, 1, "daemon", []string{"/usr/sbin/daemon"}, 5, 0, 17100000, 0, "/Users/user/wts/lane1"},
			{ctReportSelf, 100, "spectra", []string{"spectra", "orphans"}, 10, 0, 17900000, 1000, "/Users/user/wts/lane1"},
		}
		root := filepath.Join(c.Dir, "root")
		files, links := ctReportTree(table, false, ctReportOrphansFiles())
		ctReportWrite(t, root, files)
		ctReportLinks(t, root, links)
		rec := ctReportRecorder(t, c, proc.NewFake())
		clk := &ctReportClock{reportNow}
		host := hostload.Host{OS: hostos.Linux, Runner: rec, Readlink: func(p string) (string, error) { return ctReportFS{root: root}.Readlink(p) }}
		cols.Reports.Orphans = ctReportOrphansDeps(t, c, host, func() process.CollectOptions {
			return ctReportLinuxOpts(rec, clk.Now, func() string { return root })
		}, orphans.OriginSource{Unavailable: "daemon origin lookup failed: boom"}, clk)
	}
}

// --- lineage -------------------------------------------------------------------------------

// ctReportProcs answers lineage's process snapshot from a replayed table.
type ctReportProcs struct {
	countingProcessCollector
	collect func(context.Context) []process.Info
}

func (p *ctReportProcs) CollectProcesses(ctx context.Context, _ process.CollectOptions) []process.Info {
	return p.collect(ctx)
}

func ctReportLineageCases() {
	darwin := &ctReportInput{OS: "darwin", PageSize: 4096, MemoryBytes: ctReportMemBytes, Details: ctReportDetailsJSON(ctReportDetails)}
	ctMCPAddTool("tool-report-lineage-darwin", ctMCPSpec{
		Requests: ctReportCalls("lineage", `{"pid":710}`, `{"pid":1}`, `{"pid":801}`, `{"pid":950}`, `{"pid":99999}`),
		OS:       hostos.Darwin, Host: darwin,
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
			ctReportUTC(t)
			rows, _ := ctReportDarwinLoadRows()
			// A process whose parent exited: reparented to launchd, so flagged.
			rows = append(rows, ctReportRow{950, 1, 0.0, 3000, 404000000, 501, "user", 3 * time.Hour, "/usr/bin/orphaned --serve", ""})
			listing, comm := ctReportPS(reportNow, rows)
			fake := proc.NewFake()
			fake.OnExact("ps", strings.Fields(ctReportPSArgs), ctReportOK(listing))
			fake.OnExact("ps", strings.Fields(ctReportCommArgs), ctReportOK(comm))
			rec := ctReportRecorder(t, c, fake)
			cols.Processes = &ctReportProcs{collect: func(ctx context.Context) []process.Info {
				return process.CollectAll(ctx, ctReportDarwinOpts(rec, func() time.Time { return reportNow }, ctReportDetails))
			}}
		},
	})
	linux := &ctReportInput{OS: "linux", PageSize: 4096}
	ctMCPAddTool("tool-report-lineage-linux", ctMCPSpec{
		Requests: ctReportCalls("lineage", `{"pid":101}`, `{"pid":111}`, `{"pid":4}`),
		Host:     linux,
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
			ctReportUTC(t)
			root := filepath.Join(c.Dir, "root")
			files, links := ctReportTree(ctReportLoadLinuxTable(), false, nil)
			ctReportWrite(t, root, files)
			ctReportLinks(t, root, links)
			rec := ctReportRecorder(t, c, proc.NewFake())
			cols.Processes = &ctReportProcs{collect: func(ctx context.Context) []process.Info {
				return process.CollectAll(ctx, ctReportLinuxOpts(rec, func() time.Time { return reportNow }, func() string { return root }))
			}}
		},
	})
	ctMCPAddTool("tool-report-lineage-errors", ctMCPSpec{
		Requests: ctReportCalls("lineage", `{}`, `{"pid":0}`, `{"pid":-3}`, `{"pid":"7"}`, `{"pid":1.5}`, `{"pid":null}`, `{"PID":5,"pid":"x"}`, `[1]`, `"x"`, `null`),
		Setup: func(t *testing.T, _ contracttest.Case, cols *Collectors, _ *Server) {
			cols.Processes = &ctReportProcs{collect: func(context.Context) []process.Info {
				t.Error("a rejected call must not collect")
				return nil
			}}
		},
	})
}

// --- devices -------------------------------------------------------------------------------

const (
	ctReportSDK     = "/Users/user/Library/Android/sdk"
	ctReportADB     = ctReportSDK + "/platform-tools/adb"
	ctReportAndroid = "/opt/android"
)

const ctReportADBOut = `* daemon not running; starting now at tcp:5037
* daemon started successfully
List of devices attached
emulator-5554          device product:sdk_gphone64_arm64 model:sdk_gphone64_arm64 device:emu64a transport_id:1
emulator-5556          device product:sdk_tablet model:Tablet device:emu_tab transport_id:2
emulator-5558          offline transport_id:3
emulator-5560          device model:Wear transport_id:4
192.168.1.20:5555      device product:panther model:Pixel_7 device:panther transport_id:5
adb-28141FDH200ABC-x1y2z3._adb-tls-connect._tcp device product:oriole model:Pixel_6 device:oriole transport_id:6
R58M123ABC             unauthorized usb:1-1 transport_id:7
lonely

`

const ctReportSimctl = `{
  "devices" : {
    "com.apple.CoreSimulator.SimRuntime.iOS-17-2" : [
      {"udid" : "` + ctReportSimUDID + `", "name" : "iPhone 15", "state" : "Booted", "isAvailable" : true},
      {"udid" : "0A0B0C0D-9999-8888-7777-666655554444", "name" : "iPhone SE (3rd generation)", "state" : "Shutdown"}
    ],
    "com.apple.CoreSimulator.SimRuntime.watchOS-10-2" : [
      {"udid" : "FFFF0000-1111-2222-3333-444455556666", "name" : "Apple Watch Series 9 (45mm)", "state" : "Booted"}
    ],
    "com.apple.CoreSimulator.SimRuntime.tvOS-17-2" : []
  }
}
`

func ctReportDevicesCases() {
	env := map[string]string{"PATH": "/usr/local/bin:" + ctReportSDK + "/platform-tools:/usr/bin", "HOME": "/Users/user"}
	darwin := &ctReportInput{OS: "darwin", PageSize: 4096, MemoryBytes: ctReportMemBytes, Env: env}
	ctMCPAddTool("tool-report-devices-darwin", ctMCPSpec{
		Requests: ctReportCalls("devices", `{}`, `{"roots":["/Users/user/wts/lane1","/Users/user/wts/lane2/"]}`, `{"all_simulators":true}`),
		OS:       hostos.Darwin, Host: darwin,
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
			ctReportUTC(t)
			root := filepath.Join(c.Dir, "root")
			ctReportWrite(t, root, map[string]string{
				strings.TrimPrefix(ctReportADB, "/"): "#!/bin/sh\n",
				"usr/bin/xcrun":                      "#!/bin/sh\n",
			})
			ctReportExecs(t, root, []string{ctReportADB, "/usr/bin/xcrun"})
			rows, cwds := ctReportDarwinLoadRows()
			cwds[820] = "/Users/user/wts/lane2"
			rows = append(rows,
				ctReportRow{820, 1, 0.5, 8000, 405000000, 501, "user", 4 * time.Minute, ctReportSDK + "/emulator/emulator @Tablet -ports 5556,5557", ""},
				ctReportRow{821, 820, 40.0, 2100000, 450000000, 501, "user", 4 * time.Minute, ctReportSDK + "/emulator/qemu/darwin-aarch64/qemu-system-aarch64 -avd Tablet -ports 5556,5557", ""},
				ctReportRow{830, 1, 0.0, 9000, 405000000, 501, "user", 3 * time.Hour, ctReportSDK + "/emulator/qemu/darwin-aarch64/qemu-system-aarch64 -avd Wear -port=5560", ""},
				ctReportRow{850, 1, 0.1, 4000, 404000000, 501, "user", 5 * time.Hour, ctReportADB + " -L tcp:5037 fork-server server --reply-fd 4", ""})
			listing, comm := ctReportPS(reportNow, rows)
			fake := proc.NewFake()
			fake.OnExact("ps", strings.Fields(ctReportPSArgs), ctReportOK(listing))
			fake.OnExact("ps", strings.Fields(ctReportCommArgs), ctReportOK(comm))
			fake.OnExact("lsof", []string{"-a", "-d", "cwd", "-Fpn"}, ctReportOK(ctReportLsof(cwds)))
			fake.OnExact(ctReportADB, []string{"devices", "-l"}, ctReportOK(ctReportADBOut))
			fake.OnExact(ctReportADB, []string{"-s", "emulator-5554", "emu", "avd", "name"}, ctReportOK("Pixel_7\r\nOK\r\n"))
			fake.OnExact(ctReportADB, []string{"-s", "emulator-5558", "emu", "avd", "name"}, ctReportOK("KO: unknown command\n"))
			fake.OnExact("/usr/bin/xcrun", []string{"simctl", "list", "devices", "booted", "--json"}, ctReportOK(ctReportSimctl))
			fake.OnExact("/usr/bin/xcrun", []string{"simctl", "list", "devices", "--json"}, ctReportOK(ctReportSimctl))
			rec := ctReportRecorder(t, c, fake)
			cols.Reports.Devices = func() devices.Options {
				return devices.Options{
					OS: hostos.Darwin, Runner: rec,
					Procs: func(ctx context.Context) []process.Info {
						return process.CollectAll(ctx, ctReportDarwinOpts(rec, func() time.Time { return reportNow }, nil))
					},
					Cwds:     hostload.Host{OS: hostos.Darwin, Runner: rec}.Cwds,
					LookPath: ctReportLookPath(root, env),
					Getenv:   func(k string) string { return env[k] },
					Stat:     func(p string) (os.FileInfo, error) { return os.Stat(filepath.Join(root, p)) },
					Now:      func() time.Time { return reportNow },
				}
			}
		},
	})
	linuxEnv := map[string]string{"PATH": "/usr/bin", "ANDROID_SDK_ROOT": ctReportAndroid}
	linux := &ctReportInput{OS: "linux", PageSize: 4096, Env: linuxEnv}
	ctMCPAddTool("tool-report-devices-linux", ctMCPSpec{
		Requests: ctReportCalls("devices", `{}`, `{"roots":["/home/user/wts/lane1"],"start_adb":true}`),
		Host:     linux,
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
			ctReportUTC(t)
			root := filepath.Join(c.Dir, "root")
			table := append(ctReportLoadLinuxTable(),
				ctReportProc{150, 1, "adb", []string{ctReportAndroid + "/platform-tools/adb", "-L", "tcp:5037", "fork-server", "server"}, 10, 0, 16000000, 1000, "/"},
				ctReportProc{112, 110, "qemu-system-x86", []string{ctReportAndroid + "/emulator/qemu/linux-x86_64/qemu-system-x86_64", "-avd", "Pixel_7", "-port", "5554"}, 10, 0, 16000020, 1000, "/"})
			files, links := ctReportTree(table, false, map[string]string{"opt/android/platform-tools/adb": "not marked executable\n"})
			ctReportWrite(t, root, files)
			ctReportLinks(t, root, links)
			fake := proc.NewFake()
			fake.OnExact(ctReportAndroid+"/platform-tools/adb", []string{"devices", "-l"},
				ctReportOK("List of devices attached\nemulator-5554\tdevice product:sdk_gphone64_x86_64 model:sdk_gphone64_x86_64 device:emu64x transport_id:1\n"))
			rec := ctReportRecorder(t, c, fake)
			cols.Reports.Devices = func() devices.Options {
				return devices.Options{
					OS: hostos.Linux, Runner: rec,
					Procs: func(ctx context.Context) []process.Info {
						return process.CollectAll(ctx, ctReportLinuxOpts(rec, func() time.Time { return reportNow }, func() string { return root }))
					},
					Cwds:     hostload.Host{OS: hostos.Linux, Runner: rec, Readlink: func(p string) (string, error) { return ctReportFS{root: root}.Readlink(p) }}.Cwds,
					LookPath: ctReportLookPath(root, linuxEnv),
					Getenv:   func(k string) string { return linuxEnv[k] },
					Stat:     func(p string) (os.FileInfo, error) { return os.Stat(filepath.Join(root, p)) },
					Now:      func() time.Time { return reportNow },
				}
			}
		},
	})
	ctMCPAddTool("tool-report-devices-errors", ctMCPSpec{
		Requests: ctReportCalls("devices", `{"roots":["rel"]}`, ctReportManyRoots(33), `{"start_adb":"yes"}`, `{"roots":"x"}`, `{"all_simulators":1}`, `[1]`, `"x"`),
		Setup: func(t *testing.T, _ contracttest.Case, cols *Collectors, _ *Server) {
			cols.Reports.Devices = func() devices.Options {
				t.Error("a rejected call must not collect")
				return devices.Options{}
			}
		},
	})
}

// ctReportExecs marks files executable (or checks they are).
func ctReportExecs(t *testing.T, root string, names []string) {
	t.Helper()
	for _, name := range names {
		path := filepath.Join(root, filepath.FromSlash(name))
		if *contracttest.Update {
			if err := os.Chmod(path, 0o755); err != nil { // #nosec G302 -- fixture executable
				t.Fatal(err)
			}
			continue
		}
		fi, err := os.Stat(path)
		if err != nil || fi.Mode()&0o111 == 0 {
			t.Fatalf("%s: not executable (rewrite it with -contract-update)", path)
		}
	}
}

// ctReportLookPath is exec.LookPath over a case's root/ tree and PATH.
func ctReportLookPath(root string, env map[string]string) func(string) (string, error) {
	isExec := func(p string) bool {
		fi, err := os.Stat(filepath.Join(root, p))
		return err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0
	}
	return func(file string) (string, error) {
		if strings.Contains(file, "/") {
			if isExec(file) {
				return file, nil
			}
			return "", errors.New("not found")
		}
		for _, dir := range filepath.SplitList(env["PATH"]) {
			if dir == "" {
				dir = "."
			}
			p := filepath.Join(dir, file)
			if isExec(p) {
				if !filepath.IsAbs(p) {
					return "", errors.New("relative path")
				}
				return p, nil
			}
		}
		return "", errors.New("executable file not found in $PATH")
	}
}

// --- owner ---------------------------------------------------------------------------------

func ctReportOwnerFinder(t *testing.T, c contracttest.Case, cols *Collectors, kind hostos.Kind, euid int, rec proc.Runner, opts func() process.CollectOptions) {
	root := filepath.Join(c.Dir, "root")
	finder := owner.Finder{
		OS: kind, Runner: rec, FS: ctReportFS{root: root},
		IsRoot: func() bool { return euid == 0 }, UID: func() int { return euid }, SelfPID: func() int { return ctReportSelf },
		Procs: func(ctx context.Context) []process.Info { return process.CollectAll(ctx, opts()) },
	}
	cols.Reports.Find, cols.Reports.Under = finder.Find, finder.Under
}

func ctReportOwnerDarwin(euid int, cwds string) ctReportSetup {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		ctReportUTC(t)
		ctReportWrite(t, filepath.Join(c.Dir, "root"), map[string]string{
			"Users/user/wts/lane1/pkg/out.log": "log\n",
			"Users/user/wts/lane2/cli.js":      "js\n",
			"Users/user/wts/lane 3/.keep":      "",
			"Users/user/empty/.keep":           "",
			"Users/user/notdir":                "file\n",
		})
		rows, _ := ctReportDarwinLoadRows()
		listing, comm := ctReportPS(reportNow, rows)
		fake := proc.NewFake()
		fake.OnExact("ps", strings.Fields(ctReportPSArgs), ctReportOK(listing))
		fake.OnExact("ps", strings.Fields(ctReportCommArgs), ctReportOK(comm))
		fake.OnExact("lsof", []string{"-nP", "-iTCP:8080", "-F", "pcLfatnPT"}, ctReportOK(
			"p710\ncgo\nLuser\nf12\ntIPv4\nPTCP\nn*:8080\nTST=LISTEN\nTQR=0\n"+
				"p730\ncnode\nLuser\nf14\ntIPv4\nPTCP\nn127.0.0.1:5555->127.0.0.1:8080\nTST=ESTABLISHED\n"+
				"f15\ntIPv4\nPTCP\nn127.0.0.1:8080->127.0.0.1:5556\nTST=ESTABLISHED\n"))
		fake.OnExact("lsof", []string{"-nP", "-iUDP:8080", "-F", "pcLfatnPT"}, proc.Response{Result: proc.Result{ExitCode: 1}})
		fake.OnExact("lsof", []string{"-nP", "-iTCP:9999", "-F", "pcLfatnPT"}, proc.Response{Result: proc.Result{ExitCode: 1}})
		fake.OnExact("lsof", []string{"-nP", "-iUDP:9999", "-F", "pcLfatnPT"}, proc.Response{Result: proc.Result{ExitCode: 1}})
		fake.OnExact("lsof", []string{"-nP", "-iUDP:5353", "-F", "pcLfatnPT"}, ctReportOK("p88\ncmDNSResponder\nLroot\nf7\ntIPv6\nPUDP\nn[::1]:5353\n"))
		fake.OnExact("lsof", []string{"-nP", "-iTCP:5353", "-F", "pcLfatnPT"}, proc.Response{Result: proc.Result{ExitCode: 1}})
		fake.OnExact("lsof", []string{"-nP", "-iTCP:7070", "-F", "pcLfatnPT"}, ctReportFail(1, "lsof: WARNING: boom\n"))
		fake.OnExact("lsof", []string{"-nP", "-iUDP:7070", "-F", "pcLfatnPT"}, proc.Response{Result: proc.Result{ExitCode: 1}})
		fake.OnExact("lsof", []string{"-nP", "-F", "pcLfatn", "--", "/Users/user/wts/lane1/pkg/out.log"}, ctReportOK(
			"p710\ncgo\nLuser\nf3\nau\ntREG\nn/Users/user/wts/lane1/pkg/out.log\n"+
				"f4\nar\ntREG\nn/Users/user/wts/lane1/pkg/other.log\n"+
				"p720\ncclang\nLuser\nftxt\ntREG\nn/Users/user/wts/lane1/pkg/out.log\nf9w\naw\ntREG\nn/Users/user/wts/lane1/pkg/out.log\n"+
				"p730\ncnode\nLuser\nfcwd\ntDIR\nn/Users/user/wts/lane1/pkg/out.log\n"))
		fake.OnExact("lsof", []string{"-w", "-nP", "-a", "-d", "cwd", "-FpRcn"}, ctReportOK(cwds))
		rec := ctReportRecorder(t, c, fake)
		ctReportOwnerFinder(t, c, cols, hostos.Darwin, euid, rec, func() process.CollectOptions {
			return ctReportDarwinOpts(rec, func() time.Time { return reportNow }, nil)
		})
	}
}

// ctReportOwnerCwds is the cwd table the macOS --under calls read: two
// lanes, a path with a space, an escaped one, and a pid the process table
// does not list.
func ctReportOwnerCwds() string {
	cwds := map[int]string{
		1: "/", 700: "/Users/user/wts/lane1", 710: "/Users/user/wts/lane1/pkg", 720: "/Users/user/wts/lane1/pkg/build",
		730: "/Users/user/wts/lane2", 650: "/Users/user", 800: "/Users/user/wts/lane 3", 801: "/Users/user/wts/lane\\\\x203",
		ctReportSelf: "/Users/user/wts/lane1", 777: "/Users/user/wts/lane2/pkg",
	}
	return ctReportLsofCwd(cwds, map[int]int{777: 700}, map[int]string{777: "ghost"})
}

func ctReportOwnerCases() {
	darwin := func(euid int) *ctReportInput {
		return &ctReportInput{OS: "darwin", PageSize: 4096, MemoryBytes: ctReportMemBytes, Euid: euid, SelfPID: ctReportSelf, Cwd: "/srv/work"}
	}
	ctMCPAddTool("tool-report-owner-darwin", ctMCPSpec{
		Requests: ctReportCalls("owner",
			`{"target":":8080"}`, `{"target":"700"}`, `{"target":"99999"}`, `{"target":"/Users/user/wts/lane1/pkg/out.log"}`,
			`{"target":":9999"}`, `{"target":"tcp:7070"}`,
			`{"under":["/Users/user/wts/lane1","/Users/user/wts/lane2"]}`, `{"under":["/Users/user/empty"]}`),
		OS: hostos.Darwin, Host: darwin(501), Setup: ctReportOwnerDarwin(501, ctReportOwnerCwds()),
	})
	ctMCPAddTool("tool-report-owner-darwin-root", ctMCPSpec{
		Requests: ctReportCalls("owner", `{"target":"udp:5353"}`, `{"target":" tcp:8080 "}`, `{"under":["/Users/user/wts/lane 3","/Users/user/wts/lane2/../lane1"]}`, `{"under":["/Users/user/empty"]}`),
		OS:       hostos.Darwin, Host: darwin(0), Setup: ctReportOwnerDarwin(0, ctReportOwnerCwds()),
	})
	linuxIn := &ctReportInput{OS: "linux", PageSize: 4096, Euid: 1000, SelfPID: ctReportSelf, Cwd: "/srv/work"}
	ctMCPAddTool("tool-report-owner-linux", ctMCPSpec{
		Requests: ctReportCalls("owner", `{"target":"/srv/data/db.sqlite"}`, `{"target":"101"}`, `{"target":"/srv/run/app.sock"}`, `{"under":["/home/user/wts/lane1"]}`, `{"target":"/srv/missing"}`),
		Host:     linuxIn,
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
			ctReportUTC(t)
			root := filepath.Join(c.Dir, "root")
			files, links := ctReportTree(ctReportLoadLinuxTable(), false, map[string]string{
				"srv/data/db.sqlite": "db\n",
				"srv/run/app.sock":   "sock\n",
				"proc/101/fdinfo/3":  "pos:\t0\nflags:\t0100002\nmnt_id:\t1\n",
				"proc/102/fdinfo/7":  "pos:\t0\nflags:\t0100000\n",
				"proc/101/fdinfo/4":  "flags:\t02000000\n",
				"proc/net/unix":      "Num       RefCount Protocol Flags    Type St Inode Path\n0000: 00000002 00000000 00010000 0001 01 777 /srv/run/app.sock\n0001: 00000002 00000000 00010000 0001 01 778 /srv/run/other.sock\n",
			})
			for k, v := range map[string]string{
				"proc/101/fd/3": "/srv/data/db.sqlite",
				"proc/101/fd/4": "socket:[777]",
				"proc/102/fd/7": "/srv/data/db.sqlite",
				"proc/102/exe":  "/usr/bin/node",
			} {
				links[k] = v
			}
			ctReportWrite(t, root, files)
			ctReportLinks(t, root, links)
			rec := ctReportRecorder(t, c, proc.NewFake())
			ctReportOwnerFinder(t, c, cols, hostos.Linux, 1000, rec, func() process.CollectOptions {
				return ctReportLinuxOpts(rec, func() time.Time { return reportNow }, func() string { return root })
			})
		},
	})
	ctMCPAddTool("tool-report-owner-errors", ctMCPSpec{
		Requests: ctReportCalls("owner",
			`{}`, `{"target":""}`, `{"target":":80","under":["/w"]}`, `{"under":[]}`, `{"target":"./x"}`, `{"target":"x/y"}`, `{"target":"garbage"}`,
			`{"target":":0"}`, `{"target":":99999"}`, `{"target":"tcp:x"}`, `{"target":"0"}`, `{"target":"-5"}`, `{"target":"  "}`,
			`{"under":["rel"]}`, `{"under":["/ok",""]}`, ctReportManyUnder(33), `{"target":5}`, `{"under":"x"}`, `{"under":[1]}`, `[1]`, `"x"`),
		Setup: func(t *testing.T, _ contracttest.Case, cols *Collectors, _ *Server) {
			cols.Reports.Find = func(context.Context, owner.Target) (owner.Result, error) {
				t.Error("a rejected call must not look anything up")
				return owner.Result{}, nil
			}
			cols.Reports.Under = func(context.Context, []string) (owner.UnderResult, error) {
				t.Error("a rejected call must not look anything up")
				return owner.UnderResult{}, nil
			}
		},
	})
}

func ctReportManyUnder(n int) string {
	return strings.Replace(ctReportManyRoots(n), `"roots"`, `"under"`, 1)
}

// --- spawns --------------------------------------------------------------------------------

// ctReportSpawnsBase is the table every trace starts from: launchd, a shell and
// an unrelated process; the process running spectra is added where a scope is
// wanted.
func ctReportSpawnsBase() []ctReportRow {
	return []ctReportRow{
		{1, 0, 0.6, 20480, 420000, 0, "root", 72 * time.Hour, "/sbin/launchd", "/sbin/launchd"},
		{100, 1, 0.2, 6100, 408000000, 501, "user", time.Hour, "-zsh", "-zsh"},
		{300, 1, 0.1, 5000, 404000000, 501, "user", 30 * time.Minute, "/usr/bin/unrelated", ""},
	}
}

func ctReportWith(rows []ctReportRow, more ...ctReportRow) []ctReportRow {
	return append(append([]ctReportRow{}, rows...), more...)
}

// ctReportSpawnsRender is how long after the clock starts a table is rendered:
// a row dated 9s ago began one second into the trace.
const ctReportSpawnsRender = 10 * time.Second

func ctReportSpawnsCases() {
	row := func(pid, ppid int, ago time.Duration, cmd string) ctReportRow {
		return ctReportRow{pid, ppid, 0.1, 1000, 400000000, 501, "user", ago, cmd, ""}
	}
	base := ctReportSpawnsBase()
	snaps := [][]ctReportRow{
		base,
		ctReportWith(base, row(200, 100, 9*time.Second, "/usr/bin/make all"), row(210, 200, 8*time.Second, "/bin/sh -c cc")),
		ctReportWith(base, row(200, 100, 9*time.Second, "/usr/bin/make all"), row(211, 200, 7*time.Second, "/usr/bin/cc -c a.c")),
		ctReportWith(base),
	}
	darwin := &ctReportInput{OS: "darwin", PageSize: 4096, SelfPID: ctReportSelf, StepMS: 1000}
	ctMCPAddTool("tool-report-spawns-darwin", ctMCPSpec{
		// Rendered at T+10s, so the two make children start one and two seconds in.
		Requests: ctReportCalls("spawns",
			`{"duration_seconds":4,"interval_millis":1000}`,
			`{"pid":4242,"duration_seconds":2,"interval_millis":1000}`),
		OS: hostos.Darwin, Host: darwin, Setup: ctReportSpawns(snaps, time.Second),
	})
	ctMCPAddTool("tool-report-spawns-darwin-scoped", ctMCPSpec{
		Requests: ctReportCalls("spawns", `{"pid":100,"duration_seconds":3,"interval_millis":1000}`),
		OS:       hostos.Darwin, Host: darwin, Setup: ctReportSpawns(snaps[1:], time.Second),
	})
	ctMCPAddTool("tool-report-spawns-errors", ctMCPSpec{
		Requests: ctReportCalls("spawns",
			`{"duration_seconds":31}`, `{"duration_seconds":0}`, `{"duration_seconds":-1}`, `{"interval_millis":49}`, `{"interval_millis":10}`,
			`{"duration_seconds":1,"interval_millis":2000}`, `{"pid":-1}`, `{"interval_millis":9223372036855}`,
			`{"pid":"x"}`, `{"duration_seconds":"3"}`, `{"duration_seconds":2.5}`, `{"interval_millis":true}`, `[1]`, `"x"`),
		Setup: func(t *testing.T, _ contracttest.Case, cols *Collectors, _ *Server) {
			cols.Reports.Spawns = func() spawntrace.Deps {
				t.Error("a rejected call must not trace")
				return spawntrace.Deps{}
			}
		},
	})
}

// ctReportSpawns polls the tables in order, one per collection; each poll
// moves the clock by step and queues the tick the next poll waits for.
func ctReportSpawns(snaps [][]ctReportRow, step time.Duration) ctReportSetup {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		ctReportUTC(t)
		render := reportNow.Add(ctReportSpawnsRender)
		var psOut, commOut []proc.Response
		for _, s := range snaps {
			ps, comm := ctReportPS(render, s)
			psOut = append(psOut, ctReportOK(ps))
			commOut = append(commOut, ctReportOK(comm))
		}
		seq := newCtReportSeq(proc.NewFake())
		seq.on("ps", strings.Fields(ctReportPSArgs), psOut...)
		seq.on("ps", strings.Fields(ctReportCommArgs), commOut...)
		rec := ctReportRecorder(t, c, seq)
		clk := &ctReportClock{reportNow}
		ticks := make(chan time.Time, 100)
		n := 0
		cols.Reports.Spawns = func() spawntrace.Deps {
			return spawntrace.Deps{
				Collect: func(ctx context.Context) []process.Info {
					n++
					clk.t = clk.t.Add(step)
					opts := ctReportDarwinOpts(rec, func() time.Time { return reportNow }, nil)
					opts.DetailCollector = func([]process.Info) map[int]process.Details { return nil }
					opts.MemoryBytes = func() uint64 { return 0 }
					procs := process.CollectAll(ctx, opts)
					ticks <- time.Time{} // the tick the next poll waits for
					return procs
				},
				Ticker:  func(time.Duration) (<-chan time.Time, func()) { return ticks, func() {} },
				Clock:   clockFunc(clk.Now),
				SelfPID: ctReportSelf,
			}
		}
	}
}

// clockFunc is a clock.Clock over a function.
type clockFunc func() time.Time

func (f clockFunc) Now() time.Time { return f() }

// --- idle ----------------------------------------------------------------------------------

const ctReportIdleCwd = "/Users/user/wts/lane1"

func ctReportIdleRows() []ctReportRow {
	return []ctReportRow{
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
		{ctReportSelf, 700, 0.5, 30000, 404000000, 501, "user", time.Minute, "spectra idle", ""},
	}
}

func ctReportIdleCwds() map[int]string {
	return map[int]string{
		1: "/", 650: "/", 700: "/Users/user", 20: "/Users/user/wts/lane1", 21: "/Users/user/wts/lane1/sub", 30: "/Users/user/wts/lane1",
		31: "/tmp", 40: "/Users/user/wts/lane1", 50: "/Users/user/wts/lane1", 70: "/Users/user/wts/lane1", 71: "/Users/user/wts/lane1",
		90: "/Users/user/wts/lane2", ctReportSelf: "/Users/user/wts/lane1",
	}
}

func ctReportIdleFiles() map[string]string {
	return map[string]string{
		"Users/user/wts/lane1/sub/.keep": "",
		"Users/user/wts/lane2/.keep":     "",
		"Users/user/notdir":              "file\n",
		"srv/work/lane1/.keep":           "",
	}
}

func ctReportIdleCases() {
	darwin := &ctReportInput{OS: "darwin", PageSize: 4096, MemoryBytes: ctReportMemBytes, Euid: 501, SelfPID: ctReportSelf, Cwd: ctReportIdleCwd}
	ctMCPAddTool("tool-report-idle-darwin", ctMCPSpec{
		Requests: ctReportCalls("idle",
			`{"roots":["/Users/user/wts/lane1","/Users/user/wts/lane2"],"min_age":"10m"}`,
			`{"pids":[20,31,555],"min_age":"0s","window":"2s"}`,
			`{"roots":["/Users/user/wts/lane2"],"pids":[30],"min_age":"1m","max_cpu":5}`,
			`{"roots":["/Users/user/wts/lane1"],"max_cpu":0.05,"window":"30s"}`,
			`{"roots":["/Users/user/gone"]}`, `{"roots":["/Users/user/notdir"]}`),
		OS: hostos.Darwin, Host: darwin, Setup: ctReportIdleDarwin(false),
	})
	ctMCPAddTool("tool-report-idle-darwin-ps-error", ctMCPSpec{
		Requests: ctReportCalls("idle", `{"roots":["/Users/user/wts/lane1"]}`),
		OS:       hostos.Darwin, Host: darwin, Setup: ctReportIdleDarwin(true),
	})
	linux := &ctReportInput{OS: "linux", PageSize: 4096, Euid: 1000, SelfPID: ctReportSelf, Cwd: ctReportIdleCwd, Window: true}
	ctMCPAddTool("tool-report-idle-linux", ctMCPSpec{
		Requests: ctReportCalls("idle", `{"roots":["/Users/user/wts/lane1"],"window":"2s","min_age":"10m"}`),
		Host:     linux, Setup: ctReportIdleLinux(),
	})
	ctMCPAddTool("tool-report-idle-errors", ctMCPSpec{
		Requests: ctReportCalls("idle",
			`{}`, `{"roots":[]}`, `{"roots":["rel"]}`, ctReportManyRoots(33), `{"pids":[1],"window":"31s"}`, `{"pids":[1],"window":"10ms"}`,
			`{"pids":[1],"window":"-5s"}`, `{"pids":[1],"max_cpu":0}`, `{"pids":[1],"max_cpu":-1}`, `{"pids":[0]}`, `{"pids":[1,-2]}`,
			`{"pids":[1],"min_age":"x"}`, `{"pids":[1],"min_age":"-1s"}`, `{"pids":[1],"window":"1h"}`, `{"pids":[1],"window":"soon"}`,
			`{"pids":"1"}`, `{"pids":[1.5]}`, `{"roots":"/w"}`, `{"min_age":5}`, `{"max_cpu":"1"}`, `{"window":1}`, `[1]`, `"x"`),
		Setup: func(t *testing.T, _ contracttest.Case, cols *Collectors, _ *Server) {
			cols.Reports.Idle = func() idle.ReportDeps {
				t.Error("a rejected call must not sample")
				return idle.ReportDeps{}
			}
		},
	})
}

// ctReportIdleDarwin samples CPU twice (ps times differ) and reads cwds and
// wait evidence from lsof.
func ctReportIdleDarwin(psFails bool) ctReportSetup {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		ctReportUTC(t)
		ctReportWrite(t, filepath.Join(c.Dir, "root"), ctReportIdleFiles())
		listing, comm := ctReportPS(reportNow, ctReportIdleRows())
		fake := proc.NewFake()
		fake.OnExact("ps", strings.Fields(ctReportPSArgs), ctReportOK(listing))
		fake.OnExact("ps", strings.Fields(ctReportCommArgs), ctReportOK(comm))
		seq := newCtReportSeq(fake)
		pt := []string{"-axo", "pid=,time="}
		if psFails {
			seq.on("ps", pt, ctReportFail(1, "ps: boom\n"))
		} else {
			seq.on("ps", pt,
				ctReportOK("    1 5:00.00\n  650 0:30.00\n  700 0:10.00\n   20 0:01.00\n   21 0:02.00\n   30 1:00.00\n   31 0:05.00\n   40 0:00.00\n   70 0:03.00\n   90 0:10.00\n 4242 0:00.50\n"),
				ctReportOK("    1 5:00.01\n  650 0:30.00\n  700 0:10.00\n   20 0:01.00\n   21 0:02.01\n   30 1:00.00\n   31 0:09.00\n   40 0:00.00\n   70 0:03.00\n   71 0:00.10\n   90 0:10.00\n 4242 0:00.50\nbad row\n"))
		}
		fake.OnExact("lsof", []string{"-w", "-nP", "-a", "-d", "cwd", "-FpRcn"}, ctReportOK(ctReportLsofCwd(ctReportIdleCwds(), nil, nil)))
		fake.OnExact("lsof", []string{"-w", "-nP", "-p", "20,21,90", "-Fpn"}, proc.Response{Result: proc.Result{ExitCode: 1, Stdout: []byte(
			"p20\nfcwd\nn/Users/user/wts/lane1\nf5\nn/Users/user/wts/lane1/slot.lock\nf6\nn/Users/user/wts/lane1/slot.lock\np21\nf3\nn/usr/lib/libclock.dylib\np90\nf4\nn/Users/user/wts/lane2/.holder.lock\n")}})
		rec := ctReportRecorder(t, c, seq)
		clk := &ctReportClock{reportNow}
		root := filepath.Join(c.Dir, "root")
		cols.Reports.Idle = func() idle.ReportDeps {
			fsys := ctReportFS{root: root}
			finder := owner.Finder{OS: hostos.Darwin, Runner: rec, FS: fsys, IsRoot: func() bool { return false }, UID: func() int { return 501 }, SelfPID: func() int { return ctReportSelf }}
			sampler := idle.HostSampler{
				OS: hostos.Darwin, Runner: rec,
				Collect: func(ctx context.Context) []process.Info {
					return process.CollectAll(ctx, ctReportDarwinOpts(rec, clk.Now, nil))
				},
				Now:   clk.Now,
				Sleep: func(_ context.Context, d time.Duration) { clk.t = clk.t.Add(d) },
			}
			reader := idle.WaitReader{OS: hostos.Darwin, Runner: rec}
			return ctReportIdleDeps(sampler, reader, finder, fsys, clk)
		}
	}
}

func ctReportIdleDeps(sampler idle.HostSampler, reader idle.WaitReader, finder owner.Finder, fsys ctReportFS, clk *ctReportClock) idle.ReportDeps {
	return idle.ReportDeps{
		Sample: sampler.Sample,
		Cwds: func(ctx context.Context, procs []process.Info) (map[int]string, bool, error) {
			return finder.Cwds(ctx, procs)
		},
		Waits:        reader.Read,
		Under:        func(cwd string, roots []string) bool { return finder.NewCwdMatcher().Under(cwd, roots) },
		Stat:         fsys.Stat,
		Now:          clk.Now,
		Pid:          func() int { return ctReportSelf },
		Getwd:        func() (string, error) { return ctReportIdleCwd, nil },
		Abs:          ctReportAbs(ctReportIdleCwd),
		EvalSymlinks: fsys.EvalSymlinks,
	}
}

func ctReportIdleLinux() ctReportSetup {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		ctReportUTC(t)
		table := []ctReportProc{
			{1, 0, "init", []string{"/sbin/init"}, 500, 0, 10, 0, "/"},
			{100, 1, "bash", []string{"-bash"}, 120, 1, 360000, 1000, "/srv/work/lane1"},
			{110, 100, "slot", []string{"slot", "run"}, 1000, 0, 14000000, 1000, "/Users/user/wts/lane1"},
			{111, 110, "slot", []string{"slot", "wait"}, 500, 0, 14000100, 1000, "/Users/user/wts/lane1/sub"},
			{120, 100, "build", []string{"build", "all"}, 1000, 400, 14100000, 1000, "/Users/user/wts/lane1"},
			{130, 100, "young", []string{"young"}, 10, 0, 17999000, 1000, "/Users/user/wts/lane1"},
			{140, 100, "spawner", []string{"spawner"}, 200, 0, 14200000, 1000, "/Users/user/wts/lane1"},
			{141, 140, "sh", []string{"sh", "-c", "step"}, 1, 0, 17999600, 1000, "/Users/user/wts/lane1"},
			{ctReportSelf, 100, "spectra", []string{"spectra", "idle"}, 10, 1, 17900000, 1000, "/Users/user/wts/lane1"},
		}
		extra := ctReportIdleFiles()
		extra["proc/110/wchan"] = "futex_wait_queue\n"
		extra["proc/111/wchan"] = "0"
		beforeDir, rootDir := filepath.Join(c.Dir, "before"), filepath.Join(c.Dir, "root")
		for dir, second := range map[string]bool{beforeDir: false, rootDir: true} {
			files, links := ctReportTree(table, second, extra)
			links["proc/110/fd/3"] = "/Users/user/wts/lane1/.slot.lock"
			links["proc/110/fd/4"] = "/Users/user/wts/lane1/build.log"
			links["proc/111/fd/0"] = "pipe:[1]"
			ctReportWrite(t, dir, files)
			ctReportLinks(t, dir, links)
		}
		rec := ctReportRecorder(t, c, proc.NewFake())
		clk := &ctReportClock{reportNow}
		phase := beforeDir
		cols.Reports.Idle = func() idle.ReportDeps {
			phase = beforeDir
			fsys := func() ctReportFS { return ctReportFS{root: phase} }
			finder := owner.Finder{OS: hostos.Linux, Runner: rec, FS: ctReportDynFS{fsys}, IsRoot: func() bool { return false }, UID: func() int { return 1000 }, SelfPID: func() int { return ctReportSelf }}
			sampler := idle.HostSampler{
				OS: hostos.Linux, Runner: rec,
				Collect: func(ctx context.Context) []process.Info {
					return process.CollectAll(ctx, ctReportLinuxOpts(rec, clk.Now, func() string { return phase }))
				},
				Now: clk.Now,
				Sleep: func(_ context.Context, d time.Duration) {
					clk.t = clk.t.Add(d)
					phase = rootDir
				},
				ReadFile: func(p string) ([]byte, error) { return fsys().ReadFile(p) },
			}
			reader := idle.WaitReader{OS: hostos.Linux, Runner: rec,
				ReadFile: func(p string) ([]byte, error) { return fsys().ReadFile(p) },
				ReadDir:  func(p string) ([]os.DirEntry, error) { return fsys().ReadDir(p) },
				Readlink: func(p string) (string, error) { return fsys().Readlink(p) }}
			return ctReportIdleDeps(sampler, reader, finder, ctReportFS{root: rootDir}, clk)
		}
	}
}

// ctReportDynFS is an owner.FS over the tree a CPU window is on.
type ctReportDynFS struct{ cur func() ctReportFS }

func (d ctReportDynFS) ReadDir(p string) ([]os.DirEntry, error) { return d.cur().ReadDir(p) }
func (d ctReportDynFS) Readlink(p string) (string, error)       { return d.cur().Readlink(p) }
func (d ctReportDynFS) ReadFile(p string) ([]byte, error)       { return d.cur().ReadFile(p) }
func (d ctReportDynFS) Stat(p string) (fs.FileInfo, error)      { return d.cur().Stat(p) }
func (d ctReportDynFS) EvalSymlinks(p string) (string, error)   { return d.cur().EvalSymlinks(p) }
func (d ctReportDynFS) SameFile(a, b os.FileInfo) bool          { return os.SameFile(a, b) }

// --- job_start -----------------------------------------------------------------------------

func ctReportJobCases() {
	start := func(tool, args string) string { return fmt.Sprintf(`{"tool":%q,"arguments":%s}`, tool, args) }
	var calls []string
	for _, tc := range []struct{ tool, args string }{
		{"load", `{"top":0}`}, {"load", `{"top":51}`}, {"load", `{"roots":["rel"]}`}, {"load", `{"max_load_per_cpu":-1}`}, {"load", `{"top":"x"}`},
		{"orphans", `{}`}, {"orphans", `{"roots":["rel"]}`}, {"orphans", `{"roots":["/w"],"min_age":"-1s"}`}, {"orphans", `{"roots":["/w"],"min_age":"soon"}`},
		{"orphans", `{"roots":5}`},
		{"spawns", `{"duration_seconds":31}`}, {"spawns", `{"interval_millis":10}`}, {"spawns", `{"pid":-1}`}, {"spawns", `{"duration_seconds":1,"interval_millis":2000}`},
		{"spawns", `{"duration_seconds":"x"}`},
		{"idle", `{}`}, {"idle", `{"pids":[1],"window":"31s"}`}, {"idle", `{"pids":[0]}`}, {"idle", `{"roots":["rel"]}`}, {"idle", `{"pids":[1],"min_age":"x"}`},
		{"idle", `{"pids":"1"}`},
	} {
		calls = append(calls, start(tc.tool, tc.args))
	}
	lines := make([]string, len(calls))
	for i, a := range calls {
		lines[i] = ctMCPCall(i+1, "job_start", a)
	}
	lines = append(lines, ctMCPCall(len(calls)+1, "job_list", `{}`))
	ctMCPAddTool("tool-report-job-start-errors", ctMCPSpec{
		Requests: ctMCPSession(lines...),
		Setup: func(t *testing.T, _ contracttest.Case, cols *Collectors, _ *Server) {
			cols.Reports = ReportDeps{
				Load:    func() hostload.ReportDeps { t.Error("a rejected job must not run"); return hostload.ReportDeps{} },
				Orphans: func() orphans.ReportDeps { t.Error("a rejected job must not run"); return orphans.ReportDeps{} },
				Idle:    func() idle.ReportDeps { t.Error("a rejected job must not run"); return idle.ReportDeps{} },
				Spawns:  func() spawntrace.Deps { t.Error("a rejected job must not run"); return spawntrace.Deps{} },
			}
		},
	})
}
