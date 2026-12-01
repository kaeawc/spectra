package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostload"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/orphans"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/spawnorigin"
)

const (
	contractOrphansSelf = 4242
	contractOrphansCwd  = "/Users/user/wts"
)

// contractOrphansRows is a macOS table of leftovers: a node tree, a removed
// worktree's test run, daemonize-by-design tools, a young process, one with an
// unreadable cwd, one with a missing cwd, a root daemon, a long command line,
// an agent and its former shell, and the process running spectra.
func contractOrphansRows() ([]contractProcRow, map[int]string) {
	long := "/usr/local/bin/long-running --config /Users/user/wts/lane1/config/production.yaml " + strings.Repeat("--flag=value ", 12)
	rows := []contractProcRow{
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
		{contractOrphansSelf, 700, 0.5, 30000, 404000000, 501, "user", time.Minute, "spectra orphans", ""},
	}
	cwds := map[int]string{
		650: "/Users/user", 700: "/Users/user/wts/lane1", 100: "/Users/user/elsewhere",
		810: "/Users/user/wts/lane1/pkg", 811: "/Users/user/wts/lane1/pkg", 812: "/Users/user/wts/lane1/pkg/node_modules",
		820: "/Users/user/repo/.claude/worktrees/old/src", 830: "/Users/user/wts/lane1", 831: "/Users/user/wts/lane2",
		840: "/Users/user/wts/lane1", 860: "/Users/user/other", 870: "/Users/user/wts/lane2/deleted",
		880: "/Users/user/wts/lane1", 890: "/Users/user/wts/lane1", contractOrphansSelf: "/Users/user/wts/lane1",
	}
	return rows, cwds
}

// contractOrphansExists are the .git markers the cases need. Git never commits a path named .git,
// so they live in case.json as "exists" instead of in root/.
var contractOrphansExists = []string{"/Users/user/wts/lane1/.git", "/Users/user/wts/lane2/.git", "/Users/user/repo/.git"}

func contractOrphansFiles() map[string]string {
	return map[string]string{
		"Users/user/wts/lane1/pkg/.keep":                  "",
		"Users/user/wts/lane1/pkg/node_modules/.keep":     "",
		"Users/user/wts/lane2/.keep":                      "",
		"Users/user/repo/.claude/worktrees/old/src/.keep": "",
		"Users/user/other/.keep":                          "",
	}
}

// contractOrphansStore replays what the daemon would have seen: the agent, a
// shell it ran, and the server the shell started before the shell exited.
func contractOrphansStore(now time.Time, rows []contractProcRow) spawnorigin.Response {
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

type contractOrphansHost struct {
	env     *contractProcEnv
	origins *orphans.OriginSource // nil: no daemon source
	wire    json.RawMessage
}

func contractOrphansRecord(t *testing.T, name string, h contractOrphansHost, c contracttest.Case, args []string) {
	t.Helper()
	orig := newOrphansDeps
	defer func() { newOrphansDeps = orig }()
	env := h.env
	root := filepath.Join(c.Dir, "root")
	newOrphansDeps = func() orphansDeps {
		now := contractProcTime(t)
		d := orphans.ReportDeps{
			Procs: func(ctx context.Context) []process.Info { return process.CollectAll(ctx, env.opts) },
			Stat: func(p string) error {
				if slices.Contains(contractOrphansExists, p) {
					return nil
				}
				_, err := os.Lstat(filepath.Join(root, filepath.FromSlash(p)))
				return err
			},
			Now: func() time.Time { return now },
			Getwd: func() (string, error) {
				if contractOrphansNoCwd {
					return "", errors.New("getwd: no such file or directory")
				}
				return contractOrphansCwd, nil
			},
			Pid: func() int { return contractOrphansSelf },
			Abs: func(p string) (string, error) {
				if filepath.IsAbs(p) {
					return filepath.Clean(p), nil
				}
				return filepath.Join(contractOrphansCwd, p), nil
			},
			EvalSymlinks: func(p string) (string, error) { return contractProcFS{root: root}.EvalSymlinks(p) },
			Roles:        orphans.ArgvRoles,
		}
		host := hostload.Host{OS: env.os, Runner: env.rec}
		if env.os == hostos.Linux {
			host.Readlink = func(p string) (string, error) { return os.Readlink(filepath.Join(root, filepath.FromSlash(p))) } // #nosec G304 -- fixture under contract/cases
		}
		d.Cwds = host.CwdsRaw
		if h.origins != nil {
			src := *h.origins
			d.Origins = func(context.Context, []spawnorigin.Query) orphans.OriginSource { return src }
		}
		return d
	}
	env.input["cwd"] = contractOrphansCwd
	env.input["exists"] = contractOrphansExists
	env.input["self_pid"] = contractOrphansSelf
	if contractOrphansNoCwd {
		env.input["cwd"] = ""
	}
	if h.origins != nil {
		env.input["origins"] = map[string]any{"response": h.wire, "unavailable": h.origins.Unavailable}
	}
	contractProcRun(t, c, env, args, func() (int, []byte, []byte) {
		var code int
		stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
		return code, stdout, stderr
	})
}

// contractOrphansNoCwd makes the recorded working directory unreadable.
var contractOrphansNoCwd bool

func contractOrphansDarwin(t *testing.T, c contracttest.Case, withOrigins bool, unavailable string) contractOrphansHost {
	t.Helper()
	caseRoot(t, c, contractOrphansFiles())
	rows, cwds := contractOrphansRows()
	env := contractProcDarwinEnv(t, rows, contractProcDarwinDetails())
	fake := env.rec.Inner.(*proc.Fake)
	// lsof exits 1 when some pids are unreadable, and prints the rest.
	fake.OnExact("lsof", []string{"-a", "-d", "cwd", "-Fpn"}, proc.Response{Result: proc.Result{Stdout: []byte(contractLoadLsof(cwds)), ExitCode: 1}})
	h := contractOrphansHost{env: env}
	switch {
	case unavailable != "":
		h.origins = &orphans.OriginSource{Unavailable: unavailable}
		h.wire = json.RawMessage("{}")
	case withOrigins:
		resp := contractOrphansStore(contractProcTime(t), rows)
		wire, err := json.Marshal(resp)
		if err != nil {
			t.Fatal(err)
		}
		resp.Resolve()
		h.origins = &orphans.OriginSource{Response: resp}
		h.wire = wire
	}
	return h
}

func contractOrphansLinux(t *testing.T, c contracttest.Case) contractOrphansHost {
	t.Helper()
	host := contractLoadHost{}
	table := []contractLoadLinuxProc{
		{1, 0, "init", []string{"/sbin/init"}, 500, 0, 10, 0, "/"},
		{100, 1, "bash", []string{"-bash"}, 120, 1, 360000, 1000, "/srv/work/lane1"},
		{110, 1, "node", []string{"node", "/srv/work/lane1/server.js"}, 9000, 2, 14000000, 1000, "/Users/user/wts/lane1/pkg"},
		{111, 110, "esbuild", []string{"esbuild", "--service"}, 100, 0, 14000100, 1000, "/Users/user/wts/lane1/pkg"},
		{120, 1, "tmux: server", []string{"tmux", "new"}, 50, 0, 15000000, 1000, "/Users/user/wts/lane1"},
		{130, 1, "python3", []string{"python3", "job.py"}, 700, 0, 16000000, 1001, "/Users/user/wts/lane2 (deleted)"},
		{140, 1, "make", []string{"make", "all"}, 80, 0, 17000000, 1000, "/Users/user/wts/gone (deleted)"},
		{150, 1, "daemon", []string{"/usr/sbin/daemon"}, 5, 0, 17100000, 0, "/Users/user/wts/lane1"},
		{contractOrphansSelf, 100, "spectra", []string{"spectra", "orphans"}, 10, 0, 17900000, 1000, "/Users/user/wts/lane1"},
	}
	files, links := host.linuxTree(table, false, "", "", contractOrphansFiles())
	root := caseRoot(t, c, files)
	contractProcLinks(t, root, links)
	now := contractProcTime(t)
	rec := &contracttest.Recorder{Inner: proc.NewFake()}
	env := &contractProcEnv{
		os:  hostos.Linux,
		rec: rec,
		opts: process.CollectOptions{
			OS: hostos.Linux, Runner: rec, Now: func() time.Time { return now },
			ProcFS: filepath.Join(root, "proc"), PageSize: 4096,
			MemoryBytes: func() uint64 { return 0 },
			LookupUser:  contractProcPasswd(filepath.Join(root, "etc", "passwd")),
		},
		input: map[string]any{"os": "linux", "now": contractProcNow, "tz_offset": contractProcTZ, "page_size": 4096},
	}
	return contractOrphansHost{env: env}
}

func TestContractOrphansCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	t.Setenv("SPECTRA_NO_DAEMON", "")
	record := func(name string, mk func(c contracttest.Case) contractOrphansHost, args ...string) {
		c := contracttest.New(t, "orphans", name)
		contractOrphansRecord(t, name, mk(c), c, append([]string{"orphans"}, args...))
	}
	darwin := func(origins bool, unavailable string) func(contracttest.Case) contractOrphansHost {
		return func(c contracttest.Case) contractOrphansHost {
			return contractOrphansDarwin(t, c, origins, unavailable)
		}
	}
	linux := func(c contracttest.Case) contractOrphansHost { return contractOrphansLinux(t, c) }
	for _, mode := range []string{"json", "text"} {
		j := []string{}
		if mode == "json" {
			j = []string{"--json"}
		}
		with := func(extra ...string) []string { return append(append([]string{}, j...), extra...) }
		record(mode+"-darwin", darwin(false, ""), with()...)
		record(mode+"-darwin-roots", darwin(false, ""), with("--root", "/Users/user/wts/lane1", "--root=/Users/user/repo", "--min-age", "0s")...)
		record(mode+"-darwin-pids", darwin(false, ""), with("--pids", "--root", "/Users/user")...)
		record(mode+"-darwin-no-daemon", darwin(true, ""), with("--no-daemon")...)
		record(mode+"-darwin-origins", darwin(true, ""), with("--root", "/Users/user/wts")...)
		record(mode+"-darwin-origins-unavailable", darwin(false, "daemon origin lookup failed: boom"), with()...)
		record(mode+"-darwin-root-dotdot", darwin(false, ""), with("--root", "/Users/user/wts/lane2/..")...)
		record(mode+"-darwin-none", darwin(false, ""), with("--root", "/Users/user/other", "--root", "/nowhere")...)
		record(mode+"-linux", linux, with()...)
		record(mode+"-linux-root", linux, with("--root", "/Users/user", "--pids")...)
	}
	for name, args := range map[string][]string{
		"flag-help":         {"-h"},
		"flag-unknown":      {"--nope"},
		"flag-extra-arg":    {"extra"},
		"flag-min-age-neg":  {"--min-age", "-1s"},
		"flag-min-age-bad":  {"--min-age", "soon"},
		"flag-root-missing": {"--root"},
	} {
		record(name, darwin(false, ""), args...)
	}
	contractOrphansNoCwd = true
	defer func() { contractOrphansNoCwd = false }()
	record("text-darwin-no-cwd", darwin(false, ""))
}
