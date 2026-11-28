package main

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
)

const contractSpawnsSelf = 4242

// contractSpawnsSnap is one process table the trace polls.
type contractSpawnsSnap []contractProcRow

// contractSpawnsRun is one recorded trace: the tables it polls in order, how
// far the clock moves per collection, and when (if ever) Ctrl-C arrives.
type contractSpawnsRun struct {
	snaps    []contractSpawnsSnap
	interval time.Duration // --interval, when a collection can outlast it
	step     time.Duration
	cancelAt int // cancel during this collection (1-based); 0 never
}

// contractSpawnsRows is the table every trace starts from: launchd, a shell and
// the process running spectra (a child of the shell, so a scoped trace and the
// self filter both have something to skip).
func contractSpawnsBase() contractSpawnsSnap {
	return contractSpawnsSnap{
		{1, 0, 0.6, 20480, 420000, 0, "root", 72 * time.Hour, "/sbin/launchd", "/sbin/launchd"},
		{100, 1, 0.2, 6100, 408000000, 501, "user", time.Hour, "-zsh", "-zsh"},
		{300, 1, 0.1, 5000, 404000000, 501, "user", 30 * time.Minute, "/usr/bin/unrelated", ""},
	}
}

func (s contractSpawnsSnap) with(rows ...contractProcRow) contractSpawnsSnap {
	return append(append(contractSpawnsSnap{}, s...), rows...)
}

// contractSpawnsAgo renders the table as of 10s after the clock starts, so a
// row dated 9s ago began one second into the trace.
const contractSpawnsRenderAhead = 10 * time.Second

func contractSpawnsDarwinEnv(t *testing.T, c contracttest.Case, r contractSpawnsRun) *contractProcEnv {
	t.Helper()
	env := contractProcDarwinEnv(t, nil, map[string]contractProcDetail{})
	render := contractProcTime(t).Add(contractSpawnsRenderAhead)
	var psOut, commOut []proc.Response
	for _, s := range r.snaps {
		ps, comm := contractProcPS(render, s)
		psOut = append(psOut, proc.Response{Result: proc.Result{Stdout: []byte(ps)}})
		commOut = append(commOut, proc.Response{Result: proc.Result{Stdout: []byte(comm)}})
	}
	seq := newContractSeq(proc.NewFake())
	seq.on("ps", splitFields(contractProcPSArgs), psOut...)
	seq.on("ps", splitFields(contractProcCommArgs), commOut...)
	env.rec.Inner = seq
	env.opts.Runner = env.rec
	env.opts.DetailCollector = func([]process.Info) map[int]process.Details { return nil }
	env.opts.MemoryBytes = func() uint64 { return 0 }
	return env
}

func splitFields(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == ' ' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	return append(out, cur)
}

// contractSpawnsLinuxEnv writes one /proc tree per snapshot (s0/, s1/, ...);
// the trace reads the next tree on each collection.
func contractSpawnsLinuxEnv(t *testing.T, c contracttest.Case, tables [][]contractLoadLinuxProc) (*contractProcEnv, []string) {
	t.Helper()
	host := contractLoadHost{}
	var dirs []string
	for i, table := range tables {
		files, links := host.linuxTree(table, false, "", "", nil)
		dir := filepath.Join(c.Dir, fmt.Sprintf("s%d", i))
		contractLoadWrite(t, c, dir, files, links)
		dirs = append(dirs, dir)
	}
	rec := &contracttest.Recorder{Inner: proc.NewFake()}
	env := &contractProcEnv{
		os:  hostos.Linux,
		rec: rec,
		opts: process.CollectOptions{
			OS: hostos.Linux, Runner: rec, PageSize: 4096, MemoryBytes: func() uint64 { return 0 },
			DetailCollector: func([]process.Info) map[int]process.Details { return nil },
		},
		input: map[string]any{"os": "linux", "now": contractProcNow, "tz_offset": contractProcTZ, "page_size": 4096, "snapshots": len(tables)},
	}
	return env, dirs
}

func contractSpawnsRecord(t *testing.T, c contracttest.Case, env *contractProcEnv, r contractSpawnsRun, dirs []string, args []string) {
	t.Helper()
	origDeps, origCtx := newSpawnsDeps, spawnsContext
	defer func() { newSpawnsDeps, spawnsContext = origDeps, origCtx }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	spawnsContext = func() (context.Context, context.CancelFunc) { return ctx, func() {} }
	clk := clock.NewFake(contractProcTime(t).In(time.Local))
	ticks := make(chan time.Time, 100)
	n := 0
	newSpawnsDeps = func() spawnsDeps {
		return spawnsDeps{
			Collect: func(cctx context.Context) []process.Info {
				i := n
				n++
				clk.Advance(r.step)
				opts := env.opts
				if len(dirs) > 0 {
					d := dirs[min(i, len(dirs)-1)]
					opts.ProcFS = filepath.Join(d, "proc")
					opts.LookupUser = contractProcPasswd(filepath.Join(d, "etc", "passwd"))
				}
				opts.Now = func() time.Time { return contractProcTime(t) }
				procs := process.CollectAll(cctx, opts)
				if r.cancelAt == n {
					cancel() // Ctrl-C arrives during this collection: no tick follows
				} else {
					// One tick for the next poll, and the ones the loop drops after a collection
					// slower than the interval.
					pending := 1
					if r.interval > 0 && r.step > r.interval {
						pending += int(r.step / r.interval)
					}
					for range pending {
						ticks <- time.Time{}
					}
				}
				return procs
			},
			Ticker:  func(time.Duration) (<-chan time.Time, func()) { return ticks, func() {} },
			Clock:   clk,
			SelfPID: contractSpawnsSelf,
		}
	}
	env.input["self_pid"] = contractSpawnsSelf
	env.input["step_ms"] = r.step.Milliseconds()
	env.input["cancel_at"] = r.cancelAt
	contractProcRun(t, c, env, args, func() (int, []byte, []byte) {
		var code int
		stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
		return code, stdout, stderr
	})
}

func TestContractSpawnsCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	// Render times in the recorded zone, not the host's: CI runs in UTC.
	origLocal := time.Local
	time.Local = time.FixedZone("TEST", contractProcTZ)
	t.Cleanup(func() { time.Local = origLocal })
	row := func(pid, ppid int, ago time.Duration, cmd string) contractProcRow {
		return contractProcRow{pid, ppid, 0.1, 1000, 400000000, 501, "user", ago, cmd, ""}
	}
	// Rendered 10s after the clock starts: ago 9s is T+1s, ago 7s is T+3s.
	darwinRuns := map[string]struct {
		run  contractSpawnsRun
		args []string
	}{
		"basic": {contractSpawnsRun{step: time.Second, snaps: []contractSpawnsSnap{
			contractSpawnsBase(),
			contractSpawnsBase().with(row(200, 100, 9*time.Second, "/usr/bin/make all")),
			contractSpawnsBase(),
		}}, []string{"--interval", "1s", "--duration", "3s"}},
		"loop": {contractSpawnsRun{step: time.Second, snaps: []contractSpawnsSnap{
			contractSpawnsBase(),
			contractSpawnsBase().with(row(201, 100, 9*time.Second, "/usr/bin/flaky --try 1")),
			contractSpawnsBase().with(row(202, 100, 8*time.Second, "/usr/bin/flaky --try 2"), row(210, 100, 8*time.Second, "(sh)")),
			contractSpawnsBase().with(row(203, 100, 7*time.Second, "/usr/bin/flaky --try 3")),
			contractSpawnsBase().with(row(204, 100, 6*time.Second, "/usr/bin/flaky --try 4")),
			contractSpawnsBase(),
		}}, []string{"--interval", "1s", "--duration", "5s"}},
		"scoped": {contractSpawnsRun{step: time.Second, snaps: []contractSpawnsSnap{
			contractSpawnsBase().with(row(400, 100, time.Minute, "/usr/bin/worker")),
			contractSpawnsBase().with(row(400, 100, time.Minute, "/usr/bin/worker"), row(401, 400, 9*time.Second, "/usr/bin/job"), row(500, 1, 9*time.Second, "/usr/bin/stranger")),
			// The root (the shell) exits; its worker is reparented to pid 1 and keeps forking.
			contractSpawnsBase()[:1].with(contractSpawnsBase()[2], row(400, 1, time.Minute, "/usr/bin/worker"), row(401, 400, 9*time.Second, "/usr/bin/job"), row(402, 401, 8*time.Second, "/usr/bin/step")),
			contractSpawnsBase()[:1].with(contractSpawnsBase()[2], row(400, 1, time.Minute, "/usr/bin/worker")),
		}}, []string{"--interval", "1s", "--duration", "4s", "--pid", "100"}},
		"slow": {contractSpawnsRun{step: 600 * time.Millisecond, interval: 250 * time.Millisecond, snaps: []contractSpawnsSnap{contractSpawnsBase()}}, []string{"--interval", "250ms", "--duration", "2s"}},
		"cancel": {contractSpawnsRun{step: time.Second, cancelAt: 2, snaps: []contractSpawnsSnap{
			contractSpawnsBase(),
			contractSpawnsBase().with(row(200, 100, 9*time.Second, "/usr/bin/make all")),
			contractSpawnsBase(),
		}}, []string{"--interval", "1s", "--duration", "1h"}},
		"top": {contractSpawnsRun{step: time.Second, snaps: []contractSpawnsSnap{
			contractSpawnsBase(),
			contractSpawnsBase().with(contractSpawnsMany(600, 12, 9*time.Second)...),
			contractSpawnsBase(),
		}}, []string{"--interval", "1s", "--duration", "3s"}},
	}
	for name, tc := range darwinRuns {
		for _, mode := range []string{"json", "text"} {
			args := append([]string{"spawns"}, tc.args...)
			if mode == "json" {
				args = append(args, "--json")
			}
			c := contracttest.New(t, "spawns", mode+"-darwin-"+name)
			contractSpawnsRecord(t, c, contractSpawnsDarwinEnv(t, c, tc.run), tc.run, nil, args)
		}
	}
	missing := contractSpawnsRun{step: time.Second, snaps: []contractSpawnsSnap{contractSpawnsBase()}}
	c := contracttest.New(t, "spawns", "text-darwin-pid-missing")
	contractSpawnsRecord(t, c, contractSpawnsDarwinEnv(t, c, missing), missing, nil, []string{"spawns", "--pid", "4242", "--duration", "1h"})

	linuxTables := [][]contractLoadLinuxProc{
		{
			{1, 0, "init", []string{"/sbin/init"}, 500, 0, 10, 0, ""},
			{100, 1, "bash", []string{"-bash"}, 120, 1, 17940000, 1000, ""},
		},
		{
			{1, 0, "init", []string{"/sbin/init"}, 500, 0, 10, 0, ""},
			{100, 1, "bash", []string{"-bash"}, 120, 1, 17940000, 1000, ""},
			{200, 100, "make", []string{"make", "all"}, 10, 0, 18000100, 1000, ""},
		},
		{
			{1, 0, "init", []string{"/sbin/init"}, 500, 0, 10, 0, ""},
			{100, 1, "bash", []string{"-bash"}, 120, 1, 17940000, 1000, ""},
		},
	}
	linuxRun := contractSpawnsRun{step: time.Second}
	for _, mode := range []string{"json", "text"} {
		args := []string{"spawns", "--interval", "1s", "--duration", "3s"}
		if mode == "json" {
			args = append(args, "--json")
		}
		c := contracttest.New(t, "spawns", mode+"-linux-basic")
		env, dirs := contractSpawnsLinuxEnv(t, c, linuxTables)
		contractSpawnsRecord(t, c, env, linuxRun, dirs, args)
	}

	for name, args := range map[string][]string{
		"flag-help":          {"-h"},
		"flag-unknown":       {"--nope"},
		"flag-interval-zero": {"--interval", "0"},
		"flag-duration-neg":  {"--duration", "-1s"},
		"flag-pid-negative":  {"--pid", "-2"},
		"flag-extra-arg":     {"extra"},
		"flag-too-long":      {"--interval", "5s", "--duration", "1s"},
		"flag-bad-duration":  {"--interval", "soon"},
		"flag-bad-pid":       {"--pid", "x"},
	} {
		c := contracttest.New(t, "spawns", name)
		contractSpawnsRecord(t, c, contractSpawnsDarwinEnv(t, c, missing), missing, nil, append([]string{"spawns"}, args...))
	}
}

// contractSpawnsMany is n distinct short-lived commands under pid 100.
func contractSpawnsMany(first, n int, ago time.Duration) []contractProcRow {
	var rows []contractProcRow
	for i := 0; i < n; i++ {
		rows = append(rows, contractProcRow{first + i, 100, 0.1, 1000, 400000000, 501, "user", ago, fmt.Sprintf("/usr/bin/tool%02d --x", i), ""})
	}
	return rows
}
