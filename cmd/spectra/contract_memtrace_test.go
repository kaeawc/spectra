package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/process"
)

// contractMemtraceRecord records `spectra <args>` while memtrace polls r's
// tables in order: each collection moves the clock r.step, each sleep moves it
// by the wait, and Ctrl-C (when r.cancelAt is set) arrives during that
// collection.
func contractMemtraceRecord(t *testing.T, c contracttest.Case, env *contractProcEnv, r contractSpawnsRun, dirs []string, args []string) {
	t.Helper()
	origDeps, origCtx := newMemtraceDeps, memtraceContext
	defer func() { newMemtraceDeps, memtraceContext = origDeps, origCtx }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	memtraceContext = func() (context.Context, context.CancelFunc) { return ctx, func() {} }
	clk := clock.NewFake(contractProcTime(t).In(time.FixedZone("TEST", contractProcTZ)))
	n := 0
	newMemtraceDeps = func() memtraceDeps {
		return memtraceDeps{
			collect: func(cctx context.Context) []process.Info {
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
					cancel()
				}
				return procs
			},
			sleep: func(sctx context.Context, d time.Duration) error {
				if err := sctx.Err(); err != nil {
					return err
				}
				clk.Advance(d)
				return nil
			},
			clock: clk,
		}
	}
	env.input["step_ms"] = r.step.Milliseconds()
	env.input["cancel_at"] = r.cancelAt
	contractProcRun(t, c, env, args, func() (int, []byte, []byte) {
		var code int
		stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
		return code, stdout, stderr
	})
}

const contractMemtraceMiB = 1024

// contractMemtraceTable is the base table plus the traced app (pid 400), its
// worker child, a grandchild and a zombie child, with the given RSS in MiB.
func contractMemtraceTable(app, worker, grand int64) contractSpawnsSnap {
	return contractSpawnsBase().with(
		contractProcRow{400, 100, 12.5, app * contractMemtraceMiB, 420000000, 501, "user", time.Hour, "/usr/local/bin/app --serve", ""},
		contractProcRow{401, 400, 3.0, worker * contractMemtraceMiB, 410000000, 501, "user", 50 * time.Minute, "/usr/local/bin/app-worker --id 1", ""},
		contractProcRow{402, 401, 1.0, grand * contractMemtraceMiB, 405000000, 501, "user", 40 * time.Minute, "/bin/sh -c sleep 100", ""},
		contractProcRow{403, 400, 0.0, 0, 0, 501, "user", 30 * time.Minute, "<defunct>", ""},
	)
}

func contractMemtraceSeries(app ...int64) []contractSpawnsSnap {
	out := make([]contractSpawnsSnap, len(app))
	for i, a := range app {
		out[i] = contractMemtraceTable(a, 50+int64(i)*5, 10)
	}
	return out
}

// TestContractMemtraceCases records `spectra memtrace` (JSON and text) over
// recorded sequences of macOS ps tables and Linux /proc trees: growing,
// steady, sawtooth and shrinking traces, the subtree with --tree, exits (gone,
// zombie, recycled pid), failed and slow polls, Ctrl-C, the too-few-samples
// hint, and its usage errors. Replayed by crates/cli/tests/contract.rs.
func TestContractMemtraceCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	gone := contractMemtraceSeries(100, 110, 120)
	gone = append(gone, contractSpawnsBase())
	zombie := contractMemtraceSeries(100, 120, 140, 160, 180)
	zombie = append(zombie, contractSpawnsBase().with(contractProcRow{400, 100, 0, 0, 0, 501, "user", time.Hour, "<defunct>", ""}))
	reused := contractMemtraceSeries(100, 100)
	reused = append(reused, contractSpawnsBase().with(contractProcRow{400, 100, 1, 2048, 400000000, 501, "user", time.Minute, "/usr/bin/other", ""}))
	failed := contractMemtraceSeries(100, 100)
	failed = append(failed, contractSpawnsSnap{}, contractMemtraceTable(100, 60, 10), contractMemtraceTable(100, 65, 10), contractMemtraceTable(100, 70, 10))
	sawtooth := []contractSpawnsSnap{}
	for _, a := range []int64{100, 130, 104, 134, 108, 138, 112, 142, 116} {
		sawtooth = append(sawtooth, contractMemtraceTable(a, 50, 10))
	}
	runs := map[string]struct {
		run  contractSpawnsRun
		args []string
	}{
		"growing":  {contractSpawnsRun{step: 100 * time.Millisecond, snaps: contractMemtraceSeries(100, 110, 120, 130, 140)}, []string{"400", "--tree", "--interval", "1s", "--duration", "4s"}},
		"steady":   {contractSpawnsRun{step: 100 * time.Millisecond, snaps: contractMemtraceSeries(100, 100, 100, 100, 100)}, []string{"--interval", "1s", "--duration", "4s", "400"}},
		"shrink":   {contractSpawnsRun{step: 0, snaps: contractMemtraceSeries(140, 130, 120, 110, 100, 90)}, []string{"400", "--interval", "2s", "--duration", "10s", "--tree"}},
		"sawtooth": {contractSpawnsRun{step: 50 * time.Millisecond, snaps: sawtooth}, []string{"400", "--interval", "1m", "--duration", "8m"}},
		"gone":     {contractSpawnsRun{step: 100 * time.Millisecond, snaps: gone}, []string{"400", "--tree", "--interval", "1s", "--duration", "10s"}},
		"zombie":   {contractSpawnsRun{step: 100 * time.Millisecond, snaps: zombie}, []string{"400", "--interval", "1s", "--duration", "10s"}},
		"reused":   {contractSpawnsRun{step: 100 * time.Millisecond, snaps: reused}, []string{"400", "--interval", "1s", "--duration", "10s"}},
		"failed":   {contractSpawnsRun{step: 100 * time.Millisecond, snaps: failed}, []string{"400", "--tree", "--interval", "1s", "--duration", "5s"}},
		"slow":     {contractSpawnsRun{step: 2500 * time.Millisecond, snaps: contractMemtraceSeries(100)}, []string{"400", "--interval", "1s", "--duration", "10s"}},
		"cancel":   {contractSpawnsRun{step: 100 * time.Millisecond, cancelAt: 3, snaps: contractMemtraceSeries(100, 101, 102, 103)}, []string{"400", "--interval", "1s", "--duration", "1h"}},
		"hint":     {contractSpawnsRun{step: 100 * time.Millisecond, snaps: contractMemtraceSeries(100, 100, 100, 100)}, []string{"400", "--interval", "1s", "--duration", "3s"}},
		"unread":   {contractSpawnsRun{step: 0, snaps: []contractSpawnsSnap{contractMemtraceTable(0, 0, 0)}}, []string{"400", "--tree", "--interval", "500ms", "--duration", "2s"}},
	}
	for name, tc := range runs {
		for _, mode := range []string{"json", "text"} {
			args := append([]string{"memtrace"}, tc.args...)
			if mode == "json" {
				args = append(args, "--json")
			}
			c := contracttest.New(t, "memtrace", mode+"-darwin-"+name)
			contractMemtraceRecord(t, c, contractSpawnsDarwinEnv(t, c, tc.run), tc.run, nil, args)
		}
	}

	linuxTable := func(extra ...contractLoadLinuxProc) []contractLoadLinuxProc {
		return append([]contractLoadLinuxProc{
			{1, 0, "init", []string{"/sbin/init"}, 500, 0, 10, 0, ""},
			{100, 1, "bash", []string{"-bash"}, 120, 1, 17940000, 1000, ""},
			{200, 100, "make", []string{"make", "all"}, 10, 0, 17950000, 1000, ""},
		}, extra...)
	}
	linuxRuns := map[string][][]contractLoadLinuxProc{
		"steady": {linuxTable(), linuxTable(), linuxTable(contractLoadLinuxProc{201, 200, "cc", []string{"cc", "-c", "x.c"}, 5, 0, 17990000, 1000, ""}), linuxTable(), linuxTable()},
		"gone":   {linuxTable(), linuxTable(), linuxTable()[:2]},
	}
	for name, tables := range linuxRuns {
		for _, mode := range []string{"json", "text"} {
			args := []string{"memtrace", "100", "--tree", "--interval", "1s", "--duration", "4s"}
			if mode == "json" {
				args = append(args, "--json")
			}
			c := contracttest.New(t, "memtrace", mode+"-linux-"+name)
			env, dirs := contractSpawnsLinuxEnv(t, c, tables)
			contractMemtraceRecord(t, c, env, contractSpawnsRun{step: 100 * time.Millisecond}, dirs, args)
		}
	}

	missing := contractSpawnsRun{step: time.Second, snaps: contractMemtraceSeries(100)}
	for name, args := range map[string][]string{
		"pid-missing":        {"4242"},
		"flag-help":          {"-h"},
		"flag-no-pid":        {},
		"flag-no-pid-flags":  {"--json"},
		"flag-bad-pid":       {"abc"},
		"flag-negative-pid":  {"-5"},
		"flag-zero-pid":      {"0"},
		"flag-two-pids":      {"1", "2"},
		"flag-interval-zero": {"100", "--interval", "0s"},
		"flag-duration-neg":  {"100", "--duration", "-1s"},
		"flag-bogus":         {"--bogus", "100"},
		"flag-bogus-after":   {"100", "--bogus"},
		"flag-bad-duration":  {"100", "--duration", "soon"},
	} {
		c := contracttest.New(t, "memtrace", name)
		contractMemtraceRecord(t, c, contractSpawnsDarwinEnv(t, c, missing), missing, nil, append([]string{"memtrace"}, args...))
	}
}
