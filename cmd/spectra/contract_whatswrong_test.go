package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/hostwatch"
	"github.com/kaeawc/spectra/internal/logger"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/sysinfo"
	"github.com/kaeawc/spectra/internal/sysload"
	"github.com/kaeawc/spectra/internal/whatswrong"
	"github.com/kaeawc/spectra/internal/xpcattr"
)

// ctWhatswrongNow is the clock the family ages and start times are taken
// against.
const ctWhatswrongNow = "2026-11-22T09:00:00Z"

// ctWhatswrongHost is one machine's signals and, optionally, what the XPC
// attribution's tools print and what a scripted daemon's host watch answers.
type ctWhatswrongHost struct {
	Load    sysload.Load       `json:"load"`
	Power   sysinfo.PowerState `json:"power"`
	Procs   []process.Info     `json:"procs"`
	CPUs    int                `json:"cpus"`
	SelfPID int                `json:"self_pid"`
	XPC     *ctWhatswrongXPC   `json:"xpc,omitempty"`
	Watch   *ctWhatswrongWatch `json:"watch,omitempty"`
}

// ctWhatswrongXPC is what sample printed and, when it names no client, what
// lsmp printed; a nil LSMP fails lsmp.
type ctWhatswrongXPC struct {
	Sample string  `json:"sample"`
	LSMP   *string `json:"lsmp,omitempty"`
}

// attribute runs the real attribution over a runner that answers with the
// scripted tool output.
func (x *ctWhatswrongXPC) attribute(ctx context.Context, pid int, procs []process.Info) (xpcattr.Attribution, error) {
	fake := proc.NewFake()
	fake.On(proc.MatchPrefix("/usr/bin/sample"), proc.Response{Result: proc.Result{Stdout: []byte(x.Sample)}})
	if x.LSMP != nil {
		fake.On(proc.MatchPrefix("/usr/bin/lsmp"), proc.Response{Result: proc.Result{Stdout: []byte(*x.LSMP)}})
	} else {
		fake.On(proc.MatchPrefix("/usr/bin/lsmp"), proc.Response{Result: proc.Result{Stderr: []byte("lsmp failed"), ExitCode: 1}})
	}
	return xpcattr.Capture(ctx, xpcattr.Options{
		PID: pid, Duration: time.Second, Runner: fake,
		Procs: func(context.Context) []process.Info { return procs },
	})
}

// ctWhatswrongWatch is a scripted daemon's host watch: its active alerts and
// recent samples, or the error either call fails with.
type ctWhatswrongWatch struct {
	Alerts       []hostwatch.Alert  `json:"alerts,omitempty"`
	Rows         []hostwatch.Sample `json:"samples,omitempty"`
	CurrentError string             `json:"current_error,omitempty"`
	SamplesError string             `json:"samples_error,omitempty"`
}

func (w *ctWhatswrongWatch) Current(context.Context) (hostwatch.Sample, []hostwatch.Alert, error) {
	if w.CurrentError != "" {
		return hostwatch.Sample{}, nil, errors.New(w.CurrentError)
	}
	return hostwatch.Sample{}, w.Alerts, nil
}

func (w *ctWhatswrongWatch) Samples(context.Context, time.Time, int) ([]hostwatch.Sample, error) {
	if w.SamplesError != "" {
		return nil, errors.New(w.SamplesError)
	}
	return w.Rows, nil
}

func (*ctWhatswrongWatch) Close() error { return nil }

func ctWhatswrongSims(n int, udid string, cpuEach float64, base int) []process.Info {
	procs := []process.Info{{
		PID: base, PPID: 1, Command: "launchd_sim", Elapsed: 26*time.Hour + 5*time.Minute,
		FullCommandLine: "launchd_sim /Users/user/Library/Developer/CoreSimulator/Devices/" + udid + "/data/var/run/launchd_bootstrap.plist",
	}}
	for i := 1; i <= n; i++ {
		procs = append(procs, process.Info{PID: base + i, PPID: base, Command: "SpringBoard", CPUPct: cpuEach + float64(i), RSSKiB: int64(100000 * i), Elapsed: 3*time.Hour + time.Duration(i)*time.Minute})
	}
	return procs
}

func ctWhatswrongHosts() map[string]ctWhatswrongHost {
	busy := append(ctWhatswrongSims(4, "AAAAAAAA-1111-2222-3333-444444444444", 60, 1000),
		process.Info{PID: 77, PPID: 1, Command: "kernel_task", CPUPct: 12, RSSKiB: 5 * 1024 * 1024},
		process.Info{PID: 88, PPID: 1, Command: "Xcode", ExecutablePath: "/Applications/Xcode.app/Contents/MacOS/Xcode", CPUPct: 140, RSSKiB: 3 * 1024 * 1024, Elapsed: 45 * time.Minute},
		process.Info{PID: 89, PPID: 88, Command: "SourceKitService", CPUPct: 30, RSSKiB: 1024 * 1024, Elapsed: 44 * time.Minute},
		process.Info{PID: 4242, PPID: 1, Command: "spectra", CPUPct: 3},
		process.Info{PID: 4243, PPID: 4242, Command: "top", CPUPct: 99},
	)
	lsmp := "  + send 0x1 <- 0x2 (17649) Runner\n  + send 0x1 <- 0x2 (17649) Runner\n  + send-once 0x1 <- 0x3 (17700) Simulator\n  + send 0x1 <- 0x4 (17874) OSLogService\n"
	firedAt := time.Date(2026, 11, 22, 8, 55, 0, 0, time.UTC)
	return map[string]ctWhatswrongHost{
		"daemon": {
			Load:  sysload.Load{MemoryPressure: "critical", PressureLevel: 4, SwapUsedMB: 6000, SwapTotalMB: 8192},
			Power: sysinfo.PowerState{ThermalPressure: "nominal"},
			Procs: []process.Info{{PID: 300, PPID: 1, Command: "Finder", CPUPct: 2, RSSKiB: 150000}},
			CPUs:  8, SelfPID: 999,
			Watch: &ctWhatswrongWatch{
				Alerts: []hostwatch.Alert{
					{ID: "a1", Key: "memory.pressure", Severity: "critical", Title: "Memory pressure is critical", Detail: "daemon detail", State: "firing", FiredAt: firedAt},
					{ID: "a2", Key: "disk.free", Severity: "critical", Title: "Data disk nearly full", Detail: "4.0 GB free", State: "firing", FiredAt: firedAt},
					{ID: "a3", Key: "load.high", Severity: "warning", Title: "Load is high", Detail: "load1 12.00 on 8 cpus", State: "firing", FiredAt: firedAt.Add(time.Minute)},
				},
				Rows: []hostwatch.Sample{
					{At: firedAt.Add(2 * time.Minute), Load1: 9.5, Load5: 7.25, Load15: 4, MemoryPressure: "normal"},
					{At: firedAt.Add(4 * time.Minute), Load1: 11.125, Load5: 8, Load15: 5.5, MemoryPressure: "warn"},
					{At: firedAt.Add(3 * time.Minute), Load1: 10, Load5: 7.5, Load15: 4.5, MemoryPressure: "normal"},
				},
			},
		},
		"daemon-calm": {
			Load:  sysload.Load{MemoryPressure: "normal", PressureLevel: 1},
			Power: sysinfo.PowerState{ThermalPressure: "nominal"},
			Procs: []process.Info{{PID: 300, PPID: 1, Command: "Finder", CPUPct: 2, RSSKiB: 150000}},
			CPUs:  8, SelfPID: 999,
			Watch: &ctWhatswrongWatch{
				Alerts: []hostwatch.Alert{},
				Rows:   []hostwatch.Sample{{At: firedAt, Load1: 0.5, Load5: 0.25, Load15: 0.125, MemoryPressure: "normal"}},
			},
		},
		"daemon-samples-fail": {
			Load:  sysload.Load{MemoryPressure: "normal", PressureLevel: 1},
			Power: sysinfo.PowerState{ThermalPressure: "nominal"},
			Watch: &ctWhatswrongWatch{
				Alerts:       []hostwatch.Alert{{ID: "a2", Key: "disk.free", Severity: "critical", Title: "Data disk nearly full", State: "firing", FiredAt: firedAt}},
				SamplesError: "daemon RPC -32603: watch store unavailable",
			},
		},
		"daemon-current-fail": {
			Load:  sysload.Load{MemoryPressure: "normal", PressureLevel: 1},
			Power: sysinfo.PowerState{ThermalPressure: "nominal"},
			Watch: &ctWhatswrongWatch{CurrentError: "context deadline exceeded"},
		},
		"xpc": {
			Load:  sysload.Load{MemoryPressure: "normal", PressureLevel: 1},
			Power: sysinfo.PowerState{ThermalPressure: "nominal"},
			Procs: ctWhatswrongXPCProcs(),
			CPUs:  10, SelfPID: 999,
			XPC: &ctWhatswrongXPC{Sample: "Analysis of sampling OSLogService (pid 17874) every 1 millisecond\n" +
				"Process:         OSLogService [17874]\nPath:            /usr/libexec/OSLogService\n\nCall graph:\n" +
				"    812 Thread_1   DispatchQueue_43: com.apple.NSXPCConnection.user.anonymous.17649  (serial)\n" +
				"    + 400 _dispatch_lane_serial_drain  (in libdispatch.dylib) + 384  [0x1]\n" +
				"    90 Thread_2   DispatchQueue_44: com.apple.NSXPCConnection.user.anonymous.17700  (serial)\n"},
		},
		"xpc-lsmp": {
			Load:  sysload.Load{MemoryPressure: "normal", PressureLevel: 1},
			Power: sysinfo.PowerState{ThermalPressure: "nominal"},
			Procs: ctWhatswrongXPCProcs(),
			CPUs:  10, SelfPID: 999,
			XPC: &ctWhatswrongXPC{Sample: "Process:         OSLogService [17874]\n\nCall graph:\n    900 Thread_1   DispatchQueue_1: com.apple.main-thread  (serial)\n", LSMP: &lsmp},
		},
		"xpc-no-client": {
			Load:  sysload.Load{MemoryPressure: "normal", PressureLevel: 1},
			Power: sysinfo.PowerState{ThermalPressure: "nominal"},
			Procs: ctWhatswrongXPCProcs(),
			CPUs:  10, SelfPID: 999,
			XPC: &ctWhatswrongXPC{Sample: "Process:         OSLogService [17874]\n\nCall graph:\n    900 Thread_1   DispatchQueue_1: com.apple.main-thread  (serial)\n"},
		},
		"healthy": {
			Load:  sysload.Load{MemoryPressure: "normal", PressureLevel: 1, SwapUsedMB: 120, SwapTotalMB: 1024},
			Power: sysinfo.PowerState{ThermalPressure: "nominal"},
			Procs: []process.Info{{PID: 1, Command: "launchd", CPUPct: 0.5, RSSKiB: 20000}, {PID: 300, PPID: 1, Command: "Finder", CPUPct: 2, RSSKiB: 150000}},
			CPUs:  8, SelfPID: 999,
		},
		"busy": {
			Load:  sysload.Load{MemoryPressure: "critical", PressureLevel: 4, SwapUsedMB: 9216, SwapTotalMB: 10240},
			Power: sysinfo.PowerState{ThermalPressure: "serious", ThermalThrottled: true, PercentThermalThrottled: 37},
			Procs: busy, CPUs: 10, SelfPID: 4242,
		},
		"warn": {
			Load:  sysload.Load{MemoryPressure: "warn", PressureLevel: 2, SwapUsedMB: 3000.4},
			Power: sysinfo.PowerState{ThermalPressure: "critical"},
			Procs: []process.Info{{PID: 5, Command: "node", CPUPct: 85.5, RSSKiB: 4*1024*1024 + 512}},
		},
		"swap": {
			Load:  sysload.Load{MemoryPressure: "normal", SwapUsedMB: 2048},
			Procs: ctWhatswrongSims(3, "BBBBBBBB-1111-2222-3333-444444444444", 20, 2000),
			CPUs:  0,
		},
		"unknown": {
			Load: sysload.Load{MemoryPressure: "unknown"},
		},
	}
}

// ctWhatswrongXPCProcs is a busy OSLogService driven by a test runner that
// xcodebuild launched, and a Simulator.
func ctWhatswrongXPCProcs() []process.Info {
	return []process.Info{
		{PID: 17874, PPID: 1, Command: "OSLogService", ExecutablePath: "/usr/libexec/OSLogService", CPUPct: 95, RSSKiB: 80000},
		{PID: 17491, PPID: 1, Command: "xcodebuild", ExecutablePath: "/Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild", CPUPct: 4, RSSKiB: 300000},
		{PID: 17600, PPID: 17491, Command: "xctest", CPUPct: 1, RSSKiB: 90000},
		{PID: 17649, PPID: 17600, Command: "Runner", FullCommandLine: "/tmp/Runner.app/Runner --ui-tests", CPUPct: 30, RSSKiB: 200000},
		{PID: 17700, PPID: 1, Command: "Simulator", ExecutablePath: "/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app/Contents/MacOS/Simulator", CPUPct: 12, RSSKiB: 400000},
	}
}

// ctWhatswrongRun records `spectra args...` as case whatswrong/name on osKind
// with host's signals, its scripted XPC tool output (none: no attribution) and
// its scripted daemon (none: no daemon).
func ctWhatswrongRun(t *testing.T, name string, osKind hostos.Kind, host ctWhatswrongHost, args []string) {
	t.Helper()
	c := contracttest.New(t, "whatswrong", name)
	defer withContractLocal(t)()
	defer withContractHostOS(osKind)()
	now := ctSnapshotTime(t, ctWhatswrongNow)
	orig := whatswrongDeps
	defer func() { whatswrongDeps = orig }()
	whatswrongDeps = func() whatswrong.Deps {
		deps := whatswrong.Deps{
			Load:    func(context.Context) sysload.Load { return host.Load },
			Power:   func(context.Context) sysinfo.PowerState { return host.Power },
			Procs:   func(context.Context) []process.Info { return host.Procs },
			Now:     func() time.Time { return now },
			CPUs:    func() int { return host.CPUs },
			SelfPID: func() int { return host.SelfPID },
			Logger:  logger.Discard(),
		}
		if host.XPC != nil {
			deps.XPC = host.XPC.attribute
		}
		if host.Watch != nil {
			deps.Connect = func(context.Context) (whatswrong.WatchClient, bool) { return host.Watch, true }
		}
		return deps
	}
	c.Input(t, map[string]any{"args": args, "os": osKind.String(), "now": ctWhatswrongNow, "host": host})
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
}

// TestContractWhatswrongCases records `spectra whatswrong --no-daemon`, JSON
// and text, on Darwin and Linux signals: healthy, memory and thermal
// pressure, simulator and Xcode families, heavy CPU and RSS processes, the
// collector's own probe children, and the flag errors; the enrichment from a
// scripted daemon (merged alerts, the trend, and the failures that drop
// both); and the XPC attribution of a busy service from scripted sample and
// lsmp output, which runs only on Darwin. Replayed by
// crates/cli/tests/contract.rs.
func TestContractWhatswrongCases(t *testing.T) {
	hosts := ctWhatswrongHosts()
	type run struct {
		name string
		os   hostos.Kind
		host string
		args []string
	}
	runs := []run{
		{"healthy-text", hostos.Darwin, "healthy", []string{"whatswrong", "--no-daemon"}},
		{"healthy-json", hostos.Darwin, "healthy", []string{"whatswrong", "--no-daemon", "--json"}},
		{"busy-text", hostos.Darwin, "busy", []string{"whatswrong", "--no-daemon"}},
		{"busy-json", hostos.Darwin, "busy", []string{"whatswrong", "--json", "--no-daemon"}},
		{"warn-text", hostos.Linux, "warn", []string{"whatswrong", "--no-daemon"}},
		{"warn-json", hostos.Linux, "warn", []string{"whatswrong", "--no-daemon", "--json"}},
		{"swap-text", hostos.Darwin, "swap", []string{"whatswrong", "--no-daemon"}},
		{"swap-json", hostos.Darwin, "swap", []string{"whatswrong", "--no-daemon", "--json"}},
		{"unknown-json", hostos.Linux, "unknown", []string{"whatswrong", "--no-daemon", "--json"}},
		{"daemon-json", hostos.Darwin, "daemon", []string{"whatswrong", "--json"}},
		{"daemon-text", hostos.Darwin, "daemon", []string{"whatswrong"}},
		{"daemon-disabled-json", hostos.Darwin, "daemon", []string{"whatswrong", "--json", "--no-daemon"}},
		{"daemon-calm-text", hostos.Linux, "daemon-calm", []string{"whatswrong"}},
		{"daemon-samples-fail-json", hostos.Linux, "daemon-samples-fail", []string{"whatswrong", "--json"}},
		{"daemon-current-fail-text", hostos.Darwin, "daemon-current-fail", []string{"whatswrong"}},
		{"xpc-json", hostos.Darwin, "xpc", []string{"whatswrong", "--no-daemon", "--json"}},
		{"xpc-text", hostos.Darwin, "xpc", []string{"whatswrong", "--no-daemon"}},
		{"xpc-lsmp-text", hostos.Darwin, "xpc-lsmp", []string{"whatswrong", "--no-daemon"}},
		{"xpc-no-client-text", hostos.Darwin, "xpc-no-client", []string{"whatswrong", "--no-daemon"}},
		{"xpc-off-darwin-text", hostos.Linux, "xpc", []string{"whatswrong", "--no-daemon"}},
		{"flag-help", hostos.Darwin, "healthy", []string{"whatswrong", "-h"}},
		{"flag-unknown", hostos.Darwin, "healthy", []string{"whatswrong", "--nope"}},
		{"flag-extra-args", hostos.Darwin, "healthy", []string{"whatswrong", "--no-daemon", "extra"}},
	}
	for _, r := range runs {
		ctWhatswrongRun(t, r.name, r.os, hosts[r.host], r.args)
	}
}
