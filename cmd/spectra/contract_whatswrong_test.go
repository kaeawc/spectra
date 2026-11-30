package main

import (
	"context"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/logger"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/sysinfo"
	"github.com/kaeawc/spectra/internal/sysload"
	"github.com/kaeawc/spectra/internal/whatswrong"
)

// ctWhatswrongNow is the clock the family ages and start times are taken
// against.
const ctWhatswrongNow = "2026-11-22T09:00:00Z"

// ctWhatswrongHost is one machine's signals.
type ctWhatswrongHost struct {
	Load    sysload.Load       `json:"load"`
	Power   sysinfo.PowerState `json:"power"`
	Procs   []process.Info     `json:"procs"`
	CPUs    int                `json:"cpus"`
	SelfPID int                `json:"self_pid"`
}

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
	return map[string]ctWhatswrongHost{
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

// ctWhatswrongRun records `spectra args...` as case whatswrong/name on osKind
// with host's signals, no XPC attribution and no daemon.
func ctWhatswrongRun(t *testing.T, name string, osKind hostos.Kind, host ctWhatswrongHost, args []string) {
	t.Helper()
	c := contracttest.New(t, "whatswrong", name)
	defer withContractLocal(t)()
	defer withContractHostOS(osKind)()
	now := ctSnapshotTime(t, ctWhatswrongNow)
	orig := whatswrongDeps
	defer func() { whatswrongDeps = orig }()
	whatswrongDeps = func() whatswrong.Deps {
		return whatswrong.Deps{
			Load:    func(context.Context) sysload.Load { return host.Load },
			Power:   func(context.Context) sysinfo.PowerState { return host.Power },
			Procs:   func(context.Context) []process.Info { return host.Procs },
			Now:     func() time.Time { return now },
			CPUs:    func() int { return host.CPUs },
			SelfPID: func() int { return host.SelfPID },
			Logger:  logger.Discard(),
		}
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
// collector's own probe children, and the flag errors. Replayed by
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
		{"flag-help", hostos.Darwin, "healthy", []string{"whatswrong", "-h"}},
		{"flag-unknown", hostos.Darwin, "healthy", []string{"whatswrong", "--nope"}},
		{"flag-extra-args", hostos.Darwin, "healthy", []string{"whatswrong", "--no-daemon", "extra"}},
	}
	for _, r := range runs {
		ctWhatswrongRun(t, r.name, r.os, hosts[r.host], r.args)
	}
}
