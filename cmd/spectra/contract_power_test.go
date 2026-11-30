package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/helperclient"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/sysinfo"
	"github.com/kaeawc/spectra/internal/thermal"
)

// contractOut is what one command prints and how it exits.
type contractOut struct {
	out    string
	stderr string
	exit   int
	// spawn is the runner's error when the command could not start.
	spawn string
}

func (o contractOut) resp() proc.Response {
	r := proc.Response{Result: proc.Result{Stdout: []byte(o.out), Stderr: []byte(o.stderr), ExitCode: o.exit}}
	if o.spawn != "" {
		r = proc.Response{Err: errors.New(o.spawn)}
	}
	return r
}

// contractInstall registers the answers of a host, keyed by the command line.
func contractInstall(fake *proc.Fake, cmds map[string]contractOut) {
	for line, o := range cmds {
		f := strings.Fields(line)
		fake.OnExact(f[0], f[1:], o.resp())
	}
}

// contractCmdRunner is a collector-shaped runner (sysinfo.CmdRunner,
// powerlog.Runner) over a recorder: a non-zero exit is "exit status N", as
// proc.BoundedOutput reports it.
func contractCmdRunner(rec *contracttest.Recorder) func(string, ...string) ([]byte, error) {
	return func(name string, args ...string) ([]byte, error) {
		res, err := rec.Run(context.Background(), proc.Cmd{Name: name, Args: args})
		if err != nil {
			return res.Stdout, err
		}
		if res.ExitCode != 0 {
			return res.Stdout, fmt.Errorf("exit status %d", res.ExitCode)
		}
		return res.Stdout, nil
	}
}

// contractPowerRecord writes (or checks) one case from a run that took its
// seams from the test, and the calls the recorder saw.
func contractPowerRecord(t *testing.T, c contracttest.Case, input map[string]any, rec *contracttest.Recorder, run func(stdout, stderr *bytes.Buffer) int) {
	t.Helper()
	orig := time.Local
	defer func() { time.Local = orig }()
	time.Local = time.FixedZone("TEST", contractProcTZ)
	c.Input(t, input)
	var stdout, stderr bytes.Buffer
	code := run(&stdout, &stderr)
	c.Expect(t, stdout.Bytes(), code)
	expectStderr(t, c, stderr.Bytes())
	if rec != nil {
		rec.Save(t, c)
	}
}

func contractPowerNow(t *testing.T) time.Time {
	t.Helper()
	return contractProcTime(t).In(time.FixedZone("TEST", contractProcTZ))
}

// --- thermal -------------------------------------------------------------

// contractSwitchFS serves before until the first sleep, then after.
type contractSwitchFS struct {
	before, after fs.FS
	slept         *bool
}

func (s contractSwitchFS) Open(name string) (fs.File, error) {
	if *s.slept {
		return s.after.Open(name)
	}
	return s.before.Open(name)
}

type thermalCase struct {
	name   string
	args   []string
	pmset  *contractOut      // macOS: what `pmset -g therm` prints
	files  map[string]string // Linux: the root/ tree
	before map[string]string // Linux watch: the tree of the first sample
}

func contractThermalRecord(t *testing.T, tc thermalCase) {
	t.Helper()
	c := contracttest.New(t, "thermal", tc.name)
	now := contractProcTime(t)
	input := map[string]any{"args": tc.args, "now": contractProcNow}
	var rec *contracttest.Recorder
	col := &thermal.Collector{}
	clk := clock.NewFake(now)
	col.Clock = clk
	switch {
	case tc.pmset != nil:
		input["os"] = "darwin"
		fake := proc.NewFake()
		contractInstall(fake, map[string]contractOut{"pmset -g therm": *tc.pmset})
		rec = &contracttest.Recorder{Inner: fake}
		col.OS, col.Runner = hostos.Darwin, rec
	case tc.files != nil:
		input["os"] = "linux"
		root := caseRoot(t, c, tc.files)
		col.OS = hostos.Linux
		if tc.before != nil {
			input["window"] = true
			caseRootAt(t, filepath.Join(c.Dir, "before"), tc.before)
			slept := false
			col.FS = contractSwitchFS{before: os.DirFS(filepath.Join(c.Dir, "before")), after: os.DirFS(root), slept: &slept}
			col.Sleep = func(_ context.Context, d time.Duration) error {
				slept = true
				clk.Advance(d)
				return nil
			}
		} else {
			col.FS = os.DirFS(root)
		}
	default:
		// Flag errors must not collect.
		input["os"] = "linux"
		col.OS = hostos.Linux
		col.FS = fstestEmpty{}
	}
	contractPowerRecord(t, c, input, rec, func(stdout, stderr *bytes.Buffer) int {
		return runThermalWithIO(context.Background(), tc.args, stdout, stderr, col)
	})
}

// fstestEmpty is a filesystem with nothing in it.
type fstestEmpty struct{}

func (fstestEmpty) Open(name string) (fs.File, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
}

func contractThermalLinuxTree(zoneMilli int, extra map[string]string) map[string]string {
	files := map[string]string{
		"sys/class/thermal/thermal_zone0/type":              "x86_pkg_temp\n",
		"sys/class/thermal/thermal_zone0/temp":              fmt.Sprintf("%d\n", zoneMilli),
		"sys/class/thermal/thermal_zone0/trip_point_0_temp": "95000\n",
		"sys/class/thermal/thermal_zone0/trip_point_0_type": "passive\n",
		"sys/class/thermal/thermal_zone0/trip_point_1_temp": "105000\n",
		"sys/class/thermal/thermal_zone0/trip_point_1_type": "critical\n",
		"sys/class/thermal/thermal_zone0/trip_point_2_temp": "0\n",
		"sys/class/thermal/thermal_zone0/trip_point_2_type": "hot\n",
		"sys/class/thermal/thermal_zone1/type":              "acpitz\n",
		"sys/class/thermal/thermal_zone1/temp":              "45000\n",
		"sys/class/thermal/thermal_zone2/type":              "disabled-zone\n",
		"sys/class/thermal/thermal_zone2/temp":              "99000\n",
		"sys/class/thermal/thermal_zone2/mode":              "disabled\n",
		"sys/class/thermal/thermal_zone10/temp":             "50000\n",
		"sys/class/thermal/cooling_device0/type":            "Fan\n",
		"sys/class/thermal/cooling_device0/cur_state":       "1\n",
		"sys/class/thermal/cooling_device0/max_state":       "10\n",
	}
	for k, v := range extra {
		files[k] = v
	}
	return files
}

const (
	contractCapCPU = "sys/devices/system/cpu/cpu0/cpufreq/"
	contractThrCPU = "sys/devices/system/cpu/cpu0/thermal_throttle/"
)

// TestContractThermalCases records `spectra thermal` (JSON and text) from
// recorded `pmset -g therm` output and Linux /sys trees: nominal, warm and
// throttled verdicts and their exit codes, cooling devices, frequency caps,
// throttle counters, a --watch window that sees a counter rise, and the flag
// errors. Replayed by crates/cli/tests/contract.rs.
func TestContractThermalCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	silicon := contractOut{out: "Note: No thermal warning level has been recorded\nNote: No performance warning level has been recorded\nNote: No CPU power status has been recorded\n"}
	intel := contractOut{out: "CPU Power notify\n  CPU_Scheduler_Limit\t= 100\n  CPU_Available_CPUs\t= 8\n  CPU_Speed_Limit \t= 100\nThermal warning level: 0\n"}
	warm := contractOut{out: "Thermal warning level: 1\nNote: No performance warning level has been recorded\n"}
	throttled := contractOut{out: "CPU Power notify\n  CPU_Scheduler_Limit\t= 70\n  CPU_Available_CPUs\t= 8\n  CPU_Speed_Limit \t= 62\nThermal warning level: 2\nPerformance warning level: 1\n"}
	failing := contractOut{stderr: "pmset: boom\n", exit: 1}
	missing := contractOut{spawn: `exec: "pmset": executable file not found in $PATH`}

	hot := contractThermalLinuxTree(96000, map[string]string{
		"sys/class/thermal/cooling_device1/type":      "Processor\n",
		"sys/class/thermal/cooling_device1/cur_state": "2\n",
		"sys/class/thermal/cooling_device1/max_state": "10\n",
		"sys/class/thermal/cooling_device2/type":      "Fan\n",
		"sys/class/thermal/cooling_device2/cur_state": "10\n",
		"sys/class/thermal/cooling_device2/max_state": "10\n",
		contractCapCPU + "scaling_max_freq":           "1200000\n",
		contractCapCPU + "cpuinfo_max_freq":           "3600000\n",
	})
	warmTree := contractThermalLinuxTree(91000, nil)
	coolTree := contractThermalLinuxTree(60000, nil)
	capped := contractThermalLinuxTree(60000, map[string]string{
		contractCapCPU + "scaling_max_freq":                                   "1200000\n",
		contractCapCPU + "cpuinfo_max_freq":                                   "3600000\n",
		"sys/devices/system/cpu/intel_pstate/no_turbo":                        "1\n",
		"sys/class/thermal/cooling_device3/type":                              "TCC Offset\n",
		"sys/class/thermal/cooling_device3/cur_state":                         "63\n",
		"sys/class/thermal/cooling_device3/max_state":                         "63\n",
		contractThrCPU + "core_throttle_count":                                "0\n",
		"sys/devices/system/cpu/cpu1/thermal_throttle/core_throttle_count":    "12\n",
		"sys/devices/system/cpu/cpu1/thermal_throttle/package_throttle_count": "40\n",
	})
	counter := func(n int) map[string]string {
		return map[string]string{
			"sys/class/thermal/thermal_zone0/temp":       "40000\n",
			contractThrCPU + "package_throttle_count":    fmt.Sprintf("%d\n", n),
			"sys/devices/system/cpu/cpu1/cpufreq/unused": "x\n",
		}
	}
	noThermal := map[string]string{"sys/devices/system/cpu/cpu0/cpufreq/unused": "x\n"}

	for _, mode := range []string{"json", "text"} {
		args := func(extra ...string) []string {
			a := []string{}
			if mode == "json" {
				a = append(a, "--json")
			}
			return append(a, extra...)
		}
		rec := func(name string, tc thermalCase) {
			tc.name = mode + "-" + name
			if tc.args == nil {
				tc.args = args()
			}
			contractThermalRecord(t, tc)
		}
		rec("darwin-apple-silicon", thermalCase{pmset: &silicon})
		rec("darwin-intel-nominal", thermalCase{pmset: &intel})
		rec("darwin-warm", thermalCase{pmset: &warm})
		rec("darwin-throttled", thermalCase{pmset: &throttled})
		rec("darwin-pmset-fails", thermalCase{pmset: &failing})
		rec("darwin-pmset-missing", thermalCase{pmset: &missing})
		rec("linux-hot", thermalCase{files: hot})
		rec("linux-warm", thermalCase{files: warmTree})
		rec("linux-cool", thermalCase{files: coolTree})
		rec("linux-capped", thermalCase{files: capped})
		rec("linux-no-thermal-dir", thermalCase{files: noThermal})
		rec("linux-watch-counter-rises", thermalCase{files: counter(5), before: counter(3), args: args("--watch=4s", "--interval=2s")})
		rec("linux-watch-steady", thermalCase{files: counter(3), before: counter(3), args: args("--watch", "5s", "-interval", "2s")})
	}
	for name, a := range map[string][]string{
		"flag-help":           {"-h"},
		"flag-unknown":        {"--nope"},
		"flag-json-bad-bool":  {"--json=maybe"},
		"flag-watch-bad":      {"--watch=soon"},
		"flag-watch-negative": {"--watch=-1s"},
		"flag-interval-zero":  {"--watch=1s", "--interval=0s"},
		"flag-positional":     {"extra"},
	} {
		contractThermalRecord(t, thermalCase{name: name, args: a})
	}
}

// --- power ---------------------------------------------------------------

// contractPower is one `spectra power` recording.
type contractPower struct {
	name string
	args []string
	// darwin: what pmset and top print, and the process table behind --top.
	cmds map[string]contractOut
	// linux: the root/ tree holding /sys/class/power_supply.
	files map[string]string
	// procs is the process environment of --top and impact.
	procs func() *contractProcEnv
	// rusage holds each pid's before and after snapshot; unsupported is a
	// build without proc_pid_rusage.
	rusage      map[int][2]sysinfo.ProcRusage
	unsupported bool
	soc         *sysinfo.SoCPower
	socErr      string // "unsupported" or "failed"
	plist       string
	helperErr   string // "unavailable", "rpc" or "other"
	env         map[string]string
}

type contractFetched struct {
	out []byte
	err error
}

// contractPowerSource answers from output fetched once, in a fixed order, so
// the recorded calls do not depend on goroutine scheduling.
type contractPowerSource struct{ batt, therm, assertions, top contractFetched }

func (s contractPowerSource) Battery() ([]byte, error)    { return s.batt.out, s.batt.err }
func (s contractPowerSource) Thermal() ([]byte, error)    { return s.therm.out, s.therm.err }
func (s contractPowerSource) Assertions() ([]byte, error) { return s.assertions.out, s.assertions.err }
func (s contractPowerSource) EnergyTop() ([]byte, error)  { return s.top.out, s.top.err }

func contractFetchPower(run sysinfo.CmdRunner) contractPowerSource {
	src := sysinfo.CommandPowerSource{Run: run}
	var s contractPowerSource
	s.batt.out, s.batt.err = src.Battery()
	s.therm.out, s.therm.err = src.Thermal()
	s.assertions.out, s.assertions.err = src.Assertions()
	s.top.out, s.top.err = src.EnergyTop()
	return s
}

// contractRusageReader answers a pid's first read with its before snapshot and
// every later one with its after snapshot; a pid without one is EPERM.
func contractRusageReader(snaps map[int][2]sysinfo.ProcRusage, unsupported bool) sysinfo.RusageReader {
	reads := map[int]int{}
	return func(pid int) (sysinfo.ProcRusage, error) {
		if unsupported {
			return sysinfo.ProcRusage{}, sysinfo.ErrRusageUnsupported
		}
		s, ok := snaps[pid]
		if !ok {
			return sysinfo.ProcRusage{}, sysinfo.ErrRusagePermission
		}
		i := min(reads[pid], 1)
		reads[pid]++
		r := s[i]
		r.PID = pid
		return r, nil
	}
}

func contractRusageInput(snaps map[int][2]sysinfo.ProcRusage) map[string]any {
	out := map[string]any{}
	for pid, s := range snaps {
		out[fmt.Sprint(pid)] = []sysinfo.ProcRusage{s[0], s[1]}
	}
	return out
}

func contractRusageSnaps() map[int][2]sysinfo.ProcRusage {
	snap := func(billed, wake, pkg, user, sys, read, written uint64) [2]sysinfo.ProcRusage {
		return [2]sysinfo.ProcRusage{
			{BilledEnergyNJ: 1_000_000, ServicedEnergyNJ: 500, EnergyNJ: 1100, PEnergyNJ: 900, InterruptWakeups: 100, PkgIdleWakeups: 10, UserNs: 5_000_000, SystemNs: 1_000_000, DiskBytesRead: 4096, DiskBytesWritten: 0},
			{BilledEnergyNJ: 1_000_000 + billed, ServicedEnergyNJ: 900, EnergyNJ: 1100 + billed, PEnergyNJ: 900 + billed/2, InterruptWakeups: 100 + wake, PkgIdleWakeups: 10 + pkg, UserNs: 5_000_000 + user, SystemNs: 1_000_000 + sys, DiskBytesRead: 4096 + read, DiskBytesWritten: written},
		}
	}
	return map[int][2]sysinfo.ProcRusage{
		400: snap(950_000_000, 1200, 40, 600_000_000, 90_000_000, 1_000_000, 262_144),
		401: snap(410_000_000, 300, 5, 300_000_000, 20_000_000, 0, 0),
		710: snap(410_000_000, 300, 5, 250_000_000, 20_000_000, 0, 0), // ties 401 on energy and wakeups
		88:  snap(70_000_000, 5000, 0, 20_000_000, 40_000_000, 0, 8192),
		1:   snap(0, 0, 0, 0, 0, 0, 0),
	}
}

const contractAssertionsOut = `2026-11-23 09:59:58 -0600
Assertion status system-wide:
   BackgroundTask                 0
   PreventUserIdleSystemSleep     1
Listed by owning process:
   pid 400(Google Chrome): [0x000165b8000002f1] 00:00:04 PreventUserIdleSleep named: "audio playback"
   pid 88(WindowServer): [0x00043c8200019fc7] 05:14:01 PreventUserIdleSystemSleep named: "Powerd - Prevent sleep while display is on"
   pid 710(java): [0x0000000000000001] 00:10:00 NoDisplaySleepAssertion named: ""
`

const contractTopOut = `PID    POWER  COMMAND
1      0.0    launchd
400    0.0    Google Chrome

PID    POWER  COMMAND
401    41.25  Google Chrome Helper (Renderer)
400    12.3   Google Chrome
88     4.04   WindowServer
710    0.55   java
bad    1.0    row
`

func contractDarwinPower() map[string]contractOut {
	return map[string]contractOut{
		"pmset -g batt":       {out: "Now drawing from 'AC Power'\n -InternalBattery-0 (id=4653155)\t100%; charged; 0:00 remaining present: true\n"},
		"pmset -g therm":      {out: "Note: No thermal warning level has been recorded\nCPU Power notify\n  CPU_Scheduler_Limit\t= 100\n  CPU_Speed_Limit \t= 100\nSystem thermal state: nominal\n"},
		"pmset -g assertions": {out: contractAssertionsOut},
		"top -l 2 -s 1 -n 10 -o power -stats pid,power,command": {out: contractTopOut},
	}
}

func contractWith(base map[string]contractOut, over map[string]contractOut) map[string]contractOut {
	out := map[string]contractOut{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		out[k] = v
	}
	return out
}

func contractPowerLinuxTree(extra map[string]string) map[string]string {
	files := map[string]string{
		"sys/class/power_supply/AC/type":       "Mains\n",
		"sys/class/power_supply/AC/online":     "0\n",
		"sys/class/power_supply/BAT0/type":     "Battery\n",
		"sys/class/power_supply/BAT0/capacity": "62\n",
		"sys/class/power_supply/BAT0/status":   "Discharging\n",
	}
	for k, v := range extra {
		files[k] = v
	}
	return files
}

func contractPowerRun(t *testing.T, pc contractPower) {
	t.Helper()
	c := contracttest.New(t, "power", pc.name)
	now := contractPowerNow(t)
	t.Setenv("SPECTRA_IMPACT_WEIGHTS", pc.env["SPECTRA_IMPACT_WEIGHTS"])

	var (
		env   *contractProcEnv
		rec   *contracttest.Recorder
		input = map[string]any{"args": pc.args, "now": contractProcNow, "tz_offset": contractProcTZ}
	)
	if pc.procs != nil {
		env = pc.procs()
		for k, v := range env.input {
			input[k] = v
		}
		rec = env.rec
	}
	deps := powerDeps{
		clock:    func() time.Time { return now },
		signalCh: func() (<-chan os.Signal, func()) { ch := make(chan os.Signal); return ch, func() {} },
	}
	switch {
	case pc.files != nil:
		input["os"] = "linux"
		root := caseRoot(t, c, pc.files)
		deps.collect = func() sysinfo.PowerState {
			return sysinfo.CollectPowerLinux(filepath.Join(root, "sys", "class", "power_supply"))
		}
	case pc.cmds != nil || pc.procs != nil:
		if _, ok := input["os"]; !ok {
			input["os"] = "darwin"
		}
		if rec == nil {
			rec = &contracttest.Recorder{Inner: proc.NewFake()}
		}
		contractInstall(rec.Inner.(*proc.Fake), pc.cmds)
		var state *sysinfo.PowerState
		deps.collect = func() sysinfo.PowerState {
			if state == nil {
				s := sysinfo.PowerCollector{Source: contractFetchPower(contractCmdRunner(rec))}.Collect()
				state = &s
			}
			return *state
		}
	default:
		// Flag errors never collect.
		input["os"] = "darwin"
		deps.collect = func() sysinfo.PowerState {
			t.Fatal("a flag error must not collect")
			return sysinfo.PowerState{}
		}
	}
	if env != nil {
		deps.procs = func(ctx context.Context) []process.Info { return process.CollectAll(ctx, env.opts) }
	} else {
		deps.procs = func(context.Context) []process.Info {
			t.Fatal("unexpected process listing")
			return nil
		}
	}
	reader := contractRusageReader(pc.rusage, pc.unsupported)
	if pc.rusage != nil {
		input["rusage"] = contractRusageInput(pc.rusage)
	}
	if pc.unsupported {
		input["rusage_unsupported"] = true
	}
	deps.sampleRusage = func(ctx context.Context, interval time.Duration, pids []int) ([]sysinfo.EnergyDelta, error) {
		return sysinfo.EnergySampler{Interval: interval, Reader: reader, Sleeper: func(context.Context, time.Duration) error { return nil }}.Sample(ctx, pids)
	}
	deps.sample = func(time.Duration) (sysinfo.SoCPower, error) {
		switch {
		case pc.socErr == "unsupported":
			return sysinfo.SoCPower{}, sysinfo.ErrUnsupportedHardware
		case pc.socErr == "failed":
			return sysinfo.SoCPower{}, errors.New("IOReport sampling failed (code=5)")
		case pc.soc != nil:
			return *pc.soc, nil
		}
		return sysinfo.SoCPower{}, sysinfo.ErrUnsupportedHardware
	}
	soc := map[string]any{}
	if pc.soc != nil {
		soc["power"] = pc.soc
	}
	if pc.socErr != "" {
		soc["error"] = pc.socErr
	}
	if len(soc) > 0 {
		input["soc"] = soc
	}
	deps.fetchDeep = func(int) ([]byte, error) {
		switch pc.helperErr {
		case "unavailable":
			return nil, helperclient.ErrHelperUnavailable
		case "rpc":
			return nil, &helperclient.RPCError{Code: -32001, Message: "rate limited"}
		case "other":
			return nil, errors.New("helper: read header: EOF")
		}
		return []byte(pc.plist), nil
	}
	helper := map[string]any{}
	if pc.plist != "" {
		helper["plist"] = pc.plist
	}
	if pc.helperErr != "" {
		helper["error"] = pc.helperErr
	}
	if len(helper) > 0 {
		input["helper"] = helper
	}
	if len(pc.env) > 0 {
		input["env"] = pc.env
	}
	contractPowerRecord(t, c, input, rec, func(stdout, stderr *bytes.Buffer) int {
		return runPowerWithIO(pc.args, stdout, stderr, deps)
	})
}
