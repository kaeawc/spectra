package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/sysinfo"
)

func contractTasksPlist() string {
	task := func(pid int, name string, impact float64, gpuNs int64) string {
		return fmt.Sprintf(`		<dict>
			<key>pid</key>
			<integer>%d</integer>
			<key>name</key>
			<string>%s</string>
			<key>energy_impact</key>
			<real>%g</real>
			<key>cputime_ns</key>
			<integer>50000000</integer>
			<key>gputime_ns</key>
			<integer>%d</integer>
		</dict>
`, pid, name, impact, gpuNs)
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>elapsed_ns</key>
	<integer>500000000</integer>
	<key>tasks</key>
	<array>
` + task(88, "WindowServer", 12.5, 2_000_000) + task(412, "kernel_task", 4.2, 0) + task(400, "Google Chrome", 12.5, 41_250_000) +
		task(710, "java", 0.8, 0) + `	</array>
</dict>
</plist>
`
}

// contractTasksPlistErrors are helper plists encoding/xml rejects even in
// non-strict mode, and one it reads with a hex float.
func contractTasksPlistErrors() map[string]string {
	full := contractTasksPlist()
	return map[string]string{
		"truncated":    full[:len(full)/2],
		"cut-in-tag":   full[:strings.Index(full, "<integer>")+4],
		"no-root-dict": "<plist version=\"1.0\"><array/></plist>",
		"bad-name":     "<plist><dict><key>tasks</key><1array></1array></dict></plist>",
		"mismatched":   "<plist><dict><key>tasks</key><array></dict></array></plist>",
		"hex-real":     "<plist><dict><key>tasks</key><array><dict><key>pid</key><integer>7</integer><key>name</key><string>a &amp; b</string><key>energy_impact</key><real>0x1p-2</real></dict></array></dict></plist>",
	}
}

func contractSoC() *sysinfo.SoCPower {
	return &sysinfo.SoCPower{
		Interval:      1_004_410_000,
		CPUPJoules:    32.6843,
		CPUEJoules:    1.2349,
		GPUJoules:     0.0612,
		DRAMJoules:    4.2287,
		PackageJoules: 38.2091,
	}
}

// TestContractPowerCases records `spectra power` (JSON and text) in every
// mode on recorded pmset and top output, Linux power_supply trees, per-pid
// rusage snapshots, an IOReport sample and a helper plist: baseline, --top,
// --joules, --deep and the fallbacks between them, and the flag errors.
// --watch loops until Ctrl-C and is covered by unit tests. Replayed by
// crates/cli/tests/contract.rs.
func TestContractPowerCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	darwinEnv := func() *contractProcEnv {
		return contractProcDarwinEnv(t, contractProcDarwinRows(), contractProcDarwinDetails())
	}
	base := contractDarwinPower()
	onBattery := contractWith(base, map[string]contractOut{
		"pmset -g batt":  {out: "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=4653155)\t63%; discharging; 4:31 remaining present: true\n"},
		"pmset -g therm": {out: "CPU Power notify\n  CPU_Speed_Limit \t= 100\n  CPU_Speed_Limit \t= 70\n  CPU_Speed_Limit \t= 70\n  CPU_Speed_Limit \t= 100\nSystem thermal state: serious\n"},
	})
	noBattery := contractWith(base, map[string]contractOut{"pmset -g batt": {out: "Now drawing from 'AC Power'\n"}})
	allFail := map[string]contractOut{
		"pmset -g batt":       {exit: 1},
		"pmset -g therm":      {exit: 1},
		"pmset -g assertions": {exit: 1},
		"top -l 2 -s 1 -n 10 -o power -stats pid,power,command": {exit: 1},
	}

	for _, mode := range []string{"json", "text"} {
		args := func(extra ...string) []string {
			a := []string{}
			if mode == "json" {
				a = append(a, "--json")
			}
			return append(a, extra...)
		}
		rec := func(name string, pc contractPower) {
			pc.name = mode + "-" + name
			if pc.args == nil {
				pc.args = args()
			}
			contractPowerRun(t, pc)
		}
		rec("darwin", contractPower{cmds: base})
		rec("darwin-interval", contractPower{cmds: base, args: args("-interval", "2500ms")})
		rec("darwin-battery-throttled", contractPower{cmds: onBattery})
		rec("darwin-no-battery", contractPower{cmds: noBattery})
		rec("darwin-all-fail", contractPower{cmds: allFail})
		rec("linux-battery", contractPower{files: contractPowerLinuxTree(nil)})
		rec("linux-ac-no-battery", contractPower{files: map[string]string{
			"sys/class/power_supply/AC/type": "Mains\n", "sys/class/power_supply/AC/online": "1\n",
		}})
		rec("linux-unreadable", contractPower{files: map[string]string{"sys/class/other/x": "y\n"}})

		rec("darwin-top", contractPower{cmds: base, procs: darwinEnv, rusage: contractRusageSnaps(), args: args("--top", "3")})
		rec("darwin-top-all", contractPower{cmds: onBattery, procs: darwinEnv, rusage: contractRusageSnaps(), args: args("--top=10")})
		rec("darwin-top-weights", contractPower{
			cmds: base, procs: darwinEnv, rusage: contractRusageSnaps(), args: args("--top", "2"),
			env: map[string]string{"SPECTRA_IMPACT_WEIGHTS": "energy=200,wake=0.01,assert=1"},
		})
		rec("darwin-top-bad-weights", contractPower{
			cmds: base, procs: darwinEnv, rusage: contractRusageSnaps(), args: args("--top", "1"),
			env: map[string]string{"SPECTRA_IMPACT_WEIGHTS": "garbage"},
		})
		rec("darwin-top-no-processes", contractPower{
			cmds: base, args: args("--top", "3"),
			procs: func() *contractProcEnv { return contractProcDarwinEnv(t, nil, nil) },
		})
		rec("linux-top-unsupported", contractPower{
			files: contractPowerLinuxTree(nil), args: args("--top", "3"), unsupported: true,
			procs: func() *contractProcEnv {
				return contractProcLinuxEnv(t, contracttest.New(t, "power", mode+"-linux-top-unsupported"))
			},
		})

		rec("darwin-joules", contractPower{cmds: base, soc: contractSoC(), args: args("--joules")})
		rec("darwin-joules-over-top", contractPower{cmds: base, soc: contractSoC(), args: args("--top", "3", "--joules", "--interval", "500ms")})
		rec("darwin-joules-unsupported", contractPower{cmds: base, socErr: "unsupported", args: args("--joules")})
		rec("darwin-joules-failed", contractPower{cmds: base, socErr: "failed", args: args("--joules")})

		rec("darwin-deep", contractPower{cmds: onBattery, soc: contractSoC(), plist: contractTasksPlist(), args: args("--deep")})
		rec("darwin-deep-no-joules", contractPower{cmds: base, socErr: "unsupported", plist: contractTasksPlist(), args: args("--deep", "--deep-duration", "50")})
		rec("darwin-deep-helper-unavailable", contractPower{cmds: base, soc: contractSoC(), helperErr: "unavailable", args: args("--deep")})
		rec("darwin-deep-helper-rpc-error", contractPower{cmds: base, soc: contractSoC(), helperErr: "rpc", args: args("--deep")})
		rec("darwin-deep-helper-other-error", contractPower{cmds: base, socErr: "failed", helperErr: "other", args: args("--deep")})
		rec("darwin-deep-empty-plist", contractPower{cmds: base, soc: contractSoC(), plist: "<plist version=\"1.0\"><dict></dict></plist>", args: args("--deep")})
		// Malformed helper plists fail with encoding/xml's text (#863).
		for name, plist := range contractTasksPlistErrors() {
			rec("darwin-deep-plist-"+name, contractPower{cmds: base, soc: contractSoC(), plist: plist, args: args("--deep")})
		}
	}
	for name, a := range map[string][]string{
		"flag-help":              {"-h"},
		"flag-unknown":           {"--nope"},
		"flag-top-bad":           {"--top=x"},
		"flag-interval-bad":      {"--interval=soon"},
		"flag-interval-zero":     {"--interval=0s"},
		"flag-interval-negative": {"--interval", "-2s"},
		"flag-deep-duration-bad": {"--deep-duration=slow"},
		"flag-json-bad-bool":     {"--json=maybe"},
	} {
		contractPowerRun(t, contractPower{name: name, args: a})
	}
}

// --- power log -----------------------------------------------------------

const contractPowerLogOut = "2026-11-22 20:42:04 -0600 Wake                \tDarkWake to FullWake from Deep Idle [CDNVAP] : due to Notification Using AC (Charge:72%) 4 secs\n" +
	"2026-11-22 20:42:08 -0600 Sleep               \tEntering DarkWake state due to 'Notification Wake Back to Sleep':TCPKeepAlive=active Using AC (Charge:72%)\n" +
	"2026-11-22 20:55:59 -0600 DarkWake            \tDarkWake to FullWake from Deep Idle [CDNVA] : due to UserActivity Assertion\n" +
	"2026-11-22 21:00:00 -0600 Wake Requests       \t[*process=dasd request=SleepService]\n" +
	"2026-11-22 21:30:03 -0600 Assertions          \tPID 335(powerd) Summary PreventUserIdleSystemSleep \"x\" 04:46:14 id:0x1\n" +
	"2026-11-23 02:00:00 +0530 Wake                \t\n" +
	"2026-13-23 03:00:00 -0600 Sleep               \tEntering Sleep state: bad month\n" +
	"2026-11-23 04:00:00 +0000 Sleep               \tEntering Sleep state\n" +
	"some junk line that should be skipped\n" +
	"Total Sleep/Wakes since boot at 2026-11-17 04:04:49 -0600 :172\n"

const contractPowerLogAssertions = "Assertion status system-wide:\n" +
	"   PreventUserIdleSystemSleep     2\n" +
	"Listed by owning process:\n" +
	"   pid 21574(caffeinate): [0x0001a2b3c4d5e6f7] 161:27:38 PreventUserIdleSystemSleep named: \"caffeinate command-line tool\"\n" +
	"   pid 21574(caffeinate): [0x0001a2b3c4d5e6f8] 161:27:38 PreventSystemSleep named: \"caffeinate \\\"quoted\\\" é\"\n" +
	"   pid 409(WindowServer): [0x00040ef900099a91] 01:18:24 UserIsActive named: \"keyboard tickle\"\n"

type contractLog struct {
	name string
	args []string
	log  contractOut
	asrt contractOut
}

func contractPowerLogRecord(t *testing.T, lc contractLog) {
	t.Helper()
	c := contracttest.New(t, "powerlog", lc.name)
	fake := proc.NewFake()
	contractInstall(fake, map[string]contractOut{"pmset -g log": lc.log, "pmset -g assertions": lc.asrt})
	rec := &contracttest.Recorder{Inner: fake}
	input := map[string]any{"args": lc.args, "os": "darwin", "now": contractProcNow, "tz_offset": contractProcTZ}
	contractPowerRecord(t, c, input, rec, func(stdout, stderr *bytes.Buffer) int {
		return runPowerLog(lc.args, stdout, stderr, contractCmdRunner(rec))
	})
}

// TestContractPowerLogCases records `spectra power log` (JSON and text) from
// recorded pmset logs: the event window, an empty history, unparseable
// times, blockers, command failures and the flag errors. Replayed by
// crates/cli/tests/contract.rs.
func TestContractPowerLogCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	full := contractLog{log: contractOut{out: contractPowerLogOut}, asrt: contractOut{out: contractPowerLogAssertions}}
	for _, mode := range []string{"json", "text"} {
		args := func(extra ...string) []string {
			a := []string{}
			if mode == "json" {
				a = append(a, "--json")
			}
			return append(a, extra...)
		}
		rec := func(name string, lc contractLog) {
			lc.name = mode + "-" + name
			if lc.args == nil {
				lc.args = args()
			}
			contractPowerLogRecord(t, lc)
		}
		rec("full", full)
		rec("last-two", contractLog{log: full.log, asrt: full.asrt, args: args("-n", "2")})
		rec("all-events", contractLog{log: full.log, asrt: full.asrt, args: args("-n=0")})
		rec("negative-n", contractLog{log: full.log, asrt: full.asrt, args: args("-n", "-1")})
		rec("no-blockers", contractLog{log: full.log, asrt: contractOut{out: "Assertion status system-wide:\n   PreventUserIdleSystemSleep     0\n"}})
		rec("empty", contractLog{})
		rec("log-fails", contractLog{log: contractOut{exit: 1, stderr: "pmset: boom\n"}, asrt: full.asrt})
		rec("assertions-fail", contractLog{log: full.log, asrt: contractOut{exit: 1}})
	}
	for name, a := range map[string][]string{
		"flag-help":    {"-h"},
		"flag-unknown": {"--nope"},
		"flag-n-bad":   {"-n=lots"},
	} {
		contractPowerLogRecord(t, contractLog{name: name, args: a, log: full.log, asrt: full.asrt})
	}
}
