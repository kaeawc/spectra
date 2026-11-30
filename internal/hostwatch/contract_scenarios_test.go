package hostwatch

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func ctS(v string) *string   { return &v }
func ctF(v float64) *float64 { return &v }
func ctI(v int64) *int64     { return &v }
func ctReq(method, params string) ctWStep {
	st := ctWStep{Op: "request", Method: method}
	if params != "" {
		st.Params = json.RawMessage(params)
	}
	return st
}

// ctLinuxProc is a Linux /proc with load, memory (kB) and the limit files.
func ctLinuxProc(load string, memTotal, memAvail, swapTotal, swapFree int, extra map[string]string) map[string]string {
	m := map[string]string{
		"/proc/loadavg":            load + " 1/200 999\n",
		"/proc/meminfo":            fmt.Sprintf("MemTotal:       %d kB\nMemFree:        1 kB\nMemAvailable:   %d kB\nSwapTotal:      %d kB\nSwapFree:       %d kB\n", memTotal, memAvail, swapTotal, swapFree),
		"/proc/sys/kernel/pty/nr":  "5\n",
		"/proc/sys/kernel/pty/max": "4096\n",
		"/proc/sys/fs/file-nr":     "2000\t0\t9000\n",
		"/proc/sys/fs/file-max":    "100000\n",
		"/proc/sys/kernel/pid_max": "32768\n",
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

const ctPSHeaderless = `    1     0   2048  0.1 /sbin/init
  210     1  51200 12.5 /usr/bin/node
  211   210  25600  3.0 /usr/lib/node_modules/.bin/tsc
  300     1 409600 80.5 /usr/lib/jvm/java-21/bin/java
  301     1 102400  2.5 /usr/bin/claude
  302     1  81920  1.5 /usr/bin/codex
  303     1   4096  0.2 git
  304     1   8192  0.1 clang++
`

// TestContractDaemonWatchCases records the host-watch RPC methods over scripted
// hosts, probes and requests. Replayed by crates/daemon/tests/contract_watch.rs.
func TestContractDaemonWatchCases(t *testing.T) {
	linuxTick := func(ms int64, load string, avail int, disk float64, ps string) ctWStep {
		return ctWStep{Op: "tick", MS: ms, PS: ctS(ps), Proc: ctLinuxProc(load, 8_000_000, avail, 4_194_304, 3_145_728, nil), Disk: ctF(disk), CPU: ctI(0)}
	}
	linuxBasic := ctWInput{OS: "linux", NCPU: 4, NProcLimit: 11111}
	linuxBasic.Steps = []ctWStep{
		ctReq("watch.current", ""),
		ctReq("watch.samples", ""),
		ctReq("alerts.list", ""),
		ctReq("process.history", `{"pid":42}`),
		linuxTick(0, "0.50 0.40 0.30", 4_000_000, 100, ctPSHeaderless),
		ctReq("watch.current", ""),
		linuxTick(15000, "13.00 8.00 4.00", 3_000_000, 4, ctPSHeaderless),
		ctReq("alerts.list", ""),
		linuxTick(15000, "13.50 9.00 5.00", 300_000, 4, ctPSHeaderless),
		ctReq("watch.current", ""),
		ctReq("alerts.list", `{"state":"all"}`),
		ctReq("alerts.list", `{"state":"firing","limit":2}`),
		ctReq("alerts.list", `{"state":"resolved"}`),
		ctReq("watch.samples", `{"limit":2}`),
		ctReq("watch.samples", `{"since":"2026-11-28T10:00:15Z"}`),
		ctReq("watch.samples", `{"since":"2026-11-28T10:00:15Z","limit":1}`),
		ctReq("watch.samples", `{"since":"2030-01-01T00:00:00Z"}`),
		ctReq("process.history", `{"pid":300}`),
		ctReq("process.history", `{"pid":300,"limit":1}`),
		ctReq("process.history", `{"pid":99999}`),
		{Op: "advance", MS: 15000},
		ctReq("alerts.ack", `{"id":"a-1"}`),
		ctReq("alerts.ack", `{"id":"a-1"}`),
		ctReq("alerts.ack", `{"id":"nope"}`),
		linuxTick(15000, "0.50 5.00 4.00", 4_000_000, 100, ctPSHeaderless),
		linuxTick(15000, "0.40 4.00 4.00", 4_000_000, 100, ctPSHeaderless),
		ctReq("alerts.list", `{"state":"all"}`),
		ctReq("watch.current", ""),
		ctReq("process.history", `{"pid":300}`),
	}
	cases := map[string]ctWInput{"linux-basic": linuxBasic}

	// A new service answers before it has sampled; params are validated.
	cases["empty-and-errors"] = ctWInput{OS: "linux", NCPU: 2, Steps: []ctWStep{
		ctReq("watch.current", ""),
		ctReq("watch.current", "null"),
		ctReq("watch.samples", `{"limit":-1}`),
		ctReq("watch.samples", `{"limit":2001}`),
		ctReq("watch.samples", `{"since":"yesterday"}`),
		ctReq("watch.samples", `{"since":"2026-11-28"}`),
		ctReq("watch.samples", `{"limit":2000}`),
		ctReq("alerts.list", `{"state":"bogus"}`),
		ctReq("alerts.list", `{"limit":2001}`),
		ctReq("alerts.list", `{"state":"all","limit":0}`),
		ctReq("alerts.ack", ""),
		ctReq("alerts.ack", `{"id":""}`),
		ctReq("alerts.ack", `{}`),
		ctReq("alerts.ack", `{"id":"missing"}`),
		ctReq("process.history", ""),
		ctReq("process.history", `{"pid":0}`),
		ctReq("process.history", `{"pid":-4,"limit":1}`),
		ctReq("process.history", `{"pid":5,"limit":2001}`),
		ctReq("process.history", `{"pid":5,"limit":-1}`),
		ctReq("process.history", `{"pid":5}`),
		ctReq("process.origins", ""),
		ctReq("process.origins", `{"processes":[]}`),
		ctReq("process.origins", `{"processes":[{"pid":5,"start_time":"2026-01-01T00:00:00Z"}]}`),
		ctReq("process.origins", `{"processes":[{"pid":5}]}`),
		ctReq("watch.nothing", ""),
		ctReq("alerts.list", `[]`),
		ctReq("alerts.list", `{"state":"all"} `),
		ctReq("alerts.list", `{"unknown":1,"state":"all"}`),
		ctReq("alerts.list", `{"STATE":"all"}`),
		// Go's RFC 3339 layout wants an upper-case T between date and time.
		ctReq("watch.samples", `{"since":"2026-11-20t09:00:00Z"}`),
		ctReq("watch.samples", `{"since":"2026-11-20 09:00:00Z"}`),
	}}

	// Darwin: syscalls come from the script; pmset reports the throttle.
	darwinTick := func(ms int64, load [3]float64, mem ctWMemory, swap float64, pmset string, ps string) ctWStep {
		mem.SwapMB = swap
		return ctWStep{Op: "tick", MS: ms, PS: ctS(ps), Load: &load, Memory: &mem, Pmset: ctS(pmset), Disk: ctF(18.5), CPU: ctI(0),
			Limits: map[string]LimitUsage{"files": {Current: 95, Limit: 100, Pct: 95}, "procs": {Current: 7, Limit: 10, Pct: 70}, "procs_per_uid": {Current: 3, Limit: 10, Pct: 30}, "pty": {Current: 0, Limit: 100, Pct: 0}}}
	}
	darwinPS := "1 0 4096 0.5 /sbin/launchd\n501 1 204800 33.3 /Applications/Xcode.app/Contents/MacOS/Xcode\n502 501 102400 650.0 /usr/bin/clang\n503 1 51200 5.0 /Library/Spotlight/mds_stores\n"
	throttled := "Note: No thermal warning level has been recorded\nCPU_Scheduler_Limit \t= 100\nCPU_Available_CPUs \t= 8\nCPU_Speed_Limit \t= 70\n"
	nominal := "CPU_Speed_Limit \t= 100\n"
	cases["darwin-pressure-thermal"] = ctWInput{OS: "darwin", NCPU: 8, Steps: []ctWStep{
		darwinTick(0, [3]float64{2.5, 2.0, 1.0}, ctWMemory{Pressure: "normal", FreePct: 60}, 100, nominal, darwinPS),
		darwinTick(15000, [3]float64{20.0, 10.0, 5.0}, ctWMemory{Pressure: "warn", FreePct: 14.2}, 100, throttled, darwinPS),
		darwinTick(15000, [3]float64{26.0, 12.0, 6.0}, ctWMemory{Pressure: "warn", FreePct: 12.5}, 1300, throttled, darwinPS),
		darwinTick(15000, [3]float64{30.0, 14.0, 7.0}, ctWMemory{Pressure: "critical", FreePct: 4.0}, 1400, throttled, darwinPS),
		ctReq("watch.current", ""),
		ctReq("alerts.list", `{"state":"all"}`),
		darwinTick(15000, [3]float64{1.0, 5.0, 6.0}, ctWMemory{Pressure: "normal", FreePct: 60}, 100, nominal, darwinPS),
		darwinTick(15000, [3]float64{1.0, 4.0, 6.0}, ctWMemory{Pressure: "normal", FreePct: 60}, 100, nominal, darwinPS),
		ctReq("alerts.list", `{"state":"all"}`),
		ctReq("watch.samples", `{"limit":3}`),
		ctReq("process.history", `{"pid":502}`),
	}}

	// Process kinds: gradle and Kotlin daemons by java arguments, agents, CPU.
	kindsPS := "300 1 409600 350.0 /usr/lib/jvm/java-21/bin/java\n301 1 409600 350.0 /usr/lib/jvm/java-21/bin/java\n302 1 409600 10.0 /usr/lib/jvm/java-21/bin/java\n303 1 409600 1.0 /usr/lib/jvm/java-21/bin/java\n304 1 1024 1.0 codex\n305 1 1024 1.0 claude\n306 1 1024 1.0 claude\n307 1 1024 0.5 claude\n308 1 1024 0.5 claude\n309 1 1024 0.5 claude\n310 1 1024 0.5 claude\n311 1 1024 0.5 codex\n312 1 1024 0.5 qemu-system-aarch64\n313 1 1024 0.5 qemu-system-x86_64\n314 1 1024 0.5 launchd_sim\n315 1 1024 0.5 launchd_sim\n316 1 1024 0.5 launchd_sim\n317 1 1024 0.5 mdworker_shared\n"
	kindsArgs := "300 /usr/lib/jvm/java-21/bin/java org.gradle.launcher.daemon.bootstrap.GradleDaemon 8.5\n301 /usr/lib/jvm/java-21/bin/java -Xmx2g org.gradle.launcher.daemon.bootstrap.GradleDaemon 8.5\n302 /usr/lib/jvm/java-21/bin/java org.jetbrains.kotlin.daemon.KotlinCompileDaemon\n303 /usr/lib/jvm/java-21/bin/java -jar app.jar\n"
	kindsTick := func(ms int64) ctWStep {
		st := linuxTick(ms, "1.00 1.00 1.00", 4_000_000, 100, kindsPS)
		st.PSArgs = ctS(kindsArgs)
		return st
	}
	cases["linux-kinds"] = ctWInput{OS: "linux", NCPU: 8, NProcLimit: 20000, Steps: []ctWStep{
		kindsTick(0), kindsTick(15000), kindsTick(15000),
		ctReq("watch.current", ""),
		ctReq("alerts.list", `{"state":"all"}`),
	}}

	// Resource limits and disk, with custom thresholds from watch.yml.
	cases["config-thresholds"] = ctWInput{OS: "linux", NCPU: 4, NProcLimit: 500, ConfigYAML: "load:\n  warn_multiple: 0.25\n  critical_multiple: 0.5\n  sustain: 1\ndisk:\n  warn_gb: 200\n  critical_gb: 150\nlimits:\n  warn_pct: 5\n  critical_pct: 20\nkinds:\n  gradle: 1\n  cpu_pct: 100\n  cpu_sustain: 1\n  count_sustain: 1\nmemory:\n  warn_sustain: 1\nthermal:\n  sustain: 1\n", Steps: []ctWStep{
		{Op: "tick", PS: ctS(kindsPS), PSArgs: ctS(kindsArgs), Proc: ctLinuxProc("2.00 1.00 1.00", 8_000_000, 1_000_000, 4_194_304, 4_194_304, nil), Disk: ctF(180), CPU: ctI(0)},
		ctReq("watch.current", ""),
		ctReq("alerts.list", ""),
	}}
	cases["config-invalid-values-reset"] = ctWInput{OS: "linux", NCPU: 4, NProcLimit: 500, ConfigYAML: "load:\n  warn_multiple: 0\n  sustain: -3\ndisk:\n  warn_gb: -1\nunknown_key: true\n", Steps: []ctWStep{
		linuxTick(0, "7.00 1.00 1.00", 4_000_000, 25, ctPSHeaderless),
		linuxTick(15000, "7.00 1.00 1.00", 4_000_000, 25, ctPSHeaderless),
		ctReq("alerts.list", ""),
	}}
	cases["config-spawn-and-sustained"] = ctWInput{OS: "linux", NCPU: 4, NProcLimit: 500, ConfigYAML: "spawn:\n  interval: 2s\n  rate_warn: 5\n  rate_critical: 10\nsustained:\n  cpu_pct: 70\n  window: 20m\n  allowlist: [\"Backupd*\", mds_stores]\njvm_history:\n  enabled: true\n  interval: 10s\n", Steps: []ctWStep{
		linuxTick(0, "0.50 0.40 0.30", 4_000_000, 100, ctPSHeaderless),
		ctReq("watch.current", ""),
	}}

	// The spawn probe: rate alerts, parents, origins.
	baseProcs := func(n int, ppid int, comm string, first int) []ctWProc {
		var out []ctWProc
		for i := 0; i < n; i++ {
			out = append(out, ctWProc{PID: first + i, PPID: ppid, UID: 501, Comm: comm, Start: "2026-11-28T09:00:00Z"})
		}
		return out
	}
	spawnStep := func(ms int64, procs []ctWProc, argv, cwds map[string]string) ctWStep {
		return ctWStep{Op: "spawn", MS: ms, Procs: procs, Argv: argv, Cwds: cwds}
	}
	var s1, s2, s3 []ctWProc
	s1 = append(baseProcs(10, 1, "base", 100), ctWProc{PID: 50, PPID: 1, UID: 501, Comm: "make", Start: "2026-11-28T09:30:00Z"})
	s2 = append(append([]ctWProc{}, s1...), baseProcs(40, 50, "cc", 1000)...)
	s3 = append(append([]ctWProc{}, s2...), baseProcs(120, 50, "cc", 2000)...)
	argv := map[string]string{"50": "make -j 16 all", "1": "/sbin/init"}
	cwds := map[string]string{"50": "/work/lane-3", "1": "/"}
	spawnSteps := []ctWStep{
		spawnStep(0, s1, argv, cwds),
		spawnStep(1000, s2, argv, cwds),
		spawnStep(1000, s3, argv, cwds),
		ctReq("watch.current", ""),
		ctReq("alerts.list", `{"state":"all"}`),
		spawnStep(1000, s3, argv, cwds),
		spawnStep(1000, s1, argv, cwds),
		spawnStep(1000, s1, argv, cwds),
		spawnStep(1000, s1, argv, cwds),
		ctReq("alerts.list", `{"state":"all"}`),
		ctReq("watch.current", ""),
		ctReq("process.origins", `{"processes":[{"pid":1000,"start_time":"2026-11-28T09:00:00Z"},{"pid":50,"start_time":"2026-11-28T09:30:01Z"},{"pid":1000,"start_time":"2026-11-28T11:00:00Z"},{"pid":777,"start_time":"2026-11-28T09:00:00Z"}]}`),
		ctReq("watch.samples", `{"limit":5}`),
	}
	cases["linux-spawn-rate-and-origins"] = ctWInput{OS: "linux", NCPU: 4, NProcLimit: 10666, Steps: spawnSteps}
	cases["linux-spawn-uid-limit"] = ctWInput{OS: "linux", NCPU: 4, NProcLimit: 10666, UID: 501, Steps: []ctWStep{
		spawnStep(0, baseProcs(3, 1, "test", 100), nil, nil),
		spawnStep(1000, baseProcs(4, 1, "test", 100), nil, nil),
		spawnStep(1000, baseProcs(9, 7, "test", 100), map[string]string{"7": "parent"}, nil),
		ctReq("watch.current", ""),
		spawnStep(1000, baseProcs(3, 1, "test", 100), nil, nil),
		spawnStep(1000, baseProcs(3, 1, "test", 100), nil, nil),
		spawnStep(1000, baseProcs(3, 1, "test", 100), nil, nil),
		ctReq("alerts.list", `{"state":"all"}`),
	}}
	cases["origins-bounded"] = ctWInput{OS: "linux", NCPU: 4, OriginMax: 4, Steps: func() []ctWStep {
		var st []ctWStep
		for i := 0; i < 4; i++ {
			st = append(st, spawnStep(5000, baseProcs(3, 1, "x", 1000+i*3), nil, nil))
		}
		return append(st, ctReq("process.origins", `{"processes":[{"pid":1000,"start_time":"2026-11-28T09:00:00Z"},{"pid":1009,"start_time":"2026-11-28T09:00:00Z"}]}`))
	}()}

	// Sustained CPU, Linux: CPU from /proc deltas, threads from ps -L.
	ctEtime := func(secs int) string {
		return fmt.Sprintf("%d-%02d:%02d:%02d", secs/86400, secs/3600%24, secs/60%60, secs%60)
	}
	sustainedLinux := ctWInput{OS: "linux", NCPU: 4, NProcLimit: 1000, UID: 501}
	age := 5 * 3600
	ticks := 100 * 3600
	for m := 0; m <= 26; m++ {
		busy := m <= 20
		if m > 0 && busy {
			ticks += 100 * 60 * 90 / 100
		}
		listing := fmt.Sprintf("    1     0  0.0 9-00:00:00 /sbin/init\n  400     1  0.0 1-00:00:00 /usr/bin/Terminal\n  410   400  0.1 01:00:00 -zsh\n  412   410 %.1f %s /usr/libexec/diagnosticd\n  600     1 99.0 01:00:00 /usr/bin/backupd\n", 90.0, ctEtime(age+m*60))
		step := ctWStep{Op: "sustained", MS: 60000, Etime: ctS(listing), Threads: ctS("412 80.0 worker\n413 1.0 idle\n"),
			Proc: map[string]string{
				"/proc/412/stat": fmt.Sprintf("412 (diagnosticd) S 1 0 0 0 0 0 0 0 0 0 %d 0 0 0", ticks),
				"/proc/600/stat": fmt.Sprintf("600 (backupd) S 1 0 0 0 0 0 0 0 0 0 %d 0 0 0", 100*3600+m*6000),
				"/proc/410/stat": "410 (zsh) S 1 0 0 0 0 0 0 0 0 0 5 0 0 0",
				"/proc/400/stat": "400 (Terminal) S 1 0 0 0 0 0 0 0 0 0 5 0 0 0",
				"/proc/1/stat":   "1 (init) S 0 0 0 0 0 0 0 0 0 0 5 0 0 0",
			}}
		if m == 0 {
			step.MS = 0
		}
		sustainedLinux.Steps = append(sustainedLinux.Steps, step)
		if m == 20 || m == 26 {
			sustainedLinux.Steps = append(sustainedLinux.Steps, ctReq("alerts.list", `{"state":"all"}`), ctReq("watch.current", ""))
		}
	}
	cases["sustained-linux"] = sustainedLinux

	// Sustained CPU, macOS: ps %cpu as is, sample(1) top of stack, hints.
	sustainedDarwin := ctWInput{OS: "darwin", NCPU: 8, UID: 501, ConfigYAML: "sustained:\n  allowlist: [backupd]\n"}
	report := "Call graph:\n    1000 Thread_1\n\nSort by top of stack, same collapsing path:\n  __ulock_wait  (in libsystem_kernel.dylib)  1000\n  mach_msg2_trap  (in libsystem_kernel.dylib)  500\n  psynch_mutexwait  (in libsystem_kernel.dylib)  20\n  extra  (in x)  1\n\nBinary Images:\n"
	for m := 0; m <= 24; m++ {
		cpu := 90.0
		if m > 20 {
			cpu = 1.0
		}
		listing := fmt.Sprintf("    1     0  0.0 9-00:00:00 /sbin/launchd\n  412     1 %.1f %s /usr/libexec/diagnosticd\n  413     1 %.1f %s /usr/libexec/OSLogService\n  500     1 99.0 01:00:00 /usr/bin/backupd\n", cpu, ctEtime(age+m*60), cpu, ctEtime(age+m*60))
		step := ctWStep{Op: "sustained", MS: 60000, Etime: ctS(listing), Sample: ctS(report)}
		if m == 0 {
			step.MS = 0
		}
		sustainedDarwin.Steps = append(sustainedDarwin.Steps, step)
		if m == 20 || m == 24 {
			sustainedDarwin.Steps = append(sustainedDarwin.Steps, ctReq("alerts.list", `{"state":"all"}`))
		}
	}
	cases["sustained-darwin"] = sustainedDarwin
	failed := sustainedDarwin
	failed.Steps = nil
	for _, st := range sustainedDarwin.Steps {
		if st.Op == "sustained" {
			st.Sample = nil
		}
		failed.Steps = append(failed.Steps, st)
	}
	failed.Steps[0].Sample = nil
	cases["sustained-darwin-sample-fails"] = failed

	// Notifications.
	cases["subscribe-notifications"] = ctWInput{OS: "linux", NCPU: 4, NProcLimit: 7000, Steps: []ctWStep{
		{Op: "subscribe", Samples: true},
		linuxTick(0, "13.00 8.00 4.00", 4_000_000, 4, ctPSHeaderless),
		linuxTick(15000, "13.00 8.00 4.00", 4_000_000, 4, ctPSHeaderless),
		linuxTick(15000, "0.10 8.00 4.00", 4_000_000, 100, ctPSHeaderless),
		linuxTick(15000, "0.10 8.00 4.00", 4_000_000, 100, ctPSHeaderless),
		{Op: "drain"},
		ctReq("alerts.list", `{"state":"all"}`),
	}}
	cases["subscribe-events-only"] = ctWInput{OS: "linux", NCPU: 4, NProcLimit: 7000, Steps: []ctWStep{
		{Op: "subscribe"},
		linuxTick(0, "13.00 8.00 4.00", 4_000_000, 4, ctPSHeaderless),
		linuxTick(15000, "13.00 8.00 4.00", 4_000_000, 4, ctPSHeaderless),
		{Op: "drain"},
	}}

	// Malformed origin queries fail with json.Unmarshal's text: the first
	// type error inside the nested queries, or time.Time's own error, which
	// ends the decode and wins over a type error saved before it.
	cases["origins-invalid-params"] = ctWInput{OS: "linux", NCPU: 1, Steps: []ctWStep{
		ctReq("process.origins", `5`),
		ctReq("process.origins", `"x"`),
		ctReq("process.origins", `{"processes":"x"}`),
		ctReq("process.origins", `{"processes":{}}`),
		ctReq("process.origins", `{"processes":[5]}`),
		ctReq("process.origins", `{"processes":[[]]}`),
		ctReq("process.origins", `{"processes":[{"pid":"5"}]}`),
		ctReq("process.origins", `{"processes":[{"pid":1.5}]}`),
		ctReq("process.origins", `{"processes":[{"pid":1e3}]}`),
		ctReq("process.origins", `{"processes":[{"pid":99999999999999999999}]}`),
		ctReq("process.origins", `{"processes":[{"pid":true}]}`),
		ctReq("process.origins", `{"processes":[{"pid":"x"},{"pid":[]}]}`),
		ctReq("process.origins", `{"processes":[{"pid":1,"start_time":5}]}`),
		ctReq("process.origins", `{"processes":[{"pid":1,"start_time":{}}]}`),
		ctReq("process.origins", `{"processes":[{"pid":1,"start_time":"x"}]}`),
		ctReq("process.origins", `{"processes":[{"pid":1,"start_time":"2026-13-01T00:00:00Z"}]}`),
		ctReq("process.origins", `{"processes":[{"pid":1,"start_time":"2026-01-01T00:00:00"}]}`),
		ctReq("process.origins", `{"processes":[{"pid":1,"start_time":"2026-01-01 00:00:00Z"}]}`),
		ctReq("process.origins", `{"processes":[{"pid":"x"},{"pid":1,"start_time":"bad"}]}`),
		ctReq("process.origins", `{"processes":[{"pid":"x","start_time":"bad"}],"processes":[]}`),
		ctReq("process.origins", `{"processes":[null,{"pid":2,"start_time":null}]}`),
		ctReq("process.origins", `{"processes":null}`),
		ctReq("process.origins", `{"PROCESSES":[{"PID":3,"Start_Time":"2026-01-01T00:00:00.5+01:00"}],"extra":[1]}`),
		ctReq("process.origins", `{"processes":[{"pid":4,"start_time":"2026-01-01T00:00:00Z","x":1}]}`),
		ctReq("process.origins", `{"processes":[{"pid":5,"start_time":"2026-01-01T1:00:00Z"},{"pid":6,"start_time":"2026-01-01T00:00:00,1234567891+01:00"}]}`),
		ctReq("process.origins", `{"processes":[{"pid":1},{"pid":2}],"processes":[{"pid":3}],"processes":[null,null]}`),
		ctReq("process.origins", `{"processes":[{"pid":1},{"pid":2}],"processes":[],"processes":[null,null]}`),
		ctReq("process.origins", `{"processes":[{"pid":1},{"pid":2}],"processes":null,"processes":[null]}`),
		// time.Time parses the raw string bytes, escapes and all, and wants an upper-case Z.
		ctReq("process.origins", `{"processes":[{"pid":1,"start_time":"2026-01-01T00:00:00\u005A"}]}`),
		ctReq("process.origins", `{"processes":[{"pid":1,"start_time":"\u0032026-01-01T00:00:00Z"}]}`),
		ctReq("process.origins", `{"processes":[{"pid":1,"start_time":"2026-01-01T00:00:00Z\/"}]}`),
		ctReq("process.origins", `{"processes":[{"pid":1,"start_time":"2026-01-01T00:00:00z"}]}`),
		ctReq("process.origins", `{"processes":[{"pid":1,"start_time":"2026-01-01T00:00:00.5z"}]}`),
	}}

	// Too many origin queries.
	var q []string
	for i := 0; i < 4097; i++ {
		q = append(q, `{"pid":1,"start_time":"2026-01-01T00:00:00Z"}`)
	}
	cases["origins-too-many"] = ctWInput{OS: "linux", NCPU: 1, Steps: []ctWStep{ctReq("process.origins", `{"processes":[`+strings.Join(q, ",")+`]}`)}}

	for name, in := range cases {
		t.Run(name, func(t *testing.T) { ctWRun(t, name, in) })
	}
}
