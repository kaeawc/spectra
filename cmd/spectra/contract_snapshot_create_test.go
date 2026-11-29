package main

import (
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
	"github.com/kaeawc/spectra/internal/detect"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/jvm"
	"github.com/kaeawc/spectra/internal/memstate"
	"github.com/kaeawc/spectra/internal/netstate"
	"github.com/kaeawc/spectra/internal/plistread"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/services"
	"github.com/kaeawc/spectra/internal/snapshot"
	"github.com/kaeawc/spectra/internal/storagestate"
	"github.com/kaeawc/spectra/internal/sysinfo"
	"github.com/kaeawc/spectra/internal/syslimits"
	"github.com/kaeawc/spectra/internal/timemachine"
	"github.com/kaeawc/spectra/internal/toolchain"
	"github.com/kaeawc/spectra/internal/updates"
)

const (
	ctSnapshotCreateHostname = "fixture-host"
	ctSnapshotCreateUID      = 501
	ctSnapshotCreateArch     = "arm64"
	// ctSnapshotCreateBoot is kern.boottime: 2026-11-21T08:00:00Z.
	ctSnapshotCreateBoot = 1795248000
)

// ctSnapshotCreateHardwareXML is system_profiler's hardware item.
const ctSnapshotCreateHardwareXML = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array><dict><key>_items</key><array><dict>
<key>machine_name</key><string>MacBook Pro</string>
<key>machine_model</key><string>Mac99,1</string>
<key>chip_type</key><string>Apple M99 Pro</string>
<key>number_processors</key><string>proc 12:8:4</string>
<key>physical_memory</key><string>32 GB</string>
<key>platform_UUID</key><string>00000000-0000-4000-8000-0000000000AA</string>
<key>serial_number</key><string>SERIAL-PLACEHOLDER</string>
</dict></array></dict></array></plist>`

// ctSnapshotCreateHost is one recording environment for `spectra snapshot`.
type ctSnapshotCreateHost struct {
	os        hostos.Kind
	home      string
	tree      *ctTree
	rec       *contracttest.Recorder
	fake      *proc.Fake
	procOpts  process.CollectOptions
	details   map[string]contractProcDetail
	memBytes  uint64
	pageSize  uint64
	darwin    *memstate.DarwinSample
	mounts    []storagestate.DarwinMount
	mountsErr string
	bootTime  bool
	hostOK    bool
}

// ctSnapshotCreateDarwinFacts answers the host-fact tools of a Mac.
func ctSnapshotCreateDarwinFacts(fake *proc.Fake) {
	ok := func(name string, out string, args ...string) {
		fake.OnExact(name, args, proc.Response{Result: proc.Result{Stdout: []byte(out + "\n")}})
	}
	ok("uname", "Darwin Kernel Version 25.1.0: Mon Nov 3 20:00:00 PST 2026; root:xnu-12377.1.9~2/RELEASE_ARM64_T6041", "-v")
	ok("uname", "arm64", "-m")
	ok("sw_vers", "macOS", "-productName")
	ok("sw_vers", "26.1", "-productVersion")
	ok("sw_vers", "25B78", "-buildVersion")
	ok("system_profiler", ctSnapshotCreateHardwareXML, "-xml", "SPHardwareDataType")
	ok("sysctl", "4F2C1D3E-0000-4000-8000-000000000001", "-n", "kern.bootsessionuuid")
	ok("last", "reboot    ~                         Fri Nov 21 08:00\nreboot time                                Fri Nov 21 08:00\nreboot time                                Mon Nov 10 09:15\n\nwtmp begins Mon Nov  3 07:00", "reboot")
	ok("jps", "", "-l")
}

func ctSnapshotCreateDarwin(t *testing.T, rich bool) *ctSnapshotCreateHost {
	t.Helper()
	tree := storageDarwinTree()
	env := contractProcDarwinEnv(t, contractProcDarwinRows(), contractProcDarwinDetails())
	fake := env.rec.Inner.(*proc.Fake)
	h := &ctSnapshotCreateHost{
		os: hostos.Darwin, home: "/Users/user", tree: tree, rec: env.rec, fake: fake, procOpts: env.opts,
		details: contractProcDarwinDetails(), memBytes: contractProcMemBytes,
		mounts: storageDarwinMounts(), bootTime: true, hostOK: true,
	}
	if !rich {
		fake = proc.NewFake()
		env.rec.Inner = fake
		h.fake, h.details = fake, map[string]contractProcDetail{}
		h.procOpts.DetailCollector = func([]process.Info) map[int]process.Details { return nil }
		h.mounts, h.mountsErr, h.bootTime, h.hostOK = nil, "getfsstat: operation not permitted", false, false
		return h
	}
	sample := darwinSamples["darwin"]
	h.darwin = &sample
	ctSnapshotCreateDarwinFacts(fake)
	for _, call := range storageDarwinCalls() {
		resp := proc.Response{Result: proc.Result{Stdout: []byte(call.out)}}
		if call.err != "" {
			resp.Err = errors.New(call.err)
		}
		fake.OnExact(call.name, call.args, resp)
	}
	return h
}

func ctSnapshotCreateLinux(t *testing.T) *ctSnapshotCreateHost {
	t.Helper()
	tree := storageLinuxTree()
	files, _ := contractProcLinuxTree()
	for _, p := range ctSorted(files) {
		tree.text("/"+p, files[p])
	}
	tree.text("/etc/os-release", "NAME=\"Fixture Linux\"\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Fixture Linux 24.04 LTS\"\n")
	tree.text("/proc/cpuinfo", "processor\t: 0\nmodel name\t: Fixture CPU @ 3.00GHz\n\nprocessor\t: 1\nmodel name\t: Fixture CPU @ 3.00GHz\n")
	tree.text("/proc/meminfo", linuxMeminfo)
	tree.text("/proc/uptime", "93600.25 180000.50\n")
	tree.text("/etc/machine-id", "0123456789abcdef0123456789abcdef\n")
	fake := proc.NewFake()
	for _, call := range storageLinuxCalls() {
		fake.OnExact(call.name, call.args, proc.Response{Result: proc.Result{Stdout: []byte(call.out)}})
	}
	fake.OnExact("jps", []string{"-l"}, proc.Response{Err: errors.New("exec: \"jps\": executable file not found in $PATH")})
	return &ctSnapshotCreateHost{
		os: hostos.Linux, home: "/home/user", tree: tree, rec: &contracttest.Recorder{Inner: fake}, fake: fake,
		details: map[string]contractProcDetail{}, pageSize: 4096, hostOK: true,
	}
}

// ctSnapshotCreateApps puts the inspect recorder's host files and bundles on h.
func ctSnapshotCreateApps(h *ctSnapshotCreateHost, names ...string) {
	contractInspectHost(h.tree, h.fake)
	byName := map[string]ctApp{}
	for _, a := range contractInspectApps() {
		byName[a.name] = a
	}
	h.tree.dir("/Applications/Utilities")
	for _, n := range names {
		byName[n].add(h.tree, h.fake)
	}
}

// ctSnapshotCreateHostRunner is the host collector's CommandRunner.
type ctSnapshotCreateHostRunner struct{ rec proc.Runner }

func (r ctSnapshotCreateHostRunner) Run(name string, args ...string) (string, error) {
	out, err := proc.Output(context.Background(), r.rec, name, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func (h *ctSnapshotCreateHost) root(c contracttest.Case) string { return filepath.Join(c.Dir, "root") }

// tmOptions mirrors contractTimeMachineSeams over h's tree.
func (h *ctSnapshotCreateHost) tmOptions(now time.Time) timemachine.Options {
	fsys := ctFS{h.tree}
	return timemachine.Options{
		Runner: timemachine.CommandRunnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, error) {
			res, err := h.rec.Run(ctx, proc.Cmd{Name: name, Args: args})
			out := append(append([]byte{}, res.Stdout...), res.Stderr...)
			if err != nil {
				return out, err
			}
			if res.ExitCode != 0 {
				return out, fmt.Errorf("exit status %d", res.ExitCode)
			}
			return out, nil
		}),
		Now: func() time.Time { return now },
		ReadPrefs: func() (plistread.TMPrefs, error) {
			data, err := fsys.ReadFile(contractTMPrefs)
			if err != nil {
				if errors.Is(err, fs.ErrPermission) {
					return plistread.TMPrefs{}, fmt.Errorf("%s: %w", contractTMPrefs, plistread.ErrNeedsFullDiskAccess)
				}
				return plistread.TMPrefs{}, err
			}
			v, err := plistread.Decode(data)
			if err != nil {
				return plistread.TMPrefs{}, err
			}
			return plistread.TimeMachinePrefsFromValue(v), nil
		},
	}
}

func (h *ctSnapshotCreateHost) hostCollector(root string, now time.Time) snapshot.HostCollector {
	local := func() time.Time { return now.In(time.Local) }
	o := snapshot.HostCollectOptions{
		OS: h.os, Arch: ctSnapshotCreateArch, Runner: ctSnapshotCreateHostRunner{h.rec}, Now: local,
		Hostname: func() (string, error) { return "", errors.New("hostname: unavailable") },
		BootTime: func() (time.Time, error) { return time.Time{}, errors.New("sysctl kern.boottime: unavailable") },
		LoadAverages: func(time.Time) (snapshot.LoadAverages, error) {
			return snapshot.LoadAverages{}, errors.New("vm.loadavg: unavailable")
		},
		MemoryCollect: func() (memstate.MemoryState, error) { return memstate.MemoryState{}, errors.New("memory: unavailable") },
		TMCollect: func() (timemachine.TimeMachineState, error) {
			return timemachine.CollectWithOptions(context.Background(), h.tmOptions(now))
		},
		ReadFile: func(p string) ([]byte, error) { return os.ReadFile(filepath.Join(root, p)) }, // #nosec G304 -- fixture under contract/cases
	}
	if h.hostOK {
		o.Hostname = func() (string, error) { return ctSnapshotCreateHostname, nil }
		o.LoadAverages = func(at time.Time) (snapshot.LoadAverages, error) {
			return snapshot.LoadAverages{OneMinute: 2.5, FiveMinute: 1.75, FifteenMinute: 1.25, At: at}, nil
		}
	}
	if h.bootTime {
		o.BootTime = func() (time.Time, error) { return time.Unix(ctSnapshotCreateBoot, 0), nil }
	}
	switch {
	case h.darwin != nil:
		sample := *h.darwin
		o.MemoryCollect = func() (memstate.MemoryState, error) { return memstate.FromDarwinSample(sample, now), nil }
	case h.os == hostos.Linux:
		o.MemoryCollect = func() (memstate.MemoryState, error) {
			return memstate.CollectLinux(memstate.Options{ProcRoot: filepath.Join(root, "proc"), PageSize: h.pageSize, Now: func() time.Time { return now }})
		}
	}
	return snapshot.LiveHostCollector{Options: o}
}

func (h *ctSnapshotCreateHost) processOptions(root string, now time.Time) process.CollectOptions {
	if h.os == hostos.Darwin {
		return h.procOpts
	}
	return process.CollectOptions{
		OS: hostos.Linux, Runner: h.rec, Now: func() time.Time { return now },
		ProcFS: filepath.Join(root, "proc"), PageSize: int64(h.pageSize),
		MemoryBytes: func() uint64 { return 0 },
		LookupUser:  contractProcPasswd(filepath.Join(root, "etc", "passwd")),
	}
}

// hook is the snapshotBuildHook that points every collector at h.
func (h *ctSnapshotCreateHost) hook(c contracttest.Case, now time.Time) func(*snapshot.Options) {
	root := h.root(c)
	run := contractCmdRunner(h.rec)
	fsys := ctFS{h.tree}
	getenv := func(k string) string {
		if k == "HOME" {
			return h.home
		}
		return ""
	}
	return func(o *snapshot.Options) {
		o.Clock = clock.NewFake(now)
		o.HostCollector = h.hostCollector(root, now)
		o.ReadAppDir = func(dir string) ([]string, error) {
			entries, err := fsys.ReadDir(dir)
			if err != nil {
				return nil, nil //nolint:nilerr // a missing app dir lists nothing, as scanApps treats it
			}
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				names = append(names, e.Name())
			}
			return names, nil
		}
		o.DetectOpts.Runner = h.rec
		o.DetectOpts.Now = func() time.Time { return now }
		o.DetectOpts.SealCache = nil
		o.DetectOpts.Gatekeeper = detect.NewGatekeeperAssessor(15*time.Second, 24*time.Hour, func() time.Time { return now })
		o.ToolchainOpts = toolchain.CollectOptions{
			OS: h.os, Arch: ctSnapshotCreateArch, FS: fsys, CmdRunner: run,
			EnvLookup: func(k string) (string, bool) { v := getenv(k); return v, v != "" },
		}
		o.ProcessOpts = h.processOptions(root, now)
		o.SysinfoCmdRunner = run
		o.SyslimitsOpts = syslimits.Options{Run: run, UID: ctSnapshotCreateUID, Now: func() time.Time { return now }}
		o.NetCmdRunner = run
		o.NetworkCollect = func() netstate.State { return netstate.CollectOn(netstate.Host{Root: root, Getenv: getenv}, run) }
		o.StorageOpts = storagestate.CollectOptions{
			OS: h.os, Home: h.home, FS: fsys, Getenv: getenv, Now: func() time.Time { return now }, CmdRunner: run,
			Mounts: func() ([]storagestate.DarwinMount, error) {
				if h.mountsErr != "" {
					return nil, errors.New(h.mountsErr)
				}
				return h.mounts, nil
			},
		}
		o.ServicesOpts = services.Options{
			Runner: services.RunnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, error) {
				return proc.Output(ctx, h.rec, name, args...)
			}),
			Now: func() time.Time { return now },
			FS:  fsys,
		}
		o.UpdatesOpts = updates.Query{OS: h.os, FS: fsys}
		o.UpdatesHistory = func(ctx context.Context) (updates.InstallHistory, error) {
			return updates.CollectWith(ctx, func(ctx context.Context, name string, args ...string) ([]byte, error) {
				return proc.Output(ctx, h.rec, name, args...)
			}, func() time.Time { return now.In(time.Local) })
		}
		o.JVMOpts = jvm.CollectOptions{CmdRunner: run}
		o.JVMTelemetryOpts.Clock = func() time.Time { return now }
		if h.os == hostos.Linux {
			o.PowerCollect = func() sysinfo.PowerState {
				return sysinfo.CollectPowerLinux(filepath.Join(root, "sys", "class", "power_supply"))
			}
			o.SysctlsCollect = func() map[string]string { return sysinfo.CollectSysctlsLinux(filepath.Join(root, "proc", "sys")) }
		}
	}
}

// input is what case.json records for the Rust replay.
func (h *ctSnapshotCreateHost) input(args []string) map[string]any {
	host := map[string]any{"ok": h.hostOK, "hostname": ctSnapshotCreateHostname, "boot_time": ""}
	if h.bootTime {
		host["boot_time"] = time.Unix(ctSnapshotCreateBoot, 0).UTC().Format(time.RFC3339)
	}
	if h.hostOK {
		host["load_averages"] = map[string]any{"one_minute": 2.5, "five_minute": 1.75, "fifteen_minute": 1.25}
	}
	return map[string]any{
		"args": args, "os": h.os.String(), "now": contractProcNow, "tz_offset": contractProcTZ,
		"env": map[string]string{"HOME": h.home}, "arch": ctSnapshotCreateArch, "uid": ctSnapshotCreateUID,
		"memory":    map[string]any{"darwin_sample": h.darwin, "page_size": h.pageSize},
		"processes": map[string]any{"memory_bytes": h.memBytes, "details": h.details, "page_size": h.pageSize},
		"mounts":    map[string]any{"mounts": h.mounts, "error": h.mountsErr},
		"host":      host,
	}
}

// ctSnapshotCreateRun records `spectra args...` as case snapshot/name; h nil
// is a flag error that must not collect.
func ctSnapshotCreateRun(t *testing.T, name string, h *ctSnapshotCreateHost, args []string) {
	t.Helper()
	c := contracttest.New(t, "snapshot", name)
	defer withContractLocal(t)()
	t.Setenv("SPECTRA_DEBUG", "")
	storagestate.ResetMountRoleCacheForTest()
	origHook, origDB := snapshotBuildHook, snapshotDBPath
	defer func() { snapshotBuildHook, snapshotDBPath = origHook, origDB }()
	dbDir := t.TempDir()
	snapshotDBPath = func() (string, error) { return filepath.Join(dbDir, "spectra.db"), nil }
	snapshotBuildHook = func(*snapshot.Options) { t.Fatal("a flag error must not collect") }
	input := map[string]any{"args": args, "os": "darwin"}
	kind := hostos.Darwin
	if h != nil {
		kind = h.os
		t.Setenv("HOME", h.home)
		now := contractProcTime(t)
		fsRestore := detect.SetFSForTest(ctDetectFS{ctFS{h.tree}})
		defer fsRestore()
		snapshotBuildHook = h.hook(c, now)
		input = h.input(args)
		h.tree.write(t, c)
	}
	defer withContractHostOS(kind)()
	c.Input(t, input)
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
	if h != nil {
		h.rec.SaveSorted(t, c)
	}
}

// TestContractSnapshotCreateCases records `spectra snapshot` (and its `create`
// alias): JSON and text on a macOS host (host facts, memory, processes, the
// getfsstat table and df, a ~/Library), with synthetic bundles, with every
// tool missing, on a Linux host (/etc and /proc), persisted as a baseline, and
// its flag errors. Replayed by crates/cli/tests/contract.rs.
func TestContractSnapshotCreateCases(t *testing.T) {
	for _, mode := range []string{"json", "text"} {
		args := func(extra ...string) []string {
			a := []string{"snapshot"}
			if mode == "json" {
				a = append(a, "--json")
			}
			return append(a, extra...)
		}
		ctSnapshotCreateRun(t, "create-"+mode+"-darwin", ctSnapshotCreateDarwin(t, true), args("--no-apps", "--no-store"))
		apps := ctSnapshotCreateDarwin(t, true)
		ctSnapshotCreateApps(apps, "Ledger", "Chatter")
		ctSnapshotCreateRun(t, "create-"+mode+"-darwin-apps", apps, args("--no-store"))
		ctSnapshotCreateRun(t, "create-"+mode+"-darwin-degraded", ctSnapshotCreateDarwin(t, false), args("--no-apps", "--no-store"))
		ctSnapshotCreateRun(t, "create-"+mode+"-linux", ctSnapshotCreateLinux(t), args("--no-store"))
		ctSnapshotCreateRun(t, "create-"+mode+"-baseline", ctSnapshotCreateDarwin(t, true), args("--no-apps", "--baseline", "pre-upgrade"))
	}
	ctSnapshotCreateRun(t, "create-alias", ctSnapshotCreateDarwin(t, true), []string{"snapshot", "create", "--json", "--no-apps", "--no-store"})
	ctSnapshotCreateRun(t, "create-live-stored", ctSnapshotCreateLinux(t), []string{"snapshot", "--name", "nightly"})
	ctSnapshotCreateRun(t, "create-baseline-name-flag", ctSnapshotCreateLinux(t), []string{"snapshot", "--baseline", "--name", "golden", "--no-apps"})
	for name, args := range map[string][]string{
		"create-flag-help":        {"snapshot", "-h"},
		"create-flag-unknown":     {"snapshot", "--nope"},
		"create-flag-bad-bool":    {"snapshot", "--json=maybe"},
		"create-usage-positional": {"snapshot", "--no-store", "extra"},
		"create-usage-two-names":  {"snapshot", "--baseline", "a", "b"},
		"create-usage-name-twice": {"snapshot", "--baseline", "--name", "a", "b"},
		"create-alias-flag-help":  {"snapshot", "create", "-h"},
	} {
		ctSnapshotCreateRun(t, name, nil, args)
	}
}
