package snapshot

import (
	"context"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kaeawc/spectra/internal/cache"
	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/detect"
	"github.com/kaeawc/spectra/internal/heapdump"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/idgen"
	"github.com/kaeawc/spectra/internal/jvm"
	"github.com/kaeawc/spectra/internal/netstate"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/services"
	"github.com/kaeawc/spectra/internal/storagestate"
	"github.com/kaeawc/spectra/internal/sysinfo"
	"github.com/kaeawc/spectra/internal/syslimits"
	"github.com/kaeawc/spectra/internal/telemetry"
	"github.com/kaeawc/spectra/internal/threadinspect"
	"github.com/kaeawc/spectra/internal/toolchain"
	"github.com/kaeawc/spectra/internal/updates"
)

// Kind distinguishes a live snapshot from an immutable baseline.
type Kind string

const (
	KindLive     Kind = "live"
	KindBaseline Kind = "baseline"
)

// Snapshot is the structured capture of one host at one point in time.
type Snapshot struct {
	ID           string                   `json:"id"`
	TakenAt      time.Time                `json:"taken_at"`
	Kind         Kind                     `json:"kind"`
	Tag          string                   `json:"tag,omitempty"`
	Host         HostInfo                 `json:"host"`
	HostFacts    HostFacts                `json:"host_facts"`
	Apps         []detect.Result          `json:"apps"`
	Processes    []process.Info           `json:"processes,omitempty"`
	Toolchains   toolchain.Toolchains     `json:"toolchains"`
	Power        sysinfo.PowerState       `json:"power"`
	SystemLimits syslimits.SystemLimits   `json:"system_limits"`
	Sysctls      map[string]string        `json:"sysctls,omitempty"`
	FDLimit      sysinfo.FDLimit          `json:"fd_limit,omitempty"`
	Network      netstate.State           `json:"network"`
	Storage      storagestate.State       `json:"storage"`
	Services     services.LaunchInventory `json:"services,omitempty"`
	Updates      updates.Result           `json:"updates,omitempty"`

	JVMs             []jvm.Info          `json:"jvms,omitempty"`
	RuntimeTelemetry []telemetry.Process `json:"runtime_telemetry,omitempty"`

	// OOMReports records java.lang.OutOfMemoryError occurrences found in the
	// discovered log files of running JVMs. Populated only in deep mode (when
	// process LogFiles are available); empty otherwise.
	OOMReports []OOMReport `json:"oom_reports,omitempty"`

	// GCLogReports holds per-PID GC-pause summaries parsed from GC logs found
	// among running JVMs' discovered log files. Deep mode only, like OOMReports.
	GCLogReports []GCLogReport `json:"gc_log_reports,omitempty"`

	// HeapDumps lists .hprof files attributed to running JVMs, found in
	// -XX:HeapDumpPath or the working directory (bounded directory reads).
	HeapDumps []HeapDump `json:"heap_dumps,omitempty"`

	// JVMDeadlocks records thread-dump deadlock checks for the JVMs named in
	// Options.ThreadDumpPIDs. Empty unless a caller targeted specific PIDs.
	JVMDeadlocks []JVMDeadlockReport `json:"jvm_deadlocks,omitempty"`

	// JVMHistory is recent per-PID JVM samples (oldest first) populated by
	// callers that have access to a snapshot store. Optional: rules that
	// don't see history fall back to point-in-time checks.
	JVMHistory JVMHistory `json:"jvm_history,omitempty"`

	// FDHistory is recent per-PID file-descriptor samples (oldest first)
	// populated by callers that have access to a snapshot store. Optional:
	// rules that don't see history fall back to point-in-time checks.
	FDHistory FDHistory `json:"fd_history,omitempty"`

	// Warnings records collectors that could not run (e.g. a required tool was
	// missing), so a partial snapshot is not mistaken for a clean machine.
	// Empty when every requested collector produced trustworthy data.
	Warnings []string `json:"warnings,omitempty"`
}

// Options configure a snapshot Build.
type Options struct {
	// SpectraVersion is recorded on HostInfo.
	SpectraVersion string

	// Clock controls snapshot timestamps and default snapshot IDs.
	// Zero value uses the system clock.
	Clock clock.Clock

	// IDGenerator overrides snapshot ID generation. When nil, IDs retain the
	// historical snap-YYYYMMDDTHHMMSSZ-NNNN format derived from Clock.
	IDGenerator idgen.Generator

	// HostCollector gathers host identity and capacity facts.
	// Zero value uses the live machine collector.
	HostCollector HostCollector

	// AppPaths are the .app bundles to include. When empty, Build scans
	// /Applications and /Applications/Utilities.
	AppPaths []string

	// DetectOpts are forwarded to each Detect call.
	DetectOpts detect.Options

	// ToolchainOpts are forwarded to the toolchain collector.
	// Zero value uses production defaults (live machine paths).
	ToolchainOpts toolchain.CollectOptions

	// ProcessOpts are forwarded to the process collector.
	// Zero value uses the real ps command.
	ProcessOpts process.CollectOptions

	// SkipProcesses disables the process collector (faster for tests).
	SkipProcesses bool

	// SkipStorage disables the storage state collector (faster for tests;
	// walking ~/Library can take seconds on a full machine).
	SkipStorage bool

	// SysinfoCmdRunner is forwarded to sysinfo collectors (sysctls + power).
	// Zero value uses the real commands.
	SysinfoCmdRunner sysinfo.CmdRunner

	// SyslimitsOpts are forwarded to the system limits collector.
	// Zero value uses production defaults.
	SyslimitsOpts syslimits.Options

	// NetCmdRunner is forwarded to the network state collector.
	// Zero value uses the real commands.
	NetCmdRunner netstate.CmdRunner

	// StorageOpts are forwarded to the storage state collector.
	// Zero value uses live filesystem paths.
	StorageOpts storagestate.CollectOptions

	// ServicesOpts are forwarded to the launchd services collector.
	// Zero value collects system LaunchDaemons.
	ServicesOpts services.Options

	// UpdatesOpts are forwarded to the install.log collector.
	UpdatesOpts updates.Query

	// JVMOpts are forwarded to the JVM collector.
	// Zero value uses the real jps/jcmd commands.
	JVMOpts jvm.CollectOptions

	// JVMTelemetryOpts are forwarded to the JVM telemetry adapter.
	// Zero value keeps telemetry lightweight and uses JVMOpts for discovery.
	JVMTelemetryOpts jvm.TelemetryOptions

	// ThreadDumpPIDs names JVMs to capture a thread dump for (jcmd
	// Thread.print) so deadlock cycles land in Snapshot.JVMDeadlocks. Runs
	// independently of SkipJVMs; empty means no thread dumps are taken.
	ThreadDumpPIDs []int

	// ThreadCapturer overrides thread-dump capture for ThreadDumpPIDs.
	// Nil uses jcmd via JVMOpts.CmdRunner.
	ThreadCapturer threadinspect.Capturer

	// RuntimeTelemetryCollectors can add runtime-neutral telemetry from other
	// application architectures. JVM telemetry is collected separately unless
	// SkipJVMs is true.
	RuntimeTelemetryCollectors []telemetry.Collector

	// SkipJVMs disables JVM process discovery (faster for tests; requires jps
	// in PATH for real collection).
	SkipJVMs bool

	// SkipApps disables the per-app Detect() pass entirely. Useful for
	// host-only snapshots where app data is not needed (e.g. daemon
	// periodic captures).
	SkipApps bool

	// SkipServices disables launchd services collection.
	SkipServices bool

	// SkipUpdates disables macOS install/update log collection.
	SkipUpdates bool

	// DetectStore is the sharded cache for detect.Result JSON. When non-nil,
	// collectApps serves cached results keyed by Info.plist + main-exe hash and
	// stores new results on miss.
	DetectStore *cache.ShardedStore

	// DetectWriter optionally writes detect-cache misses asynchronously.
	// DetectStore must also be set; nil writes synchronously.
	DetectWriter *cache.AsyncWriter

	// DetectRefreshStorage re-measures each app's bundle size and ~/Library
	// footprint on a DetectStore hit instead of replaying the cached ones. Callers that
	// persist or diff per-app storage set it; the rest of the result is
	// served from the cache.
	DetectRefreshStorage bool

	// ToolchainCache is a TTL cache for the toolchain.Toolchains JSON.
	// Toolchains rarely change within a session; a 5-minute TTL is enough
	// to amortize repeated rules invocations.
	ToolchainCache *cache.TTLStore

	// StorageCache is a TTL cache for storagestate.State JSON minus the user
	// footprint; a 30-second TTL keeps df/mount data meaningfully fresh
	// while collapsing close-together invocations. When FootprintCache is
	// nil, the footprint is cached in the same backing store on its own
	// 10-minute window.
	StorageCache *cache.TTLStore

	// FootprintCache serves the ~/Library footprint. Long-lived callers pass
	// one shared instance; nil caches in StorageCache's store, if any.
	FootprintCache *FootprintCache

	// FootprintPolicy bounds the cached footprint's age. The zero value,
	// FootprintFreshOnly, is required for snapshots that get persisted.
	FootprintPolicy FootprintPolicy

	// HeapDumpFS is the filesystem used to locate JVM heap dumps.
	// Zero value uses the live filesystem.
	HeapDumpFS heapdump.FS

	// ReadAppDir lists the entry names of an app directory for
	// /Applications discovery. Nil reads the live filesystem.
	ReadAppDir func(dir string) ([]string, error)

	// PowerCollect, SysctlsCollect, NetworkCollect and UpdatesHistory replace
	// sysinfo.CollectPower, sysinfo.CollectSysctls, netstate.Collect and
	// updates.Collect, whose Linux and history backends read the live
	// machine directly. Nil collects live.
	PowerCollect   func() sysinfo.PowerState
	SysctlsCollect func() map[string]string
	NetworkCollect func() netstate.State
	UpdatesHistory func(context.Context) (updates.InstallHistory, error)
}

// Build assembles a Snapshot by running every collector in parallel and
// composing their results. Any collector failure is silently absorbed
// per the system-inventory contract — partial snapshots are valid.
func Build(ctx context.Context, opts Options) Snapshot {
	clk := opts.Clock
	if clk == nil {
		clk = clock.System{}
	}
	takenAt := clk.Now().UTC()
	s := Snapshot{
		ID:      newIDWith(takenAt, opts.IDGenerator),
		TakenAt: takenAt,
		Kind:    KindLive,
	}
	appPaths := snapshotAppPaths(opts)

	siRun := opts.SysinfoCmdRunner
	if siRun == nil {
		siRun = sysinfo.DefaultRunner
	}
	netRun := opts.NetCmdRunner
	if netRun == nil {
		netRun = netstate.DefaultRunner
	}

	// Collectors run concurrently; warnings about degraded collection are
	// appended under this mutex and attached to the snapshot after Wait.
	var warnMu sync.Mutex
	var warnings []string
	addWarning := func(w string) {
		warnMu.Lock()
		warnings = append(warnings, w)
		warnMu.Unlock()
	}

	var wg sync.WaitGroup
	wg.Add(snapshotCollectorCount(opts))

	go func() {
		defer wg.Done()
		s.Host = hostCollectorFor(opts).CollectHost(opts.SpectraVersion)
		s.HostFacts = s.Host.Facts
	}()
	if !opts.SkipApps {
		go func() {
			defer wg.Done()
			appOpts := opts
			appOpts.AppPaths = appPaths
			s.Apps = collectApps(ctx, appOpts)
		}()
	}
	go func() {
		defer wg.Done()
		s.Toolchains = collectToolchainCached(ctx, opts.ToolchainOpts, opts.ToolchainCache)
	}()
	go func() {
		defer wg.Done()
		s.Power = collectPower(opts, siRun)
	}()
	go func() {
		defer wg.Done()
		s.SystemLimits = syslimits.Collect(opts.SyslimitsOpts)
	}()
	go func() {
		defer wg.Done()
		s.Sysctls = collectSysctls(opts, siRun)
	}()
	go func() {
		defer wg.Done()
		s.FDLimit = sysinfo.CollectFDLimit(siRun)
	}()
	go func() {
		defer wg.Done()
		s.Network = collectNetwork(opts, netRun)
	}()
	if !opts.SkipStorage {
		go func() {
			defer wg.Done()
			storageOpts := opts.StorageOpts
			if storageOpts.Now == nil {
				storageOpts.Now = clk.Now
			}
			s.Storage = collectStorageCached(storageOpts, opts.StorageCache, opts.FootprintCache, opts.FootprintPolicy, clk)
		}()
	}
	if !opts.SkipServices {
		go func() {
			defer wg.Done()
			if inv, err := services.List(ctx, opts.ServicesOpts); err == nil {
				s.Services = inv
			}
		}()
	}
	if !opts.SkipUpdates {
		go func() {
			defer wg.Done()
			s.Updates = collectUpdates(ctx, opts.UpdatesOpts, opts.UpdatesHistory)
		}()
	}

	if !opts.SkipProcesses {
		go func() {
			defer wg.Done()
			processOpts := opts.ProcessOpts
			if len(processOpts.BundlePaths) == 0 {
				processOpts.BundlePaths = appPaths
			}
			s.Processes = process.CollectAll(ctx, processOpts)
		}()
	}
	if !opts.SkipJVMs {
		go func() {
			defer wg.Done()
			infos, jpsAvailable := jvm.CollectAllStatus(ctx, opts.JVMOpts)
			s.JVMs = infos
			if !jpsAvailable {
				addWarning("jvm: jps not found in PATH — JVM discovery unavailable; JVM findings may be incomplete")
			}
		}()
	}
	if len(opts.RuntimeTelemetryCollectors) > 0 {
		go func() {
			defer wg.Done()
			s.RuntimeTelemetry = collectRuntimeTelemetry(ctx, opts.RuntimeTelemetryCollectors)
		}()
	}

	wg.Wait()
	s.Warnings = warnings
	jvm.AttributeJDKs(s.JVMs, s.Toolchains.JDKs)
	finalizeJVMData(ctx, &s, opts)
	attachJVMDeadlocks(ctx, &s, opts, clk.Now)
	attributeRuntimeJDKs(s.RuntimeTelemetry, s.Toolchains.JDKs)
	return s
}

// finalizeJVMData runs the post-Wait JVM steps that need collectors already
// joined: runtime telemetry, OOM / GC-log scanning (which need both JVMs and
// process LogFiles), and heap-dump discovery (which prefers deep-mode cwd).
// OOM, GC-log and heap-dump discovery are filesystem scans and are skipped with
// SkipProcesses, like the other process-derived collectors.
// Kept out of Build to hold Build's cyclomatic complexity under the gate.
func finalizeJVMData(ctx context.Context, s *Snapshot, opts Options) {
	if opts.SkipJVMs {
		return
	}
	s.RuntimeTelemetry = append(s.RuntimeTelemetry, collectJVMTelemetry(ctx, s.JVMs, opts)...)
	if opts.SkipProcesses {
		return
	}
	s.OOMReports = collectOOMReports(s.JVMs, s.Processes)
	s.GCLogReports = collectGCLogReports(s.JVMs, s.Processes)
	fsys := opts.HeapDumpFS
	if fsys == nil {
		fsys = heapdump.OSFS{}
	}
	s.HeapDumps = collectHeapDumps(fsys, s.JVMs, s.Processes)
}

func snapshotCollectorCount(opts Options) int {
	collectors := 7 // host, toolchains, power, system limits, sysctls, fd limit, network
	if !opts.SkipApps {
		collectors++
	}
	if !opts.SkipProcesses {
		collectors++
	}
	if !opts.SkipStorage {
		collectors++
	}
	if !opts.SkipServices {
		collectors++
	}
	if !opts.SkipUpdates {
		collectors++
	}
	if !opts.SkipJVMs {
		collectors++
	}
	if len(opts.RuntimeTelemetryCollectors) > 0 {
		collectors++
	}
	return collectors
}

func collectUpdates(ctx context.Context, query updates.Query, history func(context.Context) (updates.InstallHistory, error)) updates.Result {
	var result updates.Result
	if logs, err := updates.QueryInstallLog(query); err == nil {
		result = logs
	}
	if history == nil {
		history = updates.Collect
	}
	if h, err := history(ctx); err == nil {
		result.History = h
	}
	return result
}

func collectPower(opts Options, run sysinfo.CmdRunner) sysinfo.PowerState {
	if opts.PowerCollect != nil {
		return opts.PowerCollect()
	}
	return sysinfo.CollectPower(run)
}

func collectSysctls(opts Options, run sysinfo.CmdRunner) map[string]string {
	if opts.SysctlsCollect != nil {
		return opts.SysctlsCollect()
	}
	return sysinfo.CollectSysctls(run)
}

func collectNetwork(opts Options, run netstate.CmdRunner) netstate.State {
	if opts.NetworkCollect != nil {
		return opts.NetworkCollect()
	}
	return netstate.Collect(run)
}

func hostCollectorFor(opts Options) HostCollector {
	if opts.HostCollector != nil {
		return opts.HostCollector
	}
	return LiveHostCollector{}
}

func snapshotAppPaths(opts Options) []string {
	if len(opts.AppPaths) > 0 {
		paths := append([]string(nil), opts.AppPaths...)
		sort.Strings(paths)
		return paths
	}
	if opts.SkipApps {
		return nil
	}
	// App auto-discovery is macOS-only: there is no .app model to scan for
	// elsewhere. Explicit AppPaths are still honored above (and the detect
	// engine gates them per OS).
	if hostos.Current() != hostos.Darwin {
		return nil
	}
	paths := append(scanAppsWith(opts.ReadAppDir, "/Applications"), scanAppsWith(opts.ReadAppDir, "/Applications/Utilities")...)
	sort.Strings(paths)
	return paths
}

// collectApps runs Detect across opts.AppPaths in parallel. When
// AppPaths is empty, it auto-discovers under /Applications.
func collectApps(_ context.Context, opts Options) []detect.Result {
	paths := opts.AppPaths
	if len(paths) == 0 {
		if hostos.Current() != hostos.Darwin {
			return nil
		}
		paths = append(paths, scanAppsWith(opts.ReadAppDir, "/Applications")...)
		paths = append(paths, scanAppsWith(opts.ReadAppDir, "/Applications/Utilities")...)
	}
	if len(paths) == 0 {
		return nil
	}
	sort.Strings(paths)

	type job struct {
		i   int
		res detect.Result
		err error
	}
	workers := runtime.GOMAXPROCS(0)
	if workers > len(paths) {
		workers = len(paths)
	}
	if workers < 1 {
		workers = 1
	}
	in := make(chan int, len(paths))
	out := make(chan job, len(paths))
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range in {
				r, err := detectWithCache(paths[i], opts.DetectOpts, opts.DetectStore, opts.DetectWriter, opts.DetectRefreshStorage)
				out <- job{i: i, res: r, err: err}
			}
		}()
	}
	for i := range paths {
		in <- i
	}
	close(in)
	go func() { wg.Wait(); close(out) }()

	results := make([]detect.Result, len(paths))
	ok := make([]bool, len(paths))
	for j := range out {
		if j.err != nil {
			continue
		}
		results[j.i] = j.res
		ok[j.i] = true
	}
	final := make([]detect.Result, 0, len(paths))
	for i, good := range ok {
		if good {
			final = append(final, results[i])
		}
	}
	return final
}

// scanApps lists .app bundles directly under dir.
func scanApps(dir string) []string { return scanAppsWith(nil, dir) }

// scanAppsWith is scanApps listing dir through read (nil: the live filesystem).
func scanAppsWith(read func(string) ([]string, error), dir string) []string {
	if read == nil {
		read = readDirSafe
	}
	entries, err := read(dir)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, name := range entries {
		if strings.HasSuffix(name, ".app") {
			out = append(out, filepath.Join(dir, name))
		}
	}
	return out
}

// newID returns a snapshot identifier of the form
// "snap-YYYYMMDDTHHMMSSZ-<short>". Stable across machines (UTC); short
// suffix avoids collision when multiple snapshots run in the same second.
func newID() string {
	return newIDWith(time.Now().UTC(), nil)
}

func newIDWith(now time.Time, ids idgen.Generator) string {
	if ids != nil {
		return ids.Next()
	}
	short := now.Format("150405.000000")
	short = strings.ReplaceAll(short, ".", "")
	return "snap-" + now.Format("20060102T150405Z") + "-" + short[len(short)-4:]
}
