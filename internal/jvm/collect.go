package jvm

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/kaeawc/spectra/internal/toolchain"
)

// CollectOptions configure the JVM collector.
type CollectOptions struct {
	// CmdRunner is used for all subprocess calls. Nil means DefaultRunner.
	CmdRunner CmdRunner
	// JDKs is the already-discovered JDK inventory used to attribute each
	// running JVM's java.home back to an installed toolchain.
	JDKs []toolchain.JDKInstall
	// SampleNMT opts in to one `jcmd VM.native_memory summary` per JVM that
	// runs with NativeMemoryTracking enabled. Default false: ordinary
	// collection (inspect, snapshot, MCP) must not attach to JVMs for it; only
	// the history samplers set it: CLI `spectra rules` (buildLiveRulesSnapshot),
	// MCP evaluateRules live path, and the opt-in daemon JVM history sampler
	// (hostwatch.NewJVMSource, jvm_history.enabled).
	SampleNMT bool
	// CmdRunnerContext, when set, runs the NMT probe so the jcmd child is
	// killed on timeout. Nil uses CmdRunner (adapted) or the real runner.
	CmdRunnerContext CtxCmdRunner
	// NMTTimeout bounds the per-JVM NMT summary sample. Zero means
	// DefaultNMTSampleTimeout.
	NMTTimeout time.Duration
	// PathExists reports whether a path exists; nil means os.Stat. Used to
	// detect a java.home that vanished after the JVM started.
	PathExists func(path string) bool
	// ReadLink resolves a symlink; nil means os.Readlink on Linux and
	// disabled elsewhere. Used for the "(deleted)" /proc/<pid>/exe check.
	ReadLink func(path string) (string, error)
	// StaticCache holds per-process static facts (system properties, command
	// line) keyed on pid + process start time. Nil means DefaultStaticCache.
	StaticCache *StaticCache
	// StartTimes maps pid to a process start-time string; nil is resolved
	// with one `ps` call. A pid without a start time is never cached.
	StartTimes map[int]string
}

// CollectAll discovers all running JVM processes and collects per-process
// metadata via jcmd. Returns nil if jps is not on PATH (no JDK installed).
// Any per-process collection failure is silently absorbed.
func CollectAll(ctx context.Context, opts CollectOptions) []Info {
	infos, _ := CollectAllStatus(ctx, opts)
	return infos
}

// CollectAllStatus is CollectAll plus whether jps was available. A false
// availability means JVM discovery could not run (jps missing), so an empty
// result does not imply no JVMs are present — callers can surface that as a
// degraded-collection warning.
func CollectAllStatus(ctx context.Context, opts CollectOptions) (infos []Info, jpsAvailable bool) {
	run := opts.CmdRunner
	if run == nil {
		run = DefaultRunner
	}

	pids, available := discoverPIDs(run)
	if len(pids) == 0 {
		return nil, available
	}

	pidList := make([]int, 0, len(pids))
	for pid := range pids {
		pidList = append(pidList, pid)
	}
	sort.Ints(pidList) // one ps argument order, so recorded calls replay
	if opts.StartTimes == nil {
		opts.StartTimes = processStartTimes(run, pidList)
		if opts.StartTimes != nil { // unknown start times must not wipe the cache
			opts.staticCache().Prune(opts.StartTimes)
		}
	}

	results := make([]Info, 0, len(pids))
	var mu sync.Mutex
	var wg sync.WaitGroup

	for pid, main := range pids {
		pid, main := pid, main
		wg.Add(1)
		go func() {
			defer wg.Done()
			info := collectOne(ctx, pid, main, run, opts)
			mu.Lock()
			results = append(results, info)
			mu.Unlock()
		}()
	}
	wg.Wait()
	// Goroutines finish in any order; pid order makes the result deterministic.
	sort.Slice(results, func(i, j int) bool { return results[i].PID < results[j].PID })
	return results, available
}

// InspectPID collects Info for a specific PID without running jps.
// Returns nil if jcmd is not available or the process doesn't exist.
func InspectPID(_ context.Context, pid int, opts CollectOptions) *Info {
	run := opts.CmdRunner
	if run == nil {
		run = DefaultRunner
	}
	// Quick sanity check: jcmd with the PID; if it errors the process is gone.
	if _, err := run("jcmd", fmt.Sprint(pid), "VM.version"); err != nil {
		return nil
	}
	if opts.StartTimes == nil {
		opts.StartTimes = processStartTimes(run, []int{pid})
	}
	info := collectOne(context.Background(), pid, "", run, opts)
	return &info
}

// AttributeJDKs attaches installed-JDK identity fields to already-collected
// JVM process snapshots when java.home matches a discovered JDK path.
func AttributeJDKs(infos []Info, jdks []toolchain.JDKInstall) {
	for i := range infos {
		attributeJDK(&infos[i], jdks)
	}
}

// collectOne gathers Info for a single PID.
func collectOne(ctx context.Context, pid int, main string, run CmdRunner, opts CollectOptions) Info {
	info := Info{PID: pid, MainClass: main}

	static := collectStatic(pid, opts.StartTimes[pid], run, opts.staticCache())
	props := static.sysProps
	info.SysProps = props
	if props != nil {
		info.JavaHome = props["java.home"]
		info.JDKVendor = props["java.vendor"]
		info.JDKVersion = props["java.version"]
	}
	info.Posture = virtualThreadEra(info.JDKVersion)
	info.Diagnostics = DiagnosticsMatrix(info.JDKVersion)

	info.VMFlags, info.VMArgs = static.vmFlags, static.vmArgs
	info.ThreadCount = collectThreadCount(pid, run)
	if gc, err := CollectGCStats(pid, run); err == nil {
		info.GC = gc
	}
	if classes, err := CollectClassStats(pid, run); err == nil {
		info.Classes = classes
	}
	// Sample NMT only when the caller opted in and the JVM runs with NMT; never enable it.
	if opts.SampleNMT && NMTEnabledInArgs(info.VMArgs) {
		if cats, err := CollectNMTCommitted(ctx, pid, ctxRunnerFor(opts), opts.NMTTimeout); err == nil {
			info.NMTCommittedKiB = cats
		}
	}
	attributeJDK(&info, opts.JDKs)
	detectJDKGone(&info, opts)

	return info
}

func attributeJDK(info *Info, jdks []toolchain.JDKInstall) {
	if info == nil || info.JavaHome == "" || len(jdks) == 0 {
		return
	}
	javaHome := filepath.Clean(info.JavaHome)
	for _, install := range jdks {
		if install.Path == "" {
			continue
		}
		if filepath.Clean(install.Path) != javaHome {
			continue
		}
		info.JDKInstallID = install.InstallID
		info.JDKSource = install.Source
		info.JDKPath = install.Path
		return
	}
}
