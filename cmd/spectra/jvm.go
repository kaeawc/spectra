package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kaeawc/spectra/internal/artifact"
	"github.com/kaeawc/spectra/internal/cache"
	"github.com/kaeawc/spectra/internal/diag"
	"github.com/kaeawc/spectra/internal/gclog"
	"github.com/kaeawc/spectra/internal/heap"
	"github.com/kaeawc/spectra/internal/jvm"
	"github.com/kaeawc/spectra/internal/toolchain"
)

type stringListFlag []string

func (f *stringListFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *stringListFlag) Set(value string) error {
	*f = append(*f, value)
	return nil
}

func runJVM(args []string) int {
	// Dispatch subcommands before flag parsing so "--help" on a subcommand works.
	if handler, ok := resolveJVMSubcommand(args); ok {
		return handler(args[1:])
	}

	fs := flag.NewFlagSet("spectra jvm", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Emit JSON instead of a human summary")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	ctx := context.Background()
	jvmOpts := jvmOptions(ctx)

	if fs.NArg() == 0 {
		return emitJVMList(os.Stdout, os.Stderr, jvm.CollectAll(ctx, jvmOpts), *asJSON)
	}
	pidStr := fs.Arg(0)
	pid, err := strconv.Atoi(pidStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid PID %q\n", pidStr)
		return 2
	}
	info := jvm.InspectPID(ctx, pid, jvmOpts)
	if info == nil {
		fmt.Fprintf(os.Stderr, "could not inspect PID %d (process not found or jcmd unavailable)\n", pid)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode([]jvm.Info{*info})
		return 0
	}
	printJVMDetail(*info)
	return 0
}

// emitJVMList prints the running JVMs. With none, JSON is still an array
// (`[]`), so `spectra jvm --json | jq '.[]'` needs no special case.
func emitJVMList(stdout, stderr io.Writer, infos []jvm.Info, asJSON bool) int {
	if len(infos) == 0 {
		fmt.Fprintln(stderr, "no running JVMs found (is jps in your PATH?)")
		infos = []jvm.Info{}
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(infos)
		return 0
	}
	if len(infos) > 0 {
		printJVMList(infos)
	}
	return 0
}

func resolveJVMSubcommand(args []string) (func([]string) int, bool) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return nil, false
	}
	handlers := map[string]func([]string) int{
		"thread-dump":    runJVMThreadDump,
		"heap-histogram": runJVMHeapHistogram,
		"heap-hprof":     runJVMHeapHPROF,
		"dominators":     runJVMDominators,
		"heap-dump":      runJVMHeapDump,
		"gc-log":         runJVMGCLog,
		"jfr":            runJVMJFR,
		"gc-stats":       runJVMGCStats,
		"vm-memory":      runJVMVMMemory,
		"nmt":            runJVMNMT,
		"jmx":            runJVMJMX,
		"attach":         runJVMAttach,
		"mbeans":         runJVMMBeans,
		"mbean-read":     runJVMMBeanRead,
		"mbean-invoke":   runJVMMBeanInvoke,
		"probe":          runJVMProbe,
		"flamegraph":     runJVMFlamegraph,
		"explain":        runJVMExplain,
	}
	handler, ok := handlers[args[0]]
	return handler, ok
}

// jvmOptions is a variable so contract tests can collect from recorded JDK
// tools and a fixture tree.
var jvmOptions = func(ctx context.Context) jvm.CollectOptions {
	return jvm.CollectOptions{JDKs: toolchain.CollectJDKs(ctx, toolchain.CollectOptions{})}
}

// jvmReadEnv carries the injectable seams for the per-pid jvm reads the
// daemon also serves: output streams, the JDK tool runner (nil means
// jvm.DefaultRunner), and the clock stamped on captures.
type jvmReadEnv struct {
	stdout, stderr io.Writer
	run            jvm.CmdRunner
	now            func() time.Time
}

// defaultJVMReadEnv and jvmCodeSourceFinder are variables so contract tests
// can replay recorded jcmd answers, argv, cwd and jars.
var defaultJVMReadEnv = func() jvmReadEnv {
	return jvmReadEnv{stdout: os.Stdout, stderr: os.Stderr, now: time.Now}
}

var jvmCodeSourceFinder = jvm.DefaultCodeSourceFinder

// jvmAgentClient and jvmArtifactMkdirAll are variables so contract tests can
// replay the agent's HTTP answers and record the directory a default
// artifact path creates.
var (
	jvmAgentClient      = jvm.NewAgentClient
	jvmArtifactMkdirAll = os.MkdirAll
)

func runJVMThreadDump(args []string) int {
	return runJVMThreadDumpWith(args, defaultJVMReadEnv())
}

func runJVMThreadDumpWith(args []string, env jvmReadEnv) int {
	fs := flag.NewFlagSet("spectra jvm thread-dump", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	asJSON := fs.Bool("json", false, "Emit the parsed dump and triage summary as JSON")
	summary := fs.Bool("summary", false, "Print a triage summary (states, categories, deadlocks) instead of the raw dump")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(env.stderr, "usage: spectra jvm thread-dump [--json] [--summary] <pid>")
		return 2
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(env.stderr, "invalid PID %q\n", fs.Arg(0))
		return 2
	}

	data, err := jvm.CaptureThreadDump(pid, env.run)
	if err != nil {
		fmt.Fprintln(env.stderr, err)
		return 1
	}

	key := cache.Key([]byte(fmt.Sprintf("threads:%d:%d", pid, env.now().UnixNano())))
	if cacheStores != nil && cacheStores.Threads != nil {
		if putErr := cacheStores.Threads.Put(key, data); putErr == nil {
			fmt.Fprintf(env.stderr, "cached as threads/%x\n", key[:4])
		}
	}
	recordArtifactCLI(artifact.Record{
		Kind:        artifact.KindThreadDump,
		Sensitivity: artifact.SensitivityMediumHigh,
		Source:      "cli",
		Command:     "spectra jvm thread-dump",
		CacheKind:   cache.KindThreads,
		PID:         pid,
		SizeBytes:   int64(len(data)),
	})

	if *asJSON || *summary {
		report := jvm.NewThreadDumpReport(data, env.now())
		if *asJSON {
			report.CodeSources = jvmCodeSourceFinder().Find(context.Background(), pid, report.Dump)
			return writeIndentedJSON(env.stdout, report)
		}
		printThreadSummary(env.stdout, pid, report.Summary, report.Dump.Deadlocks)
		return 0
	}

	_, _ = env.stdout.Write(data)
	return 0
}

// threadDumpReport is the JSON shape emitted by `spectra jvm thread-dump --json`.
type threadDumpReport = jvm.ThreadDumpReport

// writeIndentedJSON writes v the way every `spectra jvm ... --json` does.
func writeIndentedJSON(w io.Writer, v any) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
	return 0
}

func printThreadSummary(w io.Writer, pid int, sum jvm.ThreadSummary, deadlocks []jvm.DeadlockCycle) {
	fmt.Fprintf(w, "Thread dump for PID %d\n", pid)
	fmt.Fprintf(w, "  Total:    %d threads (%d daemon, %d virtual)\n", sum.Total, sum.Daemon, sum.Virtual)
	if len(sum.ByState) > 0 {
		fmt.Fprintln(w, "  By state:")
		states := make([]string, 0, len(sum.ByState))
		for st := range sum.ByState {
			states = append(states, string(st))
		}
		sort.Strings(states)
		for _, st := range states {
			fmt.Fprintf(w, "    %-14s %d\n", st, sum.ByState[jvm.ThreadState(st)])
		}
	}
	if len(sum.ByCategory) > 0 {
		fmt.Fprintln(w, "  By category:")
		cats := make([]string, 0, len(sum.ByCategory))
		for c := range sum.ByCategory {
			cats = append(cats, string(c))
		}
		sort.Strings(cats)
		for _, c := range cats {
			fmt.Fprintf(w, "    %-14s %d\n", c, sum.ByCategory[jvm.WaitCategory(c)])
		}
	}
	if len(deadlocks) > 0 {
		fmt.Fprintf(w, "  DEADLOCKS: %d cycle(s) detected\n", len(deadlocks))
		for i, dc := range deadlocks {
			fmt.Fprintf(w, "    cycle %d: %s\n", i+1, strings.Join(dc.Threads, " -> "))
			if len(dc.Locks) > 0 {
				fmt.Fprintf(w, "      locks: %s\n", strings.Join(dc.Locks, ", "))
			}
		}
	} else {
		fmt.Fprintln(w, "  Deadlocks: none")
	}
}

func runJVMHeapHistogram(args []string) int {
	if len(args) > 0 && args[0] == "compare" {
		return runJVMHeapHistogramCompare(args[1:])
	}
	return runJVMHeapHistogramWith(args, defaultJVMReadEnv())
}

func runJVMHeapHistogramWith(args []string, env jvmReadEnv) int {
	fs := flag.NewFlagSet("spectra jvm heap-histogram", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	asJSON := fs.Bool("json", false, "Emit the parsed histogram and ranked suspects as JSON")
	suspects := fs.Int("suspects", 0, "Print the top-N largest classes (leak suspects); 0 disables")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(env.stderr, "usage: spectra jvm heap-histogram [--json] [--suspects N] <pid>")
		fmt.Fprintln(env.stderr, "       spectra jvm heap-histogram compare [--json] [--suspects N] <before-file> <after-file>")
		return 2
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(env.stderr, "invalid PID %q\n", fs.Arg(0))
		return 2
	}

	if *asJSON || *suspects > 0 {
		report, err := jvm.ReadHeapHistogram(pid, *suspects, env.run)
		if err != nil {
			fmt.Fprintln(env.stderr, err)
			return 1
		}
		if *asJSON {
			return writeIndentedJSON(env.stdout, report)
		}
		printHeapSuspects(env.stdout, pid, report.Suspects, report.Histogram.Total)
		return 0
	}

	data, err := jvm.HeapHistogram(pid, env.run)
	if err != nil {
		fmt.Fprintf(env.stderr, "heap-histogram failed for PID %d: %v\n", pid, err)
		return 1
	}

	_, _ = env.stdout.Write(data)
	return 0
}

// runJVMHeapHistogramCompare diffs two saved `jcmd GC.class_histogram` captures
// and ranks the classes that grew the most between them.
func runJVMHeapHistogramCompare(args []string) int {
	fs := flag.NewFlagSet("spectra jvm heap-histogram compare", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Emit deltas and growth suspects as JSON")
	limit := fs.Int("suspects", 20, "Number of growth suspects to rank")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm heap-histogram compare [--json] [--suspects N] <before-file> <after-file>")
		return 2
	}
	before, err := readHistogramFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "reading %q: %v\n", fs.Arg(0), err)
		return 1
	}
	after, err := readHistogramFile(fs.Arg(1))
	if err != nil {
		fmt.Fprintf(os.Stderr, "reading %q: %v\n", fs.Arg(1), err)
		return 1
	}

	growth := heap.RankGrowthSuspects(before, after, *limit)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(heapCompareReport{Deltas: heap.CompareHistograms(before, after), Growth: growth})
		return 0
	}
	printGrowthSuspects(os.Stdout, growth)
	return 0
}

// runJVMGCLog parses a JDK unified-logging (`-Xlog:gc*`) GC log file and prints
// an aggregate pause summary — the per-pause view jstat counters cannot give.
func runJVMGCLog(args []string) int {
	fs := flag.NewFlagSet("spectra jvm gc-log", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Emit the parsed GC pause summary as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm gc-log [--json] <file>")
		return 2
	}
	summary, err := gclog.ParseFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "reading %q: %v\n", fs.Arg(0), err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(summary)
		return 0
	}
	printGCLogSummary(os.Stdout, fs.Arg(0), summary)
	return 0
}

func printGCLogSummary(w io.Writer, source string, s gclog.Summary) {
	fmt.Fprintf(w, "GC log %s — %d pauses, %.1fms total, %.1fms max, %.2fms avg\n",
		source, s.Pauses, s.TotalPauseMs, s.MaxPauseMs, s.AvgPauseMs)
	fmt.Fprintf(w, "  Young/Mixed: %d   Full: %d   System.gc(): %d   evacuation failures: %d\n",
		s.YoungGCCount, s.FullGCCount, s.SystemGCCount, s.EvacuationFailures)
	if s.LongestPause != nil {
		p := s.LongestPause
		fmt.Fprintf(w, "  Longest: GC(%d) Pause %s %s %.3fms\n", p.ID, p.Kind, p.Cause, p.PauseMs)
	}
	if len(s.Causes) > 0 {
		type causeCount struct {
			cause string
			n     int
		}
		list := make([]causeCount, 0, len(s.Causes))
		for c, n := range s.Causes {
			list = append(list, causeCount{c, n})
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].n != list[j].n {
				return list[i].n > list[j].n
			}
			return list[i].cause < list[j].cause
		})
		fmt.Fprintln(w, "  Causes:")
		for _, c := range list {
			fmt.Fprintf(w, "    %4d  %s\n", c.n, c.cause)
		}
	}
}

// runJVMHeapHPROF analyzes a saved binary .hprof heap dump: it ranks the
// largest classes, or (with the "compare" subcommand) diffs two dumps to rank
// growth suspects. This is the on-disk counterpart to heap-histogram.
func runJVMHeapHPROF(args []string) int {
	if len(args) > 0 && args[0] == "compare" {
		return runJVMHeapHPROFCompare(args[1:])
	}

	fs := flag.NewFlagSet("spectra jvm heap-hprof", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Emit the parsed histogram and ranked suspects as JSON")
	suspects := fs.Int("suspects", 20, "Number of largest classes (leak suspects) to rank")
	retained := fs.Bool("retained", false, "Rank objects and classes by retained size (builds the dominator tree)")
	graphFlags := registerHeapGraphFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm heap-hprof [--json] [--suspects N] [--retained | --leak-suspects [--threshold P] [--file-issues] | --paths <id|class> [--max-paths N]] <file.hprof>")
		fmt.Fprintln(os.Stderr, "       spectra jvm heap-hprof compare [--json] [--suspects N] <before.hprof> <after.hprof>")
		return 2
	}
	mode, err := graphFlags.mode(*retained)
	if err != nil {
		fmt.Fprintf(os.Stderr, "heap-hprof: %v\n", err)
		return 2
	}
	path := fs.Arg(0)
	limit := *suspects
	if limit <= 0 {
		limit = 20
	}
	if mode != "" {
		return graphFlags.run(mode, path, limit, *asJSON)
	}
	hist, err := heap.ParseHPROFFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "parsing %q: %v\n", path, err)
		return 1
	}
	ranked := heap.RankHistogramSuspects(hist, limit)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(heapHistogramReport{Histogram: hist, Suspects: ranked})
		return 0
	}
	printHeapSuspectsFor(os.Stdout, path, ranked, hist.Total)
	return 0
}

// runJVMHeapHPROFCompare diffs two .hprof dumps and ranks the classes that grew
// the most between them — the leak-suspect shortlist.
func runJVMHeapHPROFCompare(args []string) int {
	fs := flag.NewFlagSet("spectra jvm heap-hprof compare", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Emit deltas and growth suspects as JSON")
	limit := fs.Int("suspects", 20, "Number of growth suspects to rank")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm heap-hprof compare [--json] [--suspects N] <before.hprof> <after.hprof>")
		return 2
	}
	before, err := heap.ParseHPROFFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "parsing %q: %v\n", fs.Arg(0), err)
		return 1
	}
	after, err := heap.ParseHPROFFile(fs.Arg(1))
	if err != nil {
		fmt.Fprintf(os.Stderr, "parsing %q: %v\n", fs.Arg(1), err)
		return 1
	}
	growth := heap.RankGrowthSuspects(before, after, *limit)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(heapCompareReport{Deltas: heap.CompareHistograms(before, after), Growth: growth})
		return 0
	}
	printGrowthSuspects(os.Stdout, growth)
	return 0
}

// readHistogramFile parses a saved heap capture, auto-detecting a binary
// `.hprof` dump (magic "JAVA PROFILE") versus a text `GC.class_histogram`. HPROF
// is stream-parsed so a multi-GiB dump is not loaded whole into memory.
func readHistogramFile(path string) (heap.Histogram, error) {
	f, err := os.Open(path)
	if err != nil {
		return heap.Histogram{}, err
	}
	defer f.Close()

	const magic = "JAVA PROFILE"
	head := make([]byte, len(magic))
	n, _ := io.ReadFull(f, head)
	if string(head[:n]) == magic {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return heap.Histogram{}, err
		}
		return heap.ParseHPROF(f)
	}
	rest, err := io.ReadAll(f)
	if err != nil {
		return heap.Histogram{}, err
	}
	return heap.ParseHistogram(string(head[:n]) + string(rest))
}

// heapHistogramReport is the JSON shape emitted by `heap-histogram --json`
// and `heap-hprof --json`.
type heapHistogramReport = jvm.HeapHistogramReport

// heapCompareReport is the JSON shape emitted by `heap-histogram compare --json`.
type heapCompareReport struct {
	Deltas []heap.HistogramDelta `json:"deltas"`
	Growth []heap.Suspect        `json:"growth_suspects"`
}

func printHeapSuspects(w io.Writer, pid int, suspects []heap.Suspect, total heap.ClassEntry) {
	printHeapSuspectsFor(w, fmt.Sprintf("PID %d", pid), suspects, total)
}

// printHeapSuspectsFor renders the largest-classes table for any histogram
// source label (a live PID or an .hprof file path).
func printHeapSuspectsFor(w io.Writer, source string, suspects []heap.Suspect, total heap.ClassEntry) {
	fmt.Fprintf(w, "Heap histogram for %s — %d instances, %d bytes total live\n", source, total.Instances, total.Bytes)
	fmt.Fprintf(w, "Top %d largest classes:\n", len(suspects))
	for i, s := range suspects {
		fmt.Fprintf(w, "  %2d. %-50s %12d bytes  %10d instances\n", i+1, s.ClassName, s.Bytes, s.Instances)
	}
}

func printGrowthSuspects(w io.Writer, suspects []heap.Suspect) {
	if len(suspects) == 0 {
		fmt.Fprintln(w, "No positive class growth between the two histograms.")
		return
	}
	fmt.Fprintf(w, "Top %d growth suspects (before -> after):\n", len(suspects))
	for i, s := range suspects {
		fmt.Fprintf(w, "  %2d. %-50s +%d bytes  (+%d instances)\n", i+1, s.ClassName, s.DeltaBytes, s.DeltaCount)
	}
}

func runJVMHeapDump(args []string) int {
	env := defaultJVMReadEnv()
	fs := flag.NewFlagSet("spectra jvm heap-dump", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	out := fs.String("out", "", "Output .hprof path (default: ~/.spectra/<pid>-<ts>.hprof)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm heap-dump [--out <path>] <pid>")
		return 2
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid PID %q\n", fs.Arg(0))
		return 2
	}

	destPath := *out
	if destPath == "" {
		home, herr := os.UserHomeDir()
		if herr != nil {
			fmt.Fprintln(os.Stderr, herr)
			return 1
		}
		ts := env.now().UTC().Format("20060102T150405Z")
		destPath = filepath.Join(home, ".spectra", fmt.Sprintf("%d-%s.hprof", pid, ts))
		if mkErr := jvmArtifactMkdirAll(filepath.Dir(destPath), 0o700); mkErr != nil {
			fmt.Fprintln(os.Stderr, mkErr)
			return 1
		}
	}

	fmt.Fprintf(os.Stderr, "writing heap dump to %s ...\n", destPath)
	if err := jvm.HeapDump(pid, destPath, env.run); err != nil {
		fmt.Fprintf(os.Stderr, "heap-dump failed for PID %d: %v\n", pid, err)
		return 1
	}
	recordArtifactCLI(artifact.Record{
		Kind:        artifact.KindHeapDump,
		Sensitivity: artifact.SensitivityVeryHigh,
		Source:      "cli",
		Command:     "spectra jvm heap-dump",
		Path:        destPath,
		CacheKind:   cache.KindHprof,
		PID:         pid,
	})
	fmt.Println(destPath)
	return 0
}

func runJVMGCStats(args []string) int {
	return runJVMGCStatsWith(args, defaultJVMReadEnv())
}

func runJVMGCStatsWith(args []string, env jvmReadEnv) int {
	fs := flag.NewFlagSet("spectra jvm gc-stats", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	asJSON := fs.Bool("json", false, "Emit JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(env.stderr, "usage: spectra jvm gc-stats [--json] <pid>")
		return 2
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(env.stderr, "invalid PID %q\n", fs.Arg(0))
		return 2
	}

	stats, err := jvm.ReadGCStats(pid, env.run)
	if err != nil {
		fmt.Fprintln(env.stderr, err)
		return 1
	}

	if *asJSON {
		return writeIndentedJSON(env.stdout, stats)
	}

	w := env.stdout
	fmt.Fprintf(w, "GC stats for PID %d\n", pid)
	fmt.Fprintf(w, "  Young GC:  %d events, %.3fs total\n", stats.YGC, stats.YGCT)
	fmt.Fprintf(w, "  Full GC:   %d events, %.3fs total\n", stats.FGC, stats.FGCT)
	fmt.Fprintf(w, "  Total GC:  %.3fs\n", stats.GCT)
	fmt.Fprintf(w, "  Eden:      %.0f KiB used / %.0f KiB capacity\n", stats.EU, stats.EC)
	fmt.Fprintf(w, "  Old:       %.0f KiB used / %.0f KiB capacity\n", stats.OU, stats.OC)
	fmt.Fprintf(w, "  Metaspace: %.0f KiB used / %.0f KiB capacity\n", stats.MU, stats.MC)
	return 0
}

// collectVMMemory is swapped in tests so exit-status handling can be checked
// without a live JVM.
var collectVMMemory = jvm.CollectVMMemoryDiagnostics

func runJVMVMMemory(args []string) int {
	return runJVMVMMemoryWith(args, defaultJVMReadEnv())
}

func runJVMVMMemoryWith(args []string, env jvmReadEnv) int {
	fs := flag.NewFlagSet("spectra jvm vm-memory", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	asJSON := fs.Bool("json", false, "Emit JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(env.stderr, "usage: spectra jvm vm-memory [--json] <pid>")
		return 2
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(env.stderr, "invalid PID %q\n", fs.Arg(0))
		return 2
	}

	diagnostics := collectVMMemory(pid, env.run)
	if *asJSON {
		writeIndentedJSON(env.stdout, diagnostics)
	} else {
		fmt.Printf("VM memory diagnostics for PID %d\n", pid)
		printDiagnosticSection("Heap", diagnostics.HeapInfo)
		printDiagnosticSection("Metaspace", diagnostics.Metaspace)
		printDiagnosticSection("Native memory", diagnostics.NativeMemory)
		printDiagnosticSection("Class loaders", diagnostics.ClassLoaderStats)
		printDiagnosticSection("Code cache", diagnostics.CodeCache)
		printDiagnosticSection("Code heap", diagnostics.CodeHeap)
	}
	// Individual sections fail routinely (NMT off, CodeHeap_Analytics absent
	// on older JDKs); only a total failure means the JVM was never reached.
	if diagnostics.AllFailed() {
		fmt.Fprintf(env.stderr, "jvm vm-memory: no diagnostics collected for PID %d\n", pid)
		return 1
	}
	return 0
}

func runJVMJMX(args []string) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm jmx <status|start-local> [--json] <pid>")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("spectra jvm jmx "+sub, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Emit JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "usage: spectra jvm jmx %s [--json] <pid>\n", sub)
		return 2
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid PID %q\n", fs.Arg(0))
		return 2
	}

	var out []byte
	switch sub {
	case "status":
		out, err = jvm.JMXStatus(pid, defaultJVMReadEnv().run)
	case "start-local":
		out, err = jvm.JMXStartLocal(pid, defaultJVMReadEnv().run)
	default:
		fmt.Fprintf(os.Stderr, "unknown jmx subcommand %q; use status or start-local\n", sub)
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "jmx %s failed for PID %d: %v\n", sub, pid, err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"pid": pid, "output": string(out)})
		return 0
	}
	os.Stdout.Write(out)
	return 0
}

func runJVMAttach(args []string) int {
	fs := flag.NewFlagSet("spectra jvm attach", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jar := fs.String("agent", "", "Path to spectra-agent.jar (default: SPECTRA_AGENT_JAR, binary dir, or ./agent/spectra-agent.jar)")
	transport := fs.String("transport", "http", "Agent transport: http or unix")
	socket := fs.String("socket", "", "Unix socket path when --transport unix (default: target JVM temp dir)")
	var counters stringListFlag
	var workflows stringListFlag
	fs.Var(&counters, "counter", "Named counter as name=object-name:attribute; repeatable")
	fs.Var(&workflows, "workflow", "Workflow probe as name=counter=object-name:attribute[+...]; repeatable")
	asJSON := fs.Bool("json", false, "Emit JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm attach [--agent <spectra-agent.jar>] [--json] <pid>")
		return 2
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid PID %q\n", fs.Arg(0))
		return 2
	}
	if *transport != "http" && *transport != "unix" {
		fmt.Fprintln(os.Stderr, "--transport must be http or unix")
		return 2
	}
	status, err := jvm.AttachAgentWithOptions(pid, jvm.AttachOptions{
		JarPath:   *jar,
		Transport: *transport,
		Socket:    *socket,
		Counters:  counters,
		Workflows: workflows,
	}, defaultJVMReadEnv().run)
	if err != nil {
		fmt.Fprintf(os.Stderr, "attach failed for PID %d: %v\n", pid, err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(status)
		return 0
	}
	if status.Transport == "unix" {
		fmt.Printf("spectra agent attached to PID %d on %s\n", status.PID, status.Socket)
	} else {
		fmt.Printf("spectra agent attached to PID %d on 127.0.0.1:%d\n", status.PID, status.Port)
	}
	return 0
}

func runJVMMBeans(args []string) int {
	fs := flag.NewFlagSet("spectra jvm mbeans", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Emit JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm mbeans [--json] <pid>")
		return 2
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid PID %q\n", fs.Arg(0))
		return 2
	}
	result, err := jvmAgentClient(defaultJVMReadEnv().run).MBeans(pid)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mbeans failed for PID %d: %v\n", pid, err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(result)
		return 0
	}
	printMBeans(result)
	return 0
}

func runJVMMBeanRead(args []string) int {
	fs := flag.NewFlagSet("spectra jvm mbean-read", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Emit JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 3 {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm mbean-read [--json] <pid> <object-name> <attribute>")
		return 2
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid PID %q\n", fs.Arg(0))
		return 2
	}
	result, err := jvmAgentClient(defaultJVMReadEnv().run).ReadMBeanAttribute(pid, fs.Arg(1), fs.Arg(2))
	if err != nil {
		fmt.Fprintf(os.Stderr, "mbean-read failed for PID %d: %v\n", pid, err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(result)
		return 0
	}
	printMBeanAttribute(result)
	return 0
}

func runJVMMBeanInvoke(args []string) int {
	fs := flag.NewFlagSet("spectra jvm mbean-invoke", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Emit JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 3 {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm mbean-invoke [--json] <pid> <object-name> <zero-arg-operation>")
		return 2
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid PID %q\n", fs.Arg(0))
		return 2
	}
	result, err := jvmAgentClient(defaultJVMReadEnv().run).InvokeMBeanOperation(pid, fs.Arg(1), fs.Arg(2))
	if err != nil {
		fmt.Fprintf(os.Stderr, "mbean-invoke failed for PID %d: %v\n", pid, err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(result)
		return 0
	}
	printMBeanInvocation(result)
	return 0
}

func runJVMProbe(args []string) int {
	fs := flag.NewFlagSet("spectra jvm probe", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Emit JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm probe [--json] <pid>")
		return 2
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid PID %q\n", fs.Arg(0))
		return 2
	}
	probes, err := jvmAgentClient(defaultJVMReadEnv().run).Probes(pid)
	if err != nil {
		fmt.Fprintf(os.Stderr, "probe failed for PID %d: %v\n", pid, err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(probes)
		return 0
	}
	fmt.Printf("Runtime processors  %d\n", probes.Runtime.AvailableProcessors)
	fmt.Printf("Heap free/total/max  %d / %d / %d bytes\n", probes.Runtime.FreeMemory, probes.Runtime.TotalMemory, probes.Runtime.MaxMemory)
	fmt.Printf("Live threads         %d\n", probes.Threads.Live)
	for _, counter := range probes.Counters {
		if counter.Error != "" {
			fmt.Printf("Counter %-14s error: %s\n", counter.Name, counter.Error)
			continue
		}
		fmt.Printf("Counter %-14s %v\n", counter.Name, counter.Value)
	}
	for _, workflow := range probes.Workflows {
		fmt.Printf("Workflow %s\n", workflow.Name)
		for _, counter := range workflow.Counters {
			if counter.Error != "" {
				fmt.Printf("  %-16s error: %s\n", counter.Name, counter.Error)
				continue
			}
			fmt.Printf("  %-16s %v\n", counter.Name, counter.Value)
		}
	}
	return 0
}

func runJVMFlamegraph(args []string) int {
	fs := flag.NewFlagSet("spectra jvm flamegraph", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	event := fs.String("event", "cpu", "async-profiler event: cpu, wall, alloc, lock")
	duration := fs.Int("duration", 30, "Capture duration in seconds")
	out := fs.String("out", "", "Output flamegraph path (default: ~/.spectra/<pid>-<ts>-<event>.html)")
	asprof := fs.String("asprof", "asprof", "async-profiler CLI path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm flamegraph [--event cpu] [--duration 30] [--out <path>] [--asprof asprof] <pid>")
		return 2
	}
	if *duration <= 0 {
		fmt.Fprintln(os.Stderr, "--duration must be greater than zero")
		return 2
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid PID %q\n", fs.Arg(0))
		return 2
	}
	dest := *out
	if dest == "" {
		var err error
		dest, err = defaultFlamegraphPath(pid, *event, defaultJVMReadEnv().now)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	if err := jvm.CaptureFlamegraph(pid, jvm.FlamegraphOptions{
		AsprofPath:      *asprof,
		Event:           *event,
		DurationSeconds: *duration,
		OutputPath:      dest,
		CmdRunner:       defaultJVMReadEnv().run,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "flamegraph failed for PID %d: %v\n", pid, err)
		return 1
	}
	recordArtifactCLI(artifact.Record{
		Kind:        artifact.KindFlamegraph,
		Sensitivity: artifact.SensitivityMediumHigh,
		Source:      "cli",
		Command:     "spectra jvm flamegraph",
		Path:        dest,
		PID:         pid,
		Metadata: map[string]string{
			"event": *event,
		},
	})
	fmt.Println(dest)
	return 0
}

func runJVMExplain(args []string) int {
	return runJVMExplainWith(args, defaultJVMReadEnv())
}

func runJVMExplainWith(args []string, env jvmReadEnv) int {
	fs := flag.NewFlagSet("spectra jvm explain", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	asJSON := fs.Bool("json", false, "Emit JSON")
	samples := fs.Int("samples", 1, "Number of jstat samples for trend analysis")
	interval := fs.Duration("interval", 1*time.Second, "Interval between trend samples")
	softRefs := fs.Bool("soft-refs", true, "Check java.lang.ref.SoftReference instances with a class histogram")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(env.stderr, "usage: spectra jvm explain [--json] [--samples 1] [--interval 1s] [--soft-refs=true] <pid>")
		return 2
	}
	if *samples <= 0 {
		fmt.Fprintln(env.stderr, "--samples must be greater than zero")
		return 2
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(env.stderr, "invalid PID %q\n", fs.Arg(0))
		return 2
	}
	explanation, err := jvm.ReadExplanation(context.Background(), pid, jvm.ExplainOptions{
		CmdRunner: env.run,
		Samples:   *samples,
		Interval:  *interval,
		SoftRefs:  *softRefs,
	})
	if err != nil {
		fmt.Fprintln(env.stderr, err)
		return 1
	}
	if *asJSON {
		return writeIndentedJSON(env.stdout, explanation)
	}
	printJVMExplanation(*explanation)
	return 0
}

func runJVMJFR(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "summary":
			return runJFRSummary(args[1:])
		case "analyze":
			return runJFRAnalyze(args[1:])
		case "view":
			return runJFRView(args[1:])
		}
	}
	sub, pid, name, outPath, code := parseJFRArgs(args)
	if code != 0 {
		return code
	}
	return executeJFR(sub, pid, name, outPath)
}

// runJFRAnalyze runs the full JFR incident analysis (summary + event views +
// derived narrative findings) over a recording on disk.
func runJFRAnalyze(args []string) int {
	fs := flag.NewFlagSet("spectra jvm jfr analyze", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Emit the full analysis as JSON")
	var views stringListFlag
	fs.Var(&views, "view", "Restrict to a specific jfr view (repeatable); default is the standard incident set")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm jfr analyze [--json] [--view <name>]... <recording.jfr>")
		return 2
	}
	analysis, err := jvm.AnalyzeJFR(fs.Arg(0), jvm.JFRAnalysisOptions{Views: views}, defaultJVMReadEnv().run)
	if err != nil {
		fmt.Fprintf(os.Stderr, "jfr analyze failed for %s: %v\n", fs.Arg(0), err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(analysis)
		return 0
	}
	printJFRAnalysis(os.Stdout, analysis)
	return 0
}

// runJFRView runs one `jfr view <view> <recording>` and renders the parsed table.
func runJFRView(args []string) int {
	fs := flag.NewFlagSet("spectra jvm jfr view", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Emit the parsed view as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm jfr view [--json] <view> <recording.jfr>")
		return 2
	}
	result, err := jvm.ViewJFR(fs.Arg(1), fs.Arg(0), defaultJVMReadEnv().run)
	if err != nil {
		fmt.Fprintf(os.Stderr, "jfr view %s failed for %s: %v\n", fs.Arg(0), fs.Arg(1), err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(result)
		return 0
	}
	printJFRView(os.Stdout, result)
	return 0
}

func printJFRAnalysis(w io.Writer, a jvm.JFRAnalysis) {
	fmt.Fprintf(w, "JFR analysis: %s\n", a.Artifact.Path)
	if len(a.Narrative) == 0 {
		fmt.Fprintln(w, "  No incident findings.")
	} else {
		fmt.Fprintf(w, "  Findings (%d):\n", len(a.Narrative))
		for _, f := range a.Narrative {
			fmt.Fprintf(w, "    [%s] %s: %s\n", f.Severity, f.Area, f.Summary)
			if f.Detail != "" {
				fmt.Fprintf(w, "      %s\n", f.Detail)
			}
		}
	}
	if len(a.Views) > 0 {
		names := make([]string, 0, len(a.Views))
		for _, v := range a.Views {
			names = append(names, v.View)
		}
		fmt.Fprintf(w, "  Views: %s\n", strings.Join(names, ", "))
	}
}

func printJFRView(w io.Writer, v jvm.JFRViewResult) {
	fmt.Fprintf(w, "JFR view %q (%s)\n", v.View, v.Path)
	if len(v.Tables) == 0 {
		fmt.Fprintln(w, "  (no tables parsed)")
		return
	}
	for _, tbl := range v.Tables {
		if tbl.Title != "" {
			fmt.Fprintf(w, "  %s\n", tbl.Title)
		}
		if len(tbl.Columns) > 0 {
			fmt.Fprintf(w, "    %s\n", strings.Join(tbl.Columns, " | "))
		}
		for _, row := range tbl.Rows {
			vals := make([]string, 0, len(tbl.Columns))
			for _, c := range tbl.Columns {
				vals = append(vals, row[c])
			}
			fmt.Fprintf(w, "    %s\n", strings.Join(vals, " | "))
		}
	}
}

func runJFRSummary(args []string) int {
	fs := flag.NewFlagSet("spectra jvm jfr summary", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Emit JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm jfr summary [--json] <recording.jfr>")
		return 2
	}

	summary, err := jvm.SummarizeJFR(fs.Arg(0), defaultJVMReadEnv().run)
	if err != nil {
		fmt.Fprintf(os.Stderr, "jfr summary failed for %s: %v\n", fs.Arg(0), err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(summary)
		return 0
	}
	printJFRSummary(summary)
	return 0
}

func parseJFRArgs(args []string) (string, int, string, string, int) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(os.Stderr, "usage: spectra jvm jfr <start|dump|stop> <pid> [--out <path>] [--name <name>]")
		return "", 0, "", "", 2
	}
	sub := args[0]
	rest := args[1:]

	fs := flag.NewFlagSet("spectra jvm jfr "+sub, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	outPath := fs.String("out", "", "Output .jfr path (for dump/stop)")
	name := fs.String("name", "spectra", "Recording name")
	if err := fs.Parse(rest); err != nil {
		return "", 0, "", "", 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "usage: spectra jvm jfr %s [flags] <pid>\n", sub)
		return "", 0, "", "", 2
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid PID %q\n", fs.Arg(0))
		return "", 0, "", "", 2
	}
	return sub, pid, *name, *outPath, 0
}

func executeJFR(sub string, pid int, name, outPath string) int {
	switch sub {
	case "start":
		return runJFRStart(pid, name)
	case "dump":
		return runJFRDump(pid, name, outPath)
	case "stop":
		return runJFRStop(pid, name, outPath)
	default:
		fmt.Fprintf(os.Stderr, "unknown jfr subcommand %q; use start, dump, or stop\n", sub)
		return 2
	}
}

func runJFRStart(pid int, name string) int {
	if err := jvm.JFRStart(pid, name, defaultJVMReadEnv().run); err != nil {
		fmt.Fprintf(os.Stderr, "JFR.start failed for PID %d: %v\n", pid, err)
		return 1
	}
	fmt.Fprintf(os.Stdout, "JFR recording %q started on PID %d\n", name, pid)
	return 0
}

func runJFRDump(pid int, name, dest string) int {
	if dest == "" {
		var err error
		dest, err = defaultJFRPath(pid, defaultJVMReadEnv().now)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	if err := jvm.JFRDump(pid, name, dest, defaultJVMReadEnv().run); err != nil {
		fmt.Fprintf(os.Stderr, "JFR.dump failed for PID %d: %v\n", pid, err)
		return 1
	}
	cacheJFRDump(pid, dest)
	recordArtifactCLI(artifact.Record{
		Kind:        artifact.KindJFRRecording,
		Sensitivity: artifact.SensitivityMediumHigh,
		Source:      "cli",
		Command:     "spectra jvm jfr dump",
		Path:        dest,
		CacheKind:   cache.KindJFR,
		PID:         pid,
		Metadata: map[string]string{
			"name": name,
		},
	})
	fmt.Println(dest)
	return 0
}

func defaultFlamegraphPath(pid int, event string, now func() time.Time) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	ts := now().UTC().Format("20060102T150405Z")
	dest := filepath.Join(home, ".spectra", fmt.Sprintf("%d-%s-%s.html", pid, ts, event))
	if err := jvmArtifactMkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return "", err
	}
	return dest, nil
}

func defaultJFRPath(pid int, now func() time.Time) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	ts := now().UTC().Format("20060102T150405Z")
	dest := filepath.Join(home, ".spectra", fmt.Sprintf("%d-%s.jfr", pid, ts))
	if err := jvmArtifactMkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return "", err
	}
	return dest, nil
}

func cacheJFRDump(pid int, dest string) {
	if cacheStores == nil || cacheStores.JFR == nil {
		return
	}
	data, err := os.ReadFile(dest)
	if err != nil {
		return
	}
	key := cache.Key([]byte(fmt.Sprintf("jfr:%d:%d", pid, time.Now().UnixNano())))
	_ = cacheStores.JFR.Put(key, data)
}

func runJFRStop(pid int, name, dest string) int {
	if err := jvm.JFRStop(pid, name, dest, defaultJVMReadEnv().run); err != nil {
		fmt.Fprintf(os.Stderr, "JFR.stop failed for PID %d: %v\n", pid, err)
		return 1
	}
	fmt.Fprintf(os.Stdout, "JFR recording %q stopped on PID %d\n", name, pid)
	if dest != "" {
		recordArtifactCLI(artifact.Record{
			Kind:        artifact.KindJFRRecording,
			Sensitivity: artifact.SensitivityMediumHigh,
			Source:      "cli",
			Command:     "spectra jvm jfr stop",
			Path:        dest,
			CacheKind:   cache.KindJFR,
			PID:         pid,
			Metadata: map[string]string{
				"name": name,
			},
		})
		fmt.Println(dest)
	}
	return 0
}

func printJFRSummary(summary jvm.JFRSummary) {
	fmt.Printf("File      %s\n", strOrDash(summary.Path))
	fmt.Printf("Version   %s\n", strOrDash(summary.Version))
	fmt.Printf("Chunks    %s\n", intOrDash(summary.Chunks))
	fmt.Printf("Start     %s\n", strOrDash(summary.Start))
	fmt.Printf("Duration  %s\n", strOrDash(summary.Duration))
	if len(summary.Events) == 0 {
		return
	}
	fmt.Println("\nEvents:")
	fmt.Printf("%-48s %10s %12s\n", "TYPE", "COUNT", "BYTES")
	fmt.Println(strings.Repeat("-", 74))
	for _, event := range summary.Events {
		fmt.Printf("%-48s %10d %12d\n", truncate(event.Type, 48), event.Count, event.SizeBytes)
	}
}

func printDiagnosticSection(title string, section jvm.DiagnosticSection) {
	fmt.Printf("\n%s\n", title)
	fmt.Printf("Command  %s\n", strings.Join(section.Command, " "))
	if section.Error != "" {
		fmt.Printf("Error    %s\n", section.Error)
		return
	}
	if section.Output == "" {
		fmt.Println("(no output)")
		return
	}
	fmt.Println(section.Output)
}

func printMBeanAttribute(result jvm.MBeanAttributeValue) {
	fmt.Printf("MBean      %s\n", result.MBean)
	fmt.Printf("Attribute  %s\n", result.Attribute)
	if result.Error != "" {
		fmt.Printf("Error      %s\n", result.Error)
		return
	}
	fmt.Printf("Type       %s\n", strOrDash(result.Type))
	fmt.Printf("Value      %v\n", result.Value)
}

func printMBeanInvocation(result jvm.MBeanInvocation) {
	fmt.Printf("MBean      %s\n", result.MBean)
	fmt.Printf("Operation  %s\n", result.Operation)
	if result.Error != "" {
		fmt.Printf("Error      %s\n", result.Error)
		return
	}
	fmt.Printf("Type       %s\n", strOrDash(result.Type))
	fmt.Printf("Value      %v\n", result.Value)
}

func printMBeans(result jvm.MBeansResult) {
	catalog := jvm.CatalogMBeans(result)
	fmt.Printf("MBeans: %d\n", len(result.MBeans))
	for _, group := range catalog.Groups {
		fmt.Printf("\n%s\n", group.Name)
		for _, component := range group.Components {
			fmt.Printf("  %s\n", component.ID)
			fmt.Printf("    kind        %s\n", strOrDash(component.Kind))
			fmt.Printf("    attributes  %d\n", len(component.Attributes))
			fmt.Printf("    operations  %d\n", len(component.Operations))
		}
	}
}

func printJVMExplanation(explanation jvm.Explanation) {
	fmt.Printf("JVM explanation for PID %d\n", explanation.PID)
	fmt.Printf("Main class    %s\n", strOrDash(explanation.MainClass))
	fmt.Printf("JDK           %s %s\n", strOrDash(explanation.JDKVendor), strOrDash(explanation.JDKVersion))
	fmt.Printf("Java home     %s\n", strOrDash(explanation.JavaHome))
	if explanation.Trend != nil {
		fmt.Printf("Trend         %d samples every %dms\n", explanation.Trend.Samples, explanation.Trend.IntervalMillis)
	}
	if explanation.SoftRefs != nil {
		fmt.Printf("Soft refs     %d instances, %d bytes\n", explanation.SoftRefs.Instances, explanation.SoftRefs.Bytes)
	}
	fmt.Println("\nObservations:")
	for _, obs := range explanation.Observations {
		fmt.Printf("- [%s] %s: %s\n", obs.Severity, obs.ID, obs.Summary)
		if obs.Evidence != "" {
			fmt.Printf("  Evidence: %s\n", obs.Evidence)
		}
		if obs.Recommendation != "" {
			fmt.Printf("  Next: %s\n", obs.Recommendation)
		}
	}
}

func printJVMList(infos []jvm.Info) {
	sort.Slice(infos, func(i, j int) bool { return infos[i].PID < infos[j].PID })

	fmt.Printf("%-7s  %-12s  %-8s  %s\n", "PID", "VERSION", "THREADS", "MAIN CLASS")
	fmt.Println(strings.Repeat("-", 70))
	for _, info := range infos {
		ver := info.JDKVersion
		if ver == "" {
			ver = "?"
		}
		threads := "-"
		if info.ThreadCount > 0 {
			threads = strconv.Itoa(info.ThreadCount)
		}
		mc := info.MainClass
		if mc == "" {
			mc = "(unknown)"
		}
		fmt.Printf("%-7d  %-12s  %-8s  %s\n", info.PID, truncate(ver, 12), threads, mc)
	}
}

func printJVMDetail(info jvm.Info) {
	fmt.Printf("PID           %d\n", info.PID)
	fmt.Printf("Main class    %s\n", strOrDash(info.MainClass))
	fmt.Printf("JDK vendor    %s\n", strOrDash(info.JDKVendor))
	fmt.Printf("JDK version   %s\n", strOrDash(info.JDKVersion))
	fmt.Printf("Posture       %s\n", strOrDash(info.Posture))
	fmt.Printf("Java home     %s\n", strOrDash(info.JavaHome))
	fmt.Printf("JDK install   %s\n", strOrDash(info.JDKInstallID))
	fmt.Printf("JDK source    %s\n", strOrDash(info.JDKSource))
	fmt.Printf("VM args       %s\n", strOrDash(info.VMArgs))
	fmt.Printf("VM flags      %s\n", strOrDash(info.VMFlags))
	fmt.Printf("Threads       %s\n", intOrDash(info.ThreadCount))
	printJVMDiagnosticCapabilities(info.Diagnostics)

	if len(info.SysProps) > 0 {
		fmt.Println("\nSystem properties:")
		keys := make([]string, 0, len(info.SysProps))
		for k := range info.SysProps {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("  %-30s  %s\n", k, info.SysProps[k])
		}
	}
}

func printJVMDiagnosticCapabilities(matrix diag.Matrix) {
	if len(matrix.Capabilities) == 0 {
		return
	}
	fmt.Println("\nDiagnostics:")
	for _, capability := range matrix.Capabilities {
		fmt.Printf("  %-28s %-11s", capability.ID, capability.Status)
		if len(capability.Command) > 0 {
			fmt.Printf(" %s", strings.Join(capability.Command, " "))
		}
		fmt.Println()
	}
}

func strOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func intOrDash(n int) string {
	if n == 0 {
		return "-"
	}
	return strconv.Itoa(n)
}
