package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/kaeawc/spectra/internal/crashquery"
	"github.com/kaeawc/spectra/internal/crashready"
	"github.com/kaeawc/spectra/internal/crashreport"
	"github.com/kaeawc/spectra/internal/detect"
	"github.com/kaeawc/spectra/internal/fsutil"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
)

// crashEnv is what `spectra crash` reads besides its flags: the reports and
// report directories, the binaries images are checked against, the
// source-line resolver's seams and the readiness host.
type crashEnv struct {
	fsys   fsutil.ReadFS
	open   crashreport.OpenFunc
	source crashreport.SourceLineOptions
	host   crashready.Host
}

// crashSeams supplies `spectra crash` its crashEnv; contract tests replace it.
var crashSeams = func() crashEnv {
	return crashEnv{fsys: fsutil.OS, open: crashreport.OpenOS, source: defaultSourceLineOptions(), host: crashready.NewLiveHost()}
}

func runCrash(args []string) int {
	return runCrashWithIO(args, os.Stdout, os.Stderr, func(p string) (detect.Result, error) { return inspectDetect(p, detect.Options{}) })
}

func runCrashWithIO(args []string, stdout, stderr io.Writer, inspect func(string) (detect.Result, error)) int {
	env := crashSeams()
	sub := ""
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, rest = args[0], args[1:]
	}
	switch sub {
	case "", "readiness":
		return runCrashReadiness(rest, stdout, stderr, inspect)
	case "inspect":
		return runCrashInspect(rest, stdout, stderr, env.fsys.ReadFile, env.open, env.source)
	case "resource":
		return runCrashResource(rest, stdout, stderr, env.fsys.ReadFile)
	case "list":
		return runCrashList(rest, stdout, stderr)
	case "signatures":
		return runCrashSignatures(rest, stdout, stderr)
	case "state":
		return runCrashState(rest, stdout, stderr)
	case "oom":
		return runCrashOOM(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown crash subcommand %q (want: readiness, inspect, resource, list, signatures, state, oom)\n", sub)
		return 2
	}
}

func runCrashResource(args []string, stdout, stderr io.Writer, readFile func(string) ([]byte, error)) int {
	fs := flag.NewFlagSet("crash resource", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: spectra crash resource [--json] <report.ips>")
		fmt.Fprintln(stderr, "Decode an EXC_RESOURCE / watchdog resource-limit kill (CPU, wakeups, I/O, memory).")
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	path := fs.Arg(0)
	report, code := loadCrashReport(path, readFile, stderr)
	if code != 0 {
		return code
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	renderCrashResource(stdout, report)
	return 0
}

func renderCrashResource(w io.Writer, r *crashreport.Report) {
	if r.Resource == nil {
		fmt.Fprintf(w, "%s is not a resource-limit kill", r.Process)
		if r.Exception != "" {
			fmt.Fprintf(w, " (exception %s)", r.Exception)
		}
		fmt.Fprintln(w, ".")
		fmt.Fprintln(w, "Use `spectra crash inspect` for a full decode.")
		return
	}
	res := r.Resource
	fmt.Fprintf(w, "%s — resource-limit kill: %s\n", r.Process, res.Flavor)
	fmt.Fprintf(w, "  %s\n", res.Explanation)
	if res.Limit != "" || res.Observed != "" || res.Window != "" {
		fmt.Fprintf(w, "  limit=%s  observed=%s  window=%s\n", orDash(res.Limit), orDash(res.Observed), orDash(res.Window))
	}
	if res.Detail != "" {
		fmt.Fprintf(w, "  detail: %s\n", res.Detail)
	}
	for _, t := range r.Threads {
		if !t.Triggered {
			continue
		}
		fmt.Fprintf(w, "\noffending thread %d", t.Index)
		if t.Queue != "" {
			fmt.Fprintf(w, " (%s)", t.Queue)
		}
		fmt.Fprintln(w)
		for i, f := range t.Frames {
			fmt.Fprintf(w, "  %2d  %s\n", i, f)
		}
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func defaultSourceLineOptions() crashreport.SourceLineOptions {
	home, _ := os.UserHomeDir()
	return crashreport.SourceLineOptions{Runner: proc.Default, FS: crashreport.OSSourceFS(), Home: home}
}

func runCrashInspect(args []string, stdout, stderr io.Writer, readFile func(string) ([]byte, error), openBinary crashreport.OpenFunc, srcOpts crashreport.SourceLineOptions) int {
	fs := flag.NewFlagSet("crash inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	all := fs.Bool("all", false, "show every thread (default: the faulting thread only)")
	sourceLines := fs.Bool("source-lines", false, "resolve frames to source file:line with atos and dSYMs (macOS)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: spectra crash inspect [--json] [--all] [--source-lines] <report.ips>")
		fmt.Fprintln(stderr, "Decode a macOS .ips crash report into a readable summary.")
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	if *asJSON {
		report, err := crashquery.Inspect(context.Background(), fs.Arg(0), crashquery.InspectOptions{
			Read: readFile, Open: openBinary, SourceLines: *sourceLines, Source: srcOpts,
		})
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return encodeJSON(stdout, stderr, report)
	}
	report, code := loadCrashReport(fs.Arg(0), readFile, stderr)
	if code != 0 {
		return code
	}
	if *sourceLines {
		report.ResolveSourceLines(context.Background(), srcOpts)
	}
	if u := report.SourceLinesUnsupported; u != nil {
		fmt.Fprintf(stderr, "spectra crash inspect: --source-lines skipped: %s\n", u.Message)
	}
	renderCrashReport(stdout, report, *all)
	return 0
}

// loadCrashReport reads and parses one .ips report, mapping failures to a
// process exit code (0 on success). readFile is injected for testability.
func loadCrashReport(path string, readFile func(string) ([]byte, error), stderr io.Writer) (*crashreport.Report, int) {
	report, err := crashquery.Load(path, readFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return nil, 1
	}
	return report, 0
}

func renderCrashReport(w io.Writer, r *crashreport.Report, allThreads bool) {
	renderCrashHeader(w, r)
	renderCrashThreads(w, r, allThreads)
}

func renderCrashHeader(w io.Writer, r *crashreport.Report) {
	fmt.Fprintf(w, "%s", r.Process)
	if r.Version != "" {
		fmt.Fprintf(w, " %s", r.Version)
	}
	fmt.Fprintf(w, "  [%s]\n", r.Kind)
	if r.OSVersion != "" {
		fmt.Fprintf(w, "  os:        %s\n", r.OSVersion)
	}
	if r.Time != "" {
		fmt.Fprintf(w, "  time:      %s\n", r.Time)
	}
	if r.Exception != "" {
		fmt.Fprintf(w, "  exception: %s", r.Exception)
		if r.ExceptionDetail != "" {
			fmt.Fprintf(w, " — %s", r.ExceptionDetail)
		}
		fmt.Fprintln(w)
	}
	if r.Termination != "" {
		fmt.Fprintf(w, "  reason:    %s\n", r.Termination)
	}
	if r.Codes != "" {
		fmt.Fprintf(w, "  codes:     %s\n", r.Codes)
	}
}

func renderCrashThreads(w io.Writer, r *crashreport.Report, allThreads bool) {
	for _, t := range r.Threads {
		if !allThreads && !t.Triggered {
			continue
		}
		label := fmt.Sprintf("Thread %d", t.Index)
		if t.Queue != "" {
			label += " (" + t.Queue + ")"
		}
		if t.Triggered {
			label += "  <-- crashed"
		}
		fmt.Fprintf(w, "\n%s\n", label)
		for i, f := range t.Frames {
			fmt.Fprintf(w, "  %2d  %s%s\n", i, f, frameSource(t, i))
		}
	}
	if !allThreads && len(r.Threads) > 1 {
		fmt.Fprintf(w, "\n(%d threads total; pass --all to show them)\n", len(r.Threads))
	}
}

// frameSource is the "  at file:line[:col]" suffix for frame i once
// --source-lines resolved a path that exists.
func frameSource(t crashreport.Thread, i int) string {
	if i >= len(t.FrameDetails) {
		return ""
	}
	d := t.FrameDetails[i]
	if d.File == "" || d.Line == 0 {
		return ""
	}
	if d.Column > 0 {
		return fmt.Sprintf("  at %s:%d:%d", d.File, d.Line, d.Column)
	}
	return fmt.Sprintf("  at %s:%d", d.File, d.Line)
}

func runCrashReadiness(args []string, stdout, stderr io.Writer, inspect func(string) (detect.Result, error)) int {
	fs := flag.NewFlagSet("crash readiness", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: spectra crash readiness [--json] [/path/to/App.app]")
		fmt.Fprintln(stderr, "Audit whether this machine (and optionally one app) can produce a debuggable crash.")
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// The audit reads macOS-only state (kern.corefile, /cores, CrashReporter
	// defaults, .app entitlements); elsewhere it would report nonsense.
	if hostos.Current() != hostos.Darwin {
		fmt.Fprintf(stderr, "spectra crash readiness: %v (crash inspect/resource/state and --dir reports still work)\n", hostos.Unsupported("crash-readiness audit"))
		return 1
	}

	var app *crashready.AppDebug
	if p := fs.Arg(0); p != "" {
		res, err := inspect(p)
		if err != nil {
			fmt.Fprintf(stderr, "inspect %s: %v\n", p, err)
			return 1
		}
		app = &crashready.AppDebug{
			Name:            strings.TrimSuffix(filepath.Base(res.Path), ".app"),
			HardenedRuntime: res.HardenedRuntime,
			GetTaskAllow:    hasEntitlement(res.Entitlements, "get-task-allow"),
		}
	}

	report := crashready.Evaluate(crashSeams().host, app)

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	renderCrashReadiness(stdout, report)
	return 0
}

func hasEntitlement(ents []string, want string) bool {
	for _, e := range ents {
		if e == want {
			return true
		}
	}
	return false
}

func crashStatusLabel(s crashready.Status) string {
	switch s {
	case crashready.StatusCritical:
		return "CRIT"
	case crashready.StatusWarn:
		return "warn"
	default:
		return "ok"
	}
}

func renderCrashReadiness(w io.Writer, r crashready.Report) {
	header := "Post-mortem readiness"
	if r.App != "" {
		header += " — " + r.App
	}
	fmt.Fprintln(w, header)
	fmt.Fprintln(w, strings.Repeat("-", len(header)))
	for _, c := range r.Checks {
		fmt.Fprintf(w, "[%-4s] %s\n", crashStatusLabel(c.Status), c.Name)
		fmt.Fprintf(w, "        %s\n", c.Detail)
		if c.Fix != "" {
			fmt.Fprintf(w, "        fix: %s\n", c.Fix)
		}
	}
	warn, crit := r.Counts()
	verdict := "ready: a crash here should leave debuggable evidence"
	if crit > 0 {
		verdict = "NOT ready: a crash here may leave nothing debuggable"
	}
	fmt.Fprintf(w, "\n%s (%d warning(s), %d critical)\n", verdict, warn, crit)
}
