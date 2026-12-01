package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/kaeawc/spectra/internal/artifact"
	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
)

// The native cases run `spectra sample|flamegraph|hang|spindump` through
// dispatch with recorded deps: sample(1) and spindump answer from a script
// (calls.json), the report sample(1) writes is read from the case tree at a
// fixed temp path, and every temp file, written file and artifact-manifest
// write is logged in order to mutations.json instead of touching the disk.
// Every report is synthetic: placeholder apps (Chatter), made-up addresses,
// UUIDs and paths under the contract home /Users/user. Replayed by
// crates/cli/tests/contract.rs.

const (
	ctNativeTemp  = "/var/folders/ct/T/spectra-1234567890.sample.txt"
	ctNativeApp   = "/Applications/Chatter.app/Contents/MacOS/Chatter"
	ctNativeInput = contractMacHome + "/samples/chatter.txt"
)

// ctNativeOp is one file operation, in mutations.json (Rust's FileOp).
type ctNativeOp struct {
	Op      string `json:"op"`
	Path    string `json:"path"`
	Mode    string `json:"mode,omitempty"`
	Data    string `json:"data,omitempty"`
	DataHex string `json:"data_hex,omitempty"`
	Error   string `json:"error,omitempty"`
}

func ctNativeWriteOp(p string, data []byte, perm os.FileMode, errText string) ctNativeOp {
	op := ctNativeOp{Op: "write", Path: p, Mode: fmt.Sprintf("%#o", perm), Error: errText}
	if utf8.Valid(data) {
		op.Data = string(data)
	} else {
		op.DataHex = hex.EncodeToString(data)
	}
	return op
}

// ctNativeScenario is one recorded command.
type ctNativeScenario struct {
	name string
	os   hostos.Kind
	args []string
	// files are the case tree's readable files; denied ones cannot be read.
	files  map[string]string
	denied []string
	// env overrides the default HOME; an empty HOME means none.
	env       map[string]string
	fake      func(*proc.Fake)
	createErr string
	writeErr  map[string]string
}

// ctNativeReportFiles is process.ReportFiles over the case: the temp file is
// always ctNativeTemp and its report comes from the tree.
type ctNativeReportFiles struct {
	fsys      ctFS
	log       *[]ctNativeOp
	createErr string
}

func (f ctNativeReportFiles) CreateTemp(string) (string, error) {
	if f.createErr != "" {
		return "", errors.New(f.createErr)
	}
	*f.log = append(*f.log, ctNativeOp{Op: "create_temp", Path: ctNativeTemp})
	return ctNativeTemp, nil
}

func (f ctNativeReportFiles) ReadFile(p string) ([]byte, error) { return f.fsys.ReadFile(p) }

func (f ctNativeReportFiles) Remove(p string) error {
	*f.log = append(*f.log, ctNativeOp{Op: "remove", Path: p})
	return nil
}

// ctNativeExitText is exec.ExitError's text: a tool the recorder scripted as
// signalled (a negative exit code) died of SIGKILL.
func ctNativeExitText(code int) string {
	if code < 0 {
		return "signal: killed"
	}
	return fmt.Sprintf("exit status %d", code)
}

// ctNativeExec is process.ExecRunner (exec.Cmd.Output) over the recorder.
func ctNativeExec(rec proc.Runner) process.CommandRunnerFunc {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		res, err := rec.Run(ctx, proc.Cmd{Name: name, Args: args})
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return res.Stdout, errors.New(ctNativeExitText(res.ExitCode))
		}
		return res.Stdout, nil
	}
}

// ctNativeCombined is nativeprofile.HostRunner (exec.Cmd.CombinedOutput) over
// the recorder.
func ctNativeCombined(rec proc.Runner) spindumpRunner {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		res, err := rec.Run(ctx, proc.Cmd{Name: name, Args: args})
		if err != nil {
			return nil, err
		}
		out := append(append([]byte{}, res.Stdout...), res.Stderr...)
		if res.ExitCode != 0 {
			return out, fmt.Errorf("exit status %d", res.ExitCode)
		}
		return out, nil
	}
}

// ctSampleManifest is artifact.JSONStore over the case: the manifest is read
// from the tree and its directory and file writes are logged.
// TestContractSampleManifestMatchesJSONStore checks it writes the same bytes.
type ctSampleManifest struct {
	path string
	fsys ctFS
	log  *[]ctNativeOp
}

func (m *ctSampleManifest) Append(_ context.Context, rec artifact.Record) error {
	records, err := m.read()
	if err != nil {
		return err
	}
	*m.log = append(*m.log, ctNativeOp{Op: "mkdir_all", Path: filepath.Dir(m.path), Mode: "0700"})
	data, err := json.MarshalIndent(append(records, rec), "", "  ")
	if err != nil {
		return fmt.Errorf("artifact manifest encode: %w", err)
	}
	*m.log = append(*m.log, ctNativeWriteOp(m.path, append(data, '\n'), 0o600, ""))
	return nil
}

func (m *ctSampleManifest) List(context.Context) ([]artifact.Record, error) { return m.read() }

func (m *ctSampleManifest) read() ([]artifact.Record, error) {
	data, err := m.fsys.ReadFile(m.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("artifact manifest read: %w", err)
	}
	if len(data) == 0 {
		return nil, nil
	}
	var records []artifact.Record
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, fmt.Errorf("artifact manifest decode: %w", err)
	}
	return records, nil
}

// ctNativeSeams points the four commands' deps at the case.
func ctNativeSeams(sc ctNativeScenario, rec proc.Runner, now time.Time, fsys ctFS, log *[]ctNativeOp) func() {
	origSampler, origFG, origHang, origSpin := newNativeSampler, flamegraphHostDeps, hangHostDeps, spindumpHostDeps
	origCache, origArtifacts := cacheStores, artifactRecorder
	write := func(p string, data []byte, perm os.FileMode) error {
		errText := sc.writeErr[p]
		*log = append(*log, ctNativeWriteOp(p, data, perm, errText))
		if errText != "" {
			return errors.New(errText)
		}
		return nil
	}
	files := ctNativeReportFiles{fsys: fsys, log: log, createErr: sc.createErr}
	newNativeSampler = func(store process.SampleStore) *process.Sampler {
		return process.NewSamplerWithFiles(ctNativeExec(rec), store, func() time.Time { return now }, files)
	}
	flamegraphHostDeps = func() flamegraphDeps {
		return flamegraphDeps{capture: nativeSampleCapture, readFile: fsys.ReadFile, writeFile: write}
	}
	hangHostDeps = func() hangDeps { return hangDeps{capture: defaultHangCapture, readFile: fsys.ReadFile} }
	spindumpHostDeps = func() spindumpDeps {
		return spindumpDeps{run: ctNativeCombined(rec), readFile: fsys.ReadFile, writeFile: write}
	}
	// As initArtifactRecorder: no home, no manifest.
	cacheStores, artifactRecorder = nil, nil
	if path, err := artifact.DefaultManifestPath(); err == nil {
		artifactRecorder = artifact.NewManager(&ctSampleManifest{path: path, fsys: fsys, log: log}, clock.NewFake(now))
	}
	return func() {
		newNativeSampler, flamegraphHostDeps, hangHostDeps, spindumpHostDeps = origSampler, origFG, origHang, origSpin
		cacheStores, artifactRecorder = origCache, origArtifacts
	}
}

// ctNativeRun records sc through dispatch.
func ctNativeRun(t *testing.T, kind string, sc ctNativeScenario) {
	t.Helper()
	c := contracttest.New(t, kind, sc.name)
	defer withContractLocal(t)()
	osKind := sc.os
	if osKind == hostos.Unknown {
		osKind = hostos.Darwin
	}
	defer withContractHostOS(osKind)()
	t.Setenv("SPECTRA_DEBUG", "")
	env := map[string]string{"HOME": contractMacHome}
	for k, v := range sc.env {
		env[k] = v
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	tree := newCtTree("/")
	// Sorted, so the tree's inode numbers do not depend on map order.
	for _, p := range slices.Sorted(maps.Keys(sc.files)) {
		tree.text(p, sc.files[p])
	}
	for _, p := range sc.denied {
		tree.add(ctNode{Path: p, Type: "file", Size: 1, Denied: true})
	}
	fake := proc.NewFake()
	if sc.fake != nil {
		sc.fake(fake)
	}
	rec := &contracttest.Recorder{Inner: fake}
	now := contractProcTime(t)
	var log []ctNativeOp
	defer ctNativeSeams(sc, rec, now, ctFS{tree}, &log)()
	c.Input(t, map[string]any{
		"args": sc.args, "os": osKind.String(), "now": contractProcNow, "tz_offset": contractProcTZ, "env": env,
		"temp": ctNativeTemp, "create_error": sc.createErr, "write_errors": sc.writeErr,
	})
	tree.write(t, c)
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(sc.args) })
	rec.Save(t, c)
	mb, err := jsonIndent(log)
	if err != nil {
		t.Fatal(err)
	}
	caseFile(t, c, "mutations.json", mb)
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
}

func ctNativeRunAll(t *testing.T, kind string, scenarios []ctNativeScenario) {
	t.Helper()
	for _, sc := range scenarios {
		ctNativeRun(t, kind, sc)
	}
}

// ctNativeSampleCall scripts `sample <pid> <secs> <ms> -file <temp>` and
// returns the files its report adds to the case.
func ctNativeSampleCall(f *proc.Fake, pid, secs, ms string) {
	f.OnExact("sample", []string{pid, secs, ms, "-file", ctNativeTemp},
		ctOK("Sampling process "+pid+" for "+secs+" seconds with "+ms+" milliseconds of run time between samples\nSampling completed, processing symbols...\nSample analysis of process "+pid+" written to file "+ctNativeTemp+"\n"))
}

// ctNativeReport is a sample(1) report of Chatter with graph as its call
// graph and images as its Binary Images (both optional).
func ctNativeReport(graph, images string) string {
	var b strings.Builder
	b.WriteString(`Analysis of sampling Chatter (pid 4012) every 1 millisecond
Process:         Chatter [4012]
Path:            ` + ctNativeApp + `
Load Address:    0x100000000
Identifier:      com.example.chatter
Version:         2.1 (210)
Code Type:       ARM64
Platform:        macOS
Parent Process:  launchd [1]

Date/Time:       2026-11-23 04:00:00.000 -0600
OS Version:      macOS 26.1 (25B78)
Report Version:  7
Analysis Tool:   /usr/bin/sample

Physical footprint:         41.2M
----

Call graph:
`)
	b.WriteString(graph)
	b.WriteString(`
Total number in stack (recursive counted multiple, when >=5):
        5       start  (in dyld) + 6992  [0x187b804e4]

Sort by top of stack, same collapsed (when >= 5):
        mach_msg2_trap  (in libsystem_kernel.dylib)        850
`)
	if images != "" {
		b.WriteString("\nBinary Images:\n" + images)
	}
	return b.String()
}

const ctNativeImages = `       0x100000000 -        0x100067fff +Chatter (2.1 - 210) <11111111-2222-3333-4444-555555555555> ` + ctNativeApp + `
       0x187b7a000 -        0x187c15fff  dyld (1.0.0 - 1231.3) <b1c2d3e4-f5a6-3b7c-8d9e-0f1a2b3c4d5e> /usr/lib/dyld
       0x187f00000 -        0x187f3bfff  libsystem_kernel.dylib (11215.41.3) <D3E4F5A6-B7C8-3D9E-0F1A-2B3C4D5E6F70> /usr/lib/system/libsystem_kernel.dylib
       0x187f40000 -        0x187f4cfff  libsystem_pthread.dylib (536) <E4F5A6B7-C8D9-3E0F-1A2B-3C4D5E6F7081> /usr/lib/system/libsystem_pthread.dylib
       0x187f80000 -                ???  com.apple.CoreFoundation (6.9 - 3423) <F5A6B7C8-D9E0-3F1A-2B3C-4D5E6F708192> /System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation
`

// ctNativeIdleGraph: an idle main run loop with branch markers and a C++
// frame to escape, a dispatch worker and a timed sleeper.
const ctNativeIdleGraph = `    870 Thread_6828   DispatchQueue_1: com.apple.main-thread  (serial)
    + 870 start  (in dyld) + 6992  [0x187b804e4]
    +   870 main  (in Chatter) + 52  [0x100003f34]
    +     860 CFRunLoopRunSpecific  (in CoreFoundation) + 532  [0x187f9a264]
    +     ! 860 __CFRunLoopServiceMachPort  (in CoreFoundation) + 160  [0x187fa9108]
    +     !   850 mach_msg  (in libsystem_kernel.dylib) + 24  [0x187f07fc0]
    +     !   : 850 mach_msg2_trap  (in libsystem_kernel.dylib) + 8  [0x187f07c34]
    +     !   10 std::__1::vector<int, std::__1::allocator<int>>::push_back(int&&)  (in Chatter) + 20  [0x100004010]
    +     10 -[Renderer draw:]  (in Chatter) + 44  [0x100005020]
    870 Thread_6829: com.example.sync
    + 870 start_wqthread  (in libsystem_pthread.dylib) + 8  [0x187f45b80]
    +   870 __workq_kernreturn  (in libsystem_kernel.dylib) + 8  [0x187f09f0c]
    870 Thread_6830
    + 870 thread_start  (in libsystem_pthread.dylib) + 8  [0x187f45b8c]
    +   870 _pthread_start  (in libsystem_pthread.dylib) + 136  [0x187f4a2e4]
    +     870 ???  (in Chatter)  load address 0x100000000 + 0x60d0  [0x1000060d0]
    +       870 __semwait_signal  (in libsystem_kernel.dylib) + 8  [0x187f0b2c0]
`

// ctNativeMainGraph is a main thread whose stack is frames, root first.
func ctNativeMainGraph(frames ...string) string {
	var b strings.Builder
	b.WriteString("    900 Thread_2   DispatchQueue_1: com.apple.main-thread  (serial)\n")
	for i, f := range frames {
		fmt.Fprintf(&b, "%s900 %s  [0x%x]\n", strings.Repeat("  ", i+3), f, 0x100001000+i*0x10)
	}
	return b.String()
}

// ctNativeManyGraph is one thread with n leaves of different weights.
func ctNativeManyGraph(n int) string {
	var b strings.Builder
	total := 0
	for i := 0; i < n; i++ {
		total += 1 + i%7
	}
	fmt.Fprintf(&b, "    %d Thread_1   DispatchQueue_1: com.apple.main-thread  (serial)\n", total+3)
	fmt.Fprintf(&b, "      %d main  (in Chatter) + 1  [0x100001000]\n", total+3)
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "        %d worker_%02d  (in Chatter) + %d  [0x%x]\n", 1+i%7, i, i, 0x100002000+i*0x40)
	}
	return b.String()
}

// TestContractSampleManifestMatchesJSONStore checks ctSampleManifest writes
// what artifact.JSONStore writes.
func TestContractSampleManifestMatchesJSONStore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".spectra", "artifacts.json")
	existing := `[{"id":"art-1","kind":"jfr","sensitivity":"medium-high","created_at":"2026-11-20T09:00:00.5Z"}]`
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := artifact.Record{ID: "art-2", Kind: artifact.KindProcessSample, Sensitivity: "medium", Source: "cli", PID: 7,
		CreatedAt: time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC), Metadata: map[string]string{"interval": "10", "duration": "1"}}
	if err := artifact.NewJSONStore(path).Append(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(path) // #nosec G304 -- a test temp file
	if err != nil {
		t.Fatal(err)
	}
	tree := newCtTree("/")
	tree.text("/m/artifacts.json", existing)
	var log []ctNativeOp
	m := &ctSampleManifest{path: "/m/artifacts.json", fsys: ctFS{tree}, log: &log}
	if err := m.Append(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	if len(log) != 2 || log[0].Op != "mkdir_all" || log[1].Data != string(want) {
		t.Fatalf("manifest writes = %+v, want JSONStore's\n%s", log, want)
	}
}

// TestContractSampleCases records `spectra sample --no-cache` (the blob cache
// is the Rust build's not-yet-ported path), JSON and text: stack caps, flag
// values and their defaults, a report without a process line or a call graph,
// the artifact manifest (new, appended, unreadable, no home), sample(1)
// refusing the process, a missing tool, a lost report, no temp file, usage
// and flag errors, and the Linux refusal.
func TestContractSampleCases(t *testing.T) {
	report := ctNativeReport(ctNativeIdleGraph, ctNativeImages)
	tempReport := map[string]string{ctNativeTemp: report}
	call := func(pid, secs, ms string) func(*proc.Fake) {
		return func(f *proc.Fake) { ctNativeSampleCall(f, pid, secs, ms) }
	}
	std := call("4012", "1", "10")
	withReport := func(r string) map[string]string { return map[string]string{ctNativeTemp: r} }
	manifest := contractMacHome + "/.spectra/artifacts.json"
	denied := func(f *proc.Fake) {
		f.OnExact("sample", []string{"88", "1", "10", "-file", ctNativeTemp},
			ctExit(255, "", "sample[4013]: sample cannot examine process 88 (Locked) because you do not have appropriate privileges to examine it; try running with `sudo`.\n"))
	}
	missing := func(f *proc.Fake) {
		f.OnExact("sample", []string{"4012", "1", "10", "-file", ctNativeTemp},
			proc.Response{Result: proc.Result{ExitCode: -1}, Err: errors.New(`exec: "sample": executable file not found in $PATH`)})
	}
	signalled := func(f *proc.Fake) {
		f.OnExact("sample", []string{"4012", "1", "10", "-file", ctNativeTemp}, proc.Response{Result: proc.Result{ExitCode: -1}})
	}
	nc := func(extra ...string) []string { return append([]string{"sample", "--no-cache"}, extra...) }
	scenarios := []ctNativeScenario{
		{name: "json", args: nc("--json", "4012"), files: tempReport, fake: std},
		{name: "text", args: nc("4012"), files: tempReport, fake: std},
		{name: "json-duration-interval", args: []string{"sample", "-no-cache", "-duration", "3", "-interval=5", "-json", "4012"}, files: tempReport, fake: call("4012", "3", "5")},
		{name: "json-duration-zero", args: nc("--duration", "0", "--interval", "0", "--json", "4012"), files: tempReport, fake: std},
		{name: "json-duration-negative", args: nc("--duration=-2", "--interval=-1", "--json", "4012"), files: tempReport, fake: std},
		{name: "json-duration-overflow", args: nc("--duration", "9223372037", "--json", "4012"), files: tempReport, fake: std},
		{name: "json-many-stacks", args: nc("--json", "4012"), files: withReport(ctNativeReport(ctNativeManyGraph(57), "")), fake: std},
		{name: "json-no-process-line", args: nc("--json", "4012"), files: withReport("Call graph:\n    3 Thread_1\n      3 work  (in Chatter) + 1  [0x1]\n"), fake: std},
		{name: "json-empty-report", args: nc("--json", "4012"), files: withReport(""), fake: std},
		{name: "text-empty-report", args: nc("4012"), files: withReport(""), fake: std},
		{name: "json-pid-plus", args: nc("--json", "+4012"), files: tempReport, fake: std},
		{name: "json-manifest-existing", args: nc("--json", "4012"), fake: std, files: map[string]string{ctNativeTemp: report,
			manifest: "[\n  {\"id\": \"art-1\", \"kind\": \"jfr\", \"sensitivity\": \"medium-high\", \"created_at\": \"2026-11-20T09:00:00.5Z\"}\n]\n"}},
		{name: "json-manifest-empty", args: nc("--json", "4012"), fake: std, files: map[string]string{ctNativeTemp: report, manifest: ""}},
		{name: "text-manifest-denied", args: nc("4012"), files: tempReport, denied: []string{manifest}, fake: std},
		{name: "json-no-home", args: nc("--json", "4012"), files: tempReport, env: map[string]string{"HOME": ""}, fake: std},
		{name: "not-permitted", args: nc("88"), files: map[string]string{ctNativeTemp: report}, fake: denied},
		{name: "json-not-permitted", args: nc("--json", "88"), files: map[string]string{ctNativeTemp: report}, fake: denied},
		{name: "tool-missing", args: nc("4012"), fake: missing},
		{name: "tool-signalled", args: nc("4012"), fake: signalled},
		{name: "json-tool-signalled", args: nc("--json", "4012"), fake: signalled},
		{name: "report-missing", args: nc("--json", "4012"), fake: std},
		{name: "report-denied", args: nc("4012"), denied: []string{ctNativeTemp}, fake: std},
		{name: "temp-fails", args: nc("4012"), createErr: "createtemp /var/folders/ct/T/spectra-*.sample.txt: permission denied"},
		{name: "usage-no-pid", args: []string{"sample", "--json"}},
		{name: "usage-two-pids", args: []string{"sample", "1", "2"}},
		{name: "bad-pid", args: []string{"sample", "abc"}},
		{name: "bad-pid-hex", args: []string{"sample", "0x10"}},
		{name: "zero-pid", args: []string{"sample", "--no-cache", "0"}},
		{name: "flag-help", args: []string{"sample", "-h"}},
		{name: "flag-unknown", args: []string{"sample", "--bogus"}},
		{name: "flag-bad-int", args: []string{"sample", "--duration", "x", "1"}},
		{name: "flag-negative-pid", args: []string{"sample", "-5"}},
		{name: "linux-json", os: hostos.Linux, args: nc("--json", "4012")},
		{name: "linux-text", os: hostos.Linux, args: nc("4012")},
	}
	ctNativeRunAll(t, "sample", scenarios)
}

// ctFlamegraphWideGraph mixes frames too thin to draw, labels that clip
// (one inside a multi-byte character) and symbols that need escaping.
func ctFlamegraphWideGraph() string {
	var b strings.Builder
	b.WriteString("    10000 Thread_1   DispatchQueue_1: com.apple.main-thread  (serial)\n")
	b.WriteString("      9990 x" + strings.Repeat("日本語", 70) + "  (in Chatter) + 1  [0x100001000]\n")
	b.WriteString("        6001 Swift.Array<\"quoted\" & <T>>.append(_:)  (in Chatter) + 2  [0x100001100]\n")
	b.WriteString("          3333 render_pass_with_a_rather_long_descriptive_name_that_clips  (in Chatter) + 3  [0x100001200]\n")
	b.WriteString("          1 tiny_leaf  (in Chatter) + 4  [0x100001300]\n")
	b.WriteString("        2 sliver  (in Chatter) + 5  [0x100001400]\n")
	b.WriteString("        3987 idle_wait  (in Chatter) + 6  [0x100001500]\n")
	b.WriteString("      7 almost_nothing  (in Chatter) + 7  [0x100001600]\n")
	return b.String()
}

// TestContractFlamegraphCases records `spectra flamegraph`: inputs and captures
// (default and explicit outputs, durations), JSON with frame details, branch
// markers, thin frames, clipped and escaped labels, no stacks, unreadable
// inputs, failed captures, a refused write, usage and flag errors, and Linux.
func TestContractFlamegraphCases(t *testing.T) {
	report := ctNativeReport(ctNativeIdleGraph, ctNativeImages)
	branch := ctNativeReport(`    100 Thread_1   DispatchQueue_1: com.apple.main-thread  (serial)
    + 60 main.workerA  (in burn) + 92  [0x1]
    + ! 60 hashLoop  (in burn) + 10  [0x2]
    + 40 main.workerB  (in burn) + 80  [0x3]
    +   40 sortLoop  (in burn) + 8  [0x4]
    100 Thread_2
    + 100 runtime.usleep  (in burn) + 20  [0x5]
    + ! 100 __semwait_signal  (in libsystem_kernel.dylib) + 8  [0x6]
`, "")
	input := map[string]string{ctNativeInput: report}
	call := func(pid, secs string) func(*proc.Fake) {
		return func(f *proc.Fake) { ctNativeSampleCall(f, pid, secs, "10") }
	}
	temp := map[string]string{ctNativeTemp: report}
	fails := func(f *proc.Fake) {
		f.OnExact("sample", []string{"4012", "2", "10", "-file", ctNativeTemp}, ctExit(1, "", "sample: no such process\n"))
	}
	scenarios := []ctNativeScenario{
		{name: "input-text", args: []string{"flamegraph", "--input", ctNativeInput}, files: input},
		{name: "input-json", args: []string{"flamegraph", "--input", ctNativeInput, "--json"}, files: input},
		{name: "input-out", args: []string{"flamegraph", "-input=" + ctNativeInput, "-out", contractMacHome + "/graphs/chatter.svg"}, files: input},
		{name: "input-branching-json", args: []string{"flamegraph", "--json", "--input", ctNativeInput}, files: map[string]string{ctNativeInput: branch}},
		{name: "input-wide", args: []string{"flamegraph", "--input", ctNativeInput}, files: map[string]string{ctNativeInput: ctNativeReport(ctFlamegraphWideGraph(), "")}},
		{name: "input-many-json", args: []string{"flamegraph", "--json", "--input", ctNativeInput}, files: map[string]string{ctNativeInput: ctNativeReport(ctNativeManyGraph(57), "")}},
		{name: "input-escaped-path", args: []string{"flamegraph", "--input", contractMacHome + "/samples/a&b c.txt"}, files: map[string]string{contractMacHome + "/samples/a&b c.txt": branch}},
		{name: "capture-text", args: []string{"flamegraph", "4012"}, files: temp, fake: call("4012", "2")},
		{name: "capture-duration-json", args: []string{"flamegraph", "--duration", "5", "--json", "4012"}, files: temp, fake: call("4012", "5")},
		{name: "capture-duration-zero", args: []string{"flamegraph", "--duration", "0", "--out", "/tmp/fg.svg", "4012"}, files: temp, fake: call("4012", "1")},
		{name: "no-stacks", args: []string{"flamegraph", "--input", ctNativeInput}, files: map[string]string{ctNativeInput: "no call graph here\n"}},
		{name: "no-stacks-capture", args: []string{"flamegraph", "4012"}, files: map[string]string{ctNativeTemp: ctNativeReport("", "")}, fake: call("4012", "2")},
		{name: "input-missing", args: []string{"flamegraph", "--input", ctNativeInput}},
		{name: "input-denied", args: []string{"flamegraph", "--input", ctNativeInput}, denied: []string{ctNativeInput}},
		{name: "capture-fails", args: []string{"flamegraph", "--json", "4012"}, fake: fails},
		{name: "capture-report-missing", args: []string{"flamegraph", "4012"}, fake: call("4012", "2")},
		{name: "write-denied", args: []string{"flamegraph", "--input", ctNativeInput, "--out", "/Library/chatter.svg"}, files: input,
			writeErr: map[string]string{"/Library/chatter.svg": "open /Library/chatter.svg: permission denied"}},
		{name: "usage-no-args", args: []string{"flamegraph"}},
		{name: "usage-two-pids", args: []string{"flamegraph", "1", "2"}},
		{name: "usage-input-and-pid", args: []string{"flamegraph", "--input", ctNativeInput, "9"}, files: input},
		{name: "bad-pid", args: []string{"flamegraph", "notapid"}},
		{name: "zero-pid", args: []string{"flamegraph", "0"}},
		{name: "flag-help", args: []string{"flamegraph", "-h"}},
		{name: "flag-unknown", args: []string{"flamegraph", "--bogus"}},
		{name: "flag-bad-int", args: []string{"flamegraph", "--duration", "2s", "1"}},
		{name: "linux-json", os: hostos.Linux, args: []string{"flamegraph", "--json", "4012"}},
		{name: "linux-text", os: hostos.Linux, args: []string{"flamegraph", "--input", ctNativeInput}},
	}
	ctNativeRunAll(t, "flamegraph", scenarios)
}

// TestContractHangCases records `spectra hang`, JSON and text, over saved
// reports of every verdict (run-loop idle, locks, I/O, spins, synchronous
// IPC, timed sleeps, semaphore waits, no main thread), long frames, captures,
// failed captures and reads, usage and flag errors, and Linux.
func TestContractHangCases(t *testing.T) {
	in := func(graph string) map[string]string {
		return map[string]string{ctNativeInput: ctNativeReport(graph, "")}
	}
	main := ctNativeMainGraph
	lock := main("main  (in Chatter) + 1", "-[Store save]  (in Chatter) + 1", "pthread_mutex_lock  (in libsystem_pthread.dylib) + 1", "__psynch_mutexwait  (in libsystem_kernel.dylib) + 1")
	io := main("main  (in Chatter) + 1", "-[Net fetch]  (in Chatter) + 1", "read  (in libsystem_kernel.dylib) + 1")
	spin := main("main  (in Chatter) + 1", "-[Layout compute]  (in Chatter) + 1", "crunchNumbers  (in Chatter) + 1")
	ipc := main("main  (in Chatter) + 1", "xpc_connection_send_message_with_reply_sync  (in libxpc.dylib) + 1", "mach_msg2_trap  (in libsystem_kernel.dylib) + 1")
	sleep := main("start  (in dyld) + 6992", "???  (in sleep)  load address 0x100038000 + 0x740", "nanosleep  (in libsystem_c.dylib) + 220", "__semwait_signal  (in libsystem_kernel.dylib) + 8")
	semwait := main("main  (in Chatter) + 1", "semaphore_timedwait_signal  (in libsystem_kernel.dylib) + 1", "__semwait_signal  (in libsystem_kernel.dylib) + 1")
	long := main("start  (in dyld) + 1", "main  (in Chatter) + 1", "a", "b", "c", "d", "e",
		"$s7Chatter14RenderPipelineC4draw_2in5scale7optionsySo6CGRectV_So12CGContextRefa12CoreGraphics7CGFloatVAA0D7OptionsVtF  (in Chatter) + 1",
		"描画パイプライン：とても長い日本語のシンボル名を切り詰めるかどうかを確かめるための関数名です。さらに長くするための文字列  (in Chatter) + 2",
		"spin_in_place  (in Chatter) + 3")
	noMain := "    500 Thread_1   DispatchQueue_2: com.apple.libdispatch  (serial)\n      500 worker  (in Chatter) + 1  [0x1]\n"
	temp := map[string]string{ctNativeTemp: ctNativeReport(lock, "")}
	call := func(pid, secs string) func(*proc.Fake) {
		return func(f *proc.Fake) { ctNativeSampleCall(f, pid, secs, "10") }
	}
	hin := func(extra ...string) []string { return append([]string{"hang", "--input", ctNativeInput}, extra...) }
	scenarios := []ctNativeScenario{
		{name: "idle-text", args: hin(), files: in(ctNativeIdleGraph)},
		{name: "idle-json", args: hin("--json"), files: in(ctNativeIdleGraph)},
		{name: "lock-text", args: hin(), files: in(lock)},
		{name: "lock-json", args: hin("--json"), files: in(lock)},
		{name: "io-text", args: hin(), files: in(io)},
		{name: "spinning-text", args: hin(), files: in(spin)},
		{name: "spinning-json", args: hin("-json"), files: in(spin)},
		{name: "ipc-text", args: hin(), files: in(ipc)},
		{name: "sleep-text", args: hin(), files: in(sleep)},
		{name: "semwait-text", args: hin(), files: in(semwait)},
		{name: "no-main-text", args: hin(), files: in(noMain)},
		{name: "no-main-json", args: hin("--json"), files: in(noMain)},
		{name: "long-frames-text", args: hin(), files: in(long)},
		{name: "long-frames-json", args: hin("--json"), files: in(long)},
		{name: "empty-input-json", args: hin("--json"), files: map[string]string{ctNativeInput: ""}},
		{name: "capture-text", args: []string{"hang", "4012"}, files: temp, fake: call("4012", "2")},
		{name: "capture-duration-json", args: []string{"hang", "--duration", "1", "--json", "4012"}, files: temp, fake: call("4012", "1")},
		{name: "capture-fails", args: []string{"hang", "4012"}, fake: func(f *proc.Fake) {
			f.OnExact("sample", []string{"4012", "2", "10", "-file", ctNativeTemp}, ctExit(255, "", "sample cannot examine process 4012\n"))
		}},
		{name: "input-missing", args: hin()},
		{name: "input-denied", args: hin("--json"), denied: []string{ctNativeInput}},
		{name: "usage-no-args", args: []string{"hang"}},
		{name: "usage-two-pids", args: []string{"hang", "1", "2"}},
		{name: "usage-input-and-pid", args: hin("9"), files: in(lock)},
		{name: "bad-pid", args: []string{"hang", "notapid"}},
		{name: "flag-help", args: []string{"hang", "-h"}},
		{name: "flag-unknown", args: []string{"hang", "--bogus"}},
		{name: "linux-json", os: hostos.Linux, args: []string{"hang", "--json", "4012"}},
		{name: "linux-text", os: hostos.Linux, args: []string{"hang", "4012"}},
	}
	ctNativeRunAll(t, "hang", scenarios)
}

const ctSpindumpReport = `Date/Time:        2026-11-23 04:00:00 -0600
Duration:         2.01s
Steps:            201

Process:          Chatter [4012]
Path:             /Applications/Chatter.app/Contents/MacOS/Chatter
Architecture:     arm64

  201  Thread_1001   DispatchQueue_1: com.apple.main-thread  (serial)
    201  start + 1903 (dyld + 21631) [0x1a2b3c4d]
      201  main + 128 (Chatter + 4096) [0x104a01000]
        150  -[Renderer draw:] + 44 (Chatter + 8192) [0x104a02000]
          150  CGContextFillRects + 12 (CoreGraphics + 100) [0x1b0000000]
        51  -[Renderer idle] + 8 (Chatter + 9000) [0x104a03000]
        12  $s7Chatter14RenderPipelineC4draw_2in5scale7optionsySo6CGRectV_So12CGContextRefa12CoreGraphics7CGFloatVtF + 8 (Chatter + 9100) [0x104a03100]

Process:          helperd [55]
Path:             /usr/libexec/helperd

  40  Thread_2002
    40  poll + 10 (libsystem_kernel.dylib + 20) [0x1c0000000]
`

const ctSpindumpImagesReport = `Date/Time:        2026-11-20 10:15:02.118 -0800
OS Version:       macOS 15.1 (Build 24B83)
Architecture:     arm64e
Duration:         2.01s
Steps:            201

Process:          Chatter [4012]
UUID:             8A2D1D4C-5E6F-3A2B-9C0D-1E2F3A4B5C6D
Path:             /Applications/Chatter.app/Contents/MacOS/Chatter
Architecture:     arm64

  Thread 0x1a2b    DispatchQueue "com.apple.main-thread"(1)    201 samples (1-201)    priority 46 (base 46)
  201  start + 6076 (dyld + 27544) [0x1a2b06b98]
    201  main + 128 (Chatter + 4224) [0x104a01080]
      150  -[Renderer draw:] + 44 (Chatter + 8236) [0x104a0202c]
        150  CGContextFillRects + 12 (CoreGraphics + 100) [0x1b0000064]
      51  ??? [0x2c0001234]

  Binary Images:
           0x104a00000 -        0x104a0ffff  com.example.chatter 2.3 (230)      <8A2D1D4C-5E6F-3A2B-9C0D-1E2F3A4B5C6D>  /Applications/Chatter.app/Contents/MacOS/Chatter
           0x1a2b00000 -                ???  dyld 1231.3 (1231.3)               <B1C2D3E4-F5A6-3B7C-8D9E-0F1A2B3C4D5E>  /usr/lib/dyld
           0x1b0000000 -        0x1b05fffff  com.apple.CoreGraphics 2.0 (1856)  <C2D3E4F5-A6B7-3C8D-9E0F-1A2B3C4D5E6F>  /System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics

Process:          helperd [55]
Path:             /usr/libexec/helperd

  Thread 0x3c4d    40 samples (1-40)    priority 31 (base 31)
  40  poll + 10 (libsystem_kernel.dylib + 20) [0x1c0000014]

  Binary Images:
           0x1c0000000 -        0x1c003ffff  libsystem_kernel.dylib (11215.41.3) <D3E4F5A6-B7C8-3D9E-0F1A-2B3C4D5E6F70>  /usr/lib/system/libsystem_kernel.dylib
`

// TestContractSpindumpCases records `spectra spindump`, JSON and text: saved
// reports (with and without Binary Images, none, control bytes), captures
// (plain, --sudo, --out), every root refusal, failed and missing tools, a
// refused write, unreadable inputs, usage and flag errors, and Linux.
// spindump needs root, so every capture is scripted; none ran live.
func TestContractSpindumpCases(t *testing.T) {
	report := map[string]string{ctNativeInput: ctSpindumpReport}
	capture := func(name string, args []string, resp proc.Response) func(*proc.Fake) {
		return func(f *proc.Fake) { f.OnExact(name, args, resp) }
	}
	plain := []string{"4012", "2", "-stdout"}
	ok := capture(spindumpBin, plain, proc.Response{Result: proc.Result{Stdout: []byte(ctSpindumpReport), Stderr: []byte("spindump: sampling for 2 seconds\n")}})
	sin := func(extra ...string) []string {
		return append([]string{"spindump", "--input", ctNativeInput}, extra...)
	}
	scenarios := []ctNativeScenario{
		{name: "input-text", args: sin(), files: report},
		{name: "input-json", args: sin("--json"), files: report},
		{name: "input-images-text", args: sin(), files: map[string]string{ctNativeInput: ctSpindumpImagesReport}},
		{name: "input-images-json", args: sin("--json"), files: map[string]string{ctNativeInput: ctSpindumpImagesReport}},
		{name: "input-none-text", args: sin(), files: map[string]string{ctNativeInput: "Duration:         1.00s\nSteps: 100\n"}},
		{name: "input-none-json", args: sin("--json"), files: map[string]string{ctNativeInput: ""}},
		{name: "input-control-json", args: sin("--json"), files: map[string]string{ctNativeInput: "Process:          Ev\x1b[31mil [7]\n  9  Thread_1\n    9  bad\x07sym\tname + 1 (X + 1) [0x1]\n"}},
		{name: "input-missing", args: sin()},
		{name: "input-denied", args: sin("--json"), denied: []string{ctNativeInput}},
		{name: "capture-text", args: []string{"spindump", "4012"}, fake: ok},
		{name: "capture-sudo-json", args: []string{"spindump", "--sudo", "--json", "4012"},
			fake: capture(sudoBin, []string{spindumpBin, "4012", "2", "-stdout"}, ctOK(ctSpindumpReport))},
		{name: "capture-out", args: []string{"spindump", "--duration", "1", "--out", contractMacHome + "/reports/raw.txt", "4012"},
			fake: capture(spindumpBin, []string{"4012", "1", "-stdout"}, proc.Response{Result: proc.Result{Stdout: []byte(ctSpindumpReport), Stderr: []byte("spindump: done\n")}})},
		{name: "root-required", args: []string{"spindump", "4012"},
			fake: capture(spindumpBin, plain, ctExit(1, "", "spindump must be run as root when sampling the live system\n"))},
		{name: "root-required-exit-0", args: []string{"spindump", "--json", "4012"},
			fake: capture(spindumpBin, plain, ctOK("spindump must be run as root\n"))},
		{name: "root-in-error", args: []string{"spindump", "4012"},
			fake: capture(spindumpBin, plain, proc.Response{Result: proc.Result{ExitCode: -1}, Err: errors.New("spindump must be run as root")})},
		{name: "capture-fails", args: []string{"spindump", "4012"}, fake: capture(spindumpBin, plain, ctExit(3, "", "spindump: no process with pid 4012\n"))},
		{name: "sudo-password", args: []string{"spindump", "--sudo", "4012"},
			fake: capture(sudoBin, []string{spindumpBin, "4012", "2", "-stdout"}, ctExit(1, "", "sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\nsudo: a password is required\n"))},
		{name: "tool-missing", args: []string{"spindump", "4012"},
			fake: capture(spindumpBin, plain, proc.Response{Result: proc.Result{ExitCode: -1}, Err: errors.New("fork/exec /usr/sbin/spindump: no such file or directory")})},
		{name: "write-denied", args: []string{"spindump", "--out", "/Library/raw.txt", "4012"}, fake: ok,
			writeErr: map[string]string{"/Library/raw.txt": "open /Library/raw.txt: permission denied"}},
		{name: "out-with-input", args: sin("--out", "/o"), files: report},
		{name: "usage-input-and-pid", args: sin("4012"), files: report},
		{name: "usage-no-args", args: []string{"spindump"}},
		{name: "bad-pid", args: []string{"spindump", "notapid"}},
		{name: "zero-pid", args: []string{"spindump", "0"}},
		{name: "flag-help", args: []string{"spindump", "-h"}},
		{name: "flag-unknown", args: []string{"spindump", "--bogus"}},
		{name: "flag-bad-bool", args: []string{"spindump", "--sudo=maybe", "1"}},
		{name: "linux-json", os: hostos.Linux, args: []string{"spindump", "--json", "4012"}},
		{name: "linux-text", os: hostos.Linux, args: sin()},
	}
	ctNativeRunAll(t, "spindump", scenarios)
}
