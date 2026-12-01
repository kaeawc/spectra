package main

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/sysinfo"
)

// contractImpact is one `spectra impact` recording.
type contractImpact struct {
	name   string
	args   []string
	stdin  string
	files  map[string]string // the data/ files --from-json can open, as root/ trees
	env    map[string]string
	assert string // what `pmset -g assertions` prints; empty: it fails
	// procs is the process environment of the live sample.
	procs       func() *contractProcEnv
	rusage      map[int][2]sysinfo.ProcRusage
	unsupported bool
}

func contractImpactRecord(t *testing.T, ic contractImpact) {
	t.Helper()
	c := contracttest.New(t, "impact", ic.name)
	input := map[string]any{"args": ic.args, "os": "darwin", "now": contractProcNow, "tz_offset": contractProcTZ}
	var env *contractProcEnv
	var rec *contracttest.Recorder
	if ic.procs != nil {
		env = ic.procs()
		for k, v := range env.input {
			input[k] = v
		}
		rec = env.rec
	} else {
		rec = &contracttest.Recorder{Inner: proc.NewFake()}
	}
	asrt := contractOut{exit: 1}
	if ic.assert != "" {
		asrt = contractOut{out: ic.assert}
	}
	contractInstall(rec.Inner.(*proc.Fake), map[string]contractOut{"pmset -g assertions": asrt})

	if ic.stdin != "" {
		input["stdin"] = ic.stdin
	}
	if len(ic.env) > 0 {
		input["env"] = ic.env
	}
	if ic.files != nil {
		caseRoot(t, c, ic.files)
	}
	deps := impactDeps{
		getenv: func(k string) string { return ic.env[k] },
		assertions: func() []sysinfo.PowerAssertion {
			return sysinfo.CollectAssertions(contractCmdRunner(rec))
		},
		open: func(path string) (io.ReadCloser, error) {
			data, ok := ic.files[strings.TrimPrefix(path, "/")]
			if !ok {
				return nil, &fs.PathError{Op: "open", Path: path, Err: syscall.ENOENT}
			}
			return io.NopCloser(strings.NewReader(data)), nil
		},
	}
	deps.power = powerDeps{
		procs: func(ctx context.Context) []process.Info {
			if env == nil {
				t.Fatal("unexpected process listing")
			}
			return process.CollectAll(ctx, env.opts)
		},
		sampleRusage: func(ctx context.Context, interval time.Duration, pids []int) ([]sysinfo.EnergyDelta, error) {
			reader := contractRusageReader(ic.rusage, ic.unsupported)
			return sysinfo.EnergySampler{Interval: interval, Reader: reader, Sleeper: func(context.Context, time.Duration) error { return nil }}.Sample(ctx, pids)
		},
	}
	if ic.rusage != nil {
		input["rusage"] = contractRusageInput(ic.rusage)
	}
	if ic.unsupported {
		input["rusage_unsupported"] = true
	}
	contractPowerRecord(t, c, input, rec, func(stdout, stderr *bytes.Buffer) int {
		return runImpactWithIO(ic.args, strings.NewReader(ic.stdin), stdout, stderr, deps)
	})
}

const contractImpactRecords = `[
  {"pid": 407, "command": "WindowServer", "interval_ns": 1000000000, "billed_energy_j": 0.18, "interrupt_wakeups": 900, "gpu_time_ns": 148000000, "disk_bytes": 8192},
  {"pid": 91829, "command": "Claude Helper (GPU)", "interval_ns": 1000000000, "billed_energy_j": 0.28, "gpu_time_ns": 41000000},
  {"pid": 100, "command": "yes", "interval_ns": 1000000000, "billed_energy_j": 3.0},
  {"pid": 500, "command": "a very long command name that is cut at forty-five characters", "interval_ns": 2000000000, "interrupt_wakeups_per_sec": 150},
  {"pid": 600, "command": "tie-b", "billed_energy_j": 1.0},
  {"pid": 599, "command": "tie-a", "billed_energy_j": 1.0},
  null
]
`

const contractImpactAssertions = `Listed by owning process:
   pid 407(WindowServer): [0x00043c8200019fc7] 05:14:01 PreventUserIdleSystemSleep named: "Powerd - Prevent sleep while display is on"
   pid 100(yes): [0x1] 00:00:04 NoIdleSleepAssertion named: "busy"
   pid 100(yes): [0x2] 00:00:04 PreventSystemSleep named: ""
   pid 600(tie-b): [0x3] 00:00:04 PreventDiskIdle named: "not idle blocking"
`

// TestContractImpactCases records `spectra impact` (JSON and text): scoring
// records from a file or stdin (weights from the environment, assertions from
// pmset, the row limit), a live rusage sample, the formula, and its errors.
// Replayed by crates/cli/tests/contract.rs.
func TestContractImpactCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	data := map[string]string{"data/impact.json": contractImpactRecords, "data/empty.json": "[]\n", "data/null.json": " null "}
	darwinEnv := func() *contractProcEnv {
		return contractProcDarwinEnv(t, contractProcDarwinRows(), contractProcDarwinDetails())
	}
	weights := map[string]string{"SPECTRA_IMPACT_WEIGHTS": "energy=200, wake=0.01,gpu=1e-6,assert=2.5,io=1e-8"}
	// Go matches keys case-insensitively (an exact match first) and the last
	// duplicate wins; a type error is the first in document order (#860).
	keys := map[string]string{
		"data/mixed.json":             `[{"PID":1,"Command":"x","Billed_Energy_J":2.0,"INTERRUPT_WAKEUPS":10},{"pid":2,"PID":3,"command":"a","Command":"b"}]`,
		"data/dup.json":               `[{"pid":4,"command":"dup","interrupt_wakeups":5,"interrupt_wakeups":7},{"pid":5,"command":"dup-rate","interval_ns":2000000000,"interrupt_wakeups_per_sec":3,"Interrupt_Wakeups_Per_Sec":4}]`,
		"data/err-pid-first.json":     `[{"pid":"x","command":5}]`,
		"data/err-command-first.json": `[{"command":5,"pid":"x"}]`,
	}

	for _, mode := range []string{"json", "text"} {
		args := func(extra ...string) []string {
			a := []string{}
			if mode == "json" {
				a = append(a, "--json")
			}
			return append(a, extra...)
		}
		rec := func(name string, ic contractImpact) {
			ic.name = mode + "-" + name
			contractImpactRecord(t, ic)
		}
		rec("file", contractImpact{files: data, args: args("--from-json", "/data/impact.json")})
		rec("file-assertions", contractImpact{files: data, assert: contractImpactAssertions, args: args("--from-json=/data/impact.json")})
		rec("file-top-two", contractImpact{files: data, args: args("--from-json", "/data/impact.json", "--top", "2")})
		rec("file-weights", contractImpact{files: data, env: weights, assert: contractImpactAssertions, args: args("-from-json", "/data/impact.json")})
		rec("file-empty", contractImpact{files: data, args: args("--from-json", "/data/empty.json")})
		rec("file-null", contractImpact{files: data, args: args("--from-json", "/data/null.json")})
		rec("file-mixed-case", contractImpact{files: keys, args: args("--from-json", "/data/mixed.json")})
		rec("file-duplicate-keys", contractImpact{files: keys, args: args("--from-json", "/data/dup.json")})
		rec("stdin", contractImpact{stdin: contractImpactRecords + "trailing garbage is never read", args: args("--from-json", "-")})
		rec("live-darwin", contractImpact{procs: darwinEnv, rusage: contractRusageSnaps(), assert: contractImpactAssertions, args: args()})
		rec("live-darwin-top", contractImpact{procs: darwinEnv, rusage: contractRusageSnaps(), args: args("--top", "2", "--interval", "250ms")})
		rec("live-darwin-weights", contractImpact{procs: darwinEnv, rusage: contractRusageSnaps(), env: weights, args: args("-top=3")})
		rec("live-darwin-no-processes", contractImpact{procs: func() *contractProcEnv { return contractProcDarwinEnv(t, nil, nil) }, args: args()})
		rec("live-linux-unsupported", contractImpact{
			unsupported: true, args: args(),
			procs: func() *contractProcEnv {
				return contractProcLinuxEnv(t, contracttest.New(t, "impact", mode+"-live-linux-unsupported"))
			},
		})
	}
	// Errors share one stderr text whatever the output mode.
	for name, ic := range map[string]contractImpact{
		"formula":                 {args: []string{"--formula"}},
		"formula-weights":         {args: []string{"--formula"}, env: weights},
		"flag-help":               {args: []string{"-h"}},
		"flag-help-weights":       {args: []string{"-h"}, env: weights},
		"flag-unknown":            {args: []string{"--nope"}},
		"flag-top-bad":            {args: []string{"--top=many"}},
		"flag-top-negative":       {args: []string{"--top=-1"}},
		"flag-interval-zero":      {args: []string{"--interval=0s"}},
		"flag-interval-zero-file": {args: []string{"--interval=0s", "--from-json", "/data/impact.json"}, files: data},
		"bad-env":                 {args: []string{"--formula"}, env: map[string]string{"SPECTRA_IMPACT_WEIGHTS": "garbage=1"}},
		"bad-env-value":           {args: []string{}, env: map[string]string{"SPECTRA_IMPACT_WEIGHTS": "energy=lots"}},
		"file-missing":            {args: []string{"--from-json", "/data/missing.json"}, files: data},
		"decode-empty":            {args: []string{"--from-json", "-"}},
		"decode-syntax":           {args: []string{"--from-json", "-"}, stdin: "<html>not json</html>"},
		"decode-syntax-in-array":  {args: []string{"--from-json", "-"}, stdin: `[{"pid": 1} {"pid": 2}]`},
		"decode-truncated":        {args: []string{"--from-json", "-"}, stdin: `[{"pid": 1`},
		"decode-object":           {args: []string{"--from-json", "-"}, stdin: `{"pid": 1}`},
		"decode-number":           {args: []string{"--from-json", "-"}, stdin: `42`},
		"decode-string":           {args: []string{"--from-json", "-"}, stdin: `"pid"`},
		// A record of the wrong shape fails with Go's UnmarshalTypeError text (#863).
		"decode-record-type":        {args: []string{"--from-json", "-"}, stdin: `[{"pid": 1}, {"command": 5, "pid": "x"}]`},
		"decode-record-uint":        {args: []string{"--from-json", "-"}, stdin: `[{"pid": 1, "interrupt_wakeups": -1}]`},
		"decode-record-float":       {args: []string{"--from-json", "-"}, stdin: `[{"billed_energy_j": 1e400}]`},
		"decode-record-element":     {args: []string{"--from-json", "-"}, stdin: `[{"pid": 1}, 5]`},
		"decode-type-pid-first":     {args: []string{"--from-json", "/data/err-pid-first.json"}, files: keys},
		"decode-type-command-first": {args: []string{"--from-json", "/data/err-command-first.json"}, files: keys},
	} {
		ic.name = name
		contractImpactRecord(t, ic)
	}
}
