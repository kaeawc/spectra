package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/logquery"
	"github.com/kaeawc/spectra/internal/proc"
)

// contractLogLines is `log --style ndjson` output: every field, missing and
// null fields, a case-folded key, timestamps in each layout (and one that
// does not parse), text that needs JSON escaping, and log's closing count.
var contractLogLines = []string{
	`{"timestamp":"2026-11-23 09:27:26.997252-0600","messageType":"Info","eventType":"logEvent","processImagePath":"/usr/libexec/backupd","senderImagePath":"/usr/lib/libSystem.B.dylib","processID":123,"threadID":7,"subsystem":"com.apple.TimeMachine","category":"snapshots","eventMessage":"fs_snapshot_list failed <disk3> & more","formatString":"%{public}s","activityIdentifier":9,"parentActivityIdentifier":8,"traceID":6}`,
	`{"timestamp":"2026-11-23 09:27:27-0600","messageType":"Error","eventType":"logEvent","processImagePath":"/System/Library/PrivateFrameworks/Some Very Long Framework Name.framework/longprocessname","PROCESSID":77,"eventMessage":"Snapshot deletion not completed"}`,
	`{"timestamp":"2026-11-23T15:27:28.5Z","messageType":"Fault","processImagePath":"/usr/sbin/kernel_task_helper","processID":0,"eventMessage":null,"formatString":"fault %d"}`,
	`{"timestamp":"not a time","messageType":"Default","processImagePath":"/bin/sh","processID":4,"eventMessage":"bad timestamp, zero time"}`,
	`{"timestamp":"2026-11-23 09:27:29.1234567891-0600","processImagePath":"","eventMessage":"ünïcödé ✓ line"}`,
	`{"count":5,"finished":1}`,
}

func contractLogOutput(lines ...string) string {
	return strings.Join(lines, "\n") + "\n"
}

func contractLogsSeams(rec proc.Runner, now time.Time, _ ctFS) func() {
	orig := logsQuery
	logsQuery = func() logquery.Query {
		return logquery.Query{
			// exec's "exit status N" for a non-zero exit, as the Rust replay reports it.
			Runner: logquery.RunnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
				res, err := rec.Run(ctx, proc.Cmd{Name: name, Args: args})
				if err != nil {
					return nil, nil, err
				}
				if res.ExitCode != 0 {
					return res.Stdout, res.Stderr, fmt.Errorf("exit status %d", res.ExitCode)
				}
				return res.Stdout, res.Stderr, nil
			}),
			Now: func() time.Time { return now },
		}
	}
	return func() { logsQuery = orig }
}

// TestContractLogsCases records `spectra logs` over scripted `log show` and
// `log stream` NDJSON: JSON and text, every filter and the predicate it
// builds, windows and their limits, truncation, the wall-clock warning,
// failures, the stream mode, flag errors and the Linux refusal. Replayed by
// crates/cli/tests/contract.rs.
func TestContractLogsCases(t *testing.T) {
	all := contractLogOutput(contractLogLines...)
	// log answers every argument list it is asked with the same output; the
	// recording keeps the exact arguments each case built.
	show := func(stdout, stderr string, code int) *proc.Fake {
		return proc.NewFake().On(proc.MatchPrefix("/usr/bin/log", "show"), ctExit(code, stdout, stderr)).
			On(proc.MatchPrefix("/usr/bin/log", "stream"), ctExit(code, stdout, stderr))
	}
	ok := show(all, "", 0)
	// Go's \d, \w, \s and \b are ASCII: an Arabic-Indic digit, an accented
	// letter and a no-break space are none of them.
	unicodeLine := `{"timestamp":"2026-11-23 09:27:30-0600","messageType":"Default","processImagePath":"/usr/bin/demo","processID":5,"eventMessage":"digit ٣ and café"}`
	unicode := show(contractLogOutput(append(append([]string{}, contractLogLines[:5]...), unicodeLine, contractLogLines[5])...), "", 0)
	scenarios := []struct {
		name string
		os   hostos.Kind
		args []string
		fake *proc.Fake
	}{
		{"json-default", hostos.Darwin, []string{"logs", "--json"}, ok},
		{"text-default", hostos.Darwin, []string{"logs"}, ok},
		{"json-filters", hostos.Darwin, []string{"logs", "--json", "--process", `back"up\d`, "--subsystem", "com.apple.TimeMachine", "--level", "Error"}, ok},
		{"text-level-info", hostos.Darwin, []string{"logs", "--level", "info", "--last", "90m"}, ok},
		{"json-level-fault-seconds", hostos.Darwin, []string{"logs", "--json", "--level", "FAULT", "--last", "90s"}, ok},
		{"json-level-unknown", hostos.Darwin, []string{"logs", "--json", "--level", "Debug", "--last", "1m30s"}, ok},
		{"json-top", hostos.Darwin, []string{"logs", "--json", "--top", "2"}, ok},
		{"text-truncated-wall-clock", hostos.Darwin, []string{"logs", "--top", "3"}, show(all, "Wall Clock adjustment detected; times may be off\n", 0)},
		{"json-top-zero", hostos.Darwin, []string{"logs", "--json", "--top", "0"}, ok},
		{"json-grep", hostos.Darwin, []string{"logs", "--json", "--grep", "^Snap|fault %d"}, ok},
		{"json-grep-none", hostos.Darwin, []string{"logs", "--json", "--grep", "nothing-matches"}, ok},
		{"json-grep-ascii-digit", hostos.Darwin, []string{"logs", "--json", "--grep", `\d`}, unicode},
		{"json-grep-ascii-word", hostos.Darwin, []string{"logs", "--json", "--grep", `caf\w`}, unicode},
		{"json-grep-ascii-space", hostos.Darwin, []string{"logs", "--json", "--grep", `and\scaf`}, unicode},
		{"json-grep-ascii-boundary", hostos.Darwin, []string{"logs", "--json", "--grep", `\bcaf\b`}, unicode},
		{"json-grep-quote", hostos.Darwin, []string{"logs", "--json", "--grep", `\Qfault %d\E`}, unicode},
		{"json-grep-quote-dot", hostos.Darwin, []string{"logs", "--json", "--grep", `\Q.\E`}, unicode},
		{"json-grep-brace-no-min", hostos.Darwin, []string{"logs", "--json", "--grep", `{,5}`}, ok},
		{"json-grep-brace-open", hostos.Darwin, []string{"logs", "--json", "--grep", `a{`}, ok},
		{"json-grep-brace-word", hostos.Darwin, []string{"logs", "--json", "--grep", `a{x}`}, ok},
		{"json-grep-duplicate-name", hostos.Darwin, []string{"logs", "--json", "--grep", `(?P<n>Snap)(?P<n>shot)`}, ok},
		{"grep-invalid", hostos.Darwin, []string{"logs", "--grep", "(oops"}, ok},
		{"json-last-zero", hostos.Darwin, []string{"logs", "--json", "--last", "0s"}, ok},
		{"json-last-negative", hostos.Darwin, []string{"logs", "--json", "--last", "-5m"}, ok},
		{"window-too-large", hostos.Darwin, []string{"logs", "--last", "25h"}, ok},
		{"json-long-window", hostos.Darwin, []string{"logs", "--json", "--last", "48h", "--allow-long-window"}, ok},
		{"predicate-refused", hostos.Darwin, []string{"logs", "--predicate", `eventMessage CONTAINS "x"`}, ok},
		{"json-predicate", hostos.Darwin, []string{"logs", "--json", "--predicate", `eventMessage CONTAINS "x"`, "--unsafe-predicate", "--process", "kernel"}, ok},
		{"json-decode-stops", hostos.Darwin, []string{"logs", "--json"}, show(contractLogOutput(contractLogLines[0], "{bad json", contractLogLines[1]), "", 0)},
		{"log-fails", hostos.Darwin, []string{"logs", "--json"}, show("", "log: Cannot run while sandboxed\n", 1)},
		{"json-log-fails-with-entries", hostos.Darwin, []string{"logs", "--json"}, show(contractLogOutput(contractLogLines[0]), "", 1)},
		{"text-empty", hostos.Darwin, []string{"logs"}, show("", "", 0)},
		{"stream-json", hostos.Darwin, []string{"logs", "--stream", "--json"}, show("Filtering the log data using \"process == kernel\"\n"+all+"\n   \n", "", 0)},
		{"stream-text", hostos.Darwin, []string{"logs", "--stream", "--process", "kernel", "--level", "error"}, show("banner\n"+all, "", 0)},
		{"stream-grep", hostos.Darwin, []string{"logs", "--stream", "--json", "--grep", "Snapshot"}, ok},
		{"stream-grep-invalid", hostos.Darwin, []string{"logs", "--stream", "--grep", "[x"}, ok},
		{"stream-predicate-refused", hostos.Darwin, []string{"logs", "--stream", "--predicate", "x == 1", "--grep", "("}, ok},
		{"stream-fails", hostos.Darwin, []string{"logs", "--stream"}, show(contractLogOutput(contractLogLines[0]), "log: error\n", 64)},
		{"flag-help", hostos.Darwin, []string{"logs", "-h"}, ok},
		{"flag-unknown", hostos.Darwin, []string{"logs", "--bogus"}, ok},
		{"flag-bad-duration", hostos.Darwin, []string{"logs", "--last", "soon"}, ok},
		{"flag-bad-int", hostos.Darwin, []string{"logs", "--top", "many"}, ok},
		{"linux-json", hostos.Linux, []string{"logs", "--json"}, ok},
		{"linux-text", hostos.Linux, []string{"logs", "--stream"}, ok},
	}
	for _, s := range scenarios {
		contractMacRun(t, "logs", contractMacCase{name: s.name, os: s.os, args: s.args}, newCtTree("/"), s.fake, contractLogsSeams)
	}
}
