package daemonprocess

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/kaeawc/spectra/internal/classify"
)

func ctProcRows(rows ...string) []json.RawMessage {
	out := make([]json.RawMessage, len(rows))
	for i, r := range rows {
		out[i] = json.RawMessage(r)
	}
	return out
}

func ctProcRow(pid, rssKiB int) string {
	return fmt.Sprintf(`{"pid":%d,"command":"p%d","full_command_line":"p%d","rss_kib":%d}`, pid, pid, pid, rssKiB)
}

func ctProcOK(rows ...string) ctProcOutcome { return ctProcOutcome{Procs: ctProcRows(rows...)} }

func ctProcFail(msg string) ctProcOutcome { return ctProcOutcome{Error: msg} }

func ctProcCollector(o ...ctProcOutcome) ctProcStep { return ctProcStep{Op: "collector", Outcomes: o} }

func ctProcClassifier(o ...ctProcOutcome) ctProcStep {
	return ctProcStep{Op: "classifier", Outcomes: o}
}

func ctProcAdvance(ms int64) ctProcStep { return ctProcStep{Op: "advance", MS: ms} }

func ctProcCall(params string) ctProcStep {
	s := ctProcStep{Op: "request", Method: MethodList}
	if params != "" {
		s.Params = json.RawMessage(params)
	}
	return s
}

func ctProcSettle() ctProcStep { return ctProcStep{Op: "settle"} }

func ctProcRelease(g string) ctProcStep { return ctProcStep{Op: "release", Gate: g} }

func ctProcApplyApp(only int) *ctProcApply {
	return &ctProcApply{Role: classify.RoleApp, Runtime: classify.Runtime("jvm"), App: &classify.App{Name: "App", BundlePath: "/Applications/App.app", BundleID: "com.example.app"}, Evidence: []string{"fake", "second <ev>"}}
}

// TestContractDaemonProcessCases records process.list and process.subscribe:
// the cache, the stale marking, the classification variants and their
// warnings, the sort order and the update stream.
func TestContractDaemonProcessCases(t *testing.T) {
	app := ctProcApplyApp(0)
	tied := make([]string, 0, 30)
	for i := 1; i <= 30; i++ {
		tied = append(tied, ctProcRow(i, 100*(1+i%4)))
	}
	rich := `{"pid":42,"ppid":1,"uid":501,"user":"user","command":"node","bsd_name":"node","executable_path":"/opt/homebrew/bin/node","full_command_line":"/opt/homebrew/bin/node /Users/user/app/server.js --port=8080 <x> & y","argv":["/opt/homebrew/bin/node","/Users/user/app/server.js"],"rss_kib":204800,"vsize_kib":4194304,"vsz_bytes":4294967296,"thread_count":11,"cpu_pct":12.5,"cpu_percent":12.5,"mem_percent":1.25,"start_time":"2026-11-28T03:15:09-06:00","started_at":"2026-11-28T03:15:09-06:00","elapsed":24891000000000,"open_fds":23,"fd_breakdown":{"total":23,"pty":1,"socket":4,"regular":12,"dir":2,"pipe":3,"char":1,"kqueue":0,"other":0},"listening_ports":[8080,9229],"outbound_connections":["10.0.0.5:5432"],"log_files":["/Users/user/app/server.log"],"cwd":"/Users/user/app","app_path":"/Applications/Node.app","role":"cli","runtime":"node","evidence":["node binary"]}`
	cases := map[string]ctProcInput{
		"ttl-hit-and-expiry": {Steps: []ctProcStep{
			ctProcCollector(ctProcOK(ctProcRow(1, 10)), ctProcOK(ctProcRow(2, 10)), ctProcOK(ctProcRow(3, 10))),
			ctProcCall(""),
			ctProcAdvance(1999),
			ctProcCall(""),
			ctProcAdvance(1),
			ctProcCall(""),
			ctProcCall(`{"refresh":true}`),
		}},
		"sorted-by-rss": {Steps: []ctProcStep{
			ctProcCollector(ctProcOK(ctProcRow(1, 100), ctProcRow(2, 900), ctProcRow(3, 0), ctProcRow(4, -5), ctProcRow(5, 900), ctProcRow(6, 450))),
			ctProcCall(""),
		}},
		"sorted-with-ties": {Steps: []ctProcStep{
			ctProcCollector(ctProcOK(tied...)),
			ctProcCall(""),
		}},
		"row-fields": {Steps: []ctProcStep{
			ctProcCollector(ctProcOK(rich, ctProcRow(7, 1))),
			ctProcCall(""),
		}},
		"overrun-answers-stale": {AnswerWithinMS: 20, Steps: []ctProcStep{
			ctProcCollector(ctProcOK(ctProcRow(1, 10)), ctProcOutcome{Procs: ctProcRows(ctProcRow(2, 10)), Block: "g"}),
			ctProcCall(""),
			ctProcAdvance(60000),
			ctProcCall(""),
			ctProcRelease("g"),
			ctProcSettle(),
			ctProcCall(""),
		}},
		"failure-answers-stale": {Steps: []ctProcStep{
			ctProcCollector(ctProcOK(ctProcRow(1, 10)), ctProcFail("ps: exit 1"), ctProcFail("ps: exit 1")),
			ctProcCall(""),
			ctProcAdvance(60000),
			ctProcCall(""),
			ctProcCall(`{"refresh":true}`),
		}},
		"empty-collection-errors": {Steps: []ctProcStep{
			ctProcCollector(ctProcFail(ErrNoProcesses.Error()), ctProcOK(ctProcRow(1, 10))),
			ctProcCall(""),
			ctProcAdvance(1),
			ctProcCall(""),
		}},
		"timeout": {TimeoutMS: 50, Steps: []ctProcStep{
			ctProcCollector(ctProcOutcome{Procs: ctProcRows(ctProcRow(1, 10)), Block: "never"}, ctProcOK(ctProcRow(2, 10))),
			ctProcCall(""),
			ctProcSettle(),
			ctProcCall(""),
		}},
		"panic-is-an-error": {Steps: []ctProcStep{
			ctProcCollector(ctProcOutcome{Panic: "boom"}, ctProcOK(ctProcRow(1, 10))),
			ctProcCall(""),
			ctProcCall(""),
		}},
		"classified": {Steps: []ctProcStep{
			ctProcCollector(ctProcOK(ctProcRow(1, 100), ctProcRow(2, 900)), ctProcOK(ctProcRow(1, 100), ctProcRow(2, 900), ctProcRow(3, 500)), ctProcOK(ctProcRow(4, 1))),
			ctProcClassifier(ctProcOutcome{Apply: app}, ctProcOutcome{Apply: app}, ctProcOutcome{Apply: app}),
			ctProcCall(""),
			ctProcCall(`{"classify":true}`),
			ctProcCall(""),
			ctProcCall(`{"classify":true}`),
			ctProcAdvance(2000),
			ctProcCall(`{"classify":true}`),
			ctProcCall(`{"classify":true,"refresh":true}`),
		}},
		"classifier-error-warns": {Steps: []ctProcStep{
			ctProcCollector(ctProcOK(ctProcRow(1, 100), ctProcRow(2, 900))),
			ctProcClassifier(ctProcOutcome{Apply: app, Only: 1, Error: "codesign: exit 1"}),
			ctProcCall(`{"classify":true}`),
		}},
		"classifier-panic-warns": {Steps: []ctProcStep{
			ctProcCollector(ctProcOK(ctProcRow(1, 100))),
			ctProcClassifier(ctProcOutcome{Panic: "boom"}),
			ctProcCall(`{"classify":true}`),
		}},
		"classifier-timeout-warns": {TimeoutMS: 50, GraceMS: 20, Steps: []ctProcStep{
			ctProcCollector(ctProcOK(ctProcRow(1, 100), ctProcRow(2, 900))),
			ctProcClassifier(ctProcOutcome{Block: "never"}),
			ctProcCall(`{"classify":true}`),
		}},
		"classifier-timeout-keeps-partial": {TimeoutMS: 50, GraceMS: 2000, Steps: []ctProcStep{
			ctProcCollector(ctProcOK(ctProcRow(1, 100), ctProcRow(2, 900))),
			ctProcClassifier(ctProcOutcome{Apply: app, Only: 1, OnCancel: true}),
			ctProcCall(`{"classify":true}`),
		}},
		"classified-collection-error": {Steps: []ctProcStep{
			ctProcCollector(ctProcFail("ps failed")),
			ctProcClassifier(ctProcOutcome{Apply: app}),
			ctProcCall(`{"classify":true}`),
		}},
		"bad-params": {Steps: []ctProcStep{
			ctProcCollector(ctProcOK(ctProcRow(1, 10)), ctProcOK(ctProcRow(2, 10))),
			ctProcCall(`"bad"`),
			ctProcCall(`5`),
			ctProcCall(`[true]`),
			ctProcCall(`{"refresh":"yes"}`),
			ctProcCall(`{"classify":1}`),
			ctProcCall(`{"refresh":true,"classify":"no"}`),
			ctProcCall(`{"Refresh":false,"extra":1}`),
			ctProcCall(`null`),
			{Op: "request", Method: MethodSubscribe, Params: json.RawMessage(`"bad"`)},
			{Op: "request", Method: MethodSubscribe, Params: json.RawMessage(`{"classify":"yes"}`)},
		}},
		"subscribe-plain": {IntervalMS: 3600000, Steps: []ctProcStep{
			ctProcCollector(ctProcOutcome{Procs: ctProcRows(ctProcRow(1, 100), ctProcRow(2, 900)), Block: "g"}),
			{Op: "subscribe"},
			ctProcRelease("g"),
			{Op: "drain"},
		}},
		"subscribe-classified": {IntervalMS: 3600000, Steps: []ctProcStep{
			ctProcCollector(ctProcOutcome{Procs: ctProcRows(ctProcRow(1, 100), ctProcRow(2, 900)), Block: "g"}),
			ctProcClassifier(ctProcOutcome{Apply: app}),
			{Op: "subscribe", Classify: true},
			ctProcRelease("g"),
			{Op: "drain"},
		}},
	}
	for name, in := range cases {
		t.Run(strings.ReplaceAll(name, " ", "-"), func(t *testing.T) { ctProcRun(t, name, in) })
	}
}
