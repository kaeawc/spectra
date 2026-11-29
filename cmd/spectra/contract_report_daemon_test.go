package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/daemonhost"
	"github.com/kaeawc/spectra/internal/hostos"
)

// ctReportPID stands for this process's pid in a recorded request, and is the
// pid the Rust replay's context reports.
const ctReportPID = 4242

// ctReportAnswer is what the scripted daemon answers a report request with.
type ctReportAnswer struct {
	JSON   string `json:"json,omitempty"`
	Error  string `json:"error,omitempty"`
	Absent bool   `json:"absent,omitempty"`
}

// ctReportExpect is the one request the case expects the command to send.
type ctReportExpect struct {
	Method    string          `json:"method"`
	Params    json.RawMessage `json:"params"`
	TimeoutMS int64           `json:"timeout_ms"`
}

// ctReportScript stands in for callDaemonReport: it checks the request and
// answers as a case says.
type ctReportScript struct {
	answer ctReportAnswer
	expect *ctReportExpect
	calls  int
}

func (s *ctReportScript) input() map[string]any {
	in := map[string]any{"answer": s.answer}
	if s.expect != nil {
		in["expect"] = s.expect
	}
	return in
}

func (s *ctReportScript) caller(t *testing.T) reportCaller {
	return func(_ context.Context, method string, params, out any, timeout time.Duration) (bool, error) {
		s.calls++
		switch p := params.(type) {
		case daemonhost.LoadParams:
			if p.CallerPID == os.Getpid() {
				p.CallerPID = ctReportPID
			}
			params = p
		case daemonhost.IdleParams:
			if p.ExcludePID == os.Getpid() {
				p.ExcludePID = ctReportPID
			}
			params = p
		}
		if s.expect != nil {
			got, _ := json.Marshal(params)
			var g, w any
			_ = json.Unmarshal(got, &g)
			_ = json.Unmarshal(s.expect.Params, &w)
			if method != s.expect.Method || !reflect.DeepEqual(g, w) || timeout.Milliseconds() != s.expect.TimeoutMS {
				t.Errorf("request %s %s within %v, want %s %s within %dms", method, got, timeout, s.expect.Method, s.expect.Params, s.expect.TimeoutMS)
			}
		}
		switch {
		case s.answer.Absent:
			return false, nil
		case s.answer.Error != "":
			return false, errors.New(s.answer.Error)
		}
		if err := json.Unmarshal([]byte(s.answer.JSON), out); err != nil {
			return false, err
		}
		return true, nil
	}
}

// ctReportRecorded is the stdout a recorded case of kind printed.
func ctReportRecorded(t *testing.T, kind, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(contracttest.CasesDir(t), kind, name, "expected.stdout"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestContractLoadDaemonCases records `spectra load` asking a daemon first:
// the request it sends, a report it takes as it is, and the fallbacks.
func TestContractLoadDaemonCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	t.Setenv("SPECTRA_NO_DAEMON", "")
	origKind, origVia := contractLoadKind, contractLoadVia
	defer func() { contractLoadKind, contractLoadVia = origKind, origVia }()
	contractLoadKind = "load-daemon"
	run := func(name string, host contractLoadHost, via *ctReportScript, wantCalls int, args ...string) {
		contractLoadVia = via
		contractLoadRun(t, name, host, append([]string{"load"}, args...))
		if via.calls != wantCalls {
			t.Errorf("%s: %d daemon calls, want %d", name, via.calls, wantCalls)
		}
	}
	defaults := func(roots ...string) json.RawMessage {
		p := map[string]any{
			"top": 5, "max_load_per_cpu": 1.5, "min_free_gb": 8, "backoff_free_gb": 4,
			"sample_ms": 500, "boot_window_ms": 300000, "caller_pid": ctReportPID,
		}
		if len(roots) > 0 {
			p["roots"] = roots
		}
		b, _ := json.Marshal(p)
		return b
	}
	expect := func(params json.RawMessage, timeoutMS int64) *ctReportExpect {
		return &ctReportExpect{Method: daemonhost.MethodLoad, Params: params, TimeoutMS: timeoutMS}
	}
	admit := ctReportRecorded(t, "load", "json-darwin-roots")
	hold := ctReportRecorded(t, "load", "json-darwin-hold-load")
	linux := ctReportRecorded(t, "load", "json-linux-cgroup-v2")
	darwin := contractLoadDarwinHost

	run("json-answer", darwin(), &ctReportScript{answer: ctReportAnswer{JSON: admit}, expect: expect(defaults("/Users/user/wts"), 15500)}, 1,
		"--json", "--root", "/Users/user/wts")
	run("json-answer-hold", darwin(), &ctReportScript{answer: ctReportAnswer{JSON: hold}}, 1, "--json")
	run("text-answer", darwin(), &ctReportScript{answer: ctReportAnswer{JSON: admit}}, 1, "--root", "/Users/user/wts")
	run("text-answer-hold", darwin(), &ctReportScript{answer: ctReportAnswer{JSON: hold}}, 1)
	run("text-answer-linux-cgroup", contractLoadHost{os: hostos.Linux, cpus: 8, cwd: "/home/user", exists: []string{}}, &ctReportScript{answer: ctReportAnswer{JSON: linux}}, 1)
	run("json-answer-flags", darwin(), &ctReportScript{answer: ctReportAnswer{JSON: admit}, expect: expect(json.RawMessage(
		fmt.Sprintf(`{"top":2,"roots":["/Users/user/a","/Users/user/b"],"max_load_per_cpu":0.5,"min_free_gb":20,"backoff_free_gb":1.5,"sample_ms":2000,"boot_window_ms":600000,"caller_pid":%d}`, ctReportPID)), 17000)}, 1,
		"--json", "--top", "2", "--root", "/Users/user/a", "--root", "/Users/user/b", "--max-load-per-cpu", "0.5", "--min-free-gb", "20",
		"--backoff-free-gb", "1.5", "--sample", "2s", "--boot-window", "10m")
	run("json-absent", darwin(), &ctReportScript{answer: ctReportAnswer{Absent: true}}, 1, "--json")
	run("json-error", darwin(), &ctReportScript{answer: ctReportAnswer{Error: "daemon RPC -32602: root \"x\" must be absolute"}}, 1, "--json")
	run("json-error-timeout", darwin(), &ctReportScript{answer: ctReportAnswer{Error: "context deadline exceeded"}}, 1, "--json", "--top", "2")
	run("json-no-daemon-flag", darwin(), &ctReportScript{answer: ctReportAnswer{JSON: hold}}, 0, "--json", "--no-daemon")
	run("json-invalid-flags-never-ask", darwin(), &ctReportScript{answer: ctReportAnswer{JSON: hold}}, 0, "--json", "--top", "0")
}

// TestContractIdleDaemonCases records `spectra idle` asking a daemon first.
func TestContractIdleDaemonCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	t.Setenv("SPECTRA_NO_DAEMON", "")
	origVia := contractIdleVia
	defer func() { contractIdleVia = origVia }()
	run := func(name string, via *ctReportScript, wantCalls int, args ...string) {
		contractIdleVia = via
		c := contracttest.New(t, "idle-daemon", name)
		contractIdleRecord(t, name, contractIdleDarwin(t, c, false), c, append([]string{"idle"}, args...))
		if via.calls != wantCalls {
			t.Errorf("%s: %d daemon calls, want %d", name, via.calls, wantCalls)
		}
	}
	params := func(roots []string, pids []int, minAgeMS, windowMS, timeoutMS int64, maxCPU float64) json.RawMessage {
		p := map[string]any{"min_age_ms": minAgeMS, "max_cpu": maxCPU, "window_ms": windowMS, "timeout_ms": timeoutMS, "exclude_pid": ctReportPID}
		if len(roots) > 0 {
			p["roots"] = roots
		}
		if len(pids) > 0 {
			p["pids"] = pids
		}
		b, _ := json.Marshal(p)
		return b
	}
	expect := func(p json.RawMessage, timeoutMS int64) *ctReportExpect {
		return &ctReportExpect{Method: daemonhost.MethodIdle, Params: p, TimeoutMS: timeoutMS}
	}
	found := ctReportRecorded(t, "idle", "json-darwin")
	none := ctReportRecorded(t, "idle", "json-darwin-busy")
	// The hosts' roots exist on none of the machines these cases run on, so every
	// request names the root of the filesystem, which exists on all of them.
	run("json-answer", &ctReportScript{answer: ctReportAnswer{JSON: found}, expect: expect(params([]string{"/"}, nil, 600000, 5000, 60000, 1), 65000)}, 1,
		"--json", "--root", "/")
	run("text-answer", &ctReportScript{answer: ctReportAnswer{JSON: found}}, 1, "--root", "/")
	run("text-answer-none", &ctReportScript{answer: ctReportAnswer{JSON: none}}, 1, "--root", "/", "--max-cpu", "0.05")
	run("json-answer-pids", &ctReportScript{answer: ctReportAnswer{JSON: found}, expect: expect(params([]string{"/"}, []int{20, 31}, 0, 2000, 30000, 5), 35000)}, 1,
		"--json", "--root", "/", "--pids", "20,31", "--min-age", "0s", "--window", "2s", "--timeout", "30s", "--max-cpu", "5")
	run("json-absent", &ctReportScript{answer: ctReportAnswer{Absent: true}}, 1, "--json", "--root", "/")
	run("json-error", &ctReportScript{answer: ctReportAnswer{Error: "daemon RPC -32602: timeout must be at most 5m0s"}}, 1, "--json", "--root", "/")
	run("json-no-daemon-flag", &ctReportScript{answer: ctReportAnswer{JSON: found}}, 0, "--json", "--root", "/", "--no-daemon")
	run("json-bad-root-stays-local", &ctReportScript{answer: ctReportAnswer{JSON: found}}, 0, "--json", "--root", "/Users/user/gone")
	run("json-invalid-flags-never-ask", &ctReportScript{answer: ctReportAnswer{JSON: found}}, 0, "--window", "1ms")
}
