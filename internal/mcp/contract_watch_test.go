package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/daemonclient"
	"github.com/kaeawc/spectra/internal/hostwatch"
)

// The watch cases (contract/cases/mcp/tool-watch-*) are the two tools that read the running
// daemon's host monitoring: `host_health` (watch.current, watch.samples) and `alerts`
// (alerts.list, alerts.ack). The daemon is a canned answer per method in case.json's host: the
// `result` or `error` member of each JSON-RPC reply, which the Rust replay serves from a scripted
// daemon and this recorder decodes the way the real client does.

// ctWatchHost is what the Rust replay needs beside the transcript: whether a daemon answers and
// what each of its methods replies, and whether SPECTRA_NO_DAEMON is set.
type ctWatchHost struct {
	Daemon   *ctWatchDaemon `json:"daemon,omitempty"`
	NoDaemon bool           `json:"no_daemon,omitempty"`
}

// ctWatchDaemon is a daemon (Up) and what each method answers with; an empty reply is a daemon
// that does not know the method.
type ctWatchDaemon struct {
	Up      bool   `json:"up"`
	Current string `json:"current,omitempty"`
	Samples string `json:"samples,omitempty"`
	Alerts  string `json:"alerts,omitempty"`
	Ack     string `json:"ack,omitempty"`
}

// ctWatchFake is the daemon client the recording runs: it decodes a canned reply like
// daemonclient.Client.Call, so a `null` result leaves the value nil and an `error` member is an
// RPCError.
type ctWatchFake struct {
	fakeWatch
	d ctWatchDaemon
}

func ctWatchDecode(reply string, out any) error {
	if reply == "" {
		return &daemonclient.RPCError{Code: -32601, Message: "method not found"}
	}
	var r struct {
		Result json.RawMessage        `json:"result"`
		Error  *daemonclient.RPCError `json:"error"`
	}
	if err := json.Unmarshal([]byte(reply), &r); err != nil {
		return err
	}
	if r.Error != nil {
		return r.Error
	}
	if len(r.Result) == 0 || string(r.Result) == "null" {
		return nil
	}
	return json.Unmarshal(r.Result, out)
}

func (f ctWatchFake) Current(context.Context) (hostwatch.Sample, []hostwatch.Alert, error) {
	var result struct {
		Sample       hostwatch.Sample  `json:"sample"`
		ActiveAlerts []hostwatch.Alert `json:"active_alerts"`
	}
	err := ctWatchDecode(f.d.Current, &result)
	return result.Sample, result.ActiveAlerts, err
}

func (f ctWatchFake) Samples(context.Context, time.Time, int) ([]hostwatch.Sample, error) {
	var result []hostwatch.Sample
	err := ctWatchDecode(f.d.Samples, &result)
	return result, err
}

func (f ctWatchFake) Alerts(context.Context, string, int) ([]hostwatch.Alert, error) {
	var result []hostwatch.Alert
	err := ctWatchDecode(f.d.Alerts, &result)
	return result, err
}

func (f ctWatchFake) Ack(context.Context, string) (hostwatch.Alert, error) {
	var result hostwatch.Alert
	err := ctWatchDecode(f.d.Ack, &result)
	return result, err
}

func ctWatchJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func ctWatchResult(v any) string { return `{"result":` + ctWatchJSON(v) + `}` }

func ctWatchSample(at time.Time, load1 float64, pressure string) hostwatch.Sample {
	return hostwatch.Sample{
		At: at, NCPU: 8, Load1: load1, Load5: 1.5, Load15: 1.25, MemoryPressure: pressure, SwapUsedMB: 12.3456,
		MemFreePct: 41.999, DataFreeGB: 120.005, ThermalThrottled: pressure == "critical",
		Limits: map[string]hostwatch.LimitUsage{"procs": {Current: 100, Limit: 1000, Pct: 10}},
		Kinds:  map[string]hostwatch.KindStat{"jvm": {Count: 2, CPUPct: 12.5, RSSMB: 4}},
		TopCPU: []hostwatch.ProcStat{{PID: 7, Name: "<busy> & co", CPUPct: 88.5, RSSMB: 2}},
	}
}

func ctWatchAlert(id, title, detail string) hostwatch.Alert {
	return hostwatch.Alert{ID: id, Key: "cpu.high", Severity: "warn", Title: title, Detail: detail, State: "firing", FiredAt: time.Date(2026, 11, 20, 11, 30, 0, 123000000, time.UTC)}
}

func ctWatchCase(name string, reqs []string, host *ctWatchHost) {
	ctMCPAddTool("tool-watch-"+name, ctMCPSpec{
		Requests: reqs,
		Host:     host,
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, srv *Server) {
			if host.NoDaemon {
				// The default connector, which SPECTRA_NO_DAEMON disables.
				t.Setenv("SPECTRA_NO_DAEMON", "1")
				t.Setenv("HOME", t.TempDir())
				return
			}
			d := host.Daemon
			srv.SetDaemonConnector(func(context.Context) (daemonWatchClient, bool) {
				if d == nil || !d.Up {
					return nil, false
				}
				return ctWatchFake{d: *d}, true
			})
		},
	})
}

func init() {
	at := time.Date(2026, 11, 20, 11, 59, 45, 500000000, time.UTC)
	sample := ctWatchSample(at, 3.14159, "warn")
	alerts := []hostwatch.Alert{ctWatchAlert("a1", "High load", `load 7.5 on 4 CPUs <hot> & "loud"`), ctWatchAlert("a2", "Memory low", "free 3%")}
	current := ctWatchResult(map[string]any{"sample": sample, "active_alerts": alerts})
	recent := ctWatchResult([]hostwatch.Sample{ctWatchSample(at.Add(-30*time.Second), 2.5, "normal"), sample})
	up := func(d ctWatchDaemon) *ctWatchHost { d.Up = true; return &ctWatchHost{Daemon: &d} }
	health := func(id int, args string) string { return ctMCPCall(id, "host_health", args) }

	ctWatchCase("host-health", ctMCPSession(
		health(1, `{}`),
		health(2, `{"samples":0}`),
		health(3, `{"samples":2}`),
		health(4, `{"samples":240}`),
		health(5, `{"samples":-1}`),
		health(6, `{"samples":241}`),
		health(7, `{"samples":"x"}`),
		health(8, `{"samples":1.5}`),
		health(9, `[1]`),
		health(10, `null`),
	), up(ctWatchDaemon{Current: current, Samples: recent}))

	// A daemon that has not taken its first sample answers the zero sample and no alerts.
	ctWatchCase("host-health-pending", ctMCPSession(health(1, `{}`), health(2, `{"samples":3}`)),
		up(ctWatchDaemon{Current: ctWatchResult(map[string]any{"sample": hostwatch.Sample{}, "active_alerts": nil}), Samples: `{"result":null}`}))
	ctWatchCase("host-health-empty", ctMCPSession(health(1, `{"samples":2}`)),
		up(ctWatchDaemon{Current: ctWatchResult(map[string]any{"sample": sample, "active_alerts": []hostwatch.Alert{}}), Samples: `{"result":[]}`}))
	ctWatchCase("host-health-rpc-error", ctMCPSession(health(1, `{}`), health(2, `{"samples":1}`)),
		up(ctWatchDaemon{Current: `{"error":{"code":-32000,"message":"sampler <down> & out"}}`}))
	ctWatchCase("host-health-samples-error", ctMCPSession(health(1, `{"samples":1}`)),
		up(ctWatchDaemon{Current: current, Samples: `{"error":{"code":-32602,"message":"bad since"}}`}))
	ctWatchCase("host-health-unknown-method", ctMCPSession(health(1, `{}`)), up(ctWatchDaemon{}))
	ctWatchCase("host-health-no-daemon", ctMCPSession(health(1, `{}`), health(2, `{"samples":5}`), health(3, `{"samples":-1}`)), &ctWatchHost{Daemon: &ctWatchDaemon{}})
	ctWatchCase("host-health-disabled", ctMCPSession(health(1, `{}`)), &ctWatchHost{NoDaemon: true})

	alertsTool := func(id int, args string) string { return ctMCPCall(id, "alerts", args) }
	ctWatchCase("alerts", ctMCPSession(
		alertsTool(1, `{}`),
		alertsTool(2, `{"action":"list"}`),
		alertsTool(3, `{"state":"resolved","limit":5}`),
		alertsTool(4, `{"state":"all","limit":2000}`),
		alertsTool(5, `{"action":"ack","id":"a1"}`),
		alertsTool(6, `{"action":"ack"}`),
		alertsTool(7, `{"action":"ack","id":"a1","state":"nope","limit":9999}`),
		alertsTool(8, `{"action":"purge"}`),
		alertsTool(9, `{"state":"later"}`),
		alertsTool(10, `{"limit":-1}`),
		alertsTool(11, `{"limit":2001}`),
		alertsTool(12, `{"limit":"x"}`),
		alertsTool(13, `[1]`),
		alertsTool(14, `null`),
	), up(ctWatchDaemon{Alerts: ctWatchResult(alerts), Ack: ctWatchResult(func() hostwatch.Alert {
		a := alerts[0]
		acked := time.Date(2026, 11, 20, 11, 59, 59, 0, time.UTC)
		a.AckedAt = &acked
		return a
	}())}))
	ctWatchCase("alerts-null", ctMCPSession(alertsTool(1, `{}`)), up(ctWatchDaemon{Alerts: `{"result":null}`}))
	ctWatchCase("alerts-empty", ctMCPSession(alertsTool(1, `{}`)), up(ctWatchDaemon{Alerts: `{"result":[]}`}))
	ctWatchCase("alerts-rpc-error", ctMCPSession(alertsTool(1, `{}`), alertsTool(2, `{"action":"ack","id":"zz"}`)),
		up(ctWatchDaemon{Alerts: `{"error":{"code":-32000,"message":"store <closed> & gone"}}`, Ack: `{"error":{"code":-32000,"message":"no alert zz"}}`}))
	ctWatchCase("alerts-unknown-method", ctMCPSession(alertsTool(1, `{}`), alertsTool(2, `{"action":"ack","id":"a1"}`)), up(ctWatchDaemon{}))
	ctWatchCase("alerts-no-daemon", ctMCPSession(alertsTool(1, `{}`), alertsTool(2, `{"action":"ack","id":"a1"}`), alertsTool(3, `{"action":"ack"}`)), &ctWatchHost{Daemon: &ctWatchDaemon{}})
	ctWatchCase("alerts-disabled", ctMCPSession(alertsTool(1, `{}`)), &ctWatchHost{NoDaemon: true})
}

// TestCtWatchReplyDecoding pins the recorder's own decoding: the cases mean what their replies say.
func TestCtWatchReplyDecoding(t *testing.T) {
	var out []hostwatch.Alert
	if err := ctWatchDecode(`{"result":null}`, &out); err != nil || out != nil {
		t.Fatalf("null result = %v, %v", out, err)
	}
	if err := ctWatchDecode(`{"result":[]}`, &out); err != nil || out == nil {
		t.Fatalf("empty result = %v, %v", out, err)
	}
	err := ctWatchDecode(`{"error":{"code":-32000,"message":"boom"}}`, &out)
	if err == nil || !strings.Contains(err.Error(), "daemon RPC -32000: boom") {
		t.Fatalf("error reply = %v", err)
	}
	if err := ctWatchDecode("", &out); err == nil || !strings.Contains(err.Error(), "-32601") {
		t.Fatalf("missing method = %v", err)
	}
}
