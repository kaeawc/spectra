package main

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostwatch"
	"github.com/kaeawc/spectra/internal/watchclient"
)

// ctAlertsNow is the clock `spectra alerts` ages alerts against.
const ctAlertsNow = "2026-09-27T12:01:00Z"

// ctAlertsStreamItem is one thing a watch delivers: an event or a sample.
type ctAlertsStreamItem struct {
	Event  *hostwatch.Event  `json:"event,omitempty"`
	Sample *hostwatch.Sample `json:"sample,omitempty"`
}

// ctAlertsCurrent is what watch.current answers.
type ctAlertsCurrent struct {
	Sample       hostwatch.Sample  `json:"sample"`
	ActiveAlerts []hostwatch.Alert `json:"active_alerts"`
}

// ctAlertsDaemon scripts the daemon `spectra alerts` talks to: what each
// method answers, or the error it fails with.
type ctAlertsDaemon struct {
	VersionError   string               `json:"version_error,omitempty"`
	Current        *ctAlertsCurrent     `json:"current,omitempty"`
	CurrentError   string               `json:"current_error,omitempty"`
	Alerts         []hostwatch.Alert    `json:"alerts"`
	AlertsError    string               `json:"alerts_error,omitempty"`
	Ack            *hostwatch.Alert     `json:"ack,omitempty"`
	AckError       string               `json:"ack_error,omitempty"`
	Stream         []ctAlertsStreamItem `json:"stream,omitempty"`
	SubscribeError string               `json:"subscribe_error,omitempty"`
}

// ctAlertsInput is case.json of an alerts case. A nil Daemon is no daemon.
type ctAlertsInput struct {
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
	Now     string            `json:"now"`
	Version string            `json:"version"`
	Daemon  *ctAlertsDaemon   `json:"daemon"`
}

// ctAlertsClient answers from the script and, when its stream has been
// delivered, ends the watch the way Ctrl-C would.
type ctAlertsClient struct {
	d      *ctAlertsDaemon
	cancel context.CancelFunc
}

func ctErr(s string) error {
	if s == "" {
		return nil
	}
	return errors.New(s)
}

func (c ctAlertsClient) CheckVersion(context.Context, string) error { return ctErr(c.d.VersionError) }

func (c ctAlertsClient) Current(context.Context) (hostwatch.Sample, []hostwatch.Alert, error) {
	if err := ctErr(c.d.CurrentError); err != nil {
		return hostwatch.Sample{}, nil, err
	}
	if c.d.Current == nil {
		return hostwatch.Sample{}, nil, nil
	}
	return c.d.Current.Sample, c.d.Current.ActiveAlerts, nil
}

func (c ctAlertsClient) Alerts(context.Context, string, int) ([]hostwatch.Alert, error) {
	return c.d.Alerts, ctErr(c.d.AlertsError)
}

func (c ctAlertsClient) Ack(context.Context, string) (hostwatch.Alert, error) {
	if err := ctErr(c.d.AckError); err != nil {
		return hostwatch.Alert{}, err
	}
	if c.d.Ack == nil {
		return hostwatch.Alert{}, nil
	}
	return *c.d.Ack, nil
}

func (c ctAlertsClient) Subscribe(_ context.Context, samples bool, onEvent func(hostwatch.Event), onSample func(hostwatch.Sample)) error {
	defer c.cancel()
	for _, item := range c.d.Stream {
		switch {
		case item.Event != nil:
			onEvent(*item.Event)
		case item.Sample != nil && samples:
			onSample(*item.Sample)
		}
	}
	return ctErr(c.d.SubscribeError)
}

func (c ctAlertsClient) Close() error { return nil }

// ctAlertsRun records one `spectra alerts` invocation against a scripted daemon.
func ctAlertsRun(t *testing.T, name string, in ctAlertsInput) {
	t.Helper()
	c := contracttest.New(t, "alerts", name)
	defer withContractLocal(t)()
	now, err := time.Parse(time.RFC3339, in.Now)
	if err != nil {
		t.Fatal(err)
	}
	c.Input(t, in)
	deps := alertDeps{
		connect: func(context.Context) (alertClient, bool) {
			if in.Daemon == nil {
				return nil, false
			}
			return ctAlertsClient{d: in.Daemon, cancel: func() {}}, true
		},
		disabled: func() bool { return watchclient.Disabled(func(k string) string { return in.Env[k] }) },
		now:      func() time.Time { return now },
	}
	deps.context = func() (context.Context, context.CancelFunc) { return context.WithCancel(context.Background()) }
	var out, stderr bytes.Buffer
	code := runAlertsWithIO(in.Args[1:], &out, &stderr, deps)
	c.Expect(t, out.Bytes(), code)
	expectStderr(t, c, stderr.Bytes())
}

func ctAlertAt(id, key, severity, title, detail string, fired time.Time) hostwatch.Alert {
	return hostwatch.Alert{ID: id, Key: key, Severity: severity, Title: title, Detail: detail, State: "firing", FiredAt: fired}
}

func ctAlertsSpawnSample() hostwatch.Sample {
	at := time.Date(2026, 9, 27, 12, 0, 30, 0, time.UTC)
	return hostwatch.Sample{
		At: at, NCPU: 8, Load1: 3.456, Load5: 2.5, Load15: 1.25, MemoryPressure: "warn", SwapUsedMB: 1536.6, MemFreePct: 12.34, DataFreeGB: 99.95,
		Limits: map[string]hostwatch.LimitUsage{"files": {Current: 100, Limit: 1000, Pct: 10}},
		Kinds: map[string]hostwatch.KindStat{
			"go": {Count: 3, CPUPct: 80.04, RSSMB: 100}, "node": {Count: 2, CPUPct: 12.5, RSSMB: 50}, "java": {Count: 1, CPUPct: 33.3, RSSMB: 700},
			"git": {Count: 9, CPUPct: 1.25, RSSMB: 10}, "claude": {Count: 2, CPUPct: 60, RSSMB: 400}, "codex": {Count: 1, CPUPct: 0.5, RSSMB: 90},
			"other": {Count: 300, CPUPct: 5.5, RSSMB: 9000},
		},
		TopCPU: []hostwatch.ProcStat{
			{PID: 11, Name: "gopls", CPUPct: 80.04, RSSMB: 512.4}, {PID: 12, Name: "claude", CPUPct: 60, RSSMB: 400}, {PID: 13, Name: "java", CPUPct: 33.3, RSSMB: 700.5},
			{PID: 14, Name: "node", CPUPct: 12.5, RSSMB: 50}, {PID: 15, Name: "mds", CPUPct: 5.5, RSSMB: 20}, {PID: 16, Name: "ignored", CPUPct: 1, RSSMB: 1},
		},
		Spawn: &hostwatch.SpawnState{
			At: at, ProcsTotal: 912, ProcsUID: 480, UID: 501, UIDLimit: 10666, TotalLimit: 20000, Delta: 15, NewPerSec: 3.2,
			TopParents:  []hostwatch.SpawnParent{{PID: 1234, Comm: "go", ChildCount: 30, Argv: "go test ./..."}, {PID: 1300, Comm: "zsh", ChildCount: 4}},
			TopCommands: []hostwatch.SpawnCommand{{Comm: "compile", Count: 20}, {Comm: "git", Count: 5}},
		},
	}
}

// TestContractAlertsCases records `spectra alerts` (list, ack, health and
// watch; text and JSON; the failures and flag errors) against a scripted
// daemon. Replayed by crates/cli/tests/contract_alerts.rs.
func TestContractAlertsCases(t *testing.T) {
	now, _ := time.Parse(time.RFC3339, ctAlertsNow)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	resolved := now.Add(-time.Minute)
	acked := now.Add(-30 * time.Second)
	list := []hostwatch.Alert{
		ctAlertAt("a1", "load.high", "critical", "Host load is critical", "1-minute load 13.0 across 4 CPUs", ago(3*time.Hour+4*time.Minute+5*time.Second)),
		ctAlertAt("a2", "disk.free", "warn", "Data disk low", "18.0 GB free", ago(1500*time.Millisecond)),
		ctAlertAt("a3", "memory.pressure", "warn", "Memory <pressure> & \"swap\"", "swap 1536 MB", ago(2*time.Second+500*time.Millisecond)),
		{ID: "a4", Key: "kind.cpu:go", Severity: "warn", Title: "go CPU high", Detail: "unicode: café 日本語", State: "resolved", FiredAt: ago(26 * time.Hour), ResolvedAt: &resolved, AckedAt: &acked},
		{ID: "a5", Key: "future", Severity: "warn", Title: "Fired in the future", State: "firing", FiredAt: now.Add(90 * time.Second)},
		{ID: "a6", Key: "no-fired-at", Severity: "info", Title: "Zero time"},
		{ID: "a7", Key: "tabs", Severity: "warn", Title: "Tab\tand\nnewline", Detail: "a\tb", State: "firing", FiredAt: ago(time.Minute)},
		{ID: "a8", Key: "procs.uid", Severity: "critical", Title: "User process limit is near exhaustion", Detail: "480 new/s", State: "firing", FiredAt: ago(10 * time.Second),
			Spawn: &hostwatch.SpawnState{At: now, ProcsTotal: 5, ProcsUID: 3, UID: 501, UIDLimit: 10, TopParents: []hostwatch.SpawnParent{{PID: 9, Comm: "x", ChildCount: 3, Argv: "x --y"}}}},
	}
	one := list[:1]
	env := map[string]string{}
	base := func(args ...string) ctAlertsInput {
		return ctAlertsInput{Args: append([]string{"alerts"}, args...), Env: env, Now: ctAlertsNow, Version: "dev"}
	}
	withDaemon := func(in ctAlertsInput, d ctAlertsDaemon) ctAlertsInput { in.Daemon = &d; return in }
	spawn := ctAlertsSpawnSample()
	spawnAlerts := []hostwatch.Alert{ctAlertAt("s1", "spawn.rate", "warn", "Process spawn rate is high", "3 new/s", ago(time.Minute)), ctAlertAt("s2", "load.high", "warn", "Host load is high", "x", ago(time.Hour))}
	noSpawnAlerts := []hostwatch.Alert{ctAlertAt("l1", "load.high", "warn", "Host load is high", "x", ago(time.Hour))}
	unlimited := ctAlertsSpawnSample()
	unlimited.Spawn.UIDLimit = 0
	noKinds := hostwatch.Sample{At: spawn.At, NCPU: 1, MemoryPressure: "normal", DataFreeGB: -1}

	cases := map[string]ctAlertsInput{
		"list-text":               withDaemon(base(), ctAlertsDaemon{Alerts: list}),
		"list-json":               withDaemon(base("--json"), ctAlertsDaemon{Alerts: list}),
		"list-state-all-limit":    withDaemon(base("--state", "all", "--limit", "5"), ctAlertsDaemon{Alerts: one}),
		"list-state-resolved":     withDaemon(base("-state=resolved", "-json"), ctAlertsDaemon{Alerts: list[3:4]}),
		"list-empty-text":         withDaemon(base(), ctAlertsDaemon{Alerts: []hostwatch.Alert{}}),
		"list-empty-json":         withDaemon(base("--json"), ctAlertsDaemon{Alerts: []hostwatch.Alert{}}),
		"list-null-json":          withDaemon(base("--json"), ctAlertsDaemon{}),
		"list-error":              withDaemon(base(), ctAlertsDaemon{AlertsError: "daemon RPC -32603: boom"}),
		"list-version-warning":    withDaemon(base(), ctAlertsDaemon{Alerts: one, VersionError: "daemon client: version mismatch: daemon 1.0.0, client 2.0.0"}),
		"ack-text":                withDaemon(base("ack", "a1"), ctAlertsDaemon{Ack: &list[0]}),
		"ack-json":                withDaemon(base("ack", "a1", "--json"), ctAlertsDaemon{Ack: &list[0]}),
		"ack-flags-before-id":     withDaemon(base("ack", "--json", "a1"), ctAlertsDaemon{Ack: &list[1]}),
		"ack-unknown":             withDaemon(base("ack", "nope"), ctAlertsDaemon{AckError: "daemon RPC -32602: unknown alert id"}),
		"ack-missing-id":          withDaemon(base("ack"), ctAlertsDaemon{}),
		"ack-two-ids":             withDaemon(base("ack", "a", "b"), ctAlertsDaemon{}),
		"health-text":             withDaemon(base("health"), ctAlertsDaemon{Current: &ctAlertsCurrent{Sample: spawn, ActiveAlerts: spawnAlerts}}),
		"health-json":             withDaemon(base("health", "--json"), ctAlertsDaemon{Current: &ctAlertsCurrent{Sample: spawn, ActiveAlerts: spawnAlerts}}),
		"health-no-spawn-alert":   withDaemon(base("health"), ctAlertsDaemon{Current: &ctAlertsCurrent{Sample: spawn, ActiveAlerts: noSpawnAlerts}}),
		"health-unlimited-uid":    withDaemon(base("health"), ctAlertsDaemon{Current: &ctAlertsCurrent{Sample: unlimited, ActiveAlerts: spawnAlerts}}),
		"health-minimal":          withDaemon(base("health"), ctAlertsDaemon{Current: &ctAlertsCurrent{Sample: noKinds, ActiveAlerts: []hostwatch.Alert{}}}),
		"health-pending-text":     withDaemon(base("health"), ctAlertsDaemon{Current: &ctAlertsCurrent{ActiveAlerts: noSpawnAlerts}}),
		"health-pending-json":     withDaemon(base("health", "--json"), ctAlertsDaemon{Current: &ctAlertsCurrent{ActiveAlerts: []hostwatch.Alert{}}}),
		"health-error":            withDaemon(base("health"), ctAlertsDaemon{CurrentError: "daemon client: use of closed network connection"}),
		"watch-text":              withDaemon(base("watch"), ctAlertsDaemon{Stream: []ctAlertsStreamItem{{Event: &hostwatch.Event{Type: "fired", Alert: list[0]}}, {Event: &hostwatch.Event{Type: "resolved", Alert: list[3]}}}}),
		"watch-samples-text":      withDaemon(base("watch", "--samples"), ctAlertsDaemon{Stream: []ctAlertsStreamItem{{Event: &hostwatch.Event{Type: "updated", Alert: list[1]}}, {Sample: &spawn}}}),
		"watch-samples-json":      withDaemon(base("watch", "--samples", "--json"), ctAlertsDaemon{Stream: []ctAlertsStreamItem{{Event: &hostwatch.Event{Type: "fired", Alert: list[7]}}, {Sample: &spawn}}}),
		"watch-no-samples":        withDaemon(base("watch", "--json"), ctAlertsDaemon{Stream: []ctAlertsStreamItem{{Sample: &spawn}, {Event: &hostwatch.Event{Type: "fired", Alert: list[1]}}}}),
		"watch-error":             withDaemon(base("watch"), ctAlertsDaemon{SubscribeError: "subscribe alerts: daemon did not confirm subscription"}),
		"daemon-not-running":      base(),
		"daemon-not-running-json": base("--json"),
		"disabled-flag":           withDaemon(base("--no-daemon"), ctAlertsDaemon{Alerts: one}),
		"disabled-env":            withDaemon(ctAlertsInput{Args: []string{"alerts"}, Env: map[string]string{"SPECTRA_NO_DAEMON": "TRUE"}, Now: ctAlertsNow, Version: "dev"}, ctAlertsDaemon{Alerts: one}),
		"disabled-env-one-watch":  withDaemon(ctAlertsInput{Args: []string{"alerts", "watch"}, Env: map[string]string{"SPECTRA_NO_DAEMON": "1"}, Now: ctAlertsNow, Version: "dev"}, ctAlertsDaemon{}),
		"env-false-is-enabled":    withDaemon(ctAlertsInput{Args: []string{"alerts"}, Env: map[string]string{"SPECTRA_NO_DAEMON": "0"}, Now: ctAlertsNow, Version: "dev"}, ctAlertsDaemon{Alerts: one}),
		"usage-bad-state":         base("--state", "bogus"),
		"usage-limit-zero":        base("--limit", "0"),
		"usage-limit-too-big":     base("--limit", "2001"),
		"usage-extra-arg":         base("extra"),
		"usage-health-extra":      base("health", "extra"),
		"flag-unknown":            base("--bogus"),
		"flag-help":               base("-h"),
		"flag-bad-int":            base("--limit", "many"),
		"flag-bad-bool":           base("--json=maybe"),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) { ctAlertsRun(t, name, in) })
	}
}
