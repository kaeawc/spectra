package daemoninventory

import (
	"encoding/json"
	"testing"
)

func ctInvReq(method, params string) ctInvRequest {
	r := ctInvRequest{Method: method}
	if params != "" {
		r.Params = json.RawMessage(params)
	}
	return r
}

// ctInvSnap is a small stored snapshot: a host and a few sysctls.
func ctInvSnap(id, taken, osVersion, build string, sysctls string) json.RawMessage {
	return json.RawMessage(`{"id":"` + id + `","taken_at":"` + taken + `","kind":"live","host":{"hostname":"mac-1","os_name":"macOS","os_version":"` + osVersion +
		`","os_build":"` + build + `","cpu_cores":8,"ram_bytes":17179869184,"architecture":"arm64","uptime_seconds":100},"sysctls":` + sysctls + `}`)
}

// TestContractDaemonInventoryCases records toolchain.current's and
// snapshot.list's parameter checks, the list over stored rows and a failing
// store, and the toolchain deadline; timeline.report's window, sources and
// deadline; and snapshot.diff's operands, failures and deadline.
func TestContractDaemonInventoryCases(t *testing.T) {
	rows := []ctInvRow{
		{ID: "snap-20261128T100000Z-0001", MachineUUID: "M-1", TakenAt: "2026-11-28T10:00:00Z", Kind: "live", SpectraVer: "v1.2.3", AppCount: 12},
		{ID: "base-1", MachineUUID: "M-1", TakenAt: "2026-11-27T09:30:15.5-06:00", Kind: "baseline", Tag: "release <1>", Name: "clean install & go", SpectraVer: "v1.2.3", AppCount: 80},
		{ID: "snap-20261126T080000Z-0002", MachineUUID: "M-2", TakenAt: "2026-11-26T08:00:00Z", Kind: "live"},
	}
	diffRows := []ctInvRow{
		{ID: "snap-b", TakenAt: "2026-11-28T09:00:00Z", Kind: "live"},
		{ID: "snap-a", TakenAt: "2026-11-27T10:00:00Z", Kind: "live"},
		{ID: "base-2", TakenAt: "2026-11-25T08:00:00Z", Kind: "baseline", Name: "later"},
		{ID: "base-1", TakenAt: "2026-11-20T08:00:00Z", Kind: "baseline", Name: "clean"},
		{ID: "old-nojson", TakenAt: "2026-11-10T08:00:00Z", Kind: "live"},
		{ID: "bad-json", TakenAt: "2026-11-05T08:00:00Z", Kind: "live"},
	}
	sysA := `{"kern.maxfiles":"245760","kern.maxproc":"6000"}`
	sysB := `{"kern.maxfiles":"122880","kern.maxprocperuid":"4000"}`
	diffSnaps := map[string]json.RawMessage{
		"snap-b":   ctInvSnap("snap-b", "2026-11-28T09:00:00Z", "15.6.1", "24G90", sysB),
		"snap-a":   ctInvSnap("snap-a", "2026-11-27T10:00:00Z", "15.6", "24G84", sysA),
		"base-2":   ctInvSnap("base-2", "2026-11-25T08:00:00Z", "15.5", "24F74", sysA),
		"base-1":   ctInvSnap("base-1", "2026-11-20T08:00:00Z", "15.4", "24E248", `{}`),
		"bad-json": json.RawMessage(`[1]`),
	}
	live := ctInvSnap("live-now", "2026-11-28T12:00:00Z", "15.6.1", "24G90", sysB)
	at := func(clock, severity, summary string) ctInvEvent {
		return ctInvEvent{Time: clock, Severity: severity, Summary: summary}
	}
	procs := ctInvSource{Name: "process", Events: []ctInvEvent{
		at("2026-11-28T11:59:00Z", "info", "started /usr/bin/ssh (pid 4242)"),
		at("2026-11-28T11:15:00Z", "info", "started /bin/zsh -c \"echo <hi> & bye\""),
		at("2026-11-28T10:30:00Z", "info", "started /usr/sbin/cron"),
		at("2026-11-28T08:00:00Z", "info", "started /sbin/launchd"),
	}}
	logs := ctInvSource{Name: "log", Events: []ctInvEvent{
		at("2026-11-28T11:15:00Z", "error", "kernel: Sandbox deny"),
		at("2026-11-28T11:15:00Z", "warn", "kernel: Sandbox deny"),
		at("2026-11-28T11:45:30.25-06:00", "error", "late entry"),
	}}
	cases := map[string]ctInvInput{
		"timeline-params": {Sources: []ctInvSource{procs}, Requests: []ctInvRequest{
			ctInvReq(MethodTimeline, `"x"`),
			ctInvReq(MethodTimeline, `[1]`),
			ctInvReq(MethodTimeline, `{"since_ms":-1}`),
			ctInvReq(MethodTimeline, `{"since_ms":"5"}`),
			ctInvReq(MethodTimeline, `{"since_ms":1.5}`),
			ctInvReq(MethodTimeline, `{"since_ms":null}`),
		}},
		"timeline-window": {Sources: []ctInvSource{procs, logs}, Requests: []ctInvRequest{
			ctInvReq(MethodTimeline, ``),
			ctInvReq(MethodTimeline, `null`),
			ctInvReq(MethodTimeline, `{}`),
			ctInvReq(MethodTimeline, `{"since_ms":0}`),
			ctInvReq(MethodTimeline, `{"since_ms":1800000}`),
			ctInvReq(MethodTimeline, `{"since_ms":60000}`),
			ctInvReq(MethodTimeline, `{"since_ms":14400000}`),
			ctInvReq(MethodTimeline, `{"Since_MS":3600000,"other":1}`),
			ctInvReq(MethodTimeline, `{"since_ms":9999999999999}`),
		}},
		"timeline-empty": {Requests: []ctInvRequest{ctInvReq(MethodTimeline, ``)}},
		"timeline-source-failure": {Sources: []ctInvSource{{Name: "log", Error: "log: boom"}, procs}, Requests: []ctInvRequest{
			ctInvReq(MethodTimeline, `{"since_ms":3600000}`),
		}},
		"timeline-timeout": {TimeoutMS: 30, Sources: []ctInvSource{{Name: "log", Block: true}}, Requests: []ctInvRequest{ctInvReq(MethodTimeline, ``)}},
		"diff-params": {Rows: diffRows, Snapshots: diffSnaps, Live: live, Requests: []ctInvRequest{
			ctInvReq(MethodSnapshotDiff, `"x"`),
			ctInvReq(MethodSnapshotDiff, `[1]`),
			ctInvReq(MethodSnapshotDiff, ``),
			ctInvReq(MethodSnapshotDiff, `{}`),
			ctInvReq(MethodSnapshotDiff, `{"a":"snap-a"}`),
			ctInvReq(MethodSnapshotDiff, `{"b":"snap-b"}`),
			ctInvReq(MethodSnapshotDiff, `{"since_ms":-5}`),
			ctInvReq(MethodSnapshotDiff, `{"since_ms":1000,"a":"snap-a"}`),
			ctInvReq(MethodSnapshotDiff, `{"since_ms":1000,"b":"live"}`),
			ctInvReq(MethodSnapshotDiff, `{"since_ms":1000,"baseline":true}`),
			ctInvReq(MethodSnapshotDiff, `{"a":5}`),
			ctInvReq(MethodSnapshotDiff, `{"baseline":"yes"}`),
			ctInvReq(MethodSnapshotDiff, `{"since_ms":"5"}`),
		}},
		"diff-ids": {Rows: diffRows, Snapshots: diffSnaps, Live: live, Requests: []ctInvRequest{
			ctInvReq(MethodSnapshotDiff, `{"a":"snap-a","b":"snap-b"}`),
			ctInvReq(MethodSnapshotDiff, `{"a":"snap-b","b":"snap-a"}`),
			ctInvReq(MethodSnapshotDiff, `{"a":"snap-a","b":"snap-a"}`),
			ctInvReq(MethodSnapshotDiff, `{"a":"snap-a","b":"live"}`),
			ctInvReq(MethodSnapshotDiff, `{"a":"live","b":"snap-b"}`),
			ctInvReq(MethodSnapshotDiff, `{"a":"live","b":"live"}`),
		}},
		"diff-baseline": {Rows: diffRows, Snapshots: diffSnaps, Live: live, Requests: []ctInvRequest{
			ctInvReq(MethodSnapshotDiff, `{"baseline":true}`),
			ctInvReq(MethodSnapshotDiff, `{"baseline":true,"a":"clean"}`),
			ctInvReq(MethodSnapshotDiff, `{"baseline":true,"a":"base-1","b":"snap-b"}`),
			ctInvReq(MethodSnapshotDiff, `{"baseline":true,"a":"later","b":"live"}`),
		}},
		"diff-since": {Rows: diffRows, Snapshots: diffSnaps, Live: live, Requests: []ctInvRequest{
			ctInvReq(MethodSnapshotDiff, `{"since_ms":86400000}`),
			ctInvReq(MethodSnapshotDiff, `{"since_ms":172800000}`),
			ctInvReq(MethodSnapshotDiff, `{"since_ms":2592000000}`),
			ctInvReq(MethodSnapshotDiff, `{"since_ms":90061500}`),
			ctInvReq(MethodSnapshotDiff, `{"since_ms":1}`),
			ctInvReq(MethodSnapshotDiff, `{"since_ms":9999999999999}`),
		}},
		"diff-failures": {Rows: diffRows, Snapshots: diffSnaps, Live: live, Requests: []ctInvRequest{
			ctInvReq(MethodSnapshotDiff, `{"a":"nope","b":"snap-b"}`),
			ctInvReq(MethodSnapshotDiff, `{"a":"snap-a","b":"nope"}`),
			ctInvReq(MethodSnapshotDiff, `{"a":"old-nojson","b":"snap-b"}`),
			ctInvReq(MethodSnapshotDiff, `{"a":"bad-json","b":"snap-b"}`),
			ctInvReq(MethodSnapshotDiff, `{"baseline":true,"a":"snap-a"}`),
			ctInvReq(MethodSnapshotDiff, `{"baseline":true,"a":"nope"}`),
			ctInvReq(MethodSnapshotDiff, `{"baseline":true,"b":"nope"}`),
		}},
		"diff-no-baselines": {Rows: diffRows[:2], Snapshots: diffSnaps, Live: live, Requests: []ctInvRequest{
			ctInvReq(MethodSnapshotDiff, `{"baseline":true}`),
			ctInvReq(MethodSnapshotDiff, `{"baseline":true,"a":"clean"}`),
			ctInvReq(MethodSnapshotDiff, `{"since_ms":3600000000}`),
		}},
		"diff-store-failure": {StoreError: "database is locked", Live: live, Requests: []ctInvRequest{
			ctInvReq(MethodSnapshotDiff, `{"baseline":true}`),
			ctInvReq(MethodSnapshotDiff, `{"a":"snap-a","b":"live"}`),
		}},
		"diff-timeout": {TimeoutMS: 30, Rows: diffRows, Snapshots: diffSnaps, Live: json.RawMessage(`"block"`), Requests: []ctInvRequest{
			ctInvReq(MethodSnapshotDiff, `{"a":"snap-a","b":"live"}`),
		}},
		"toolchain-params": {Requests: []ctInvRequest{
			ctInvReq(MethodToolchain, `[1]`),
			ctInvReq(MethodToolchain, `"x"`),
			ctInvReq(MethodToolchain, `5`),
			ctInvReq(MethodToolchain, `true`),
		}},
		"toolchain-timeout": {TimeoutMS: 30, Toolchain: "block", Requests: []ctInvRequest{ctInvReq(MethodToolchain, ``)}},
		"list-params": {Rows: rows, Requests: []ctInvRequest{
			ctInvReq(MethodSnapshotList, `"x"`),
			ctInvReq(MethodSnapshotList, `[1]`),
			ctInvReq(MethodSnapshotList, `{"kind":"weird"}`),
			ctInvReq(MethodSnapshotList, `{"kind":"LIVE"}`),
			ctInvReq(MethodSnapshotList, `{"kind":5}`),
			ctInvReq(MethodSnapshotList, `{"kind":null}`),
		}},
		"list-rows": {Rows: rows, Requests: []ctInvRequest{
			ctInvReq(MethodSnapshotList, ``),
			ctInvReq(MethodSnapshotList, `null`),
			ctInvReq(MethodSnapshotList, `{}`),
			ctInvReq(MethodSnapshotList, `{"kind":"live"}`),
			ctInvReq(MethodSnapshotList, `{"kind":"baseline"}`),
			ctInvReq(MethodSnapshotList, `{"Kind":"live","other":1}`),
		}},
		"list-empty":   {Requests: []ctInvRequest{ctInvReq(MethodSnapshotList, ``), ctInvReq(MethodSnapshotList, `{"kind":"baseline"}`)}},
		"list-failure": {StoreError: "database is locked", Requests: []ctInvRequest{ctInvReq(MethodSnapshotList, ``)}},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) { ctInvRun(t, name, in) })
	}
}
