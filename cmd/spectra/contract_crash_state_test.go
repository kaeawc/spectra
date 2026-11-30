package main

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/snapshot"
	"github.com/kaeawc/spectra/internal/sysinfo"
)

// ctCrashStateBlob is a stored snapshot with the power state and processes
// `crash state` reads.
func ctCrashStateBlob(t *testing.T, id, takenAt, thermal string, throttled bool, procs []process.Info) string {
	t.Helper()
	s := snapshot.Snapshot{
		ID: id, TakenAt: ctSnapshotTime(t, takenAt), Kind: snapshot.KindLive,
		Host:      snapshot.HostInfo{Hostname: "build-mac", MachineUUID: ctFleetMacUUID, OSName: "macOS", OSVersion: "15.6.1"},
		Power:     sysinfo.PowerState{ThermalPressure: thermal, ThermalThrottled: throttled},
		Processes: procs,
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func ctCrashStateIPS(when, exception string) string {
	exc := ""
	if exception != "" {
		exc = `"exception":{"type":"` + exception + `","signal":"SIGSEGV"},`
	}
	return `{"app_name":"MyApp","timestamp":"` + when + `","bug_type":"309","name":"MyApp"}
{"procName":"MyApp","pid":1,` + exc + `"termination":{"indicator":"x"},"faultingThread":0,"threads":[{"triggered":true,"frames":[]}],"usedImages":[]}`
}

// ctCrashStateSeed is one host with snapshots around 2026-11-22 09:00 UTC (one
// without JSON) and a second host, so --host matters.
func ctCrashStateSeed(t *testing.T) *ctRulesSeed {
	t.Helper()
	procs := []process.Info{
		{PID: 10, Command: "MyApp", RSSKiB: 1258291},
		{PID: 11, Command: "a-very-long-process-name-that-is-cut-at-28", RSSKiB: 900000},
		{PID: 12, Command: "idle", RSSKiB: 1024},
		{PID: 13, Command: "WindowServer", RSSKiB: 600000},
		{PID: 14, Command: "kernel_task", RSSKiB: 2400000},
		{PID: 15, Command: "launchd", RSSKiB: 30000},
	}
	return &ctRulesSeed{ctSnapshotSeed: ctSnapshotSeed{Snapshots: []ctSnapshotSeedRow{
		ctFleetRow("snap-early", ctFleetMacUUID, "2026-11-22T08:10:00Z", "build-mac", ctCrashStateBlob(t, "snap-early", "2026-11-22T08:10:00Z", "", false, nil)),
		ctFleetRow("snap-near", ctFleetMacUUID, "2026-11-22T08:57:30Z", "build-mac", ctCrashStateBlob(t, "snap-near", "2026-11-22T08:57:30Z", "serious", true, procs)),
		ctFleetRow("snap-after", ctFleetMacUUID, "2026-11-22T09:20:00Z", "build-mac", ctCrashStateBlob(t, "snap-after", "2026-11-22T09:20:00Z", "nominal", false, procs[:2])),
		ctFleetRow("snap-noblob", ctFleetMacUUID, "2026-11-22T12:00:00Z", "build-mac", ""),
		ctFleetRow("snap-other", ctFleetDevAUUID, "2026-11-22T09:00:00Z", "dev-mac", ctCrashStateBlob(t, "snap-other", "2026-11-22T09:00:00Z", "", true, nil)),
	}}}
}

// ctCrashStateTies is one snapshot of 20 processes, most of them holding the
// same RSS: past 12 rows Go's sort.Slice is pattern-defeating quicksort, which
// does not keep equal rows in input order, so which five lead is Go's.
func ctCrashStateTies(t *testing.T) *ctRulesSeed {
	t.Helper()
	rss := []int64{500000, 900000, 900000, 300000, 900000, 500000, 900000, 900000, 100000, 900000,
		500000, 900000, 300000, 900000, 900000, 500000, 100000, 900000, 500000, 300000}
	var procs []process.Info
	for i, r := range rss {
		procs = append(procs, process.Info{PID: 20 + i, Command: fmt.Sprintf("proc-%02d", i+1), RSSKiB: r})
	}
	return &ctRulesSeed{ctSnapshotSeed: ctSnapshotSeed{Snapshots: []ctSnapshotSeedRow{
		ctFleetRow("snap-ties", ctFleetMacUUID, "2026-11-22T08:57:30Z", "build-mac", ctCrashStateBlob(t, "snap-ties", "2026-11-22T08:57:30Z", "nominal", false, procs)),
	}}}
}

// TestContractCrashStateCases records `spectra crash state`, JSON and text,
// over a seeded store: the nearest snapshot before and after the crash,
// --host and --window, a snapshot without JSON, reports without a timestamp
// or that do not parse, processes tied on RSS, and the usage and flag errors. Replayed by
// crates/cli/tests/contract.rs.
func TestContractCrashStateCases(t *testing.T) {
	const home = "/Users/user"
	seed, live := ctCrashStateSeed(t), ctRulesLiveBlob(t)
	single := &ctRulesSeed{ctSnapshotSeed: ctSnapshotSeed{Snapshots: seed.Snapshots[:4]}}
	files := map[string]string{
		"crash.ips":    ctCrashStateIPS("2026-11-22 04:00:10.00 -0500", "EXC_BAD_ACCESS"),
		"late.ips":     ctCrashStateIPS("2026-11-22 09:15:00.50 +0000", ""),
		"noblob.ips":   ctCrashStateIPS("2026-11-22 12:00:00.00 +0000", ""),
		"far.ips":      ctCrashStateIPS("2026-11-23 09:00:00.00 +0000", ""),
		"exact.ips":    ctCrashStateIPS("2026-11-22 08:10:00.00 +0000", ""),
		"frac.ips":     ctCrashStateIPS("2026-11-22 08:10:07.94 +0000", ""),
		"notime.ips":   ctCrashStateIPS("yesterday", ""),
		"garbage.ips":  "not a crash report",
		"legacy.crash": "Process:         MyApp [123]\nPath:            /Applications/MyApp.app\n",
	}
	cases := []ctRulesCase{
		{"text", home, single, files, []string{"crash", "state", "crash.ips"}},
		{"json", home, single, files, []string{"crash", "state", "--json", "crash.ips"}},
		{"after-text", home, single, files, []string{"crash", "state", "late.ips"}},
		{"after-json", home, single, files, []string{"crash", "state", "--json", "late.ips"}},
		{"exact-text", home, single, files, []string{"crash", "state", "exact.ips"}},
		{"exact-json", home, single, files, []string{"crash", "state", "--json", "exact.ips"}},
		{"fraction-json", home, single, files, []string{"crash", "state", "--json", "frac.ips"}},
		{"host-text", home, seed, files, []string{"crash", "state", "--host", "dev-mac", "crash.ips"}},
		{"host-json", home, seed, files, []string{"crash", "state", "--json", "--host=build-mac", "crash.ips"}},
		{"host-ambiguous", home, seed, files, []string{"crash", "state", "crash.ips"}},
		{"host-unknown", home, seed, files, []string{"crash", "state", "--host", "nowhere", "crash.ips"}},
		{"window-narrow", home, single, files, []string{"crash", "state", "--window", "90s", "crash.ips"}},
		{"window-far", home, single, files, []string{"crash", "state", "far.ips"}},
		{"window-wide", home, single, files, []string{"crash", "state", "--window", "48h", "--json", "far.ips"}},
		{"no-blob", home, single, files, []string{"crash", "state", "noblob.ips"}},
		{"no-time", home, single, files, []string{"crash", "state", "notime.ips"}},
		{"garbage", home, single, files, []string{"crash", "state", "garbage.ips"}},
		{"legacy", home, single, files, []string{"crash", "state", "legacy.crash"}},
		{"missing-file", home, single, files, []string{"crash", "state", "nope.ips"}},
		{"empty-store", home, nil, files, []string{"crash", "state", "crash.ips"}},
		{"no-home", "", nil, files, []string{"crash", "state", "crash.ips"}},
		{"rss-ties-text", home, ctCrashStateTies(t), files, []string{"crash", "state", "crash.ips"}},
		{"rss-ties-json", home, ctCrashStateTies(t), files, []string{"crash", "state", "--json", "crash.ips"}},
		{"usage", home, nil, nil, []string{"crash", "state"}},
		{"usage-two", home, nil, nil, []string{"crash", "state", "a.ips", "b.ips"}},
		{"flag-help", home, nil, nil, []string{"crash", "state", "-h"}},
		{"flag-bad-window", home, nil, nil, []string{"crash", "state", "--window", "soon", "a.ips"}},
	}
	for _, rc := range cases {
		ctRulesRun(t, "crash-state", rc, live)
	}
}
