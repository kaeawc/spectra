package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/detect"
	"github.com/kaeawc/spectra/internal/memstate"
	"github.com/kaeawc/spectra/internal/netstate"
	"github.com/kaeawc/spectra/internal/snapshot"
	"github.com/kaeawc/spectra/internal/store"
	"github.com/kaeawc/spectra/internal/sysinfo"
	"github.com/kaeawc/spectra/internal/timemachine"
	"github.com/kaeawc/spectra/internal/toolchain"
)

// ctSnapshotSeed is the database a snapshot case starts from, in case.json:
// the Rust replay writes the same rows through its own store.
type ctSnapshotSeed struct {
	Snapshots []ctSnapshotSeedRow `json:"snapshots"`
}

// ctSnapshotSeedRow is one stored snapshot (store.SnapshotInput) and its
// process rows. SnapshotJSON is the stored blob, empty for none.
type ctSnapshotSeedRow struct {
	ID           string               `json:"id"`
	MachineUUID  string               `json:"machine_uuid"`
	TakenAt      string               `json:"taken_at"`
	Kind         string               `json:"kind"`
	Tag          string               `json:"tag"`
	Name         string               `json:"name"`
	SpectraVer   string               `json:"spectra_ver"`
	Hostname     string               `json:"hostname"`
	OSName       string               `json:"os_name"`
	OSVersion    string               `json:"os_version"`
	Apps         []ctSnapshotSeedApp  `json:"apps"`
	Processes    []ctSnapshotSeedProc `json:"processes"`
	SnapshotJSON string               `json:"snapshot_json"`
}

type ctSnapshotSeedApp struct {
	BundleID      string   `json:"bundle_id"`
	AppName       string   `json:"app_name"`
	AppPath       string   `json:"app_path"`
	UI            string   `json:"ui"`
	Runtime       string   `json:"runtime"`
	Packaging     string   `json:"packaging"`
	Confidence    string   `json:"confidence"`
	AppVersion    string   `json:"app_version"`
	Architectures []string `json:"architectures"`
}

type ctSnapshotSeedProc struct {
	PID     int     `json:"pid"`
	PPID    int     `json:"ppid"`
	Command string  `json:"command"`
	RSSKiB  int64   `json:"rss_kib"`
	CPUPct  float64 `json:"cpu_pct"`
}

func ctSnapshotTime(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return at.UTC()
}

// ctSnapshotWriteSeed stores seed at path through the Go store.
func ctSnapshotWriteSeed(t *testing.T, path string, seed *ctSnapshotSeed) {
	t.Helper()
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	for _, r := range seed.Snapshots {
		in := store.SnapshotInput{
			ID: r.ID, MachineUUID: r.MachineUUID, TakenAt: ctSnapshotTime(t, r.TakenAt), Kind: r.Kind, Tag: r.Tag,
			Name: r.Name, SpectraVer: r.SpectraVer, Hostname: r.Hostname, OSName: r.OSName, OSVersion: r.OSVersion,
			SnapshotJSON: []byte(r.SnapshotJSON),
		}
		for _, a := range r.Apps {
			in.Apps = append(in.Apps, store.AppInput{
				BundleID: a.BundleID, AppName: a.AppName, AppPath: a.AppPath, UI: a.UI, Runtime: a.Runtime,
				Packaging: a.Packaging, Confidence: a.Confidence, AppVersion: a.AppVersion, Architectures: a.Architectures,
				ResultJSON: detect.Result{Path: a.AppPath, UI: a.UI, BundleID: a.BundleID},
			})
		}
		if err := db.SaveSnapshot(ctx, in); err != nil {
			t.Fatal(err)
		}
		var procs []store.ProcessSnapshotRow
		for _, p := range r.Processes {
			procs = append(procs, store.ProcessSnapshotRow{PID: p.PID, PPID: p.PPID, Command: p.Command, RSSKiB: p.RSSKiB, CPUPct: p.CPUPct})
		}
		if err := db.SaveSnapshotProcesses(ctx, r.ID, procs); err != nil {
			t.Fatal(err)
		}
	}
}

// ctSnapshotDarwinBlob is a stored macOS snapshot with every section the text
// summary prints.
func ctSnapshotDarwinBlob(t *testing.T, id, kind, tag, takenAt string) string {
	t.Helper()
	at := ctSnapshotTime(t, takenAt)
	s := snapshot.Snapshot{
		ID: id, TakenAt: at, Kind: snapshot.Kind(kind), Tag: tag,
		Host: snapshot.HostInfo{
			Hostname: "build-mac", MachineUUID: "00000000-0000-4000-8000-0000000000AA", OSName: "macOS", OSVersion: "15.6.1",
			OSBuild: "24G90", CPUBrand: "Apple M2 Pro", CPUCores: 12, RAMBytes: 32 << 30, Architecture: "arm64",
			UptimeSeconds: 93_784, SpectraVersion: "0.9.0",
			Memory: memstate.MemoryState{
				PhysicalBytes: 32 << 30, Wired: 3 << 30, Anonymous: 11 << 30, CompressorOccupied: 1 << 30,
				CompressorStored: 3 << 30, CompressorRatio: 3, Swap: memstate.SwapUsage{UsedBytes: 512 << 20},
				PressureLevel: memstate.PressureNormal, PressureFreePercent: 41, FreePagesPercent: 12, CollectedAt: at,
			},
			TimeMachine: timemachine.TimeMachineState{
				Destinations:   []timemachine.TMDestination{{ID: "dest-1", Name: "Backup <Drive>"}},
				LocalSnapshots: []timemachine.TMLocalSnapshot{{Name: "a"}, {Name: "b"}},
				CollectedAt:    at,
			},
		},
		HostFacts: snapshot.HostFacts{
			Hostname: "build-mac", KernelVersion: "Darwin Kernel Version 24.6.0", Architecture: "arm64",
			OSProductName: "macOS", OSProductVersion: "15.6.1", BootTime: at.Add(-26 * time.Hour), BootUUID: "11111111-2222-4333-8444-555555555555",
			Uptime:        26 * time.Hour,
			LoadAverages:  snapshot.LoadAverages{OneMinute: 2.5, FiveMinute: 1.255, FifteenMinute: 0.75, At: at},
			RecentReboots: []snapshot.RebootEvent{{At: at.Add(-26 * time.Hour)}},
		},
		Apps: []detect.Result{
			{Path: "/Applications/Slack.app", UI: "Electron", Runtime: "Node+Chromium", BundleID: "com.tinyspeck.slackmacgap"},
			{Path: "/Applications/Xcode.app", UI: "AppKit", Runtime: "ObjC"},
			{Path: "/Applications/Zed.app", UI: "Electron", Runtime: "Rust"},
		},
		Toolchains: toolchain.Toolchains{
			JDKs:       []toolchain.JDKInstall{{InstallID: "jdk-21", Path: "/Library/Java/JavaVirtualMachines/jdk-21.jdk/Contents/Home", Source: "system", VersionMajor: 21}},
			Node:       []toolchain.RuntimeInstall{{Version: "20.11.0", Source: "nvm", Path: "/Users/user/.nvm/v20"}, {Version: "22.1.0", Source: "nvm", Path: "/Users/user/.nvm/v22", Active: true}},
			Go:         []toolchain.RuntimeInstall{{Version: "1.26.6", Source: "brew", Path: "/opt/homebrew/bin/go"}},
			Brew:       toolchain.BrewInventory{Formulae: []toolchain.BrewFormula{{Name: "git", Version: "2.47.0"}}},
			BuildTools: []toolchain.BuildTool{{Name: "gradle", Version: "8.10", Source: "brew"}},
		},
		Network: netstate.State{
			VPNActive: true, EstablishedConnectionsCount: 42,
			ListeningPorts: []netstate.ListeningPort{{Port: 5432, Proto: "tcp"}, {Port: 8080, Proto: "tcp"}},
		},
		Power:    sysinfo.PowerState{OnBattery: true, BatteryPct: 81, ThermalPressure: "fair"},
		Sysctls:  map[string]string{"kern.maxfiles": "245760"},
		Warnings: []string{"jvm: jps not found in PATH — JVM discovery unavailable; JVM findings may be incomplete"},
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ctSnapshotLinuxBlob is a stored Linux snapshot: no apps, Linux memory.
func ctSnapshotLinuxBlob(t *testing.T, id, takenAt string) string {
	t.Helper()
	at := ctSnapshotTime(t, takenAt)
	s := snapshot.Snapshot{
		ID: id, TakenAt: at, Kind: snapshot.KindLive,
		Host: snapshot.HostInfo{
			Hostname: "ci-runner", MachineUUID: "0123456789abcdef0123456789abcdef", OSName: "Ubuntu", OSVersion: "24.04",
			CPUBrand: "AMD EPYC 7763", CPUCores: 4, RAMBytes: 16 << 30, Architecture: "amd64", UptimeSeconds: 600,
			Memory: memstate.MemoryState{
				OS: "linux", PhysicalBytes: 16 << 30, AvailableBytes: 9 << 30, Anonymous: 5 << 30, FileBacked: 2 << 30,
				PressureLevel: memstate.PressureNormal, PressureFreePercent: 56.25, PressureReason: "MemAvailable 56% of RAM", CollectedAt: at,
			},
		},
		HostFacts: snapshot.HostFacts{Hostname: "ci-runner", Architecture: "amd64", OSProductName: "Ubuntu", Uptime: 10 * time.Minute},
		Power:     sysinfo.PowerState{ThermalPressure: "nominal"},
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ctSnapshotStore is a database with live, tagged and baseline snapshots
// across two machines, with and without stored JSON.
func ctSnapshotStore(t *testing.T) *ctSnapshotSeed {
	t.Helper()
	mac := "00000000-0000-4000-8000-0000000000AA"
	apps := []ctSnapshotSeedApp{
		{BundleID: "com.tinyspeck.slackmacgap", AppName: "Slack", AppPath: "/Applications/Slack.app", UI: "Electron", Runtime: "Node+Chromium", Packaging: "Squirrel", Confidence: "high", AppVersion: "4.41.105", Architectures: []string{"arm64", "x86_64"}},
		{BundleID: "com.example.averyveryverylongapplicationname", AppName: "A Very Very Very Long Application Name", AppPath: "/Applications/A Very Very Very Long Application Name.app", UI: "ComposeDesktopWithAVeryLongName", Runtime: "JVM", Packaging: "jpackage", Confidence: "medium"},
	}
	return &ctSnapshotSeed{Snapshots: []ctSnapshotSeedRow{
		{ID: "snap-20261120T090000Z-0001", MachineUUID: mac, TakenAt: "2026-11-20T09:00:00Z", Kind: "baseline", Name: "release-1.2 before upgrade", SpectraVer: "0.9.0", Hostname: "build-mac", OSName: "macOS", OSVersion: "15.6.1",
			SnapshotJSON: ctSnapshotDarwinBlob(t, "snap-20261120T090000Z-0001", "baseline", "", "2026-11-20T09:00:00Z")},
		{ID: "snap-20261121T090000Z-0002", MachineUUID: mac, TakenAt: "2026-11-21T09:00:00.5Z", Kind: "live", SpectraVer: "0.9.0", Hostname: "build-mac", OSName: "macOS", OSVersion: "15.6.1",
			Apps: apps, Processes: []ctSnapshotSeedProc{{PID: 100, PPID: 1, Command: "/Applications/Slack.app/Contents/MacOS/Slack", RSSKiB: 400_000, CPUPct: 3.5}}},
		{ID: "snap-20261122T090000Z-0003", MachineUUID: mac, TakenAt: "2026-11-22T09:00:00Z", Kind: "live", Tag: "auto", SpectraVer: "0.9.0", Hostname: "build-mac", OSName: "macOS", OSVersion: "15.6.1",
			SnapshotJSON: ctSnapshotDarwinBlob(t, "snap-20261122T090000Z-0003", "live", "auto", "2026-11-22T09:00:00Z")},
		{ID: "snap-20261122T100000Z-0004", MachineUUID: mac, TakenAt: "2026-11-22T10:00:00Z", Kind: "baseline", SpectraVer: "0.9.0", Hostname: "build-mac", OSName: "macOS", OSVersion: "15.6.1"},
		{ID: "snap-20261123T080000Z-0005", MachineUUID: mac, TakenAt: "2026-11-23T08:00:00Z", Kind: "live", SpectraVer: "0.9.0", Hostname: "build-mac", OSName: "macOS", OSVersion: "15.6.1"},
		{ID: "snap-20261123T090000Z-0006", MachineUUID: "0123456789abcdef0123456789abcdef", TakenAt: "2026-11-23T09:00:00Z", Kind: "live", SpectraVer: "0.9.1", Hostname: "ci-runner", OSName: "Ubuntu", OSVersion: "24.04",
			SnapshotJSON: ctSnapshotLinuxBlob(t, "snap-20261123T090000Z-0006", "2026-11-23T09:00:00Z")},
		{ID: "snap-20261123T093000Z-0007", MachineUUID: mac, TakenAt: "2026-11-23T09:30:00Z", Kind: "live", SpectraVer: "0.9.0", Hostname: "build-mac", OSName: "macOS", OSVersion: "15.6.1",
			SnapshotJSON: "[1,2]"},
	}}
}

// ctSnapshotOddTimes is a database whose stored blobs spell taken_at in forms
// Go's time.Parse takes and a strict RFC 3339 reader does not: a one-digit
// hour with a comma fraction, and a ten-digit fraction (Go keeps nine).
func ctSnapshotOddTimes(t *testing.T) *ctSnapshotSeed {
	t.Helper()
	mac := "00000000-0000-4000-8000-0000000000AA"
	blob := func(id, canonical, odd string) string {
		b := ctSnapshotDarwinBlob(t, id, "live", "", canonical)
		from := `"taken_at":"` + canonical + `"`
		if !strings.Contains(b, from) {
			t.Fatalf("blob %s has no %s", id, from)
		}
		return strings.Replace(b, from, `"taken_at":"`+odd+`"`, 1)
	}
	row := func(id, canonical, odd string) ctSnapshotSeedRow {
		return ctSnapshotSeedRow{ID: id, MachineUUID: mac, TakenAt: odd, Kind: "live", SpectraVer: "0.9.0", Hostname: "build-mac", OSName: "macOS", OSVersion: "15.6.1",
			SnapshotJSON: blob(id, canonical, odd)}
	}
	return &ctSnapshotSeed{Snapshots: []ctSnapshotSeedRow{
		row("snap-odd-hour", "2026-11-24T09:30:00.5Z", "2026-11-24T9:30:00,5Z"),
		row("snap-odd-frac", "2026-11-25T09:30:00.123456789Z", "2026-11-25T09:30:00.1234567891Z"),
	}}
}

// ctSnapshotLiveOnly is a database with live snapshots only.
func ctSnapshotLiveOnly() *ctSnapshotSeed {
	row := func(id, at string) ctSnapshotSeedRow {
		return ctSnapshotSeedRow{ID: id, MachineUUID: "m-1", TakenAt: at, Kind: "live", SpectraVer: "0.9.0", Hostname: "h", OSName: "macOS", OSVersion: "15.6.1"}
	}
	return &ctSnapshotSeed{Snapshots: []ctSnapshotSeedRow{
		row("snap-a", "2026-11-21T09:00:00Z"), row("snap-b", "2026-11-22T09:00:00Z"), row("snap-c", "2026-11-23T09:00:00Z"),
	}}
}

// ctSnapshotRun records `spectra args...` as case snapshot/name, with the
// database at $HOME/.spectra/spectra.db under a scratch directory, seeded
// with seed (nil: no database yet).
func ctSnapshotRun(t *testing.T, name, home string, seed *ctSnapshotSeed, args []string) {
	t.Helper()
	c := contracttest.New(t, "snapshot", name)
	defer withContractLocal(t)()
	t.Setenv("SPECTRA_DEBUG", "")
	t.Setenv("HOME", home)
	scratch := t.TempDir()
	orig := snapshotDBPath
	defer func() { snapshotDBPath = orig }()
	snapshotDBPath = func() (string, error) {
		p, err := store.DefaultPath()
		if err != nil {
			return "", err
		}
		return filepath.Join(scratch, p), nil
	}
	if seed != nil {
		ctSnapshotWriteSeed(t, filepath.Join(scratch, home, ".spectra", "spectra.db"), seed)
	}
	env := map[string]string{}
	if home != "" {
		env["HOME"] = home
	}
	c.Input(t, map[string]any{"args": args, "env": env, "now": contractProcNow, "tz_offset": contractProcTZ, "seed": seed})
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
}

// TestContractSnapshotQueryCases records the read-only snapshot commands
// (list, show, prune, baseline list|drop and the diff operand errors) over a
// seeded database, an empty one and a host without HOME, with their usage and
// flag errors. Replayed by crates/cli/tests/contract.rs.
func TestContractSnapshotQueryCases(t *testing.T) {
	const home = "/Users/user"
	full := ctSnapshotStore(t)
	type run struct {
		name string
		home string
		seed *ctSnapshotSeed
		args []string
	}
	runs := []run{
		{"list-json", home, full, []string{"snapshot", "list", "--json"}},
		{"list-text", home, full, []string{"snapshot", "list"}},
		{"list-kind-live-json", home, full, []string{"snapshot", "list", "--kind", "live", "--json"}},
		{"list-kind-baseline-text", home, full, []string{"snapshot", "list", "--kind=baseline"}},
		{"list-kind-other-json", home, full, []string{"snapshot", "list", "--kind", "other", "--json"}},
		{"list-empty-json", home, nil, []string{"snapshot", "list", "--json"}},
		{"list-empty-text", home, nil, []string{"snapshot", "list"}},
		{"list-no-home", "", nil, []string{"snapshot", "list"}},
		{"show-full-json", home, full, []string{"snapshot", "show", "--json", "snap-20261120T090000Z-0001"}},
		{"show-full-text", home, full, []string{"snapshot", "show", "snap-20261122T090000Z-0003"}},
		{"show-linux-json", home, full, []string{"snapshot", "show", "--json", "snap-20261123T090000Z-0006"}},
		{"show-linux-text", home, full, []string{"snapshot", "show", "snap-20261123T090000Z-0006"}},
		{"show-fallback-json", home, full, []string{"snapshot", "show", "--json", "snap-20261121T090000Z-0002"}},
		{"show-fallback-text", home, full, []string{"snapshot", "show", "snap-20261121T090000Z-0002"}},
		{"show-fallback-no-apps-json", home, full, []string{"snapshot", "show", "--json", "snap-20261122T100000Z-0004"}},
		{"show-fallback-no-apps-text", home, full, []string{"snapshot", "show", "snap-20261122T100000Z-0004"}},
		{"show-bad-blob-text", home, full, []string{"snapshot", "show", "snap-20261123T093000Z-0007"}},
		{"show-not-found", home, full, []string{"snapshot", "show", "snap-missing"}},
		{"show-usage", home, full, []string{"snapshot", "show"}},
		{"show-no-home", "", nil, []string{"snapshot", "show", "x"}},
		{"prune-nothing", home, full, []string{"snapshot", "prune"}},
		{"prune-keep-1", home, ctSnapshotLiveOnly(), []string{"snapshot", "prune", "--keep", "1"}},
		{"prune-keep-0", home, ctSnapshotLiveOnly(), []string{"snapshot", "prune", "-keep=0"}},
		{"baseline-list-json", home, full, []string{"snapshot", "baseline", "list", "--json"}},
		{"baseline-list-text", home, full, []string{"snapshot", "baseline", "list"}},
		{"baseline-list-none-json", home, ctSnapshotLiveOnly(), []string{"snapshot", "baseline", "list", "--json"}},
		{"baseline-list-none-text", home, ctSnapshotLiveOnly(), []string{"snapshot", "baseline", "list"}},
		{"baseline-drop", home, full, []string{"snapshot", "baseline", "drop", "snap-20261122T100000Z-0004"}},
		{"baseline-drop-not-found", home, full, []string{"snapshot", "baseline", "drop", "snap-missing"}},
		{"baseline-drop-live", home, full, []string{"snapshot", "baseline", "drop", "snap-20261123T080000Z-0005"}},
		{"baseline-drop-usage", home, full, []string{"snapshot", "baseline", "drop"}},
		{"baseline-usage", home, full, []string{"snapshot", "baseline"}},
		{"baseline-usage-unknown", home, full, []string{"snapshot", "baseline", "show"}},
		{"diff-usage-none", home, full, []string{"snapshot", "diff"}},
		{"diff-usage-one", home, full, []string{"snapshot", "diff", "snap-a"}},
		{"diff-usage-baseline-extra", home, full, []string{"snapshot", "diff", "baseline", "a", "b", "c"}},
		{"diff-since-negative", home, full, []string{"snapshot", "diff", "--since", "-1h"}},
		{"diff-since-with-ids", home, full, []string{"snapshot", "diff", "--since", "1h", "a", "b"}},
		{"diff-since-bad-duration", home, full, []string{"snapshot", "diff", "--since", "soon"}},
		{"diff-since-none-older", home, full, []string{"snapshot", "diff", "--since", "100000h"}},
		{"diff-since-empty-db", home, nil, []string{"snapshot", "diff", "--since=2h30m"}},
		{"diff-not-found", home, full, []string{"snapshot", "diff", "snap-missing", "snap-20261120T090000Z-0001"}},
		{"diff-second-not-found", home, full, []string{"snapshot", "diff", "snap-20261120T090000Z-0001", "snap-missing"}},
		{"diff-no-blob", home, full, []string{"snapshot", "diff", "snap-20261121T090000Z-0002", "snap-20261120T090000Z-0001"}},
		{"diff-baseline-none", home, ctSnapshotLiveOnly(), []string{"snapshot", "diff", "baseline"}},
		{"diff-baseline-not-baseline", home, full, []string{"snapshot", "diff", "baseline", "snap-20261123T080000Z-0005"}},
		{"diff-baseline-unknown-name", home, full, []string{"snapshot", "diff", "baseline", "nope"}},
		{"diff-baseline-other-missing", home, full, []string{"snapshot", "diff", "baseline", "release-1.2 before upgrade", "snap-missing"}},
		{"diff-baseline-no-blob", home, full, []string{"snapshot", "diff", "baseline", "snap-20261122T100000Z-0004", "live"}},
		{"diff-no-home", "", nil, []string{"snapshot", "diff", "a", "b"}},
		{"usage-extra-args", home, nil, []string{"snapshot", "--no-store", "a", "b"}},
		{"usage-name-without-baseline", home, nil, []string{"snapshot", "--no-store", "rel"}},
		{"usage-baseline-name-twice", home, nil, []string{"snapshot", "--baseline", "--name", "x", "rel"}},
		{"usage-create-extra-args", home, nil, []string{"snapshot", "create", "a"}},
	}
	odd := ctSnapshotOddTimes(t)
	runs = append(runs,
		run{"show-odd-time-json", home, odd, []string{"snapshot", "show", "--json", "snap-odd-hour"}},
		run{"show-odd-time-text", home, odd, []string{"snapshot", "show", "snap-odd-hour"}},
		run{"show-odd-fraction-json", home, odd, []string{"snapshot", "show", "--json", "snap-odd-frac"}},
		run{"diff-odd-times-text", home, odd, []string{"snapshot", "diff", "snap-odd-hour", "snap-odd-frac"}},
		run{"diff-odd-times-json", home, odd, []string{"snapshot", "diff", "--json", "snap-odd-hour", "snap-odd-frac"}},
	)
	for _, sub := range [][]string{{"snapshot"}, {"snapshot", "create"}, {"snapshot", "list"}, {"snapshot", "show"}, {"snapshot", "diff"}, {"snapshot", "prune"}, {"snapshot", "baseline", "list"}, {"snapshot", "baseline", "drop"}} {
		name := "flag"
		for _, s := range sub[1:] {
			name += "-" + s
		}
		runs = append(runs,
			run{name + "-help", home, nil, append(append([]string{}, sub...), "-h")},
			run{name + "-unknown", home, nil, append(append([]string{}, sub...), "--nope")},
		)
	}
	runs = append(runs,
		run{"flag-list-json-bad-bool", home, nil, []string{"snapshot", "list", "--json=maybe"}},
		run{"flag-prune-keep-bad", home, nil, []string{"snapshot", "prune", "--keep", "many"}},
		run{"flag-prune-keep-missing", home, nil, []string{"snapshot", "prune", "--keep"}},
	)
	for _, r := range runs {
		ctSnapshotRun(t, r.name, r.home, r.seed, r.args)
	}
}
