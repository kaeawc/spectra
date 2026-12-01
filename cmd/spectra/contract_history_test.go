package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/detect"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/logquery"
	"github.com/kaeawc/spectra/internal/memstate"
	"github.com/kaeawc/spectra/internal/netstate"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/snapshot"
	"github.com/kaeawc/spectra/internal/store"
	"github.com/kaeawc/spectra/internal/syslimits"
	"github.com/kaeawc/spectra/internal/timeline"
	"github.com/kaeawc/spectra/internal/timemachine"
	"github.com/kaeawc/spectra/internal/toolchain"
	"github.com/kaeawc/spectra/internal/updates"
)

// The history views over stored snapshots and metrics: `spectra diff`,
// `baseline`, `bisect`, `timeline` and `anomalies`. Each case's database is
// seeded from case.json (the Rust replay writes the same rows through its own
// store), HOME is a scratch directory, and the clock and live capture are
// fixed. Replayed by crates/cli/tests/contract_history.rs.

const ctHistoryHome = "/Users/user"

// ctHistoryMetric is one stored 1-minute RSS aggregate in case.json.
type ctHistoryMetric struct {
	PID       int    `json:"pid"`
	MinuteAt  string `json:"minute_at"`
	AvgRSSKiB int64  `json:"avg_rss_kib"`
}

// ctHistorySetup points HOME at a scratch home (none when home is empty) and
// writes the seeded snapshots and metrics into its database.
func ctHistorySetup(t *testing.T, home string, seed *ctSnapshotSeed, metrics []ctHistoryMetric) {
	t.Helper()
	t.Setenv("SPECTRA_DEBUG", "")
	if home == "" {
		t.Setenv("HOME", "")
		return
	}
	real := filepath.Join(t.TempDir(), filepath.FromSlash(strings.TrimPrefix(home, "/")))
	t.Setenv("HOME", real)
	if seed == nil && metrics == nil {
		return
	}
	dbPath := filepath.Join(real, ".spectra", "spectra.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if seed != nil {
		ctSnapshotWriteSeed(t, dbPath, seed)
	}
	if metrics == nil {
		return
	}
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows := make([]store.ProcessMetricRow, len(metrics))
	for i, m := range metrics {
		rows[i] = store.ProcessMetricRow{PID: m.PID, MinuteAt: ctSnapshotTime(t, m.MinuteAt), AvgRSSKiB: m.AvgRSSKiB, MaxRSSKiB: m.AvgRSSKiB, SampleCount: 60}
	}
	if err := db.SaveProcessMetrics(context.Background(), rows); err != nil {
		t.Fatal(err)
	}
}

// ctHistoryInput is the case.json every history case starts from.
func ctHistoryInput(home string, seed *ctSnapshotSeed, args []string) map[string]any {
	env := map[string]string{}
	if home != "" {
		env["HOME"] = home
	}
	return map[string]any{"args": args, "env": env, "now": contractProcNow, "tz_offset": contractProcTZ, "seed": seed}
}

// ---- diff -----------------------------------------------------------------

// ctDiffInstall is one install-history entry; its zone shows in the diff's label.
func ctDiffInstall(name, version, source, date string, ids ...string) updates.InstallEntry {
	at, err := time.Parse(time.RFC3339, date)
	if err != nil {
		panic(err)
	}
	return updates.InstallEntry{Name: name, Version: version, Source: source, InstallDate: at, PackageIDs: ids}
}

// ctDiffSnapshot is a macOS snapshot with every section the diff compares.
// side is "a" (the older) or "b": each section differs between them in
// several keys, so the order the changes come out in is part of the case.
func ctDiffSnapshot(t *testing.T, side string) string {
	t.Helper()
	b := side == "b"
	pick := func(a, bb string) string {
		if b {
			return bb
		}
		return a
	}
	id := "snap-hist-" + side
	at := ctSnapshotTime(t, pick("2026-11-20T09:00:00Z", "2026-11-23T09:00:00Z"))
	s := snapshot.Snapshot{
		ID: id, TakenAt: at, Kind: snapshot.Kind(pick("baseline", "live")),
		Host: snapshot.HostInfo{
			Hostname: "build-mac", MachineUUID: "00000000-0000-4000-8000-0000000000AA", OSName: "macOS",
			OSVersion: pick("15.6.1", "26.1"), OSBuild: pick("24G90", "25B78"), CPUBrand: "Apple M2 Pro", CPUCores: 12,
			RAMBytes: 32 << 30, Architecture: "arm64", SpectraVersion: pick("0.9.0", "0.9.1"),
			Memory: memstate.MemoryState{
				PhysicalBytes: 32 << 30, CompressorOccupied: 1 << 30, CompressorStored: 3 << 30,
				Swap:          memstate.SwapUsage{UsedBytes: 512 << 20},
				PressureLevel: memstate.PressureNormal, CollectedAt: at,
			},
			TimeMachine: timemachine.TimeMachineState{
				Destinations:   []timemachine.TMDestination{{ID: "dest-1"}, {Name: "Offsite"}, {MountPoint: "/Volumes/Backup"}},
				LocalSnapshots: []timemachine.TMLocalSnapshot{{Name: "a"}, {Name: "b"}},
				CollectedAt:    at,
			},
		},
		Apps: []detect.Result{
			{Path: "/Applications/Slack.app", BundleID: "com.tinyspeck.slackmacgap", AppVersion: "4.40.0", TeamID: "BQR82RBBHL", HardenedRuntime: true, GatekeeperStatus: "accepted"},
			{Path: "/Applications/Xcode.app", BundleID: "com.apple.dt.Xcode", AppVersion: "16.1", TeamID: "59GAB85EFG"},
			{Path: "/Applications/Path Only.app", AppVersion: "1.0"},
			{Path: "/Applications/Old Tool.app", BundleID: "com.example.oldtool", AppVersion: "0.9"},
			{Path: "/Applications/Unknown.app", BundleID: "com.example.unknown", AppVersion: "1.0", GatekeeperStatus: "accepted"},
		},
		Toolchains: toolchain.Toolchains{
			JDKs: []toolchain.JDKInstall{
				{VersionMajor: 17, VersionPatch: 5, Vendor: "Temurin", Source: pick("brew", "sdkman"), Path: "/jdk/17-" + pick("brew", "sdkman")},
				{VersionMajor: 21, VersionPatch: 1, Vendor: "Temurin", Source: "brew", Path: "/jdk/21.0.1"},
				{VersionMajor: 11, VersionPatch: 22, Vendor: "Zulu", Source: "system", Path: "/jdk/11"},
			},
			Brew: toolchain.BrewInventory{Formulae: []toolchain.BrewFormula{
				{Name: "git", Version: pick("2.46.0", "2.47.0")}, {Name: "wget", Version: "1.21"}, {Name: "curl", Version: "8.1"},
			}},
			Node:   []toolchain.RuntimeInstall{{Version: pick("20.11.0", "22.1.0"), Source: "nvm", Active: true}, {Version: "18.0.0", Source: "nvm"}},
			Python: []toolchain.RuntimeInstall{{Version: "3.12.1", Source: "pyenv", Active: !b}},
			Env:    toolchain.EnvSnapshot{PathDirs: []string{"/usr/local/bin", "/usr/bin", "/bin", "/opt/gone"}},
		},
		Network: netstate.State{
			VPNActive:      b,
			ListeningPorts: []netstate.ListeningPort{{Port: 5432, Proto: "tcp"}, {Port: 8080, Proto: "tcp"}, {Port: 53, Proto: "udp"}},
		},
		SystemLimits: syslimits.SystemLimits{PTY: syslimits.ResourceUsage{Pct: 40.04}, Files: syslimits.ResourceUsage{Pct: 30}, Procs: syslimits.ResourceUsage{Pct: 0.25}},
		Sysctls:      map[string]string{"kern.maxfiles": pick("245760", "524288"), "hw.ncpu": "12", "kern.removed": "1"},
		Updates: updates.Result{History: updates.InstallHistory{Entries: []updates.InstallEntry{
			ctDiffInstall("Tool", "1.0", "Apple", "2026-11-18T14:12:01Z"),
		}}},
	}
	if b {
		s.Apps = []detect.Result{
			{Path: "/Applications/Slack.app", BundleID: "com.tinyspeck.slackmacgap", AppVersion: "4.41.105", TeamID: "NEWTEAM", HardenedRuntime: false, GatekeeperStatus: "rejected"},
			{Path: "/Applications/Xcode.app", BundleID: "com.apple.dt.Xcode", AppVersion: "16.1", TeamID: "59GAB85EFG"},
			{Path: "/Applications/Path Only.app", AppVersion: "2.0"},
			{Path: "/Applications/Zed.app", BundleID: "dev.zed.Zed", AppVersion: "0.1"},
			{Path: "/Applications/Unknown.app", BundleID: "com.example.unknown", AppVersion: "1.0", GatekeeperStatus: ""},
		}
		s.Toolchains.JDKs[1] = toolchain.JDKInstall{VersionMajor: 21, VersionPatch: 2, Vendor: "Temurin", Source: "brew", Path: "/jdk/21.0.2"}
		s.Toolchains.JDKs = s.Toolchains.JDKs[:2]
		s.Toolchains.Brew.Formulae = []toolchain.BrewFormula{{Name: "git", Version: "2.47.0"}, {Name: "wget", Version: "1.21"}, {Name: "jq", Version: "1.7"}}
		s.Toolchains.Go = []toolchain.RuntimeInstall{{Version: "1.26.6", Source: "brew", Active: true}}
		s.Toolchains.Env.PathDirs = []string{"/opt/homebrew/bin", "/usr/bin", "/usr/local/bin", "/bin"}
		s.Network.ListeningPorts = []netstate.ListeningPort{{Port: 5432, Proto: "tcp"}, {Port: 9090, Proto: "tcp"}, {Port: 3000, Proto: "tcp"}}
		s.SystemLimits = syslimits.SystemLimits{PTY: syslimits.ResourceUsage{Pct: 40.0}, Files: syslimits.ResourceUsage{Pct: 45.5}, Procs: syslimits.ResourceUsage{Pct: 0.35}}
		s.Sysctls = map[string]string{"kern.maxfiles": "524288", "hw.ncpu": "12", "kern.added": "2"}
		s.Host.Memory.CompressorOccupied, s.Host.Memory.Swap.UsedBytes, s.Host.Memory.PressureLevel = 2<<30, 1<<30, memstate.PressureWarning
		s.Host.TimeMachine.Destinations = []timemachine.TMDestination{{ID: "dest-1"}, {ID: "dest-2"}}
		s.Host.TimeMachine.LocalSnapshots = []timemachine.TMLocalSnapshot{{Name: "a"}, {Name: "c"}}
		s.Updates.History.Entries = append(s.Updates.History.Entries,
			ctDiffInstall("ExampleTool", "1.2.3", "3rd Party", "2026-11-22T10:00:00-06:00", "com.example.tool.pkg"),
			ctDiffInstall("Other", "", "", "2026-11-22T17:00:00+05:30"),
			ctDiffInstall("Same Instant", "9", "Apple", "2026-11-18T09:12:01-05:00"),
		)
	}
	j, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(j)
}

// ctDiffSeed is a database holding both diff snapshots, a snapshot whose blob
// is JSON null (a zero snapshot to Go's decoder) and one with no blob.
func ctDiffSeed(t *testing.T) *ctSnapshotSeed {
	t.Helper()
	mac := "00000000-0000-4000-8000-0000000000AA"
	row := func(id, at, kind, name, blob string) ctSnapshotSeedRow {
		return ctSnapshotSeedRow{ID: id, MachineUUID: mac, TakenAt: at, Kind: kind, Name: name, SpectraVer: "0.9.0", Hostname: "build-mac", OSName: "macOS", OSVersion: "15.6.1", SnapshotJSON: blob}
	}
	return &ctSnapshotSeed{Snapshots: []ctSnapshotSeedRow{
		row("snap-hist-a", "2026-11-20T09:00:00Z", "baseline", "before-upgrade", ctDiffSnapshot(t, "a")),
		row("snap-hist-b", "2026-11-23T09:00:00Z", "live", "", ctDiffSnapshot(t, "b")),
		row("snap-hist-null", "2026-11-22T09:00:00Z", "live", "", "null"),
		row("snap-hist-bare", "2026-11-21T09:00:00Z", "baseline", "bare", ""),
	}}
}

// ctDiffWrongTypeSeed is ctDiffSeed plus two snapshots, older than the
// rest, whose blobs hold a field of the wrong type: the top-level id, and a
// field nested in a full snapshot.
func ctDiffWrongTypeSeed(t *testing.T) *ctSnapshotSeed {
	t.Helper()
	seed := ctDiffSeed(t)
	nested := strings.Replace(ctDiffSnapshot(t, "a"), `"cpu_cores":12`, `"cpu_cores":"12"`, 1)
	if !strings.Contains(nested, `"cpu_cores":"12"`) {
		t.Fatal("ctDiffSnapshot no longer records host.cpu_cores")
	}
	row := seed.Snapshots[0]
	row.ID, row.TakenAt, row.Kind, row.Name, row.SnapshotJSON = "snap-hist-badid", "2026-11-18T09:00:00Z", "live", "", `{"id":5}`
	nestedRow := row
	nestedRow.ID, nestedRow.TakenAt, nestedRow.Kind, nestedRow.Name, nestedRow.SnapshotJSON = "snap-hist-badcores", "2026-11-19T09:00:00Z", "baseline", "bad-cores", nested
	seed.Snapshots = append(append([]ctSnapshotSeedRow(nil), seed.Snapshots...), row, nestedRow)
	return seed
}

// ctDiffLive is the capture a `live` operand stands for: the B snapshot as of now.
func ctDiffLive(t *testing.T) (snapshot.Snapshot, string) {
	t.Helper()
	var s snapshot.Snapshot
	blob := ctDiffSnapshot(t, "b")
	if err := json.Unmarshal([]byte(blob), &s); err != nil {
		t.Fatal(err)
	}
	s.ID, s.Kind, s.TakenAt = "snap-live-now", snapshot.KindLive, ctSnapshotTime(t, contractProcNow)
	s.Host.OSVersion = "26.2"
	s.Network.VPNActive = false
	out, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return s, string(out)
}

func TestContractDiffCases(t *testing.T) {
	live, liveJSON := ctDiffLive(t)
	seed := ctDiffSeed(t)
	wrongType := ctDiffWrongTypeSeed(t)
	a, b := "snap-hist-a", "snap-hist-b"
	runs := []struct {
		name string
		home string
		seed *ctSnapshotSeed
		args []string
	}{
		{"text", ctHistoryHome, seed, []string{"diff", a, b}},
		{"json", ctHistoryHome, seed, []string{"diff", "--json", a, b}},
		{"json-reversed", ctHistoryHome, seed, []string{"diff", b, a, "-json"}},
		{"snapshot-text", ctHistoryHome, seed, []string{"snapshot", "diff", a, b}},
		{"identical-text", ctHistoryHome, seed, []string{"diff", a, a}},
		{"identical-json", ctHistoryHome, seed, []string{"diff", "-json", b, b}},
		{"null-blob-text", ctHistoryHome, seed, []string{"diff", "snap-hist-null", a}},
		{"null-blob-json", ctHistoryHome, seed, []string{"diff", "--json", "snap-hist-null", "snap-hist-null"}},
		{"baseline-newest-text", ctHistoryHome, seed, []string{"diff", "baseline", b}},
		{"baseline-by-name-json", ctHistoryHome, seed, []string{"diff", "--json", "baseline", "before-upgrade", b}},
		{"baseline-live-text", ctHistoryHome, seed, []string{"diff", "baseline", "before-upgrade", "live"}},
		{"baseline-live-json", ctHistoryHome, seed, []string{"diff", "--json", "baseline", a}},
		{"live-text", ctHistoryHome, seed, []string{"diff", b, "live"}},
		{"live-live-json", ctHistoryHome, seed, []string{"diff", "--json", "live", "live"}},
		{"since-text", ctHistoryHome, seed, []string{"diff", "--since", "48h"}},
		{"since-json", ctHistoryHome, seed, []string{"diff", "--json", "--since=30h"}},
		{"since-none-older", ctHistoryHome, seed, []string{"diff", "--since", "2400h"}},
		{"no-blob", ctHistoryHome, seed, []string{"diff", a, "snap-hist-bare"}},
		{"wrong-type-id", ctHistoryHome, wrongType, []string{"diff", "snap-hist-badid", a}},
		{"wrong-type-nested", ctHistoryHome, wrongType, []string{"diff", "--json", a, "snap-hist-badcores"}},
		{"wrong-type-baseline", ctHistoryHome, wrongType, []string{"diff", "baseline", "bad-cores", b}},
		{"not-found", ctHistoryHome, seed, []string{"diff", a, "snap-missing"}},
		{"usage", ctHistoryHome, seed, []string{"diff", a}},
		{"flag-help", ctHistoryHome, seed, []string{"diff", "-h"}},
		{"flag-unknown", ctHistoryHome, seed, []string{"diff", "--nope"}},
		{"no-home", "", nil, []string{"diff", a, b}},
	}
	for _, r := range runs {
		t.Run(r.name, func(t *testing.T) {
			c := contracttest.New(t, "diff", r.name)
			defer withContractLocal(t)()
			ctHistorySetup(t, r.home, r.seed, nil)
			orig := collectLiveSnapshot
			defer func() { collectLiveSnapshot = orig }()
			collectLiveSnapshot = func(context.Context) *snapshot.Snapshot { return &live }
			in := ctHistoryInput(r.home, r.seed, r.args)
			in["live_snapshot"] = liveJSON
			c.Input(t, in)
			deps := defaultSnapshotReadDeps()
			now := ctSnapshotTime(t, contractProcNow)
			deps.now = func() time.Time { return now }
			args := r.args[1:]
			if args[0] == "diff" { // `snapshot diff`
				args = args[1:]
			}
			var code int
			stdout, stderr := captureStdio(t, func() { code = runSnapshotDiffWithIO(args, os.Stdout, os.Stderr, deps) })
			c.Expect(t, stdout, code)
			expectStderr(t, c, stderr)
		})
	}
}

// ---- baseline -------------------------------------------------------------

func TestContractBaselineCases(t *testing.T) {
	full := ctSnapshotStore(t)
	runs := []struct {
		name string
		home string
		seed *ctSnapshotSeed
		args []string
	}{
		{"list-json", ctHistoryHome, full, []string{"baseline", "list", "--json"}},
		{"list-text", ctHistoryHome, full, []string{"baseline", "list"}},
		{"list-none-json", ctHistoryHome, ctSnapshotLiveOnly(), []string{"baseline", "list", "-json"}},
		{"list-none-text", ctHistoryHome, ctSnapshotLiveOnly(), []string{"baseline", "list"}},
		{"drop", ctHistoryHome, full, []string{"baseline", "drop", "snap-20261122T100000Z-0004"}},
		{"drop-not-found", ctHistoryHome, full, []string{"baseline", "drop", "snap-missing"}},
		{"drop-live", ctHistoryHome, full, []string{"baseline", "drop", "snap-20261123T080000Z-0005"}},
		{"drop-usage", ctHistoryHome, full, []string{"baseline", "drop"}},
		{"usage", ctHistoryHome, full, []string{"baseline"}},
		{"usage-unknown", ctHistoryHome, full, []string{"baseline", "show"}},
		{"list-flag-help", ctHistoryHome, full, []string{"baseline", "list", "-h"}},
		{"list-no-home", "", nil, []string{"baseline", "list"}},
	}
	for _, r := range runs {
		t.Run(r.name, func(t *testing.T) {
			c := contracttest.New(t, "baseline", r.name)
			defer withContractLocal(t)()
			ctHistorySetup(t, r.home, r.seed, nil)
			c.Input(t, ctHistoryInput(r.home, r.seed, r.args))
			var code int
			stdout, stderr := captureStdio(t, func() { code = dispatch(r.args) })
			c.Expect(t, stdout, code)
			expectStderr(t, c, stderr)
		})
	}
}

// ---- bisect ---------------------------------------------------------------

// ctBisectBlob is a snapshot whose only app is signed (team set) or not.
func ctBisectBlob(t *testing.T, id, takenAt, host, uuid, team, version string, extra ...detect.Result) string {
	t.Helper()
	// The zone it was taken in stays on the blob, and shows in the bisect text.
	at, err := time.Parse(time.RFC3339, takenAt)
	if err != nil {
		t.Fatal(err)
	}
	s := snapshot.Snapshot{
		ID: id, TakenAt: at, Kind: snapshot.KindLive,
		Host: snapshot.HostInfo{Hostname: host, MachineUUID: uuid, OSName: "macOS", OSVersion: "15.6.1", Architecture: "arm64"},
		Apps: append([]detect.Result{{Path: "/Applications/Foo.app", BundleID: "com.x.foo", TeamID: team, AppVersion: version, HardenedRuntime: true}}, extra...),
	}
	j, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(j)
}

// ctBisectSeed is two hosts: build-mac, whose app loses its signature in the
// third snapshot (with a blobless and a corrupt row in the series that the
// loader skips), and ci-runner, whose app was never signed.
func ctBisectSeed(t *testing.T) *ctSnapshotSeed {
	t.Helper()
	mac, ci := "00000000-0000-4000-8000-0000000000AA", "0123456789abcdef0123456789abcdef"
	row := func(id, at, uuid, host, blob string) ctSnapshotSeedRow {
		return ctSnapshotSeedRow{ID: id, MachineUUID: uuid, TakenAt: at, Kind: "live", SpectraVer: "0.9.0", Hostname: host, OSName: "macOS", OSVersion: "15.6.1", SnapshotJSON: blob}
	}
	return &ctSnapshotSeed{Snapshots: []ctSnapshotSeedRow{
		row("snap-1", "2026-11-20T09:00:00Z", mac, "build-mac", ctBisectBlob(t, "snap-1", "2026-11-20T09:00:00Z", "build-mac", mac, "TEAM1", "2.1")),
		row("snap-2", "2026-11-21T09:00:00Z", mac, "build-mac", ctBisectBlob(t, "snap-2", "2026-11-21T09:00:00Z", "build-mac", mac, "TEAM1", "2.1")),
		row("snap-2b", "2026-11-21T12:00:00Z", mac, "build-mac", ""),
		row("snap-2c", "2026-11-21T15:00:00Z", mac, "build-mac", "[1,2]"),
		row("snap-3", "2026-11-22T09:00:00-06:00", mac, "build-mac", ctBisectBlob(t, "snap-3", "2026-11-22T09:00:00-06:00", "build-mac", mac, "", "2.2",
			detect.Result{Path: "/Applications/Bar.app", BundleID: "com.x.bar", TeamID: "T2", AppVersion: "1.0"})),
		row("snap-4", "2026-11-23T09:00:00Z", mac, "build-mac", ctBisectBlob(t, "snap-4", "2026-11-23T09:00:00Z", "build-mac", mac, "", "2.2")),
		row("ci-1", "2026-11-22T09:00:00Z", ci, "ci-runner", ctBisectBlob(t, "ci-1", "2026-11-22T09:00:00Z", "ci-runner", ci, "", "1.0")),
		row("ci-2", "2026-11-23T09:00:00Z", ci, "ci-runner", ctBisectBlob(t, "ci-2", "2026-11-23T09:00:00Z", "ci-runner", ci, "", "1.0")),
	}}
}

func TestContractBisectCases(t *testing.T) {
	both := ctBisectSeed(t)
	macOnly := &ctSnapshotSeed{}
	for _, r := range both.Snapshots {
		if r.Hostname == "build-mac" {
			macOnly.Snapshots = append(macOnly.Snapshots, r)
		}
	}
	// An unsigned snapshot between snap-2 and snap-3 whose blob has a field of
	// the wrong type: the loader skips it, so the change still lands on snap-3.
	wrongType := &ctSnapshotSeed{Snapshots: append([]ctSnapshotSeedRow(nil), macOnly.Snapshots...)}
	mac := macOnly.Snapshots[0].MachineUUID
	badBlob := strings.Replace(ctBisectBlob(t, "snap-2d", "2026-11-21T18:00:00Z", "build-mac", mac, "", "2.2"), `"os_version":"15.6.1"`, `"os_version":15.6`, 1)
	if !strings.Contains(badBlob, `"os_version":15.6`) {
		t.Fatal("ctBisectBlob no longer records host.os_version")
	}
	badRow := macOnly.Snapshots[0]
	badRow.ID, badRow.TakenAt, badRow.SnapshotJSON = "snap-2d", "2026-11-21T18:00:00Z", badBlob
	wrongType.Snapshots = append(wrongType.Snapshots, badRow)
	runs := []struct {
		name string
		home string
		seed *ctSnapshotSeed
		args []string
	}{
		{"found-text", ctHistoryHome, macOnly, []string{"bisect", "app-unsigned"}},
		{"wrong-type-skipped-text", ctHistoryHome, wrongType, []string{"bisect", "app-unsigned"}},
		{"wrong-type-skipped-json", ctHistoryHome, wrongType, []string{"bisect", "--json", "app-unsigned"}},
		{"found-json", ctHistoryHome, both, []string{"bisect", "--json", "--host", "build-mac", "app-unsigned"}},
		{"found-hardened-text", ctHistoryHome, macOnly, []string{"bisect", "app-no-hardened-runtime"}},
		{"already-firing-text", ctHistoryHome, both, []string{"bisect", "--host=ci-runner", "app-unsigned"}},
		{"already-firing-json", ctHistoryHome, both, []string{"bisect", "-json", "-host", "ci-runner", "app-unsigned"}},
		{"clean-text", ctHistoryHome, macOnly, []string{"bisect", "fd-pressure"}},
		{"clean-json", ctHistoryHome, macOnly, []string{"bisect", "--json", "fd-pressure"}},
		{"multiple-hosts", ctHistoryHome, both, []string{"bisect", "app-unsigned"}},
		{"unknown-host", ctHistoryHome, both, []string{"bisect", "--host", "nope", "app-unsigned"}},
		{"unknown-rule", ctHistoryHome, macOnly, []string{"bisect", "no-such-rule"}},
		{"empty-store", ctHistoryHome, nil, []string{"bisect", "app-unsigned"}},
		{"no-home", "", nil, []string{"bisect", "app-unsigned"}},
		{"usage-none", ctHistoryHome, macOnly, []string{"bisect"}},
		{"usage-two", ctHistoryHome, macOnly, []string{"bisect", "app-unsigned", "fd-pressure"}},
		{"flag-help", ctHistoryHome, macOnly, []string{"bisect", "-h"}},
		{"flag-unknown", ctHistoryHome, macOnly, []string{"bisect", "--nope", "app-unsigned"}},
	}
	for _, r := range runs {
		t.Run(r.name, func(t *testing.T) {
			c := contracttest.New(t, "bisect", r.name)
			defer withContractLocal(t)()
			ctHistorySetup(t, r.home, r.seed, nil)
			c.Input(t, ctHistoryInput(r.home, r.seed, r.args))
			var code int
			stdout, stderr := captureStdio(t, func() { code = dispatch(r.args) })
			c.Expect(t, stdout, code)
			expectStderr(t, c, stderr)
		})
	}
}

// ---- anomalies ------------------------------------------------------------

// ctAnomaliesMetrics is one process a minute for 8 minutes: 8123 spikes to
// 2 GB, 4001 drops to a tenth, 77 is flat, 55 is too young, and 9001 spikes
// but is no longer running.
func ctAnomaliesMetrics() []ctHistoryMetric {
	series := map[int][]int64{
		8123: {600_000, 610_000, 595_000, 605_000, 600_000, 615_000, 590_000, 2_100_000},
		4001: {900_000, 910_000, 905_000, 895_000, 900_000, 902_000, 898_000, 90_000},
		77:   {50_000, 50_000, 50_000, 50_000, 50_000, 50_000, 50_000, 50_000},
		55:   {10_000, 700_000},
		9001: {2_000, 2_100, 1_900, 2_050, 1_950, 2_000, 2_020, 120_000},
	}
	var out []ctHistoryMetric
	for _, pid := range []int{8123, 4001, 77, 55, 9001} {
		for i, v := range series[pid] {
			at := time.Date(2026, 11, 23, 9, 50+i, 0, 0, time.UTC).Format(time.RFC3339)
			out = append(out, ctHistoryMetric{PID: pid, MinuteAt: at, AvgRSSKiB: v})
		}
	}
	return out
}

func ctAnomaliesRows() []contractProcRow {
	return []contractProcRow{
		{1, 0, 0.6, 20480, 420000, 0, "root", 72 * time.Hour, "/sbin/launchd", "/sbin/launchd"},
		{8123, 1, 3.1, 2_100_000, 433000000, 501, "user", 3 * time.Hour, "com.corp.helper --serve", ""},
		{4001, 1, 0.4, 90_000, 410000000, 501, "user", 2 * time.Hour, "/usr/local/bin/worker", ""},
		{77, 1, 0.1, 50_000, 410000000, 501, "user", 2 * time.Hour, "/usr/sbin/idle-thing", ""},
		{55, 1, 0.2, 700_000, 410000000, 501, "user", time.Hour, "/bin/short-lived --task", ""},
	}
}

func TestContractAnomaliesCases(t *testing.T) {
	metrics := ctAnomaliesMetrics()
	type run struct {
		name    string
		os      hostos.Kind
		home    string
		metrics []ctHistoryMetric
		db      bool
		args    []string
	}
	runs := []run{
		{"text", hostos.Darwin, ctHistoryHome, metrics, true, []string{"anomalies"}},
		{"json", hostos.Darwin, ctHistoryHome, metrics, true, []string{"anomalies", "--json"}},
		{"text-low-z", hostos.Darwin, ctHistoryHome, metrics, true, []string{"anomalies", "-z", "1.5", "-min-samples", "2"}},
		{"json-low-z", hostos.Darwin, ctHistoryHome, metrics, true, []string{"anomalies", "-json", "-z=1.5", "--min-samples=3"}},
		{"text-clean", hostos.Darwin, ctHistoryHome, metrics, true, []string{"anomalies", "-z", "1000"}},
		{"json-clean", hostos.Darwin, ctHistoryHome, metrics, true, []string{"anomalies", "--json", "-z", "1000"}},
		{"text-linux", hostos.Linux, ctHistoryHome, linuxMetrics(), true, []string{"anomalies", "-z", "1.5"}},
		{"empty-store", hostos.Darwin, ctHistoryHome, nil, true, []string{"anomalies"}},
		{"no-home", hostos.Darwin, "", nil, false, []string{"anomalies"}},
		{"bad-z-zero", hostos.Darwin, ctHistoryHome, metrics, true, []string{"anomalies", "-z", "0"}},
		{"bad-z-negative", hostos.Darwin, ctHistoryHome, metrics, true, []string{"anomalies", "-z", "-2"}},
		{"bad-z-nan", hostos.Darwin, ctHistoryHome, metrics, true, []string{"anomalies", "-z", "NaN"}},
		{"bad-min-samples", hostos.Darwin, ctHistoryHome, metrics, true, []string{"anomalies", "--min-samples", "1"}},
		{"flag-help", hostos.Darwin, ctHistoryHome, metrics, true, []string{"anomalies", "-h"}},
		{"flag-unknown", hostos.Darwin, ctHistoryHome, metrics, true, []string{"anomalies", "--nope"}},
		{"flag-bad-float", hostos.Darwin, ctHistoryHome, metrics, true, []string{"anomalies", "-z", "many"}},
	}
	for _, r := range runs {
		t.Run(r.name, func(t *testing.T) {
			c := contracttest.New(t, "anomalies", r.name)
			defer withContractLocal(t)()
			var env *contractProcEnv
			if r.os == hostos.Linux {
				env = contractProcLinuxEnv(t, c)
			} else {
				env = contractProcDarwinEnv(t, ctAnomaliesRows(), nil)
			}
			if r.db {
				// An empty store: a database with no metrics rows.
				ctHistorySetup(t, r.home, &ctSnapshotSeed{}, r.metrics)
			} else {
				ctHistorySetup(t, r.home, nil, nil)
			}
			in := env.input
			for k, v := range ctHistoryInput(r.home, nil, r.args) {
				in[k] = v
			}
			in["seed"] = nil
			in["metrics"] = r.metrics
			c.Input(t, in)
			restore := hostos.SetForTest(env.os)
			defer restore()
			names := func() map[int]string {
				out := map[int]string{}
				for _, p := range process.CollectAll(context.Background(), env.opts) {
					out[p.PID] = p.Command
				}
				return out
			}
			var code int
			stdout, stderr := captureStdio(t, func() { code = runAnomaliesWithIO(r.args[1:], os.Stdout, os.Stderr, defaultMetricsLoader, names) })
			c.Expect(t, stdout, code)
			expectStderr(t, c, stderr)
			env.rec.Save(t, c)
		})
	}
}

// linuxMetrics is a spike for pid 101 and a drop for pid 102 of the Linux fixture tree.
func linuxMetrics() []ctHistoryMetric {
	series := []struct {
		pid  int
		vals []int64
	}{
		{101, []int64{24_576, 24_600, 24_550, 24_580, 24_570, 24_590, 24_560, 900_000}},
		{102, []int64{102_400, 102_000, 102_500, 102_300, 102_100, 102_400, 102_200, 1_000}},
	}
	var out []ctHistoryMetric
	for _, s := range series {
		for i, v := range s.vals {
			at := time.Date(2026, 11, 23, 9, 50+i, 0, 0, time.UTC).Format(time.RFC3339)
			out = append(out, ctHistoryMetric{PID: s.pid, MinuteAt: at, AvgRSSKiB: v})
		}
	}
	return out
}

// ---- timeline -------------------------------------------------------------

// ctTimelineLog is `log show` output inside the windows the cases use: an
// error, a fault, a default-level line, a missing process and a closing count.
var ctTimelineLog = contractLogOutput(
	`{"timestamp":"2026-11-23 03:45:10.5-0600","messageType":"Error","processImagePath":"/usr/libexec/backupd","processID":123,"eventMessage":"fs_snapshot_list failed <disk3> & more"}`,
	`{"timestamp":"2026-11-23 03:50:00-0600","messageType":"Fault","processImagePath":"/System/Library/CoreServices/WindowServer","processID":88,"eventMessage":"gpu hang\tdetected\u001b[31m"}`,
	`{"timestamp":"2026-11-22 12:00:00-0600","messageType":"Default","processImagePath":"/bin/sh","processID":4,"eventMessage":"lower level"}`,
	`{"timestamp":"2026-11-23T09:58:00Z","logType":"fault","processImagePath":"","eventMessage":"from the log type"}`,
	`{"timestamp":"2026-11-23 03:30:00-0600","messageType":"Error","processImagePath":"/usr/sbin/a-process-with-a-very-long-name","eventMessage":null}`,
	`{"count":5,"finished":1}`,
)

// ctTimelineSources mirrors timeline.HostSources for macOS with the recorded runner
// behind the log and install-history sources.
func ctTimelineSources(t *testing.T, env *contractProcEnv) []timeline.Source {
	t.Helper()
	now := contractProcTime(t)
	run := func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
		res, err := env.rec.Run(ctx, proc.Cmd{Name: name, Args: args})
		if err != nil {
			return nil, nil, err
		}
		if res.ExitCode != 0 {
			return res.Stdout, res.Stderr, fmt.Errorf("exit status %d", res.ExitCode)
		}
		return res.Stdout, res.Stderr, nil
	}
	return []timeline.Source{
		timeline.ProcessStartSource{Procs: func(ctx context.Context) []process.Info { return process.CollectAll(ctx, env.opts) }},
		timeline.LogSource{Run: func(ctx context.Context, q logquery.Query) (logquery.Result, error) {
			q.Runner = logquery.RunnerFunc(run)
			q.Now = func() time.Time { return now }
			return logquery.Run(ctx, q)
		}, Now: func() time.Time { return now }},
		timeline.InstallSource{Fetch: func(ctx context.Context) ([]updates.InstallEntry, error) {
			out := func(ctx context.Context, name string, args ...string) ([]byte, error) {
				stdout, _, err := run(ctx, name, args...)
				return stdout, err
			}
			h, err := updates.CollectWith(ctx, out, func() time.Time { return now.In(time.Local) })
			return h.Entries, err
		}},
	}
}

func TestContractTimelineCases(t *testing.T) {
	type run struct {
		name    string
		os      hostos.Kind
		logExit int
		history int // system_profiler's exit status
		args    []string
	}
	runs := []run{
		{"darwin-text", hostos.Darwin, 0, 0, []string{"timeline", "--since", "48h"}},
		{"darwin-json", hostos.Darwin, 0, 0, []string{"timeline", "--json", "--since", "48h"}},
		{"darwin-default-window", hostos.Darwin, 0, 0, []string{"timeline"}},
		{"darwin-short-window-text", hostos.Darwin, 0, 0, []string{"timeline", "-since=30m"}},
		{"darwin-empty-window-json", hostos.Darwin, 0, 0, []string{"timeline", "--json", "--since", "1s"}},
		{"darwin-empty-window-text", hostos.Darwin, 0, 0, []string{"timeline", "--since", "1s"}},
		{"darwin-log-fails", hostos.Darwin, 1, 0, []string{"timeline", "--since", "48h"}},
		{"darwin-history-fails", hostos.Darwin, 0, 1, []string{"timeline", "--json", "--since", "48h"}},
		{"linux-text", hostos.Linux, 0, 0, []string{"timeline", "--since", "87600h"}},
		{"linux-json", hostos.Linux, 0, 0, []string{"timeline", "--json", "--since", "87600h"}},
		{"linux-empty-window", hostos.Linux, 0, 0, []string{"timeline", "--since", "1s"}},
		{"since-zero", hostos.Darwin, 0, 0, []string{"timeline", "--since", "0"}},
		{"since-negative", hostos.Darwin, 0, 0, []string{"timeline", "--since=-5m"}},
		{"extra-argument", hostos.Darwin, 0, 0, []string{"timeline", "extra"}},
		{"linux-since-zero", hostos.Linux, 0, 0, []string{"timeline", "--since", "0s"}},
		{"flag-help", hostos.Darwin, 0, 0, []string{"timeline", "-h"}},
		{"flag-unknown", hostos.Darwin, 0, 0, []string{"timeline", "--nope"}},
		{"flag-bad-duration", hostos.Darwin, 0, 0, []string{"timeline", "--since", "soon"}},
	}
	rows := contractProcDarwinRows()
	for _, r := range runs {
		t.Run(r.name, func(t *testing.T) {
			c := contracttest.New(t, "timeline", r.name)
			defer withContractLocal(t)()
			t.Setenv("SPECTRA_DEBUG", "")
			var env *contractProcEnv
			if r.os == hostos.Linux {
				env = contractProcLinuxEnv(t, c)
			} else {
				env = contractProcDarwinEnv(t, rows, contractProcDarwinDetails())
				fake := env.rec.Inner.(*proc.Fake)
				fake.On(proc.MatchPrefix("/usr/bin/log", "show"), ctExit(r.logExit, ctTimelineLog, ""))
				fake.OnExact("system_profiler", []string{"-xml", "SPInstallHistoryDataType"}, ctExit(r.history, contractInstallHistory, ""))
			}
			restoreOS := hostos.SetForTest(env.os)
			defer restoreOS()
			orig := timelineHost
			defer func() { timelineHost = orig }()
			now := contractProcTime(t)
			timelineHost.now = func() time.Time { return now }
			timelineHost.sources = func(kind hostos.Kind, _ func() time.Time) ([]timeline.Source, string) {
				if env.os == hostos.Linux {
					return timeline.HostSources(kind, env.opts, func() time.Time { return now })
				}
				return ctTimelineSources(t, env), ""
			}
			in := env.input
			in["args"] = r.args
			c.Input(t, in)
			var code int
			stdout, stderr := captureStdio(t, func() { code = dispatch(r.args) })
			c.Expect(t, stdout, code)
			expectStderr(t, c, stderr)
			env.rec.Save(t, c)
		})
	}
}
