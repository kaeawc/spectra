package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/idgen"
	"github.com/kaeawc/spectra/internal/snapshot"
)

// The cross-implementation fixtures live with the Rust store (crates/store). Both builds write
// the same seed (xdbSeed here, its port in crates/store/src/store/tests/xdb.rs) and both read
// each other's database into the same dump, checked in as xdb-reads.txt.
var xdbUpdate = flag.Bool("xdb-update", false, "rewrite crates/store/tests/fixtures/go-written.db and xdb-reads.txt")

const xdbFixtures = "../../crates/store/tests/fixtures"

func xdbTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		panic(err)
	}
	return t
}

// xdbSeed writes the fixture's rows through the store API.
func xdbSeed(ctx context.Context, db *DB) error {
	a := SnapshotInput{
		ID: "snap-a", MachineUUID: "UUID-A", TakenAt: xdbTime("2026-11-20T09:00:00.123456789Z"), Kind: "live", SpectraVer: "v1",
		Hostname: "a.local", OSName: "macOS", OSVersion: "26.1", OSBuild: "25B78", CPUBrand: "Apple M4", CPUCores: 10,
		RAMBytes: 32 << 30, Architecture: "arm64",
		Apps: []AppInput{{
			BundleID: "com.example.Foo", AppName: "Foo", AppPath: "/Applications/Foo.app", UI: "Electron", Runtime: "Node+Chromium",
			Packaging: "Squirrel", Confidence: "high", AppVersion: "1.2.3", Architectures: []string{"arm64", "x86_64"},
			ResultJSON: json.RawMessage(`{"Path":"/Applications/Foo.app","UI":"Electron"}`),
		}},
		SnapshotJSON: []byte(`{"id":"snap-a","taken_at":"2026-11-20T09:00:00.123456789Z","kind":"live","note":"<&>"}`),
	}
	b := a
	b.ID, b.TakenAt, b.Kind, b.Name, b.SnapshotJSON = "snap-b", xdbTime("2026-11-20T09:30:00Z"), "baseline", "pre-incident", nil
	b.Apps = []AppInput{{AppName: "Bar", AppPath: "/Applications/Bar.app", UI: "AppKit"}}
	c := SnapshotInput{
		ID: "snap-c", MachineUUID: "UUID-B", TakenAt: xdbTime("2026-11-19T08:00:00Z"), Kind: "live", Tag: "auto",
		Hostname: "b.local", OSName: "Ubuntu", OSVersion: "24.04", Architecture: "amd64",
		SnapshotJSON: []byte(`{"id":"snap-c"}`),
	}
	rows := SnapshotRows{
		Processes: []ProcessSnapshotRow{
			{PID: 412, PPID: 1, Command: "Foo", RSSKiB: 184320, CPUPct: 1.25, AppPath: "/Applications/Foo.app"},
			{PID: 1, Command: "launchd", RSSKiB: 4096},
		},
		LoginItems:   []LoginItemRow{{BundleID: "com.example.Foo", PlistPath: "/Library/LaunchAgents/com.example.Foo.plist", Label: "com.example.Foo", Scope: "user", RunAtLoad: true, KeepAlive: true}},
		GrantedPerms: []GrantedPermRow{{BundleID: "com.example.Foo", Service: "kTCCServiceCamera"}, {BundleID: "com.example.Foo", Service: "kTCCServiceMicrophone"}},
	}
	if err := db.SaveSnapshotWithRows(ctx, a, rows); err != nil {
		return err
	}
	for _, s := range []SnapshotInput{b, c} {
		if err := db.SaveSnapshot(ctx, s); err != nil {
			return err
		}
	}
	ids, err := db.UpsertIssues(ctx, "UUID-A", "snap-a", []FindingInput{
		{RuleID: "app-unsigned", Subject: "Foo", Severity: "medium", Message: "not signed", Fix: "sign it"},
		{RuleID: "jvm-heap", Subject: "PID 42", Severity: "high", Message: "old gen 95%"},
	})
	if err != nil {
		return err
	}
	if err := db.UpdateIssueStatus(ctx, ids[0], IssueAcknowledged); err != nil {
		return err
	}
	if _, err := db.RecordAppliedFix(ctx, AppliedFixInput{IssueID: ids[1], AppliedBy: "user", Command: "kill 42", Output: "ok", ExitCode: 1}); err != nil {
		return err
	}
	if err := db.SaveProcessMetrics(ctx, []ProcessMetricRow{
		{PID: 412, MinuteAt: xdbTime("2026-11-20T09:00:00Z"), AvgRSSKiB: 1000, MaxRSSKiB: 1200, AvgCPUPct: 1.5, MaxCPUPct: 2.25, SampleCount: 30},
		{PID: 412, MinuteAt: xdbTime("2026-11-20T09:01:00Z"), AvgRSSKiB: 2000, MaxRSSKiB: 2400, AvgCPUPct: 2.5, MaxCPUPct: 3, SampleCount: 60},
	}); err != nil {
		return err
	}
	if err := db.SaveAppChurn(ctx, []AppChurnRow{
		{MinuteAt: xdbTime("2026-11-20T09:00:00Z"), AppPath: "/Applications/Foo.app", Spawns: 3, Exits: 1},
		{MinuteAt: xdbTime("2026-11-20T09:01:00Z"), AppPath: "/Applications/Foo.app", Spawns: 1, Exits: 2, FailedSpawns: 1},
	}); err != nil {
		return err
	}
	start := xdbTime("2026-11-20T08:00:00Z")
	if err := db.SaveJVMSamples(ctx, []snapshot.JVMSample{
		{PID: 42, ProcStart: start, At: xdbTime("2026-11-20T09:00:00.5Z"), OldGenPct: 55.5, FGC: 3, FGCT: 1.25, HeapMB: 256, NMTCommittedKiB: map[string]int64{"Thread": 2048, "Class": 1024}},
		{PID: 42, ProcStart: start, At: xdbTime("2026-11-20T09:01:00Z"), NMTOnly: true, NMTCommittedKiB: map[string]int64{"Internal": 10}},
	}); err != nil {
		return err
	}
	if err := db.SaveFDSamples(ctx, []snapshot.FDSample{{PID: 42, ProcStart: start, At: xdbTime("2026-11-20T09:00:00.5Z"), OpenFDs: 77}}); err != nil {
		return err
	}
	if err := db.SaveHostSample(ctx, xdbTime("2026-11-20T09:00:00Z"), []byte(`{"cpu":1}`)); err != nil {
		return err
	}
	resolved := xdbTime("2026-11-20T09:10:00Z")
	for _, al := range []AlertRow{
		{ID: "al-1", Key: "load.high", Severity: "warn", Title: "high load", Detail: "load 12", State: "resolved", FiredAt: xdbTime("2026-11-20T09:05:00Z"), ResolvedAt: &resolved},
		{ID: "al-2", Key: "mem.low", Severity: "crit", Title: "low memory", Detail: "1 GiB free", State: "firing", FiredAt: xdbTime("2026-11-20T09:06:00Z")},
	} {
		if err := db.UpsertAlert(ctx, al); err != nil {
			return err
		}
	}
	return nil
}

func xdbG(f float64) string { return strconv.FormatFloat(f, 'g', -1, 64) }

func xdbT(t time.Time) string { return t.Format(time.RFC3339Nano) }

func xdbNMT(m map[string]int64) string {
	b, _ := json.Marshal(m)
	return string(b)
}

// xdbDump reads every row back through the store API, plus the raw text the time columns hold.
func xdbDump(ctx context.Context, db *DB) ([]string, error) {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	hosts, err := db.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		add("host %s|%s|%s|%s|%s|%s|%d|%d|%s|%s|%s|%d", h.MachineUUID, h.Hostname, h.OSName, h.OSVersion, h.OSBuild, h.CPUBrand,
			h.CPUCores, h.RAMBytes, h.Architecture, xdbT(h.FirstSeen), xdbT(h.LastSeen), h.SnapshotCount)
	}
	snaps, err := db.ListSnapshots(ctx, "")
	if err != nil {
		return nil, err
	}
	for _, s := range snaps {
		if err := xdbDumpSnapshot(ctx, db, s, add); err != nil {
			return nil, err
		}
	}
	byMachine, err := db.ListSnapshots(ctx, "UUID-B")
	if err != nil {
		return nil, err
	}
	add("machine UUID-B %d", len(byMachine))
	older, err := db.MostRecentSnapshotOlderThan(ctx, xdbTime("2026-11-20T09:15:00Z"))
	if err != nil {
		return nil, err
	}
	add("older %s", older.ID)
	if _, err := db.MostRecentSnapshotOlderThan(ctx, xdbTime("2026-01-01T00:00:00Z")); !errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("older than 2026-01-01: %w", err)
	}
	if err := xdbDumpIssues(ctx, db, add); err != nil {
		return nil, err
	}
	if err := xdbDumpSamples(ctx, db, add); err != nil {
		return nil, err
	}
	raw, err := xdbDumpRaw(db.db)
	if err != nil {
		return nil, err
	}
	return append(out, raw...), nil
}

func xdbDumpSnapshot(ctx context.Context, db *DB, s SnapshotRow, add func(string, ...any)) error {
	add("snapshot %s|%s|%s|%s|%s|%s|%s|%d", s.ID, s.MachineUUID, xdbT(s.TakenAt), s.Kind, s.Tag, s.Name, s.SpectraVer, s.AppCount)
	raw, err := db.GetSnapshotJSON(ctx, s.ID)
	if err != nil {
		return err
	}
	if raw == nil {
		add("json %s <nil>", s.ID)
	} else {
		add("json %s %s", s.ID, raw)
	}
	apps, err := db.GetSnapshotApps(ctx, s.ID)
	if err != nil {
		return err
	}
	for _, a := range apps {
		add("app %s|%s|%s|%s|%s|%s|%s|%s", s.ID, a.AppName, a.AppPath, a.UI, a.Runtime, a.Packaging, a.Confidence, a.AppVersion)
	}
	procs, err := db.GetSnapshotProcesses(ctx, s.ID)
	if err != nil {
		return err
	}
	for _, p := range procs {
		add("proc %s|%d|%d|%s|%d|%s|%s", s.ID, p.PID, p.PPID, p.Command, p.RSSKiB, xdbG(p.CPUPct), p.AppPath)
	}
	items, err := db.GetLoginItems(ctx, s.ID)
	if err != nil {
		return err
	}
	for _, li := range items {
		add("login %s|%s|%s|%s|%s|%t|%t|%t", li.SnapshotID, li.BundleID, li.PlistPath, li.Label, li.Scope, li.Daemon, li.RunAtLoad, li.KeepAlive)
	}
	perms, err := db.GetGrantedPerms(ctx, s.ID)
	if err != nil {
		return err
	}
	for _, p := range perms {
		add("perm %s|%s|%s", p.SnapshotID, p.BundleID, p.Service)
	}
	return nil
}

func xdbDumpIssues(ctx context.Context, db *DB, add func(string, ...any)) error {
	issues, err := db.ListIssues(ctx, "UUID-A", "")
	if err != nil {
		return err
	}
	for _, i := range issues {
		add("issue %s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s", i.ID, i.RuleID, i.MachineUUID, i.Subject, i.Severity, i.Message, i.Fix,
			i.Status, i.FirstSeenSnapshotID, i.LastSeenSnapshotID, xdbT(i.CreatedAt), xdbT(i.UpdatedAt))
		fixes, err := db.ListAppliedFixes(ctx, i.ID)
		if err != nil {
			return err
		}
		for _, f := range fixes {
			add("fix %s|%s|%s|%s|%s|%s|%d", f.ID, f.IssueID, xdbT(f.AppliedAt), f.AppliedBy, f.Command, f.Output, f.ExitCode)
		}
	}
	metrics, err := db.GetAllProcessMetrics(ctx, 0)
	if err != nil {
		return err
	}
	for _, m := range metrics {
		add("metric %d|%s|%d|%d|%s|%s|%d", m.PID, xdbT(m.MinuteAt), m.AvgRSSKiB, m.MaxRSSKiB, xdbG(m.AvgCPUPct), xdbG(m.MaxCPUPct), m.SampleCount)
	}
	churn, err := db.GetAllAppChurn(ctx, 0)
	if err != nil {
		return err
	}
	for _, c := range churn {
		add("churn %s|%s|%d|%d|%d", xdbT(c.MinuteAt), c.AppPath, c.Spawns, c.Exits, c.FailedSpawns)
	}
	return nil
}

func xdbDumpSamples(ctx context.Context, db *DB, add func(string, ...any)) error {
	start := xdbTime("2026-11-20T08:00:00Z")
	jvms, err := db.GetRecentJVMSamples(ctx, 42, start, 0)
	if err != nil {
		return err
	}
	if err := db.loadNMTSamples(ctx, 42, jvms); err != nil {
		return err
	}
	for _, s := range jvms {
		add("jvm %d|%s|%s|%s|%d|%s|%d|%s", s.PID, xdbT(s.ProcStart), xdbT(s.At), xdbG(s.OldGenPct), s.FGC, xdbG(s.FGCT), s.HeapMB, xdbNMT(s.NMTCommittedKiB))
	}
	only, err := db.loadNMTOnlySamples(ctx, 42, start)
	if err != nil {
		return err
	}
	for _, s := range only {
		add("nmtonly %d|%s|%s", s.PID, xdbT(s.At), xdbNMT(s.NMTCommittedKiB))
	}
	fds, err := db.GetRecentFDSamples(ctx, 42, start, 0)
	if err != nil {
		return err
	}
	for _, s := range fds {
		add("fd %d|%s|%s|%d", s.PID, xdbT(s.ProcStart), xdbT(s.At), s.OpenFDs)
	}
	samples, err := db.ListHostSamples(ctx, time.Time{}, 0)
	if err != nil {
		return err
	}
	for _, s := range samples {
		add("hostsample %s|%s", xdbT(s.At), s.JSON)
	}
	alerts, err := db.ListAlerts(ctx, "all", 0)
	if err != nil {
		return err
	}
	for _, a := range alerts {
		opt := func(t *time.Time) string {
			if t == nil {
				return "<nil>"
			}
			return xdbT(*t)
		}
		add("alert %s|%s|%s|%s|%s|%s|%s|%s|%s", a.ID, a.Key, a.Severity, a.Title, a.Detail, a.State, xdbT(a.FiredAt), opt(a.ResolvedAt), opt(a.AckedAt))
	}
	return nil
}

// xdbDumpRaw is the text each build stored, compared byte for byte.
func xdbDumpRaw(db *sql.DB) ([]string, error) {
	var out []string
	for _, q := range []string{
		`SELECT 'raw snapshot ' || id || '|' || CAST(taken_at AS TEXT) || '|' || COALESCE(name, '<null>') || '|' || COALESCE(snapshot_json, '<null>') FROM snapshots ORDER BY id`,
		`SELECT 'raw host ' || machine_uuid || '|' || CAST(first_seen AS TEXT) || '|' || CAST(last_seen AS TEXT) || '|' || ram_bytes FROM hosts ORDER BY machine_uuid`,
		`SELECT 'raw app ' || snapshot_id || '|' || app_path || '|' || architectures || '|' || result_json FROM snapshot_apps ORDER BY snapshot_id, app_path`,
		`SELECT 'raw issue ' || id || '|' || CAST(created_at AS TEXT) || '|' || CAST(updated_at AS TEXT) FROM issues ORDER BY id`,
		`SELECT 'raw fix ' || id || '|' || CAST(applied_at AS TEXT) FROM applied_fixes ORDER BY id`,
		`SELECT 'raw metric ' || pid || '|' || CAST(minute_at AS TEXT) FROM process_metrics ORDER BY minute_at`,
		`SELECT 'raw churn ' || CAST(ts AS TEXT) || '|' || app_path FROM app_churn ORDER BY ts`,
		`SELECT 'raw jvm ' || pid || '|' || proc_start_unix || '|' || at_nano FROM jvm_samples ORDER BY at_nano`,
		`SELECT 'raw nmt ' || pid || '|' || proc_start_unix || '|' || at_nano || '|' || committed_json FROM jvm_nmt_samples ORDER BY at_nano`,
		`SELECT 'raw fd ' || pid || '|' || proc_start_unix || '|' || at_nano FROM fd_samples ORDER BY at_nano`,
		`SELECT 'raw hostsample ' || at_nano || '|' || typeof(sample_json) FROM host_samples ORDER BY at_nano`,
		`SELECT 'raw alert ' || id || '|' || fired_at_nano || '|' || COALESCE(resolved_at_nano, '<null>') || '|' || COALESCE(acked_at_nano, '<null>') FROM alerts ORDER BY id`,
	} {
		rows, err := db.Query(q)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", q, err)
		}
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, line)
		}
		rows.Close()
	}
	return out, nil
}

func xdbOptions() Options {
	return Options{Clock: clock.NewFake(xdbTime("2026-11-20T10:00:00Z")), IDGenerator: idgen.NewSequence("xdb")}
}

// xdbCopy copies a fixture database into a temp dir, since opening it writes (WAL, migrate).
func xdbCopy(t *testing.T, name string) string {
	t.Helper()
	src, err := os.Open(filepath.Join(xdbFixtures, name)) // #nosec G304 -- fixed fixture path
	if err != nil {
		t.Fatalf("%s: %v (regenerate the fixtures; see crates/store/src/store/tests/xdb.rs)", name, err)
	}
	defer src.Close()
	dst := filepath.Join(t.TempDir(), name)
	out, err := os.Create(dst) // #nosec G304 -- temp dir
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, src); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	return dst
}

func xdbReadDump(t *testing.T, path string) string {
	t.Helper()
	db, err := OpenWithOptions(path, xdbOptions())
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer db.Close()
	lines, err := xdbDump(context.Background(), db)
	if err != nil {
		t.Fatalf("dump %s: %v", path, err)
	}
	return strings.Join(lines, "\n") + "\n"
}

// writeGoFixture writes go-written.db and its dump (go test ./internal/store -run XDB -xdb-update).
func writeGoFixture(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "go-written.db")
	db, err := OpenWithOptions(path, xdbOptions())
	if err != nil {
		t.Fatal(err)
	}
	if err := xdbSeed(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec("VACUUM"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path) // #nosec G304 -- temp dir
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(xdbFixtures, "go-written.db"), data, 0o644); err != nil { // #nosec G306 -- fixture
		t.Fatal(err)
	}
	dump := xdbReadDump(t, xdbCopy(t, "go-written.db"))
	if err := os.WriteFile(filepath.Join(xdbFixtures, "xdb-reads.txt"), []byte(dump), 0o644); err != nil { // #nosec G306 -- fixture
		t.Fatal(err)
	}
}

// TestXDBReadsBothBuildsDatabases opens the database the Go store wrote and the one the Rust
// store wrote (crates/store/tests/fixtures) and reads both into the checked-in dump.
func TestXDBReadsBothBuildsDatabases(t *testing.T) {
	if *xdbUpdate {
		writeGoFixture(t)
	}
	want, err := os.ReadFile(filepath.Join(xdbFixtures, "xdb-reads.txt"))
	if err != nil {
		t.Fatalf("xdb-reads.txt: %v (rewrite it with -xdb-update)", err)
	}
	for _, name := range []string{"go-written.db", "rust-written.db"} {
		if got := xdbReadDump(t, xdbCopy(t, name)); got != string(want) {
			t.Errorf("%s reads differently from xdb-reads.txt:\n%s", name, firstLineDiff(string(want), got))
		}
	}
}

// TestXDBSeedIsReproducible: a fresh Go database reads into the same dump, so the fixture is
// what this build writes today.
func TestXDBSeedIsReproducible(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fresh.db")
	db, err := OpenWithOptions(path, xdbOptions())
	if err != nil {
		t.Fatal(err)
	}
	if err := xdbSeed(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	db.Close()
	want, err := os.ReadFile(filepath.Join(xdbFixtures, "xdb-reads.txt"))
	if err != nil {
		t.Fatalf("xdb-reads.txt: %v (rewrite it with -xdb-update)", err)
	}
	if got := xdbReadDump(t, path); got != string(want) {
		t.Errorf("a fresh Go database reads differently from xdb-reads.txt:\n%s", firstLineDiff(string(want), got))
	}
}

func firstLineDiff(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(w) || i < len(g); i++ {
		var wl, gl string
		if i < len(w) {
			wl = w[i]
		}
		if i < len(g) {
			gl = g[i]
		}
		if wl != gl {
			return fmt.Sprintf("line %d\nwant: %s\n got: %s", i+1, wl, gl)
		}
	}
	return "(no difference)"
}
