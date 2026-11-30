package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/detect"
	"github.com/kaeawc/spectra/internal/idgen"
	"github.com/kaeawc/spectra/internal/jvm"
	"github.com/kaeawc/spectra/internal/rules"
	"github.com/kaeawc/spectra/internal/snapshot"
	"github.com/kaeawc/spectra/internal/store"
	"github.com/kaeawc/spectra/internal/toolchain"
)

// ctRulesNow is the clock the issues database stamps rows with while a case
// runs; seeded rows carry their own times.
const ctRulesNow = "2026-11-29T12:00:00Z"

// ctRulesIssue is one seeded issue: upserted at At for MachineUUID from
// SnapshotID, then moved to Status (unless open) at the same time.
type ctRulesIssue struct {
	MachineUUID string `json:"machine_uuid"`
	SnapshotID  string `json:"snapshot_id"`
	RuleID      string `json:"rule_id"`
	Subject     string `json:"subject"`
	Severity    string `json:"severity"`
	Message     string `json:"message"`
	Fix         string `json:"fix"`
	Status      string `json:"status"`
	At          string `json:"at"`
}

// ctRulesFix is one seeded fix attempt, recorded at At for the Issue-th
// seeded issue.
type ctRulesFix struct {
	Issue     int    `json:"issue"`
	AppliedBy string `json:"applied_by"`
	Command   string `json:"command"`
	Output    string `json:"output"`
	ExitCode  int    `json:"exit_code"`
	At        string `json:"at"`
}

// ctRulesSeed is the snapshot rows, then issues and fixes written with ids
// from idgen.NewSequence("seed").
type ctRulesSeed struct {
	ctSnapshotSeed
	Issues []ctRulesIssue `json:"issues"`
	Fixes  []ctRulesFix   `json:"fixes"`
	// JVMSamples is the JVM and NMT history (jvm_samples and jvm_nmt_samples)
	// the trend rules read.
	JVMSamples []snapshot.JVMSample `json:"jvm_samples,omitempty"`
}

func ctRulesWriteSeed(t *testing.T, path string, seed *ctRulesSeed) {
	t.Helper()
	ctSnapshotWriteSeed(t, path, &seed.ctSnapshotSeed)
	clk := clock.NewFake(ctSnapshotTime(t, ctRulesNow))
	db, err := store.OpenWithOptions(path, store.Options{Clock: clk, IDGenerator: idgen.NewSequence("seed")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	var ids []string
	for _, is := range seed.Issues {
		clk.Set(ctSnapshotTime(t, is.At))
		got, err := db.UpsertIssues(ctx, is.MachineUUID, is.SnapshotID, []store.FindingInput{{
			RuleID: is.RuleID, Subject: is.Subject, Severity: is.Severity, Message: is.Message, Fix: is.Fix,
		}})
		if err != nil || len(got) != 1 {
			t.Fatalf("seed issue %+v: %v %v", is, got, err)
		}
		ids = append(ids, got[0])
		if is.Status != "open" {
			if err := db.UpdateIssueStatus(ctx, got[0], store.IssueStatus(is.Status)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := db.SaveJVMSamples(ctx, seed.JVMSamples); err != nil {
		t.Fatal(err)
	}
	for _, f := range seed.Fixes {
		clk.Set(ctSnapshotTime(t, f.At))
		if _, err := db.RecordAppliedFix(ctx, store.AppliedFixInput{
			IssueID: ids[f.Issue], AppliedBy: f.AppliedBy, Command: f.Command, Output: f.Output, ExitCode: f.ExitCode,
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// ctRulesLiveBlob is the snapshot `spectra rules` and `issues check` capture
// live in these cases: the fleet's macOS host, with a collection warning.
func ctRulesLiveBlob(t *testing.T) string {
	t.Helper()
	var s snapshot.Snapshot
	if err := json.Unmarshal([]byte(ctRulesMacBlob(t, "snap-live", "2026-11-29T11:30:00Z")), &s); err != nil {
		t.Fatal(err)
	}
	s.Warnings = []string{"jvm: jps not found in PATH"}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ctRulesLiveJVMBlob is ctRulesLiveBlob with one running JVM, the input
// attachCLIHistory needs before it opens the history store.
func ctRulesLiveJVMBlob(t *testing.T) string {
	t.Helper()
	var s snapshot.Snapshot
	if err := json.Unmarshal([]byte(ctRulesLiveBlob(t)), &s); err != nil {
		t.Fatal(err)
	}
	s.JVMs = []jvm.Info{{PID: 4242, MainClass: "com.example.App"}}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ctRulesMacBlob is a macOS snapshot several built-in rules fire on.
func ctRulesMacBlob(t *testing.T, id, takenAt string) string {
	t.Helper()
	tc := toolchain.Toolchains{
		JDKs: []toolchain.JDKInstall{
			{InstallID: "jdk-17", Path: "/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home", Source: "system", VersionMajor: 17, VersionPatch: 10, Vendor: "Zulu", ReleaseString: "17.0.10"},
			{InstallID: "jdk-11", Path: "/Library/Java/JavaVirtualMachines/jdk-11.jdk/Contents/Home", Source: "manual", VersionMajor: 11, VersionPatch: 2},
		},
		Env: toolchain.EnvSnapshot{JavaHome: "/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home"},
	}
	return ctFleetBlob(t, id, takenAt, "build-mac", ctFleetMacUUID,
		[]detect.Result{ctFleetSlack("4.41.105"), ctFleetLegacy(), ctFleetHelper()}, tc)
}

// ctRulesSeedStore is one macOS host: a snapshot with JSON, an older one
// without, a malformed one, and issues in every status (one on another
// machine), two with fix history.
func ctRulesSeedStore(t *testing.T) *ctRulesSeed {
	t.Helper()
	const other = "BBBBBBBB-2222-4000-8000-000000000002"
	seed := &ctRulesSeed{ctSnapshotSeed: ctSnapshotSeed{Snapshots: []ctSnapshotSeedRow{
		ctFleetRow("snap-old", ctFleetMacUUID, "2026-11-20T09:00:00Z", "build-mac", ""),
		ctFleetRow("snap-bad", ctFleetMacUUID, "2026-11-21T09:00:00Z", "build-mac", "[1,2]"),
		ctFleetRow("snap-mac", ctFleetMacUUID, "2026-11-22T09:00:00Z", "build-mac", ctRulesMacBlob(t, "snap-mac", "2026-11-22T09:00:00Z")),
		ctFleetRow("snap-other", other, "2026-11-19T09:00:00Z", "dev-mac", ""),
	}}}
	seed.Issues = []ctRulesIssue{
		{ctFleetMacUUID, "snap-mac", "app-unsigned", "Legacy Tool", "medium", "Legacy Tool is not code-signed", "Re-sign it", "open", "2026-11-22T09:01:00Z"},
		{ctFleetMacUUID, "snap-mac", "jdk-major-version-drift", "", "low", "Two JDK majors installed with a very long explanation that runs past the sixty column cut", "", "acknowledged", "2026-11-22T09:02:00Z"},
		{ctFleetMacUUID, "snap-old", "a-rule-id-that-is-much-longer-than-thirty-columns", "subject", "high", "Long rule ids are cut", "", "dismissed", "2026-11-20T09:03:00Z"},
		{ctFleetMacUUID, "snap-old", "toolchain-old", "", "info", "fixed already", "", "fixed", "2026-11-20T09:04:00Z"},
		{ctFleetMacUUID, "snap-old", "toolchain-closed", "", "info", "closed already", "", "closed", "2026-11-20T09:05:00Z"},
		{other, "snap-other", "app-unsigned", "Other", "medium", "another machine", "", "open", "2026-11-19T09:06:00Z"},
	}
	seed.Fixes = []ctRulesFix{
		{0, "ops", "codesign --force --sign - '/Applications/Legacy Tool.app'", "replacing existing signature", 0, "2026-11-22T10:00:00Z"},
		{0, "an-actor-name-past-twelve", "codesign --verify --deep --strict --verbose=2 '/Applications/Legacy Tool.app' && echo verified", "", 1, "2026-11-22T11:00:00Z"},
		{1, "", "", "", 0, "2026-11-22T12:00:00Z"},
	}
	return seed
}

// ctRulesCase is one recorded run: home "" leaves HOME unset, seed nil
// starts without a database, files go under root/ (the working directory).
type ctRulesCase struct {
	name  string
	home  string
	seed  *ctRulesSeed
	files map[string]string
	args  []string
}

// ctRulesRun records `spectra args...` as case kind/name with the database
// at $HOME/.spectra/spectra.db under a scratch directory, stamped with
// ctRulesNow and idgen.NewSequence("issue") ids, and live snapshots answered
// with live.
func ctRulesRun(t *testing.T, kind string, rc ctRulesCase, live string) {
	t.Helper()
	ctRulesRunDB(t, kind, rc, live, false, nil)
}

// ctRulesRunEnv is ctRulesRun with extra environment variables set for the
// case (recorded in its input). dispatch overwrites cliLogger when verbose
// output is asked for, so the case pins verboseNow to ctRulesNow in the test
// zone and puts cliLogger back afterwards.
func ctRulesRunEnv(t *testing.T, kind string, rc ctRulesCase, live string, extraEnv map[string]string) {
	t.Helper()
	ctRulesRunDB(t, kind, rc, live, false, extraEnv)
}

// ctRulesRunDB is ctRulesRun; with goDB the seeded database is also stored
// beside the case as seed.db, the file the Go build wrote, and the replay
// starts from that file (case.json then carries no seed rows). Without
// -contract-update the case starts from the checked-in seed.db, so the file
// stays one the Go build reads. extraEnv is set for the case and recorded in
// its input.
func ctRulesRunDB(t *testing.T, kind string, rc ctRulesCase, live string, goDB bool, extraEnv map[string]string) {
	t.Helper()
	c := contracttest.New(t, kind, rc.name)
	defer withContractLocal(t)()
	origLogger, origNow := cliLogger, verboseNow
	defer func() { cliLogger, verboseNow = origLogger, origNow }()
	verboseNow = func() time.Time { return ctSnapshotTime(t, ctRulesNow).In(time.Local) }
	t.Setenv("SPECTRA_DEBUG", "")
	t.Setenv("HOME", rc.home)
	for k, v := range extraEnv {
		t.Setenv(k, v)
	}
	scratch := t.TempDir()
	root := t.TempDir()
	if len(rc.files) > 0 {
		root = caseRoot(t, c, rc.files)
	}
	var liveSnap snapshot.Snapshot
	if err := json.Unmarshal([]byte(live), &liveSnap); err != nil {
		t.Fatal(err)
	}
	origPath, origOpts, origRules, origIssues, origCache := snapshotDBPath, issuesStoreOptions, rulesLiveSnapshot, issuesLiveSnapshot, cacheStores
	defer func() {
		snapshotDBPath, issuesStoreOptions, rulesLiveSnapshot, issuesLiveSnapshot, cacheStores = origPath, origOpts, origRules, origIssues, origCache
	}()
	cacheStores = nil
	snapshotDBPath = func() (string, error) {
		p, err := store.DefaultPath()
		if err != nil {
			return "", err
		}
		return filepath.Join(scratch, p), nil
	}
	issuesStoreOptions = func() store.Options {
		return store.Options{Clock: clock.NewFake(ctSnapshotTime(t, ctRulesNow)), IDGenerator: idgen.NewSequence("issue")}
	}
	rulesLiveSnapshot = func([]int, bool) snapshot.Snapshot { return liveSnap }
	issuesLiveSnapshot = func(context.Context, string) snapshot.Snapshot { return liveSnap }
	input := rc.seed
	if rc.seed != nil {
		dbPath := filepath.Join(scratch, rc.home, ".spectra", "spectra.db")
		if goDB {
			ctRulesGoDB(t, c, dbPath, rc.seed)
			input = nil
		} else {
			ctRulesWriteSeed(t, dbPath, rc.seed)
		}
	}
	env := map[string]string{}
	if rc.home != "" {
		env["HOME"] = rc.home
	}
	for k, v := range extraEnv {
		env[k] = v
	}
	c.Input(t, map[string]any{"args": rc.args, "env": env, "now": ctRulesNow, "seed": input, "live": live})
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	var code int
	stdout, stderr := captureStdio(t, func() {
		if err := os.Chdir(root); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chdir(wd) }()
		code = dispatch(rc.args)
	})
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
	if rc.home != "" {
		ctRulesState(t, c, filepath.Join(scratch, rc.home, ".spectra", "spectra.db"))
	}
}

// ctRulesGoDB puts the database a case starts from at dbPath. Under
// -contract-update it writes seed through the Go store and keeps the closed,
// checkpointed file (one file, no -wal) as c.Dir/seed.db; otherwise it copies
// the checked-in seed.db.
func ctRulesGoDB(t *testing.T, c contracttest.Case, dbPath string, seed *ctRulesSeed) {
	t.Helper()
	saved := filepath.Join(c.Dir, "seed.db")
	if !*contracttest.Update {
		b, err := os.ReadFile(saved) // #nosec G304 -- checked-in fixture
		if err != nil {
			t.Fatalf("%v (write it with -contract-update)", err)
		}
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dbPath, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	ctRulesWriteSeed(t, dbPath, seed)
	if fi, err := os.Stat(dbPath + "-wal"); err == nil && fi.Size() > 0 {
		t.Fatalf("%s-wal is not checkpointed", dbPath)
	}
	b, err := os.ReadFile(dbPath) // #nosec G304 -- scratch file
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(c.Dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(saved, b, 0o644); err != nil { // #nosec G306 -- checked-in fixture
		t.Fatal(err)
	}
}

// ctRulesDBState is what a case leaves in the database: every issue and fix
// sorted by ID, and the snapshot IDs newest first.
type ctRulesDBState struct {
	Issues    []store.IssueRow      `json:"issues"`
	Fixes     []store.AppliedFixRow `json:"fixes"`
	Snapshots []string              `json:"snapshots"`
}

// ctRulesState writes (with -contract-update) or checks state.json: the
// database after the command ran, so a write the command skipped fails the
// replay. Cases that leave no database write nothing.
func ctRulesState(t *testing.T, c contracttest.Case, dbPath string) {
	t.Helper()
	if _, err := os.Stat(dbPath); err != nil {
		return
	}
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	var st ctRulesDBState
	hosts, err := db.ListHosts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		rows, err := db.ListIssues(ctx, h.MachineUUID, "")
		if err != nil {
			t.Fatal(err)
		}
		st.Issues = append(st.Issues, rows...)
	}
	sort.Slice(st.Issues, func(i, j int) bool { return st.Issues[i].ID < st.Issues[j].ID })
	for _, is := range st.Issues {
		fixes, err := db.ListAppliedFixes(ctx, is.ID)
		if err != nil {
			t.Fatal(err)
		}
		st.Fixes = append(st.Fixes, fixes...)
	}
	sort.Slice(st.Fixes, func(i, j int) bool { return st.Fixes[i].ID < st.Fixes[j].ID })
	snaps, err := db.ListSnapshots(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range snaps {
		st.Snapshots = append(st.Snapshots, s.ID)
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	path := filepath.Join(c.Dir, "state.json")
	if *contracttest.Update {
		if err := os.WriteFile(path, b, 0o644); err != nil { // #nosec G306 -- checked-in fixture
			t.Fatal(err)
		}
		return
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, b) {
		t.Fatalf("%s no longer matches the Go build; rewrite it with -contract-update", path)
	}
}

// ctRulesFiles are YAML rules, a glob's worth of them, overrides and broken
// files under root/.
func ctRulesFiles() map[string]string {
	return map[string]string{
		"rules/host.yml": `rules:
  - id: yaml-host
    severity: info
    match: "true"
    message: "host {{ .host.hostname }} checked"
    fix: "nothing to do"
  - id: yaml-slack
    severity: medium
    for_each: apps
    match: item.bundle_id == "com.tinyspeck.slackmacgap"
    subject: "{{ .item.path }}"
    message: "Slack is installed at {{ .item.path }}"
`,
		"rules/never.yml": `rules:
  - id: yaml-never
    severity: high
    match: "false"
    message: "never fires"
`,
		"broken/syntax.yml": `rules:
  - id: yaml-broken
    severity: low
    match: "apps.exists(a,"
    message: "x"
`,
		"broken/dup.yml": `rules:
  - id: app-unsigned
    severity: info
    match: "true"
    message: "duplicate"
`,
		"spectra.yml": `rules:
  disabled:
    - app-unsigned
    - no-such-rule
  severity:
    jdk-major-version-drift: high
`,
		"overrides/bad.yml": `rules:
  severity:
    app-unsigned: urgent
`,
	}
}

// TestContractRulesCases records `spectra rules` (live and stored snapshots,
// JSON and text, YAML rules, globs and overrides) and `rules list|explain|
// validate`, with their usage, flag and load errors. Replayed by
// crates/cli/tests/contract.rs.
func TestContractRulesCases(t *testing.T) {
	const home = "/Users/user"
	seed, live := ctRulesSeedStore(t), ctRulesLiveBlob(t)
	files := ctRulesFiles()
	noOverrides := map[string]string{"rules/host.yml": files["rules/host.yml"], "rules/never.yml": files["rules/never.yml"]}
	cases := []ctRulesCase{
		{"live-text", home, nil, nil, []string{"rules"}},
		{"live-json", home, nil, nil, []string{"rules", "--json"}},
		{"live-overrides-text", home, nil, files, []string{"rules"}},
		{"live-overrides-json", home, nil, files, []string{"rules", "--json"}},
		{"live-yaml-glob-text", home, nil, noOverrides, []string{"rules", "--rules", "rules/*.yml"}},
		{"live-explicit-config", home, nil, files, []string{"rules", "--rules-config", "spectra.yml", "--rules", "rules/host.yml"}},
		{"live-missing-config", home, nil, nil, []string{"rules", "--rules-config", "missing.yml"}},
		{"live-bad-config", home, nil, files, []string{"rules", "--rules-config", "overrides/bad.yml"}},
		{"live-yaml-error", home, nil, files, []string{"rules", "--rules", "broken/syntax.yml"}},
		{"live-yaml-dup", home, nil, noOverrides, []string{"rules", "--rules", "broken/dup.yml"}},
		{"live-yaml-missing", home, nil, nil, []string{"rules", "--rules", "nope/*.yml"}},
		{"stored-json", home, seed, nil, []string{"rules", "--json", "--snapshot", "snap-mac"}},
		{"stored-text", home, seed, nil, []string{"rules", "--snapshot=snap-mac"}},
		{"stored-no-blob", home, seed, nil, []string{"rules", "--snapshot", "snap-old"}},
		{"stored-bad-blob", home, seed, nil, []string{"rules", "--snapshot", "snap-bad"}},
		{"stored-unknown", home, seed, nil, []string{"rules", "--snapshot", "snap-nope"}},
		{"stored-no-home", "", nil, nil, []string{"rules", "--snapshot", "snap-mac"}},
		{"thread-dump-stored", home, nil, nil, []string{"rules", "--snapshot", "snap-x", "--thread-dump-pid", "10"}},
		{"thread-dump-bad", home, nil, nil, []string{"rules", "--thread-dump-pid", "1,nope"}},
		{"flag-help", home, nil, nil, []string{"rules", "-h"}},
		{"flag-unknown", home, nil, nil, []string{"rules", "--nope"}},
		{"list-text", home, nil, nil, []string{"rules", "list"}},
		{"list-json", home, nil, files, []string{"rules", "list", "--json", "--rules", "rules/*.yml"}},
		{"list-overrides-text", home, nil, files, []string{"rules", "list", "--rules", "rules/host.yml,rules/never.yml"}},
		{"list-error", home, nil, files, []string{"rules", "list", "--rules", "broken/dup.yml"}},
		{"list-flag-help", home, nil, nil, []string{"rules", "list", "-h"}},
		{"explain-text", home, nil, nil, []string{"rules", "explain", "jvm-eol-version"}},
		{"explain-json", home, nil, nil, []string{"rules", "explain", "--json", "app-unsigned"}},
		{"explain-yaml-text", home, nil, files, []string{"rules", "explain", "--rules", "rules/host.yml", "yaml-host"}},
		{"explain-unknown", home, nil, nil, []string{"rules", "explain", "no-such-rule"}},
		{"explain-usage", home, nil, nil, []string{"rules", "explain"}},
		{"explain-usage-two", home, nil, nil, []string{"rules", "explain", "a", "b"}},
		{"explain-error", home, nil, files, []string{"rules", "explain", "--rules", "broken/syntax.yml", "x"}},
		{"validate-ok", home, nil, files, []string{"rules", "validate", "--rules", "rules/*.yml"}},
		{"validate-args", home, nil, files, []string{"rules", "validate", "rules/host.yml", "rules/never.yml"}},
		{"validate-error", home, nil, files, []string{"rules", "validate", "--rules", "broken/syntax.yml"}},
		{"validate-dup", home, nil, files, []string{"rules", "validate", "broken/dup.yml"}},
		{"validate-usage", home, nil, nil, []string{"rules", "validate"}},
		{"validate-flag-unknown", home, nil, nil, []string{"rules", "validate", "--nope"}},
	}
	for _, rc := range cases {
		ctRulesRun(t, "rules", rc, live)
	}
	// With no $HOME the history store has no path; --verbose (or SPECTRA_DEBUG)
	// logs why on stderr, in the pinned test zone.
	liveJVM := ctRulesLiveJVMBlob(t)
	ctRulesRun(t, "rules", ctRulesCase{"verbose-history-no-home", "", nil, nil, []string{"rules", "--verbose"}}, liveJVM)
	ctRulesRunEnv(t, "rules", ctRulesCase{"verbose-env-history-no-home", "", nil, nil, []string{"rules"}}, liveJVM,
		map[string]string{"SPECTRA_DEBUG": "1"})
	// A live JVM started with NativeMemoryTracking, whose committed Thread
	// memory the live capture sampled (jcmd VM.native_memory summary), over
	// five stored samples: attachCLIHistory saves the current sample, loads
	// the history and the growth rule fires.
	nmtLive := ctRulesNMTLiveBlob(t)
	ctRulesRun(t, "rules", ctRulesCase{"live-nmt-growth", home, ctRulesNMTSeed(), nil, []string{"rules"}}, nmtLive)
	ctRulesRun(t, "rules", ctRulesCase{"live-nmt-growth-json", home, ctRulesNMTSeed(), nil, []string{"rules", "--json"}}, nmtLive)
	// No stored history: one sample is not a trend.
	ctRulesRun(t, "rules", ctRulesCase{"live-nmt-no-history", home, nil, nil, []string{"rules", "--json"}}, nmtLive)
}

// ctRulesNMTLiveBlob is the live snapshot with one JVM that runs with
// -XX:NativeMemoryTracking=summary and was sampled at capture time.
func ctRulesNMTLiveBlob(t *testing.T) string {
	t.Helper()
	var s snapshot.Snapshot
	if err := json.Unmarshal([]byte(ctRulesLiveBlob(t)), &s); err != nil {
		t.Fatal(err)
	}
	s.JVMs = []jvm.Info{{
		PID: 4101, MainClass: "com.example.Server", JavaHome: "/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home",
		JDKVersion: "17.0.10", VMArgs: "-Xmx2g -XX:NativeMemoryTracking=summary", ThreadCount: 120,
		GC: &jvm.GCStats{EC: 49152, EU: 12288, OC: 212992, OU: 30544.5, FGC: 2, FGCT: 0.5},
		NMTCommittedKiB: map[string]int64{
			"Java Heap": 262144, "Thread": 300000, "Class": 82000, "Code": 45000, "GC": 30000,
		},
	}}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ctRulesNMTSeed stores four samples of pid 4101 that carry NMT categories,
// 15 minutes apart, with Thread growing from 100 MiB to 250 MiB. The live
// capture adds a fifth at 300000 KiB.
func ctRulesNMTSeed() *ctRulesSeed {
	at := func(m int) time.Time { return time.Date(2026, 11, 29, 10, 30+m, 0, 0, time.UTC) }
	thread := []int64{102400, 153600, 204800, 256000}
	seed := &ctRulesSeed{}
	for i, kib := range thread {
		seed.JVMSamples = append(seed.JVMSamples, snapshot.JVMSample{
			PID: 4101, At: at(15 * i), OldGenPct: 14.3, FGC: 2, FGCT: 0.5, HeapMB: 256,
			NMTCommittedKiB: map[string]int64{"Java Heap": 262144, "Thread": kib, "Class": 82000, "Code": 45000, "GC": 30000},
		})
	}
	return seed
}

// TestContractIssuesCases records `spectra issues` list, update, acknowledge,
// dismiss, record-fix, fix-history and check over a seeded database and an
// empty one, and `jvm heap-hprof --leak-suspects --file-issues` filing into
// both. Replayed by crates/cli/tests/contract.rs.
func TestContractIssuesCases(t *testing.T) {
	const home = "/Users/user"
	seed, live := ctRulesSeedStore(t), ctRulesLiveBlob(t)
	files := ctRulesFiles()
	heap := map[string]string{"dumps/cache.hprof": ctHeapCache(8)}
	cases := []ctRulesCase{
		{"list-text", home, seed, nil, []string{"issues"}},
		{"list-json", home, seed, nil, []string{"issues", "list", "--json"}},
		{"list-status-text", home, seed, nil, []string{"issues", "list", "--status", "acknowledged"}},
		{"list-status-none", home, seed, nil, []string{"issues", "--status=bogus"}},
		{"list-empty-text", home, nil, nil, []string{"issues", "list"}},
		{"list-empty-json", home, nil, nil, []string{"issues", "--json"}},
		{"list-no-home", "", nil, nil, []string{"issues", "list"}},
		{"list-flag-help", home, nil, nil, []string{"issues", "list", "-h"}},
		{"list-flag-unknown", home, nil, nil, []string{"issues", "--nope"}},
		{"update", home, seed, nil, []string{"issues", "update", "--status", "fixed", "seed-1"}},
		{"update-missing", home, seed, nil, []string{"issues", "update", "--status", "closed", "nope"}},
		{"update-bad-status", home, seed, nil, []string{"issues", "update", "--status", "resolved", "seed-1"}},
		{"update-usage", home, seed, nil, []string{"issues", "update", "seed-1"}},
		{"update-usage-no-id", home, seed, nil, []string{"issues", "update", "--status", "open"}},
		{"acknowledge", home, seed, nil, []string{"issues", "acknowledge", "seed-1"}},
		{"acknowledge-missing", home, seed, nil, []string{"issues", "acknowledge", "nope"}},
		{"acknowledge-usage", home, seed, nil, []string{"issues", "acknowledge"}},
		{"dismiss", home, seed, nil, []string{"issues", "dismiss", "seed-2"}},
		{"dismiss-usage", home, seed, nil, []string{"issues", "dismiss"}},
		{"dismiss-flag-unknown", home, seed, nil, []string{"issues", "dismiss", "--nope", "x"}},
		{"record-fix", home, seed, nil, []string{"issues", "record-fix", "--applied-by", "ops", "--command", "brew upgrade", "--output", "ok", "--exit-code", "2", "seed-1"}},
		{"record-fix-missing", home, seed, nil, []string{"issues", "record-fix", "nope"}},
		{"record-fix-usage", home, seed, nil, []string{"issues", "record-fix", "--command", "x"}},
		{"record-fix-bad-exit", home, seed, nil, []string{"issues", "record-fix", "--exit-code", "two", "seed-1"}},
		{"fix-history-text", home, seed, nil, []string{"issues", "fix-history", "seed-1"}},
		{"fix-history-json", home, seed, nil, []string{"issues", "fix-history", "--json", "seed-1"}},
		{"fix-history-none-text", home, seed, nil, []string{"issues", "fix-history", "seed-3"}},
		{"fix-history-none-json", home, seed, nil, []string{"issues", "fix-history", "--json", "seed-3"}},
		{"fix-history-usage", home, seed, nil, []string{"issues", "fix-history"}},
		{"check-live-text", home, seed, nil, []string{"issues", "check"}},
		{"check-live-json", home, nil, nil, []string{"issues", "check", "--json"}},
		{"check-live-overrides", home, seed, files, []string{"issues", "check", "--rules", "rules/*.yml"}},
		{"check-stored-json", home, seed, nil, []string{"issues", "check", "--json", "--snapshot", "snap-mac"}},
		{"check-stored-no-blob", home, seed, nil, []string{"issues", "check", "--snapshot", "snap-old"}},
		{"check-catalog-error", home, seed, files, []string{"issues", "check", "--rules", "broken/dup.yml"}},
		{"check-missing-config", home, seed, nil, []string{"issues", "check", "--rules-config", "missing.yml"}},
		{"check-no-findings-json", home, seed, map[string]string{"spectra.yml": ctRulesDisableAll()}, []string{"issues", "check", "--json", "--snapshot", "snap-mac"}},
		{"check-no-findings-text", home, seed, map[string]string{"spectra.yml": ctRulesDisableAll()}, []string{"issues", "check", "--snapshot", "snap-mac"}},
		{"check-no-home", "", nil, nil, []string{"issues", "check"}},
		{"check-flag-unknown", home, nil, nil, []string{"issues", "check", "--nope"}},
		{"heap-file-issues-json", home, seed, heap, []string{"jvm", "heap-hprof", "--leak-suspects", "--file-issues", "--json", "dumps/cache.hprof"}},
		{"heap-file-issues-text", home, seed, heap, []string{"jvm", "heap-hprof", "--leak-suspects", "--file-issues", "dumps/cache.hprof"}},
		{"heap-file-issues-fresh-host", home, nil, heap, []string{"jvm", "heap-hprof", "--leak-suspects", "--file-issues", "dumps/cache.hprof"}},
		{"heap-file-issues-no-home", "", nil, heap, []string{"jvm", "heap-hprof", "--leak-suspects", "--file-issues", "dumps/cache.hprof"}},
	}
	for _, rc := range cases {
		ctRulesRun(t, "issues", rc, live)
	}
	// The same commands over a database file the Go build wrote: the Rust
	// replay reads seed.db instead of seeding through its own store.
	for _, rc := range []ctRulesCase{
		{"go-db-list-json", home, seed, nil, []string{"issues", "list", "--json"}},
		{"go-db-update", home, seed, nil, []string{"issues", "update", "--status", "fixed", "seed-1"}},
		{"go-db-record-fix", home, seed, nil, []string{"issues", "record-fix", "--applied-by", "ops", "--command", "brew upgrade", "--output", "ok", "--exit-code", "2", "seed-1"}},
	} {
		ctRulesRunDB(t, "issues", rc, live, true, nil)
	}
}

// ctRulesDisableAll is a spectra.yml that disables every built-in rule.
func ctRulesDisableAll() string {
	out := "rules:\n  disabled:\n"
	for _, r := range rules.V1Catalog() {
		out += "    - " + r.ID + "\n"
	}
	return out
}
