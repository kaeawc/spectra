package mcp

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
	"github.com/kaeawc/spectra/internal/idgen"
	"github.com/kaeawc/spectra/internal/snapshot"
	"github.com/kaeawc/spectra/internal/store"
)

// The issues cases (contract/cases/mcp/tool-issues-*) are the `issues` tool and `diagnose`: both
// evaluate the rules catalog against a stored snapshot or a live one (a canned snapshot the
// Snapshots collector answers), and `issues` reads and writes the issues tables of the local
// database. The database is seeded from the host document; the issues database is stamped by
// reportNow and idgen.NewSequence("issue"), so ids and times are the same on every run, and the
// state.json beside a case is the database after its transcript.

const ctIssuesFixture = "issues/list-json/case.json"

// ctIssuesMachine is the machine of the seeded macOS host.
const ctIssuesMachine = "00000000-0000-4000-8000-0000000000AA"

type ctIssuesSnap struct {
	ID           string `json:"id"`
	MachineUUID  string `json:"machine_uuid"`
	TakenAt      string `json:"taken_at"`
	Kind         string `json:"kind"`
	Tag          string `json:"tag"`
	Name         string `json:"name"`
	SpectraVer   string `json:"spectra_ver"`
	Hostname     string `json:"hostname"`
	OSName       string `json:"os_name"`
	OSVersion    string `json:"os_version"`
	SnapshotJSON string `json:"snapshot_json"`
}

type ctIssuesIssue struct {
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

type ctIssuesFix struct {
	Issue     int    `json:"issue"`
	AppliedBy string `json:"applied_by"`
	Command   string `json:"command"`
	Output    string `json:"output"`
	ExitCode  int    `json:"exit_code"`
	At        string `json:"at"`
}

// ctIssuesSeed is the database a case starts from: stored snapshots, then issues in every
// status and fix attempts, written with ids from idgen.NewSequence("seed") (seed-1, seed-2...).
type ctIssuesSeed struct {
	Snapshots []ctIssuesSnap  `json:"snapshots"`
	Issues    []ctIssuesIssue `json:"issues"`
	Fixes     []ctIssuesFix   `json:"fixes"`
}

// ctIssuesHost is what the Rust replay needs beside the transcript: $HOME (empty for none), the
// seeded database and the snapshot a live capture returns.
type ctIssuesHost struct {
	Home string        `json:"home"`
	Seed *ctIssuesSeed `json:"seed,omitempty"`
	Live string        `json:"live,omitempty"`
}

// ctIssuesBase reads the seed and the live snapshot of the CLI's `issues list` case, the macOS
// host the rules fire on, so the two builds are exercised on the same data.
func ctIssuesBase(t *testing.T) (*ctIssuesSeed, string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(contracttest.CasesDir(t), ctIssuesFixture)) // #nosec G304 -- fixture under contract/cases
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Seed *ctIssuesSeed `json:"seed"`
		Live string        `json:"live"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	return in.Seed, in.Live
}

func ctIssuesTime(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return at.UTC()
}

func ctIssuesWriteSeed(t *testing.T, path string, seed *ctIssuesSeed) {
	t.Helper()
	clk := clock.NewFake(reportNow)
	db, err := store.OpenWithOptions(path, store.Options{Clock: clk, IDGenerator: idgen.NewSequence("seed")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	for _, r := range seed.Snapshots {
		in := store.SnapshotInput{
			ID: r.ID, MachineUUID: r.MachineUUID, TakenAt: ctIssuesTime(t, r.TakenAt), Kind: r.Kind, Tag: r.Tag, Name: r.Name,
			SpectraVer: r.SpectraVer, Hostname: r.Hostname, OSName: r.OSName, OSVersion: r.OSVersion, SnapshotJSON: []byte(r.SnapshotJSON),
		}
		if err := db.SaveSnapshot(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	var ids []string
	for _, is := range seed.Issues {
		clk.Set(ctIssuesTime(t, is.At))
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
	for _, f := range seed.Fixes {
		clk.Set(ctIssuesTime(t, f.At))
		if _, err := db.RecordAppliedFix(ctx, store.AppliedFixInput{
			IssueID: ids[f.Issue], AppliedBy: f.AppliedBy, Command: f.Command, Output: f.Output, ExitCode: f.ExitCode,
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// ctIssuesDBState is what a case leaves in the database: every issue and fix sorted by id, and
// the snapshot ids newest first.
type ctIssuesDBState struct {
	Issues    []store.IssueRow      `json:"issues"`
	Fixes     []store.AppliedFixRow `json:"fixes"`
	Snapshots []string              `json:"snapshots"`
	Hosts     []string              `json:"hosts"`
}

// ctIssuesCheckState writes (or checks) state.json: the database after the transcript, so a
// write the Rust build skipped, or made differently, fails its replay.
func ctIssuesCheckState(t *testing.T, c contracttest.Case, dbPath string) {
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
	var st ctIssuesDBState
	hosts, err := db.ListHosts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		st.Hosts = append(st.Hosts, h.MachineUUID)
		rows, err := db.ListIssues(ctx, h.MachineUUID, "")
		if err != nil {
			t.Fatal(err)
		}
		st.Issues = append(st.Issues, rows...)
	}
	sort.Strings(st.Hosts)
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
	ctAppsCaseFile(t, c, "state.json", append(b, '\n'))
}

// ctIssuesSnapshots answers every live capture with one canned snapshot, and remembers what it
// was asked for.
type ctIssuesSnapshots struct {
	snap  snapshot.Snapshot
	asked *[]snapshot.Options
}

func (c ctIssuesSnapshots) BuildSnapshot(_ context.Context, opts snapshot.Options) snapshot.Snapshot {
	*c.asked = append(*c.asked, opts)
	return c.snap
}

// ctIssuesCase is how one case starts.
type ctIssuesCase struct {
	// seed is whether the database starts from the seeded macOS host.
	seed bool
	// home is $HOME inside the recording; empty leaves it unset.
	home string
	// live is the snapshot a live capture returns: "" is the macOS host, else a quiet snapshot
	// on the named host (empty for none).
	live  string
	quiet bool
	// files go under root/ (the working directory): rule overrides and the like.
	files map[string]string
}

// ctIssuesQuiet is a snapshot no rule fires on, from a host of the given name.
func ctIssuesQuiet(t *testing.T, hostname string) string {
	t.Helper()
	b, err := json.Marshal(snapshot.Snapshot{
		ID: "snap-quiet", TakenAt: reportNow, Kind: snapshot.KindLive,
		Host: snapshot.HostInfo{Hostname: hostname, OSName: "Ubuntu", OSVersion: "24.04"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func ctIssuesSpec(requests []string, cc ctIssuesCase) ctMCPSpec {
	host := &ctIssuesHost{Home: cc.home}
	return ctMCPSpec{
		Requests: requests,
		Host:     host,
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
			seed, live := ctIssuesBase(t)
			if cc.quiet {
				live = ctIssuesQuiet(t, cc.live)
			}
			var snap snapshot.Snapshot
			if err := json.Unmarshal([]byte(live), &snap); err != nil {
				t.Fatal(err)
			}
			host.Live = live
			if cc.seed {
				host.Seed = seed
			}
			scratch := t.TempDir()
			t.Setenv("HOME", "")
			dbPath := ""
			if cc.home != "" {
				t.Setenv("HOME", filepath.Join(scratch, cc.home))
				dbPath = filepath.Join(scratch, cc.home, ".spectra", "spectra.db")
				if cc.seed {
					ctIssuesWriteSeed(t, dbPath, seed)
				}
			}
			if len(cc.files) > 0 {
				root := t.TempDir()
				for name, content := range cc.files {
					ctAppsCaseFile(t, c, filepath.Join("root", name), []byte(content))
					if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				t.Chdir(root)
			} else {
				t.Chdir(t.TempDir())
			}
			ids := idgen.NewSequence("issue")
			orig := storeOptions
			t.Cleanup(func() { storeOptions = orig })
			storeOptions = func() store.Options { return store.Options{Clock: clock.NewFake(reportNow), IDGenerator: ids} }
			var asked []snapshot.Options
			cols.Snapshots = ctIssuesSnapshots{snap: snap, asked: &asked}
			if dbPath != "" {
				t.Cleanup(func() { ctIssuesCheckState(t, c, dbPath) })
			}
		},
	}
}

func init() {
	lifecycle := ctMCPSession(
		ctMCPCall(1, "issues", `{"operation":"list"}`),
		ctMCPCall(2, "issues", `{"operation":"list","machine_uuid":"`+ctIssuesMachine+`"}`),
		ctMCPCall(3, "issues", `{"operation":"list","machine_uuid":"`+ctIssuesMachine+`","status":"open"}`),
		ctMCPCall(4, "issues", `{"operation":"list","machine_uuid":"`+ctIssuesMachine+`","status":"dismissed"}`),
		ctMCPCall(5, "issues", `{"operation":"list","machine_uuid":"`+ctIssuesMachine+`","status":"bogus"}`),
		ctMCPCall(6, "issues", `{"operation":"list","machine_uuid":"BBBBBBBB-2222-4000-8000-000000000002"}`),
		ctMCPCall(7, "issues", `{"operation":"list","machine_uuid":"<no&such>"}`),
		ctMCPCall(8, "issues", `{"operation":"fix_history","issue_id":"seed-1"}`),
		ctMCPCall(9, "issues", `{"operation":"fix_history","issue_id":"seed-3"}`),
		ctMCPCall(10, "issues", `{"operation":"fix_history"}`),
		ctMCPCall(11, "issues", `{"operation":"acknowledge","id":"seed-1"}`),
		ctMCPCall(12, "issues", `{"operation":"dismiss","id":"seed-2"}`),
		ctMCPCall(13, "issues", `{"operation":"acknowledge"}`),
		ctMCPCall(14, "issues", `{"operation":"dismiss"}`),
		ctMCPCall(15, "issues", `{"operation":"acknowledge","id":"nope"}`),
		ctMCPCall(16, "issues", `{"operation":"dismiss","id":"<a&b>"}`),
		ctMCPCall(17, "issues", `{"operation":"record_fix","issue_id":"seed-1","applied_by":"ops","command":"codesign --force --sign -","output":"<ok> & done","exit_code":3}`),
		ctMCPCall(18, "issues", `{"operation":"record_fix"}`),
		ctMCPCall(19, "issues", `{"operation":"record_fix","issue_id":"seed-2"}`),
		ctMCPCall(20, "issues", `{"operation":"record_fix","issue_id":"nope","command":"x"}`),
		ctMCPCall(21, "issues", `{"operation":"fix_history","issue_id":"seed-1"}`),
		ctMCPCall(22, "issues", `{"operation":"fix_history","issue_id":"seed-2"}`),
		ctMCPCall(23, "issues", `{"operation":"list","machine_uuid":"`+ctIssuesMachine+`"}`),
		ctMCPCall(24, "issues", `{"operation":"bogus"}`),
		ctMCPCall(25, "issues", `{"operation":"<a&b>"}`),
		// Arguments that do not decode never reach the store.
		ctMCPCall(26, "issues", `{"exit_code":"x"}`),
		ctMCPCall(27, "issues", `{"operation":5}`),
		ctMCPCall(28, "issues", `[1]`),
		ctMCPCall(29, "issues", `"x"`),
	)
	ctMCPAddTool("tool-issues-lifecycle", ctIssuesSpec(lifecycle, ctIssuesCase{seed: true, home: "/Users/user"}))

	// check is the default operation: a live snapshot is saved with its issues in one transaction.
	ctMCPAddTool("tool-issues-check-live", ctIssuesSpec(ctMCPSession(
		ctMCPCall(1, "issues", `{}`),
		ctMCPCall(2, "issues", `{"operation":"check"}`),
		ctMCPCall(3, "issues", `{"operation":"list","machine_uuid":"`+ctIssuesMachine+`"}`),
		ctMCPCall(4, "issues", `null`),
		ctMCPCall(5, "issues", `{"operation":"list","machine_uuid":"`+ctIssuesMachine+`","status":"open"}`),
	), ctIssuesCase{seed: true, home: "/Users/user"}))

	// An empty database has no host yet: the check registers it.
	ctMCPAddTool("tool-issues-check-fresh", ctIssuesSpec(ctMCPSession(
		ctMCPCall(1, "issues", `{"operation":"list","machine_uuid":"`+ctIssuesMachine+`"}`),
		ctMCPCall(2, "issues", `{"operation":"fix_history","issue_id":"issue-1"}`),
		ctMCPCall(3, "issues", `{"operation":"check"}`),
		ctMCPCall(4, "issues", `{"operation":"list","machine_uuid":"`+ctIssuesMachine+`"}`),
		ctMCPCall(5, "issues", `{"operation":"acknowledge","id":"issue-1"}`),
		ctMCPCall(6, "issues", `{"operation":"check"}`),
	), ctIssuesCase{home: "/Users/user"}))

	ctMCPAddTool("tool-issues-check-stored", ctIssuesSpec(ctMCPSession(
		ctMCPCall(1, "issues", `{"operation":"check","snapshot_id":"snap-mac"}`),
		ctMCPCall(2, "issues", `{"operation":"check","snapshot_id":"snap-old"}`),
		ctMCPCall(3, "issues", `{"operation":"check","snapshot_id":"snap-bad"}`),
		ctMCPCall(4, "issues", `{"operation":"check","snapshot_id":"snap-missing"}`),
		ctMCPCall(5, "issues", `{"operation":"check","snapshot_id":"<a&b>"}`),
		ctMCPCall(6, "issues", `{"snapshot_id":"snap-mac"}`),
		ctMCPCall(7, "issues", `{"operation":"list","machine_uuid":"`+ctIssuesMachine+`"}`),
	), ctIssuesCase{seed: true, home: "/Users/user"}))

	// No rule fires: no issue ids at all. The host is named by its machine uuid, else its
	// hostname, else "local".
	quiet := ctMCPSession(
		ctMCPCall(1, "issues", `{"operation":"check"}`),
		ctMCPCall(2, "issues", `{"operation":"list","machine_uuid":"quiet-host"}`),
		ctMCPCall(3, "issues", `{"operation":"list","machine_uuid":"local"}`),
	)
	ctMCPAddTool("tool-issues-check-quiet", ctIssuesSpec(quiet, ctIssuesCase{home: "/Users/user", live: "quiet-host", quiet: true}))
	ctMCPAddTool("tool-issues-check-local", ctIssuesSpec(quiet, ctIssuesCase{home: "/Users/user", live: "", quiet: true}))

	// Without $HOME the store cannot be located, whatever the operation.
	ctMCPAddTool("tool-issues-nohome", ctIssuesSpec(ctMCPSession(
		ctMCPCall(1, "issues", `{}`),
		ctMCPCall(2, "issues", `{"operation":"list","machine_uuid":"x"}`),
		ctMCPCall(3, "issues", `{"operation":"bogus"}`),
		ctMCPCall(4, "issues", `{"operation":5}`),
		ctMCPCall(5, "diagnose", `{}`),
		ctMCPCall(6, "diagnose", `{"persist":true}`),
		ctMCPCall(7, "diagnose", `{"snapshot_id":"snap-mac"}`),
	), ctIssuesCase{}))

	// diagnose evaluates the rules and persists only when asked.
	mac := `"` + ctIssuesMachine + `"`
	ctMCPAddTool("tool-issues-diagnose-live", ctIssuesSpec(ctMCPSession(
		ctMCPCall(1, "diagnose", `{}`),
		ctMCPCall(2, "diagnose", `{"include_raw":true}`),
		ctMCPCall(3, "diagnose", `null`),
		ctMCPCall(4, "diagnose", `{"thread_dump_pids":[123,4],"include_raw":true}`),
		ctMCPCall(5, "diagnose", `{"snapshot_id":"snap-mac","include_raw":true}`),
		ctMCPCall(6, "diagnose", `{"snapshot_id":"snap-mac","thread_dump_pids":[1]}`),
		ctMCPCall(7, "diagnose", `{"snapshot_id":"snap-old"}`),
		ctMCPCall(8, "diagnose", `{"snapshot_id":"snap-bad"}`),
		ctMCPCall(9, "diagnose", `{"snapshot_id":"snap-missing"}`),
		ctMCPCall(10, "diagnose", `{"persist":"yes"}`),
		ctMCPCall(11, "diagnose", `{"thread_dump_pids":["x"]}`),
		ctMCPCall(12, "diagnose", `[1]`),
		ctMCPCall(13, "issues", `{"operation":"list","machine_uuid":`+mac+`}`),
	), ctIssuesCase{seed: true, home: "/Users/user"}))

	ctMCPAddTool("tool-issues-diagnose-persist", ctIssuesSpec(ctMCPSession(
		ctMCPCall(1, "diagnose", `{"persist":true}`),
		ctMCPCall(2, "diagnose", `{"persist":true,"include_raw":true}`),
		ctMCPCall(3, "diagnose", `{"persist":true,"snapshot_id":"snap-mac"}`),
		ctMCPCall(4, "diagnose", `{"persist":true,"snapshot_id":"snap-old"}`),
		ctMCPCall(5, "issues", `{"operation":"list","machine_uuid":`+mac+`}`),
	), ctIssuesCase{seed: true, home: "/Users/user"}))

	ctMCPAddTool("tool-issues-diagnose-quiet", ctIssuesSpec(ctMCPSession(
		ctMCPCall(1, "diagnose", `{}`),
		ctMCPCall(2, "diagnose", `{"include_raw":true}`),
		ctMCPCall(3, "diagnose", `{"persist":true}`),
		ctMCPCall(4, "diagnose", `{"persist":true,"include_raw":true}`),
	), ctIssuesCase{home: "/Users/user", live: "quiet-host", quiet: true}))

	// The overrides file: ./spectra.yml unless rules_config names one.
	overrides := map[string]string{
		"spectra.yml": "rules:\n  disabled:\n    - app-unsigned\n",
		"custom.yml":  "rules:\n  severity:\n    app-no-hardened-runtime: high\n  disabled:\n    - jdk-major-version-drift\n    - no-such-rule\n",
		"broken.yml":  "rules:\n  bogus: 1\n",
		"badsev.yml":  "rules:\n  severity:\n    app-unsigned: loud\n",
	}
	ctMCPAddTool("tool-issues-diagnose-config", ctIssuesSpec(ctMCPSession(
		ctMCPCall(1, "diagnose", `{}`),
		ctMCPCall(2, "diagnose", `{"rules_config":"custom.yml"}`),
		ctMCPCall(3, "diagnose", `{"rules_config":"missing.yml","include_raw":true}`),
		ctMCPCall(4, "diagnose", `{"rules_config":"broken.yml"}`),
		ctMCPCall(5, "diagnose", `{"rules_config":"badsev.yml","persist":true}`),
		ctMCPCall(6, "diagnose", `{"rules_config":"custom.yml","persist":true}`),
		ctMCPCall(7, "issues", `{"operation":"check"}`),
		ctMCPCall(8, "issues", `{"operation":"list","machine_uuid":`+mac+`}`),
	), ctIssuesCase{seed: true, home: "/Users/user", files: overrides}))
	broken := map[string]string{"spectra.yml": "rules:\n  disabled:\n    app-unsigned\n"}
	ctMCPAddTool("tool-issues-diagnose-config-broken", ctIssuesSpec(ctMCPSession(
		ctMCPCall(1, "diagnose", `{}`),
		ctMCPCall(2, "diagnose", `{"rules_config":"other.yml"}`),
		ctMCPCall(3, "issues", `{"operation":"check"}`),
	), ctIssuesCase{seed: true, home: "/Users/user", files: broken}))

	// job_start checks diagnose's arguments before the job exists.
	ctMCPAddTool("tool-issues-diagnose-job", ctIssuesSpec(ctMCPSession(
		ctMCPCall(1, "job_start", `{"tool":"diagnose","arguments":{"snapshot_id":"snap-mac","thread_dump_pids":[1]}}`),
		ctMCPCall(2, "job_start", `{"tool":"diagnose","arguments":{"persist":"yes"}}`),
		ctMCPCall(3, "job_start", `{"tool":"diagnose","arguments":[1]}`),
		ctMCPCall(4, "job_list", `{}`),
	), ctIssuesCase{seed: true, home: "/Users/user"}))
}

// TestIssuesBuildSnapshotOptions pins what a live check and a diagnose ask the Snapshots
// collector for: the thread dumps named, the JVM native-memory sample and a stale footprint
// accepted. The Rust build's live capture takes the same (see tools/rules.rs).
func TestIssuesBuildSnapshotOptions(t *testing.T) {
	var asked []snapshot.Options
	s := NewServer(nil, nil)
	s.Version = "9.9.9"
	cols := Collectors{Snapshots: ctIssuesSnapshots{asked: &asked}, Clock: clock.NewFake(reportNow)}
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	s.SetCollectors(cols)
	res := s.toolDiagnose(context.Background(), json.RawMessage(`{"thread_dump_pids":[7,9]}`))
	if res.IsError {
		t.Fatalf("diagnose: %+v", res.Content)
	}
	if len(asked) != 1 {
		t.Fatalf("asked %d times, want 1", len(asked))
	}
	o := asked[0]
	if o.SpectraVersion != "9.9.9" || !bytes.Equal(mustJSON(t, o.ThreadDumpPIDs), []byte("[7,9]")) || !o.JVMOpts.SampleNMT || o.FootprintPolicy != snapshot.FootprintServeStale {
		t.Fatalf("unexpected options: %+v", o)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
