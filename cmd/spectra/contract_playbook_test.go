package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/logquery"
	"github.com/kaeawc/spectra/internal/memstate"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/services"
	"github.com/kaeawc/spectra/internal/snapshot"
	"github.com/kaeawc/spectra/internal/storagestate"
	"github.com/kaeawc/spectra/internal/timemachine"
)

// ctPlaybookInputs is what the fseventsd-leak playbook reads in a case: the
// live snapshot, the backupd log answer (or its error) and stdin.
type ctPlaybookInputs struct {
	snap    snapshot.Snapshot
	logs    logquery.Result
	logsErr string
	stdin   string
}

const ctPlaybookGiB = 1 << 30

// ctPlaybookIncident is the fseventsd incident snapshot; pressure, destinations
// and snapshot vary it.
func ctPlaybookIncident(t *testing.T, pressure bool, destinations int, msu bool) snapshot.Snapshot {
	t.Helper()
	at := ctSnapshotTime(t, "2026-11-22T09:00:00Z")
	mem := memstate.MemoryState{PhysicalBytes: 64 * ctPlaybookGiB, CompressorOccupied: 4 * ctPlaybookGiB, Swap: memstate.SwapUsage{UsedBytes: 512 << 20}}
	if pressure {
		mem.CompressorOccupied = 20 * ctPlaybookGiB
		mem.Swap.UsedBytes = 9*ctPlaybookGiB + 300<<20
	}
	tm := timemachine.TimeMachineState{SchedulerLoaded: true, CollectedAt: at}
	for i := 0; i < destinations; i++ {
		tm.Destinations = append(tm.Destinations, timemachine.TMDestination{ID: "dest", Name: "Backup"})
	}
	var snaps []storagestate.APFSSnapshot
	if msu {
		snaps = append(snaps, storagestate.APFSSnapshot{Name: "com.apple.os.update-MSUPrepareUpdate", Kind: storagestate.SnapshotMSUPrepare})
	}
	return snapshot.Snapshot{
		ID: "snap-incident", TakenAt: at, Kind: snapshot.KindLive,
		Host: snapshot.HostInfo{Hostname: "incident-mac", Memory: mem, TimeMachine: tm},
		Processes: []process.Info{
			{PID: 321, Command: "fseventsd", FullCommandLine: "/System/Library/PrivateFrameworks/FSEvents.framework/Versions/A/Support/fseventsd", RSSKiB: 14 * 1024 * 1024},
			{PID: 400, Command: "Xcode", RSSKiB: 6 * 1024 * 1024},
			{PID: 401, Command: "Safari", RSSKiB: 2 * 1024 * 1024},
			{PID: 10, Command: "backupd", RSSKiB: 1024},
		},
		Storage:  storagestate.State{Volumes: []storagestate.Volume{{MountPoint: "/", Snapshots: snaps}}},
		Services: services.LaunchInventory{Jobs: []services.LaunchJob{{Label: "com.apple.backupd-auto", Domain: "system", PlistPath: "/System/Library/LaunchDaemons/com.apple.backupd-auto.plist"}}},
	}
}

// ctPlaybookRSSTie is the matching incident with fseventsd tied on RSS with
// ten other processes among twenty: past 12 rows Go's sort.Slice does not
// keep equal rows in input order, so whether fseventsd ranks in the top three
// is Go's pattern-defeating quicksort's call (a stable sort would rank it
// eighth).
func ctPlaybookRSSTie(t *testing.T) snapshot.Snapshot {
	t.Helper()
	snap := ctPlaybookIncident(t, true, 0, true)
	rss := []int64{500000, 900000, 900000, 300000, 900000, 500000, 900000, 900000, 100000, 900000,
		500000, 900000, 300000, 900000, 900000, 500000, 100000, 900000, 500000, 300000}
	snap.Processes = nil
	for i, r := range rss {
		p := process.Info{PID: 500 + i, Command: fmt.Sprintf("proc-%02d", i+1), RSSKiB: r}
		if i == 11 {
			p.Command, p.FullCommandLine = "fseventsd", "/System/Library/PrivateFrameworks/FSEvents.framework/Versions/A/Support/fseventsd"
		}
		snap.Processes = append(snap.Processes, p)
	}
	return snap
}

func ctPlaybookLogs(t *testing.T, n int) logquery.Result {
	t.Helper()
	var r logquery.Result
	for i := 0; i < n; i++ {
		msg := "backup failed"
		if i%3 == 0 {
			msg = "fs_snapshot_list failed: 5"
		}
		kind := "Error"
		if i == 1 {
			kind = "Fault"
		}
		r.Entries = append(r.Entries, logquery.LogEntry{Timestamp: ctSnapshotTime(t, "2026-11-22T08:00:00Z").Add(time.Duration(i) * time.Minute), Process: "backupd", MessageType: kind, EventMessage: msg})
	}
	return r
}

// ctPlaybookRun records `spectra args...` as case playbook/name.
func ctPlaybookRun(t *testing.T, name string, in ctPlaybookInputs, args []string) {
	t.Helper()
	c := contracttest.New(t, "playbook", name)
	defer withContractLocal(t)()
	t.Setenv("SPECTRA_DEBUG", "")
	origInputs, origStdin := fseventsdLeakInputs, playbookStdin
	defer func() { fseventsdLeakInputs, playbookStdin = origInputs, origStdin }()
	fseventsdLeakInputs = func(context.Context) (snapshot.Snapshot, logquery.Result, error) {
		if in.logsErr != "" {
			return in.snap, logquery.Result{}, errors.New(in.logsErr)
		}
		return in.snap, in.logs, nil
	}
	playbookStdin = strings.NewReader(in.stdin)
	snapJSON, err := json.Marshal(in.snap)
	if err != nil {
		t.Fatal(err)
	}
	logsJSON, err := json.Marshal(in.logs)
	if err != nil {
		t.Fatal(err)
	}
	c.Input(t, map[string]any{"args": args, "snapshot": string(snapJSON), "logs": string(logsJSON), "logs_error": in.logsErr, "stdin": in.stdin})
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
}

// TestContractPlaybookCases records `spectra playbook`: the catalog listed,
// each playbook shown, as JSON and as a command plan, the fseventsd-leak
// analysis over matching, partial and healthy snapshots (and fseventsd tied
// on RSS) (JSON and text, log
// failures included) with its --auto-fix confirmation, and the usage and flag
// errors. Replayed by crates/cli/tests/contract.rs.
func TestContractPlaybookCases(t *testing.T) {
	match := ctPlaybookInputs{snap: ctPlaybookIncident(t, true, 0, true), logs: ctPlaybookLogs(t, 7)}
	noMSU := ctPlaybookInputs{snap: ctPlaybookIncident(t, true, 0, false), logs: ctPlaybookLogs(t, 2)}
	withDest := ctPlaybookInputs{snap: ctPlaybookIncident(t, true, 2, true)}
	healthy := ctPlaybookInputs{snap: ctPlaybookIncident(t, false, 0, true), logs: ctPlaybookLogs(t, 1)}
	logErr := ctPlaybookInputs{snap: ctPlaybookIncident(t, true, 0, true), logsErr: "log: not supported on linux"}
	none := ctPlaybookInputs{snap: snapshot.Snapshot{}}
	cases := []struct {
		name string
		in   ctPlaybookInputs
		args []string
	}{
		{"list-text", none, []string{"playbook"}},
		{"list-explicit", none, []string{"playbook", "list"}},
		{"list-json", none, []string{"playbook", "--json"}},
		{"list-json-explicit", none, []string{"playbook", "--json", "list"}},
		{"show-jvm-memory", none, []string{"playbook", "jvm-memory"}},
		{"show-network-failure", none, []string{"playbook", "network-failure"}},
		{"show-storage-bloat", none, []string{"playbook", "storage-bloat"}},
		{"show-terminal-spawning", none, []string{"playbook", "terminal-spawning"}},
		{"show-toolchain-drift", none, []string{"playbook", "toolchain-drift"}},
		{"json-toolchain-drift", none, []string{"playbook", "--json", "toolchain-drift"}},
		{"commands-jvm-memory", none, []string{"playbook", "--commands", "jvm-memory"}},
		{"commands-fseventsd", none, []string{"playbook", "--commands", "fseventsd-leak"}},
		{"json-commands-fseventsd", none, []string{"playbook", "--json", "--commands", "fseventsd-leak"}},
		{"unknown", none, []string{"playbook", "nope"}},
		{"flag-help", none, []string{"playbook", "-h"}},
		{"flag-unknown", none, []string{"playbook", "--nope"}},
		{"auto-fix-non-interactive", none, []string{"playbook", "fseventsd-leak", "--auto-fix", "--non-interactive"}},
		{"fseventsd-match-text", match, []string{"playbook", "fseventsd-leak"}},
		{"fseventsd-match-json", match, []string{"playbook", "fseventsd-leak", "--json"}},
		{"fseventsd-no-msu-text", noMSU, []string{"playbook", "fseventsd-leak"}},
		{"fseventsd-no-msu-json", noMSU, []string{"playbook", "--json", "fseventsd-leak"}},
		{"fseventsd-destinations-text", withDest, []string{"playbook", "fseventsd-leak"}},
		{"fseventsd-healthy-text", healthy, []string{"playbook", "fseventsd-leak"}},
		{"fseventsd-healthy-json", healthy, []string{"playbook", "fseventsd-leak", "--json"}},
		{"fseventsd-log-error-text", logErr, []string{"playbook", "fseventsd-leak"}},
		{"fseventsd-log-error-json", logErr, []string{"playbook", "fseventsd-leak", "--json"}},
		{"fseventsd-empty-snapshot", none, []string{"playbook", "fseventsd-leak"}},
		{"fseventsd-rss-tie-text", ctPlaybookInputs{snap: ctPlaybookRSSTie(t), logs: match.logs}, []string{"playbook", "fseventsd-leak"}},
		{"auto-fix-yes", match, []string{"playbook", "fseventsd-leak", "--auto-fix", "--yes"}},
		{"auto-fix-y-non-interactive", match, []string{"playbook", "--non-interactive", "-y", "--auto-fix", "fseventsd-leak"}},
		{"auto-fix-confirm", ctPlaybookInputs{snap: match.snap, logs: match.logs, stdin: " Yes \n"}, []string{"playbook", "fseventsd-leak", "--auto-fix"}},
		{"auto-fix-decline", ctPlaybookInputs{snap: match.snap, logs: match.logs, stdin: "n\n"}, []string{"playbook", "fseventsd-leak", "--auto-fix"}},
		{"auto-fix-eof", match, []string{"playbook", "fseventsd-leak", "--auto-fix"}},
		{"auto-fix-no-match", noMSU, []string{"playbook", "fseventsd-leak", "--auto-fix"}},
		{"auto-fix-healthy", healthy, []string{"playbook", "fseventsd-leak", "--auto-fix", "--yes"}},
		{"auto-fix-json", match, []string{"playbook", "fseventsd-leak", "--auto-fix", "--json"}},
	}
	for _, rc := range cases {
		ctPlaybookRun(t, rc.name, rc.in, rc.args)
	}
}
