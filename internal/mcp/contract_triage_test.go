package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/detect"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/idgen"
	"github.com/kaeawc/spectra/internal/jvm"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/snapshot"
	"github.com/kaeawc/spectra/internal/storagestate"
	"github.com/kaeawc/spectra/internal/store"
	"github.com/kaeawc/spectra/internal/toolchain"
)

// The triage cases (tool-triage-*; replayed by crates/mcp/tests/tools_triage.rs).
// triage composes collectors the other groups already record, so its cases reuse
// their fixtures:
//
//   - tool-triage-darwin: the macOS world of the inspect_app cases (bundles in
//     /Applications, a ps table, lsof) with a JVM at pid ctTriageJVMPID, and a
//     canned live snapshot the rules run on (the Rust replay's FixedLive).
//   - tool-triage-linux: the Linux host of the snapshot cases, whose live
//     snapshot the real snapshot builder takes over the fixture tree, so a
//     bundle_id and the rules read it as the Rust build does.

// ctTriageJVMPID is the JVM of the macOS world.
const ctTriageJVMPID = 4012

// ctTriageToolchains is the JDK inventory jvmOptions reads, over a case's fixtures.
type ctTriageToolchains struct{ opts toolchain.CollectOptions }

func (c ctTriageToolchains) CollectToolchains(context.Context, toolchain.CollectOptions) toolchain.Toolchains {
	return toolchain.Toolchains{JDKs: toolchain.CollectJDKs(context.Background(), c.opts)}
}

// ctTriageInspector inspects bundles as the macOS user: the bundle's login items and the TCC
// database sit under that home, while the issues database the rules read history from lives in a
// scratch one.
type ctTriageInspector struct {
	ctAppsInspector
	home string
}

func (i ctTriageInspector) InspectApp(p string, o detect.Options) (detect.Result, error) {
	prev, had := os.LookupEnv("HOME")
	if err := os.Setenv("HOME", i.home); err != nil {
		return detect.Result{}, err
	}
	defer func() {
		if had {
			_ = os.Setenv("HOME", prev)
		} else {
			_ = os.Unsetenv("HOME")
		}
	}()
	return i.ctAppsInspector.InspectApp(p, o)
}

// ctTriageLive is the macOS live snapshot triage's rules run on: the host of the issues cases
// with its unsigned and not-hardened apps renamed to bundles of the macOS world, and two JVMs
// whose JDK is past public support.
func ctTriageLive(t *testing.T) (snapshot.Snapshot, string) {
	t.Helper()
	_, live := ctIssuesBase(t)
	var snap snapshot.Snapshot
	if err := json.Unmarshal([]byte(live), &snap); err != nil {
		t.Fatal(err)
	}
	for i := range snap.Apps {
		switch snap.Apps[i].Path {
		case "/Applications/Legacy Tool.app":
			snap.Apps[i].Path = "/Applications/Chatter.app"
		case "/Applications/Notes Helper.app":
			snap.Apps[i].Path = "/Applications/Notes Pro.app"
		}
	}
	snap.JVMs = []jvm.Info{
		{PID: ctTriageJVMPID, MainClass: "com.example.Server", JDKVersion: "19.0.2"},
		{PID: 4013, MainClass: "org.gradle.launcher.daemon.bootstrap.GradleDaemon", JDKVersion: "19.0.2"},
	}
	b, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	return snap, string(b)
}

// ctTriageJVMAnswers are the tools of the JVM at ctTriageJVMPID: the macOS JVM cases' server.
func ctTriageJVMAnswers(fake *proc.Fake) {
	pid := strconv.Itoa(ctTriageJVMPID)
	for k, r := range ctJVMDarwin().answers {
		parts := strings.Split(k, "\x00")
		ours := (parts[0] == "ps" && parts[len(parts)-1] == pid) || ((parts[0] == "jcmd" || parts[0] == "jstat") && parts[1] == pid)
		if ours {
			fake.OnExact(parts[0], parts[1:], r)
		}
	}
}

// ctTriageStore pins the issues database triage's rules read JVM and fd history from.
func ctTriageStore(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	orig := storeOptions
	t.Cleanup(func() { storeOptions = orig })
	ids := idgen.NewSequence("issue")
	storeOptions = func() store.Options { return store.Options{Clock: clock.NewFake(reportNow), IDGenerator: ids} }
}

func ctTriageDarwinHost(live string) map[string]any {
	host := ctAppsInspectHostJSON()
	host["arch"], host["live"] = ctAppsSnapshotCreateArch, live
	host["processes"] = map[string]any{"memory_bytes": ctAppsProcMemBytes, "details": ctTriageDetails()}
	return host
}

func ctTriageRows() []ctAppsProcRow {
	return append(ctAppsChatterRows(), ctAppsProcRow{ctTriageJVMPID, 1, 4.5, 524288, 3000000, 501, "user", 3 * time.Hour, "/usr/bin/java -jar server.jar", ""})
}

func ctTriageDetails() map[string]ctAppsProcDetail {
	d := ctAppsChatterDetails()
	d["4012"] = ctAppsProcDetail{ThreadCount: 31, BSDName: "java", ExecutablePath: "/usr/bin/java"}
	return d
}

// ctTriageDarwinSetup serves live, the canned snapshot of ctTriageLive, to the rules.
func ctTriageDarwinSetup(t *testing.T, c contracttest.Case, cols *Collectors, live snapshot.Snapshot) {
	ctAppsPin(t, cols)
	ctTriageStore(t)
	snap := live
	w := ctAppsNewDarwinWorld(t, []string{"Chatter", "Notes Pro"}, ctTriageRows(), ctTriageDetails(), ctTriageJVMAnswers)
	restore := detect.SetFSForTest(ctAppsDetectFS{ctAppsFS{w.tree}})
	t.Cleanup(restore)
	w.tree.write(t, c)
	now := ctAppsProcTime(t)
	cols.Apps = ctTriageInspector{ctAppsInspector{rec: w.rec, now: now}, ctAppsInspectHome}
	cols.Processes = ctAppsProcesses{base: w.opts}
	cols.Toolchain = ctTriageToolchains{opts: toolchain.CollectOptions{
		OS: hostos.Darwin, Arch: ctAppsSnapshotCreateArch, FS: ctAppsFS{w.tree}, CmdRunner: ctAppsCmdRunner(w.rec),
		EnvLookup: func(k string) (string, bool) { v := map[string]string{"HOME": ctAppsInspectHome}[k]; return v, v != "" },
	}}
	cols.JVMs = ctJVMCollector{run: ctJVMRunner(w.rec), root: filepath.Join(c.Dir, "root"), cache: jvm.NewStaticCache()}
	var asked []snapshot.Options
	cols.Snapshots = ctIssuesSnapshots{snap: snap, asked: &asked}
	ctAppsSaveCalls(t, c, w.rec)
	t.Cleanup(func() { ctTriageCheckAsked(t, asked) })
}

// ctTriageCheckAsked pins what triage asks the Snapshots collector for: every call takes the
// JVM native-memory sample and accepts a stale footprint; a JVM pid is thread-dumped, once.
func ctTriageCheckAsked(t *testing.T, asked []snapshot.Options) {
	t.Helper()
	for _, o := range asked {
		if !o.JVMOpts.SampleNMT || o.FootprintPolicy != snapshot.FootprintServeStale {
			t.Errorf("triage asked for a snapshot with %+v", o)
		}
		for _, pid := range o.ThreadDumpPIDs {
			if pid != ctTriageJVMPID {
				t.Errorf("triage thread-dumped pid %d, which is not a JVM", pid)
			}
		}
	}
}

func ctTriageLinuxSetup(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
	ctAppsPin(t, cols)
	ctTriageStore(t)
	storagestate.ResetMountRoleCacheForTest()
	h := ctAppsSnapshotCreateLinux(t)
	restore := detect.SetFSForTest(ctAppsDetectFS{ctAppsFS{h.tree}})
	t.Cleanup(restore)
	h.tree.write(t, c)
	now := ctAppsProcTime(t)
	root := h.root(c)
	cols.Snapshots = ctAppsSnapshots{hook: h.hook(c, now)}
	cols.Processes = ctAppsProcesses{base: h.processOptions(root, now)}
	cols.Apps = ctAppsInspector{rec: h.rec, now: now}
	cols.Toolchain = ctTriageToolchains{opts: toolchain.CollectOptions{
		OS: hostos.Linux, Arch: ctAppsSnapshotCreateArch, FS: ctAppsFS{h.tree}, CmdRunner: ctAppsCmdRunner(h.rec),
		EnvLookup: func(k string) (string, bool) { v := map[string]string{"HOME": h.home}[k]; return v, v != "" },
	}}
	cols.JVMs = ctJVMCollector{run: ctJVMRunner(h.rec), root: root, cache: jvm.NewStaticCache()}
	ctAppsSaveCalls(t, c, h.rec)
}

func init() {
	darwin := ctTriageDarwinHost("")
	ctMCPAddTool("tool-triage-darwin", ctMCPSpec{
		Requests: ctMCPSession(
			// No target: the host-wide findings.
			ctMCPCall(1, "triage", `{}`),
			ctMCPCall(2, "triage", `{"include_raw":true}`),
			ctMCPCall(3, "triage", `{"symptom":"slow startup"}`),
			// An app: its inspection, processes and findings.
			ctMCPCall(4, "triage", `{"app_path":"/Applications/Chatter.app","include_raw":true}`),
			ctMCPCall(5, "triage", `{"app_path":"/Applications/Notes Pro.app","symptom":"crashes on launch"}`),
			ctMCPCall(6, "triage", `{"app_path":"/Applications/Chatter.app","network":true}`),
			ctMCPCall(7, "triage", `{"app_path":"/Applications/Missing.app","include_raw":true}`),
			ctMCPCall(8, "triage", `{"app_path":"/Applications/Chatter.app","scope":"global"}`),
			ctMCPCall(9, "triage", `{"app_path":"/Applications/Chatter.app","scope":"  Global "}`),
			ctMCPCall(10, "triage", `{"app_path":"/Applications/Chatter.app","scope":"bogus","include_raw":true}`),
			// A pid: the process, its JVM and the findings that name it.
			ctMCPCall(11, "triage", `{"pid":501,"include_raw":true}`),
			ctMCPCall(12, "triage", `{"pid":4012,"include_raw":true}`),
			ctMCPCall(13, "triage", `{"pid":4012,"scope":"global"}`),
			ctMCPCall(14, "triage", `{"pid":4099}`),
			ctMCPCall(15, "triage", `{"pid":-5,"include_raw":true}`),
			ctMCPCall(16, "triage", `{"pid":501,"app_path":"/Applications/Notes Pro.app","symptom":"both","include_raw":true}`),
			// Arguments that do not decode never reach a collector.
			ctMCPCall(17, "triage", `{"pid":"x"}`),
			ctMCPCall(18, "triage", `{"app_path":5}`),
			ctMCPCall(19, "triage", `{"include_raw":"yes"}`),
			ctMCPCall(20, "triage", `[1]`),
			ctMCPCall(21, "triage", `null`),
			ctMCPCall(22, "triage", `"x"`),
			// job_start checks triage's arguments before the job exists.
			ctMCPCall(23, "job_start", `{"tool":"triage","arguments":{"pid":"x"}}`),
			ctMCPCall(24, "job_start", `{"tool":"triage","arguments":[1]}`),
		),
		OS: hostos.Darwin, Host: darwin,
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
			snap, doc := ctTriageLive(t)
			darwin["live"] = doc
			ctTriageDarwinSetup(t, c, cols, snap)
		},
	})

	ctMCPAddTool("tool-triage-linux", ctMCPSpec{
		Requests: ctMCPSession(
			ctMCPCall(1, "triage", `{}`),
			ctMCPCall(2, "triage", `{"include_raw":true}`),
			ctMCPCall(3, "triage", `{"pid":100,"include_raw":true}`),
			ctMCPCall(4, "triage", `{"pid":102,"symptom":"fan noise"}`),
			ctMCPCall(5, "triage", `{"pid":999}`),
			// App inspection is macOS only; the processes of a bundle are still listed.
			ctMCPCall(6, "triage", `{"app_path":"/Applications/Chatter.app","include_raw":true}`),
			ctMCPCall(7, "triage", `{"bundle_id":"com.example.chatter","include_raw":true}`),
			ctMCPCall(8, "triage", `{"bundle_id":"com.example.chatter","network":true,"pid":100}`),
		),
		Host: ctAppsSnapshotHostJSON(), Setup: ctTriageLinuxSetup,
	})
}
