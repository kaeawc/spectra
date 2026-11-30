package mcp

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/fsutil"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/logquery"
	"github.com/kaeawc/spectra/internal/netstate"
	"github.com/kaeawc/spectra/internal/plistread"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/services"
	"github.com/kaeawc/spectra/internal/timemachine"
	"github.com/kaeawc/spectra/internal/updates"
)

// The state tool cases (services, logs, updates, timemachine, network) run
// the real Go collectors (services.List, logquery.Run, updates.Collect and
// QueryInstallLog, timemachine.CollectWithOptions, netstate.CollectOn and
// CollectConnections, process.CollectAll) over replayed fixtures: the
// subprocess answers a case scripts are recorded in calls.json and the files
// it reads sit in root/ (and tree.json when file times or denials matter).
// crates/mcp/tests/tools_state.rs replays the same inputs. Fixtures follow
// cmd/spectra/contract_*_test.go.

const (
	ctStateHome = "/Users/user"
	// ctStateTZ is the zone (seconds east of UTC) time.Local is pinned to, so
	// the times a case renders in local time do not depend on the machine.
	ctStateTZ = -21600
	// ctStateNoRoot is a Root netstate finds nothing under.
	ctStateNoRoot = "/nonexistent-spectra-fixture"
	ctStateMTime  = 1_780_000_000
)

// ctStateNode is one path of a case's tree (tree.json), in the shape
// spectra_contract::TreeFs reads.
type ctStateNode struct {
	Path   string `json:"path"`
	Type   string `json:"type"`
	Size   int64  `json:"size,omitempty"`
	Dev    int64  `json:"dev,omitempty"`
	Ino    int64  `json:"ino,omitempty"`
	MTime  int64  `json:"mtime,omitempty"`
	Denied bool   `json:"denied,omitempty"`
}

// ctStateTree is a fixture filesystem: the manifest and the bytes of the
// files that are read.
type ctStateTree struct {
	nodes   map[string]*ctStateNode
	content map[string]string
	nextIno int64
}

func newCtStateTree() *ctStateTree {
	return &ctStateTree{nodes: map[string]*ctStateNode{}, content: map[string]string{}, nextIno: 100}
}

func (t *ctStateTree) add(n ctStateNode) *ctStateNode {
	n.Path = path.Clean(n.Path)
	t.nextIno++
	n.Dev, n.Ino, n.MTime = 1, t.nextIno, ctStateMTime
	for d := path.Dir(n.Path); d != "/" && d != "."; d = path.Dir(d) {
		if _, ok := t.nodes[d]; ok {
			break
		}
		t.nextIno++
		t.nodes[d] = &ctStateNode{Path: d, Type: "dir", Dev: 1, Ino: t.nextIno, MTime: ctStateMTime}
	}
	t.nodes[n.Path] = &n
	return &n
}

func (t *ctStateTree) dir(p string) *ctStateNode { return t.add(ctStateNode{Path: p, Type: "dir"}) }

// text adds a file whose content is read.
func (t *ctStateTree) text(p, content string) *ctStateNode {
	t.content[path.Clean(p)] = content
	return t.add(ctStateNode{Path: p, Type: "file", Size: int64(len(content))})
}

// write stores the manifest as tree.json and the file contents under root/.
func (t *ctStateTree) write(tb *testing.T, c contracttest.Case) {
	tb.Helper()
	names := make([]string, 0, len(t.nodes))
	for name := range t.nodes {
		names = append(names, name)
	}
	sort.Strings(names)
	nodes := make([]ctStateNode, 0, len(names))
	for _, name := range names {
		nodes = append(nodes, *t.nodes[name])
	}
	b, err := json.MarshalIndent(map[string]any{"cwd": "/", "nodes": nodes}, "", "  ")
	if err != nil {
		tb.Fatal(err)
	}
	ctStateFile(tb, c, "tree.json", append(b, '\n'))
	files := make(map[string]string, len(t.content))
	for p, s := range t.content {
		files[strings.TrimPrefix(p, "/")] = s
	}
	ctStateRoot(tb, c, files)
}

// ctStateFile writes (or checks) one file of a case, following contracttest's
// -contract-update rule.
func ctStateFile(tb testing.TB, c contracttest.Case, name string, content []byte) {
	tb.Helper()
	p := filepath.Join(c.Dir, name)
	if *contracttest.Update {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			tb.Fatal(err)
		}
		if err := fsutil.WriteFileAtomic(p, content, 0o644); err != nil {
			tb.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(p) // #nosec G304 -- path is under contract/cases
	if err != nil {
		tb.Fatalf("%s: %v (write it with -contract-update)", p, err)
	}
	if !bytes.Equal(got, content) {
		tb.Fatalf("%s no longer matches the Go build; rewrite it with -contract-update and port the change to Rust", p)
	}
}

// ctStateRoot writes (or checks) files under the case's root/ tree, the
// filesystem the Rust replay serves at absolute paths.
func ctStateRoot(tb testing.TB, c contracttest.Case, files map[string]string) {
	tb.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ctStateFile(tb, c, filepath.Join("root", filepath.FromSlash(name)), []byte(files[name]))
	}
}

// ctStateFS serves a ctStateTree as a fsutil.ReadFS.
type ctStateFS struct{ t *ctStateTree }

func ctStatePathErr(op, p string, errno syscall.Errno) error {
	return &fs.PathError{Op: op, Path: p, Err: errno}
}

func (f ctStateFS) Lstat(p string) (os.FileInfo, error) { return f.Stat(p) }

func (f ctStateFS) Stat(p string) (os.FileInfo, error) {
	n, ok := f.t.nodes[path.Clean(p)]
	if !ok {
		return nil, ctStatePathErr("stat", p, syscall.ENOENT)
	}
	return ctStateInfo{n}, nil
}

func (f ctStateFS) ReadFile(p string) ([]byte, error) {
	if n, ok := f.t.nodes[path.Clean(p)]; ok && n.Denied && n.Type == "file" {
		return nil, ctStatePathErr("open", p, syscall.EACCES)
	}
	s, ok := f.t.content[path.Clean(p)]
	if !ok {
		return nil, ctStatePathErr("open", p, syscall.ENOENT)
	}
	return []byte(s), nil
}

func (f ctStateFS) ReadDir(p string) ([]os.DirEntry, error) {
	n, ok := f.t.nodes[path.Clean(p)]
	if !ok {
		return nil, ctStatePathErr("open", p, syscall.ENOENT)
	}
	if n.Denied {
		return nil, ctStatePathErr("open", p, syscall.EACCES)
	}
	if n.Type != "dir" {
		return nil, ctStatePathErr("readdirent", p, syscall.ENOTDIR)
	}
	prefix := n.Path + "/"
	if n.Path == "/" {
		prefix = "/"
	}
	var out []os.DirEntry
	for name, c := range f.t.nodes {
		rest, ok := strings.CutPrefix(name, prefix)
		if ok && rest != "" && !strings.Contains(rest, "/") {
			out = append(out, fs.FileInfoToDirEntry(ctStateInfo{c}))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

type ctStateDir struct {
	entries []os.DirEntry
	pos     int
}

func (d *ctStateDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if n <= 0 {
		out := d.entries[d.pos:]
		d.pos = len(d.entries)
		return out, nil
	}
	if d.pos >= len(d.entries) {
		return nil, io.EOF
	}
	end := min(d.pos+n, len(d.entries))
	out := d.entries[d.pos:end]
	d.pos = end
	return out, nil
}

func (*ctStateDir) Close() error { return nil }

func (f ctStateFS) OpenDir(p string) (fsutil.DirHandle, error) {
	entries, err := f.ReadDir(p)
	if err != nil {
		return nil, err
	}
	return &ctStateDir{entries: entries}, nil
}

func (f ctStateFS) EvalSymlinks(p string) (string, error) { return path.Clean(p), nil }
func (f ctStateFS) Getwd() (string, error)                { return "/", nil }

// ctStateInfo is a node as an os.FileInfo.
type ctStateInfo struct{ n *ctStateNode }

func (i ctStateInfo) Name() string {
	if i.n.Path == "/" {
		return "/"
	}
	return path.Base(i.n.Path)
}
func (i ctStateInfo) Size() int64 { return i.n.Size }
func (i ctStateInfo) Mode() fs.FileMode {
	if i.n.Type == "dir" {
		return fs.ModeDir | 0o755
	}
	return 0o644
}
func (i ctStateInfo) ModTime() time.Time { return time.Unix(i.n.MTime, 0) }
func (i ctStateInfo) IsDir() bool        { return i.n.Type == "dir" }
func (i ctStateInfo) Sys() any           { return nil }

// ctStateFixture is the host one case runs against: what the commands it
// runs answer, the files it reads, and the OS.
type ctStateFixture struct {
	// Fake answers the subprocesses the collectors run.
	Fake *proc.Fake
	// Tree holds the files read through fsutil.ReadFS (launchd plists, the
	// install log, the Time Machine preferences).
	Tree *ctStateTree
	// Files are read by netstate and process collection through paths under
	// root/ (/etc/hosts and, on Linux, /proc, /sys and /etc).
	Files map[string]string
}

// ctStateCase is one tool case: a tool called with each of args in turn.
type ctStateCase struct {
	name string
	os   hostos.Kind
	tool string
	args []string
	// env is the environment the collectors read (the Linux proxy variables).
	env     map[string]string
	fixture func() ctStateFixture
}

func init() {
	for _, c := range ctStateCases() {
		ctStateAdd(c)
	}
}

func ctStateAdd(sc ctStateCase) {
	calls := make([]string, 0, len(sc.args))
	for i, args := range sc.args {
		calls = append(calls, ctMCPCall(i+1, sc.tool, args))
	}
	host := map[string]any{"os": sc.os.String(), "tz_offset": ctStateTZ}
	if sc.env != nil {
		host["env"] = sc.env
	}
	ctMCPAddTool("tool-state-"+sc.name, ctMCPSpec{
		Requests: ctMCPSession(calls...),
		OS:       sc.os,
		Host:     host,
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
			fx := ctStateFixture{}
			if sc.fixture != nil {
				fx = sc.fixture()
			}
			ctStateInstall(t, c, sc, fx, cols)
		},
	})
}

// ctStateInstall writes the case's inputs and points the collectors at them.
func ctStateInstall(t *testing.T, c contracttest.Case, sc ctStateCase, fx ctStateFixture, cols *Collectors) {
	t.Helper()
	orig := time.Local
	time.Local = time.FixedZone("TEST", ctStateTZ)
	t.Cleanup(func() { time.Local = orig })

	tree := fx.Tree
	if tree == nil {
		tree = newCtStateTree()
	}
	if fx.Tree != nil {
		tree.write(t, c)
	}
	root := ctStateNoRoot
	if len(fx.Files) > 0 {
		ctStateRoot(t, c, fx.Files)
		root = filepath.Join(c.Dir, "root")
	}
	var rec *contracttest.Recorder
	if fx.Fake != nil {
		rec = &contracttest.Recorder{Inner: fx.Fake}
		t.Cleanup(func() { rec.Save(t, c) })
	} else {
		rec = &contracttest.Recorder{Inner: proc.NewFake()}
	}
	fsys := ctStateFS{tree}
	cols.Services = ctStateServices{rec: rec, fsys: fsys}
	cols.Logs = ctStateLogs{rec: rec}
	cols.Updates = ctStateUpdates{rec: rec, fsys: fsys}
	cols.TimeMachine = ctStateTimeMachine{rec: rec, fsys: fsys}
	cols.Network = ctStateNetwork{rec: rec, host: netstate.Host{Root: root, Getenv: func(k string) string { return sc.env[k] }}}
	cols.Processes = ctStateProcesses{rec: rec, procFS: filepath.Join(root, "proc")}
}

// ctStateRun is a command's result as the collectors see it: "exit status N"
// for a non-zero exit, as os/exec reports it.
func ctStateRun(ctx context.Context, rec proc.Runner, name string, args ...string) (proc.Result, error) {
	res, err := rec.Run(ctx, proc.Cmd{Name: name, Args: args})
	if err != nil {
		return res, err
	}
	if res.ExitCode != 0 {
		return res, fmt.Errorf("exit status %d", res.ExitCode)
	}
	return res, nil
}

type ctStateServices struct {
	rec  *contracttest.Recorder
	fsys ctStateFS
}

func (c ctStateServices) List(ctx context.Context, opts services.Options) (services.LaunchInventory, error) {
	opts.Runner = services.RunnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return proc.Output(ctx, c.rec, name, args...)
	})
	opts.Now = func() time.Time { return reportNow }
	opts.FS = c.fsys
	return services.List(ctx, opts)
}

type ctStateLogs struct{ rec *contracttest.Recorder }

func (c ctStateLogs) Run(ctx context.Context, q logquery.Query) (logquery.Result, error) {
	q.Runner = logquery.RunnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
		res, err := ctStateRun(ctx, c.rec, name, args...)
		return res.Stdout, res.Stderr, err
	})
	q.Now = func() time.Time { return reportNow }
	return logquery.Run(ctx, q)
}

type ctStateUpdates struct {
	rec  *contracttest.Recorder
	fsys ctStateFS
}

func (c ctStateUpdates) CollectHistory(ctx context.Context) (updates.InstallHistory, error) {
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		res, err := ctStateRun(ctx, c.rec, name, args...)
		return res.Stdout, err
	}
	return updates.CollectWith(ctx, run, func() time.Time { return reportNow.In(time.Local) })
}

func (c ctStateUpdates) QueryInstallLog(q updates.Query) (updates.Result, error) {
	q.FS = c.fsys
	return updates.QueryInstallLog(q)
}

type ctStateTimeMachine struct {
	rec  *contracttest.Recorder
	fsys ctStateFS
}

const ctStateTMPrefs = "/Library/Preferences/com.apple.TimeMachine.plist"

func (c ctStateTimeMachine) Collect(ctx context.Context) (timemachine.TimeMachineState, error) {
	return timemachine.CollectWithOptions(ctx, timemachine.Options{
		// CombinedOutput: stdout then stderr, and exec's "exit status N".
		Runner: timemachine.CommandRunnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, error) {
			res, err := ctStateRun(ctx, c.rec, name, args...)
			return append(append([]byte{}, res.Stdout...), res.Stderr...), err
		}),
		Now: func() time.Time { return reportNow },
		ReadPrefs: func() (plistread.TMPrefs, error) {
			data, err := c.fsys.ReadFile(ctStateTMPrefs)
			if err != nil {
				if errors.Is(err, fs.ErrPermission) {
					// What plistread.ReadTimeMachinePrefs returns: the path, the marker and the read's own error.
					return plistread.TMPrefs{}, fmt.Errorf("%s: %w: %w", ctStateTMPrefs, plistread.ErrNeedsFullDiskAccess, err)
				}
				return plistread.TMPrefs{}, err
			}
			v, err := plistread.Decode(data)
			if err != nil {
				return plistread.TMPrefs{}, err
			}
			return plistread.TimeMachinePrefsFromValue(v), nil
		},
	})
}

// ctStateCmdRunner is a netstate.CmdRunner over the recorder.
func ctStateCmdRunner(rec *contracttest.Recorder) netstate.CmdRunner {
	return func(name string, args ...string) ([]byte, error) {
		res, err := ctStateRun(context.Background(), rec, name, args...)
		return res.Stdout, err
	}
}

type ctStateNetwork struct {
	rec  *contracttest.Recorder
	host netstate.Host
}

func (c ctStateNetwork) CollectNetworkState(context.Context) netstate.State {
	return netstate.CollectOn(c.host, ctStateCmdRunner(c.rec))
}

func (c ctStateNetwork) CollectConnections(context.Context) []netstate.Connection {
	return netstate.CollectConnections(ctStateCmdRunner(c.rec))
}

type ctStateProcesses struct {
	rec    *contracttest.Recorder
	procFS string
}

func (c ctStateProcesses) CollectProcesses(ctx context.Context, opts process.CollectOptions) []process.Info {
	opts.Runner = c.rec
	opts.Now = func() time.Time { return reportNow }
	opts.MemoryBytes = func() uint64 { return 16 << 30 }
	opts.DetailCollector = func([]process.Info) map[int]process.Details { return nil }
	opts.ProcFS = c.procFS
	opts.PageSize = 4096
	opts.LookupUser = func(uid int) (string, error) { return fmt.Sprintf("u%d", uid), nil }
	return process.CollectAll(ctx, opts)
}

func (ctStateProcesses) SampleProcess(context.Context, int, int, int) (string, error) {
	return "", errors.New("not recorded")
}

func ctStateOK(stdout string) proc.Response {
	return proc.Response{Result: proc.Result{Stdout: []byte(stdout)}}
}

func ctStateExit(code int, stdout, stderr string) proc.Response {
	return proc.Response{Result: proc.Result{Stdout: []byte(stdout), Stderr: []byte(stderr), ExitCode: code}}
}

// ctStateCmds registers the answers of a host, keyed by the command line.
func ctStateCmds(fake *proc.Fake, cmds map[string]proc.Response) *proc.Fake {
	for line, resp := range cmds {
		f := strings.Fields(line)
		fake.OnExact(f[0], f[1:], resp)
	}
	return fake
}

// ctStatePlist is an XML property list whose top-level dict holds body.
func ctStatePlist(body string) string {
	return ctStateXMLPlist("<dict>\n" + body + "\n</dict>")
}

// ctStateXMLPlist is an XML property list holding value.
func ctStateXMLPlist(value string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
` + value + `
</plist>
`
}

// ctStateCases lists the cases; each fixture is built when its case runs.
func ctStateCases() []ctStateCase {
	var cases []ctStateCase
	cases = append(cases, ctStateServicesCases()...)
	cases = append(cases, ctStateLogsCases()...)
	cases = append(cases, ctStateUpdatesCases()...)
	cases = append(cases, ctStateTimeMachineCases()...)
	cases = append(cases, ctStateNetworkCases()...)
	return cases
}

// --- services ------------------------------------------------------------

const ctStateLaunchctlList = `PID	Status	Label
-	0	com.apple.backupd-auto
412	0	com.apple.metadata.mds
-	-9	com.example.helper
-	78	com.example.calendar
733	0	com.example.agent
-	0	com.apple.Finder
88	-	com.example.orphan
garbage line
`

// ctStateServicesTree holds the launchd plists of every domain, a nested
// directory, and plists launchd would skip.
func ctStateServicesTree() *ctStateTree {
	tree := newCtStateTree()
	tree.text("/System/Library/LaunchDaemons/com.apple.backupd-auto.plist", ctStatePlist(`<key>Label</key><string>com.apple.backupd-auto</string>
<key>Program</key><string>/System/Library/CoreServices/backupd.bundle/Contents/Resources/backupd-helper</string>
<key>StartInterval</key><integer>3600</integer>
<key>RunAtLoad</key><false/>`))
	tree.text("/System/Library/LaunchDaemons/com.apple.metadata.mds.plist", ctStatePlist(`<key>Label</key><string>com.apple.metadata.mds</string>
<key>ProgramArguments</key><array><string>/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Support/mds</string><integer>7</integer></array>
<key>KeepAlive</key><true/>
<key>Disabled</key><false/>`))
	tree.text("/Library/LaunchDaemons/com.example.helper.plist", ctStatePlist(`<key>Label</key><string>com.example.helper</string>
<key>ProgramArguments</key><array><string>/Applications/Example.app/Contents/Library/LaunchServices/helper</string><string>--daemon</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>WatchPaths</key><string>/etc/example.conf</string>
<key>AssociatedBundleIdentifiers</key><array><string>com.example.app</string></array>`))
	tree.text("/Library/LaunchDaemons/com.example.calendar.plist", ctStatePlist(`<key>Label</key><string>com.example.calendar</string>
<key>Program</key><string>/usr/local/bin/nightly &amp; more</string>
<key>StartCalendarInterval</key><array><dict><key>Hour</key><integer>3</integer><key>Minute</key><integer>15</integer></dict><dict><key>Weekday</key><integer>0</integer><key>Note</key><string>&lt;sun&gt;</string><key>Weight</key><real>1.5</real></dict></array>
<key>KeepAlive</key><dict/>
<key>Disabled</key><true/>`))
	tree.text("/Library/LaunchDaemons/com.example.dup.plist", ctStatePlist(`<key>Label</key><string>com.example.dup</string>
<key>Program</key><string>/usr/local/bin/dup-system</string>
<key>StartInterval</key><string>600</string>`))
	tree.text("/Library/LaunchDaemons/broken.plist", "not a property list\n")
	tree.text("/Library/LaunchDaemons/nolabel.plist", ctStatePlist(`<key>Program</key><string>/usr/bin/true</string>`))
	tree.text("/Library/LaunchDaemons/README.txt", "not a plist\n")
	tree.text("/Library/LaunchDaemons/vendor/com.example.nested.plist", ctStatePlist(`<key>Label</key><string>com.example.nested</string>
<key>Program</key><string>/opt/vendor/nested</string>
<key>StartCalendarInterval</key><dict><key>Minute</key><integer>30</integer></dict>`))
	tree.text(ctStateHome+"/Library/LaunchAgents/com.example.agent.plist", ctStatePlist(`<key>Label</key><string>com.example.agent</string>
<key>ProgramArguments</key><array><string>/Users/user/Applications/Agent.app/Contents/MacOS/agent</string></array>
<key>RunAtLoad</key><true/>
<key>StartInterval</key><real>300</real>`))
	return tree
}

func ctStateServicesCases() []ctStateCase {
	list := func() ctStateFixture {
		return ctStateFixture{
			Tree: ctStateServicesTree(),
			Fake: proc.NewFake().OnExact("/bin/launchctl", []string{"list"}, ctStateOK(ctStateLaunchctlList)),
		}
	}
	failing := func() ctStateFixture {
		return ctStateFixture{
			Tree: ctStateServicesTree(),
			Fake: proc.NewFake().OnExact("/bin/launchctl", []string{"list"}, ctStateExit(1, "", "Could not list services")),
		}
	}
	return []ctStateCase{
		{name: "services", os: hostos.Darwin, tool: "services", fixture: list, args: []string{
			`{}`,
			`{"domain":"all","label":"example","running":true}`, // the tool takes no arguments: unknown keys are ignored
			`null`,
			`[1]`,
			`"x"`,
		}},
		{name: "services-launchctl-fails", os: hostos.Darwin, tool: "services", fixture: failing, args: []string{`{}`}},
		{name: "services-linux", os: hostos.Linux, tool: "services", args: []string{`{}`, `[1]`}},
	}
}

// --- logs ----------------------------------------------------------------

// ctStateLogLines is `log --style ndjson` output: every field, missing and
// null fields, a case-folded key, timestamps in each layout (and one that
// does not parse), text that needs JSON escaping, and log's closing count.
var ctStateLogLines = []string{
	`{"timestamp":"2026-11-23 09:27:26.997252-0600","messageType":"Info","eventType":"logEvent","processImagePath":"/usr/libexec/backupd","senderImagePath":"/usr/lib/libSystem.B.dylib","processID":123,"threadID":7,"subsystem":"com.apple.TimeMachine","category":"snapshots","eventMessage":"fs_snapshot_list failed <disk3> & more","formatString":"%{public}s","activityIdentifier":9,"parentActivityIdentifier":8,"traceID":6}`,
	`{"timestamp":"2026-11-23 09:27:27-0600","messageType":"Error","eventType":"logEvent","processImagePath":"/System/Library/PrivateFrameworks/Some Very Long Framework Name.framework/longprocessname","PROCESSID":77,"eventMessage":"Snapshot deletion not completed"}`,
	`{"timestamp":"2026-11-23T15:27:28.5Z","messageType":"Fault","processImagePath":"/usr/sbin/kernel_task_helper","processID":0,"eventMessage":null,"formatString":"fault %d"}`,
	`{"timestamp":"not a time","messageType":"Default","processImagePath":"/bin/sh","processID":4,"eventMessage":"bad timestamp, zero time"}`,
	`{"timestamp":"2026-11-23 09:27:29.1234567891-0600","processImagePath":"","eventMessage":"ünïcödé ✓ line"}`,
	`{"count":5,"finished":1}`,
}

func ctStateLogOutput(lines ...string) string { return strings.Join(lines, "\n") + "\n" }

// ctStateLogShow answers every `log show` with the same output.
func ctStateLogShow(stdout, stderr string, code int) *proc.Fake {
	return proc.NewFake().On(proc.MatchPrefix("/usr/bin/log", "show"), ctStateExit(code, stdout, stderr))
}

func ctStateLogsCases() []ctStateCase {
	all := ctStateLogOutput(ctStateLogLines...)
	ok := func() ctStateFixture { return ctStateFixture{Fake: ctStateLogShow(all, "", 0)} }
	return []ctStateCase{
		{name: "logs", os: hostos.Darwin, tool: "logs", fixture: ok, args: []string{
			`{}`,
			`{"process":"back\"up\\d","subsystem":"com.apple.TimeMachine","min_level":"error","last_seconds":120,"max_rows":3}`,
			`{"min_level":"FAULT","last_seconds":5400}`,
			`{"min_level":"debug","last_seconds":90,"max_rows":-1}`,
			`{"predicate":"eventMessage CONTAINS \"x\"","allow_unsafe_predicate":true,"process":"kernel","last_seconds":172800,"allow_long_window":true}`,
			`{"LAST_SECONDS":3600,"max_rows":0,"extra":true}`,
			`null`,
		}},
		{name: "logs-wall-clock", os: hostos.Darwin, tool: "logs", args: []string{`{"max_rows":2}`},
			fixture: func() ctStateFixture {
				return ctStateFixture{Fake: ctStateLogShow(all, "Wall Clock adjustment detected; times may be off\n", 0)}
			}},
		{name: "logs-errors", os: hostos.Darwin, tool: "logs", fixture: ok, args: []string{
			`{"predicate":"eventMessage CONTAINS \"x\""}`,
			`{"last_seconds":90000}`,
			`{"last_seconds":"soon"}`,
			`{"max_rows":1.5}`,
			`{"allow_long_window":1}`,
			`{"process":5,"last_seconds":"x"}`,
			`[1]`,
			`"x"`,
		}},
		{name: "logs-fails", os: hostos.Darwin, tool: "logs", args: []string{`{}`, `{"process":"partial"}`, `{"process":"decode"}`},
			fixture: func() ctStateFixture {
				return ctStateFixture{Fake: proc.NewFake().
					OnExact("/usr/bin/log", []string{"show", "--style", "ndjson", "--info", "--last", "1h"}, ctStateExit(1, "", "log: Cannot run while sandboxed\n")).
					OnExact("/usr/bin/log", []string{"show", "--style", "ndjson", "--info", "--predicate", `process == "partial"`, "--last", "1h"},
						ctStateExit(1, ctStateLogOutput(ctStateLogLines[0]), "")).
					OnExact("/usr/bin/log", []string{"show", "--style", "ndjson", "--info", "--predicate", `process == "decode"`, "--last", "1h"},
						ctStateExit(0, ctStateLogOutput(ctStateLogLines[0], "{bad json", ctStateLogLines[1]), ""))}
			}},
		{name: "logs-linux", os: hostos.Linux, tool: "logs", args: []string{`{}`, `{"predicate":"x == 1","last_seconds":999999}`, `{"last_seconds":"x"}`}},
	}
}

// --- updates -------------------------------------------------------------

// ctStateInstallLog is /var/log/install.log: ties on one second (Go's
// unstable sort.Slice decides their order), process names with spaces, an
// overflowing pid and lines the parser skips.
func ctStateInstallLog() string {
	var b strings.Builder
	b.WriteString("2026-11-20 09:15:02-06 mac softwareupdated[412]: Starting scan\n")
	b.WriteString("2026-11-22 23:59:59+00 mac system_installd[901]: Install complete\n")
	b.WriteString("2026-10-01 00:00:00-05 mac installd[88]: old entry outside any 30-day window\n")
	b.WriteString("garbage line\n")
	b.WriteString("2026-11-21 08:00:00-06 mac nopid: no brackets\n")
	b.WriteString("2026-11-21 08:00:00-06 mac Software Update Notification Manager[777]: a process name with spaces\r\n")
	b.WriteString("2026-11-22 10:00:00-06 mac softwareupdated[99999999999]: pid overflow wraps\n")
	b.WriteString("2026-13-01 10:00:00-06 mac bad[1]: month 13 does not parse\n")
	b.WriteString("2026-11-23 09:30:00+01 mac installd[88]: PackageKit: Installing \"Example <Tool> & more\"\n")
	for i := 0; i < 30; i++ {
		ts := "2026-11-21 12:00:00-06"
		if i%3 == 1 {
			ts = "2026-11-19 07:07:07-06"
		}
		fmt.Fprintf(&b, "%s mac softwareupdated[%d]: tie %02d\n", ts, 500+i, i)
	}
	return b.String()
}

const ctStateInstallHistory = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<array>
  <dict>
    <key>_dataType</key><string>SPInstallHistoryDataType</string>
    <key>_items</key>
    <array>
      <dict>
        <key>_name</key><string>XProtectPlistConfigData</string>
        <key>install_date</key><date>2026-11-18T14:12:01Z</date>
        <key>install_version</key><string>5278</string>
        <key>package_source</key><string>package_source_apple</string>
        <key>package_ids</key><array><string>com.apple.pkg.XProtectPlistConfigData_10_15.16U5278</string><string>  </string></array>
      </dict>
      <dict>
        <key>_name</key><string> ExampleTool &amp; Friends With A Very Long Package Name Indeed </string>
        <key>install_date</key><date>2026-11-22T10:00:00Z</date>
        <key>install_version</key><string>1.2.3</string>
        <key>package_source</key><string>package_source_other</string>
        <key>packageIdentifiers</key><string>com.example.tool.pkg</string>
      </dict>
      <dict>
        <key>_name</key><string>Third Thing</string>
        <key>install_date</key><date>2026-11-22T10:00:00Z</date>
        <key>package_source</key><string>3rd party</string>
      </dict>
      <dict>
        <key>_name</key><string>Odd Source</string>
        <key>install_date</key><date>2026-09-01T00:00:00Z</date>
        <key>package_source</key><string> Vendor X </string>
      </dict>
      <dict>
        <key>_name</key><string>No Date</string>
        <key>package_source</key><string>package_source_apple</string>
      </dict>
      <dict>
        <key>install_date</key><date>2026-11-01T00:00:00Z</date>
      </dict>
      <string>not a dict</string>
    </array>
  </dict>
</array>
</plist>
`

func ctStateHistoryFake(out string, code int) *proc.Fake {
	return proc.NewFake().OnExact("system_profiler", []string{"-xml", "SPInstallHistoryDataType"}, ctStateExit(code, out, ""))
}

func ctStateUpdatesCases() []ctStateCase {
	logTree := func(deny bool) func() ctStateFixture {
		return func() ctStateFixture {
			var buf bytes.Buffer
			z := func(s string) string {
				buf.Reset()
				w := gzip.NewWriter(&buf)
				_, _ = w.Write([]byte(s))
				_ = w.Close()
				return buf.String()
			}
			tree := newCtStateTree()
			tree.dir("/var/log")
			tree.text("/var/log/install.log", ctStateInstallLog())
			tree.text("/var/log/install.log.0.gz", z("2026-11-15 01:02:03-06 mac installer[55]: from the first rotation\n2026-11-21 12:00:00-06 mac installer[56]: tie from gz\n"))
			tree.text("/var/log/install.log.1.gz", z("2026-11-10 00:00:00-06 mac installer[57]: second rotation\n"))
			tree.text("/var/log/install.log.2.gz", "not gzip")
			tree.text("/var/log/install.log.txt", "2026-11-22 00:00:00-06 mac nope[1]: not a rotation\n")
			tree.text("/var/log/system.log", "unrelated\n")
			tree.nodes["/var/log/install.log"].Denied = deny
			return ctStateFixture{Tree: tree}
		}
	}
	history := func(out string, code int) func() ctStateFixture {
		return func() ctStateFixture { return ctStateFixture{Fake: ctStateHistoryFake(out, code)} }
	}
	return []ctStateCase{
		{name: "updates-history", os: hostos.Darwin, tool: "updates", fixture: history(ctStateInstallHistory, 0), args: []string{
			`{}`,
			`{"operation":"history","grep":"ignored","max_lines":3}`,
		}},
		{name: "updates-history-fails", os: hostos.Darwin, tool: "updates", fixture: history("", 1), args: []string{`{"operation":"history"}`}},
		{name: "updates-history-bad-plist", os: hostos.Darwin, tool: "updates", fixture: history(`<?xml version="1.0"?><plist version="1.0"><dict/></plist>`, 0), args: []string{`{}`}},
		{name: "updates-log", os: hostos.Darwin, tool: "updates", fixture: logTree(false), args: []string{
			`{"operation":"log"}`,
			`{"operation":"log","process":"softwareupdated","grep":"tie","max_lines":4}`,
			`{"operation":"log","grep":"Install","max_lines":0}`,
			`{"operation":"log","process":"Software Update Notification Manager"}`,
			`{"operation":"log","grep":"no such message"}`,
		}},
		{name: "updates-log-no-files", os: hostos.Darwin, tool: "updates", args: []string{`{"operation":"log"}`}},
		{name: "updates-log-denied", os: hostos.Darwin, tool: "updates", fixture: logTree(true), args: []string{`{"operation":"log"}`}},
		{name: "updates-errors", os: hostos.Darwin, tool: "updates", args: []string{
			`{"operation":"bogus"}`,
			`{"operation":"History"}`,
			`{"max_lines":"many"}`,
			`{"operation":5}`,
			`[1]`,
		}},
		{name: "updates-linux", os: hostos.Linux, tool: "updates", args: []string{`{}`, `{"operation":"log"}`, `{"operation":"bogus"}`, `{"operation":false}`}},
	}
}

// --- timemachine ---------------------------------------------------------

var (
	ctStateTMLocal = ctStateXMLPlist(`<dict><key>Destinations</key><array>
<dict><key>ID</key><string>LOCAL-UUID</string><key>Name</key><string>Backup SSD</string><key>Kind</key><string>Local</string>
<key>Mount Point</key><string>/Volumes/Backup</string><key>Bytes Available</key><integer>1000</integer><key>Bytes Used</key><integer>2000</integer>
<key>Last Backup</key><date>2026-11-22T13:38:24Z</date><key>Next Backup</key><date>2026-11-23T14:38:24Z</date>
<key>Quota GB</key><integer>500</integer><key>Encrypted</key><true/></dict>
<dict><key>DestinationID</key><string>NET-UUID</string><key>Kind</key><string>Network</string><key>NetworkURL</key><string>smb://nas/TimeMachine?a=1&amp;b=2</string>
<key>BytesUsed</key><integer>-5</integer><key>LastBackupDate</key><string>2026-11-22 09:00:00 -0600 CST</string>
<key>NextBackup</key><string>2026-11-24T09:00:00+02:00</string><key>Encrypted</key><integer>0</integer></dict>
<dict><key>UUID</key><string>ID-ONLY</string><key>Last Backup</key><string>2026-11-21 08:00:00</string><key>IsEncrypted</key><integer>1</integer></dict>
<dict><key>Name</key><integer>42</integer><key>QuotaGB</key><integer>7</integer></dict>
<dict><key>Nothing</key><string>here</string></dict>
<string>not a dict</string>
</array></dict>`)
	ctStateTMNetwork = ctStateXMLPlist(`<array><dict><key>ID</key><string>NET-UUID</string><key>Name</key><string>NAS</string><key>Kind</key><string>Network</string><key>URL</key><string>smb://nas/TimeMachine</string></dict></array>`)
	ctStateTMIdle    = ctStateXMLPlist(`<dict><key>Running</key><false/><key>Percent</key><real>0</real></dict>`)
	ctStateTMRunning = ctStateXMLPlist(`<dict><key>Running</key><integer>1</integer><key>Percent</key><real>42.5</real><key>ClientID</key><string>com.apple.backupd</string>
<key>BackupPhase</key><string>Copying</string><key>DestinationID</key><string>LOCAL-UUID</string><key>DestinationMountPoint</key><string>/Volumes/Backup</string><key>FirstBackup</key><false/></dict>`)
	ctStateTMSnapshots = ctStateXMLPlist(`<array>
<string>com.apple.TimeMachine.2026-11-22-133824.local</string>
<string>/Volumes/Data/com.apple.TimeMachine.2026-11-21-010203.local</string>
<string>no-date-here</string>
<dict><key>Name</key><string>com.apple.TimeMachine.2026-11-22-143824.local</string><key>Volume</key><string>/</string></dict>
<dict><key>Snapshot</key><string>snap-two</string><key>Date</key><date>2026-11-20T00:00:00Z</date></dict>
<dict><key>Volume</key><string>/nameless</string></dict>
<integer>9</integer>
</array>`)
)

// ctStateTM answers the four commands Time Machine collection runs.
type ctStateTM struct {
	dest, status, snaps, launchctl proc.Response
	prefsDenied                    bool
}

func ctStateTMBase() ctStateTM {
	return ctStateTM{
		dest: ctStateOK(ctStateTMLocal), status: ctStateOK(ctStateTMIdle), snaps: ctStateOK(ctStateTMSnapshots),
		launchctl: ctStateOK("system/com.apple.backupd-auto = {\n}\n"),
	}
}

func (f ctStateTM) fixture() ctStateFixture {
	tree := newCtStateTree()
	tree.dir("/Library/Preferences")
	tree.text(ctStateTMPrefs, ctStateXMLPlist(`<dict><key>AutoBackup</key><true/></dict>`)).Denied = f.prefsDenied
	return ctStateFixture{Tree: tree, Fake: proc.NewFake().
		OnExact("/usr/bin/tmutil", []string{"destinationinfo", "-X"}, f.dest).
		OnExact("/usr/bin/tmutil", []string{"status", "-X"}, f.status).
		OnExact("/usr/bin/tmutil", []string{"listlocalsnapshots", "/", "-X"}, f.snaps).
		OnExact("/bin/launchctl", []string{"print", "system/com.apple.backupd-auto"}, f.launchctl)}
}

func ctStateTMCase(name string, mut func(*ctStateTM), args ...string) ctStateCase {
	f := ctStateTMBase()
	if mut != nil {
		mut(&f)
	}
	return ctStateCase{name: name, os: hostos.Darwin, tool: "timemachine", fixture: f.fixture, args: args}
}

func ctStateTimeMachineCases() []ctStateCase {
	return []ctStateCase{
		ctStateTMCase("timemachine", nil, `{}`, `{"ignored":1}`, `[1]`, `"x"`),
		ctStateTMCase("timemachine-running", func(f *ctStateTM) { f.status = ctStateOK(ctStateTMRunning); f.dest = ctStateOK(ctStateTMNetwork) }, `{}`),
		ctStateTMCase("timemachine-no-destinations", func(f *ctStateTM) {
			f.dest = ctStateExit(1, "No destinations configured.\n", "")
			f.snaps = ctStateExit(1, "", "")
			f.launchctl = ctStateExit(113, "", "Bad request.\nCould not find service \"com.apple.backupd-auto\" in domain for system\n")
		}, `{}`),
		ctStateTMCase("timemachine-fails", func(f *ctStateTM) { f.dest = ctStateExit(2, "", "tmutil: unexpected failure\n") }, `{}`),
		ctStateTMCase("timemachine-denied-destinations", func(f *ctStateTM) { f.dest = ctStateExit(1, "", "Operation not permitted\n") }, `{}`),
		ctStateTMCase("timemachine-denied-status", func(f *ctStateTM) { f.status = ctStateExit(1, "Full Disk Access is required\n", "") }, `{}`),
		ctStateTMCase("timemachine-denied-snapshots", func(f *ctStateTM) { f.snaps = ctStateExit(1, "", "Permission denied\n") }, `{}`),
		ctStateTMCase("timemachine-denied-prefs", func(f *ctStateTM) { f.prefsDenied = true }, `{}`),
		ctStateTMCase("timemachine-denied-scheduler", func(f *ctStateTM) { f.launchctl = ctStateExit(1, "", "Operation not permitted\n") }, `{}`),
		{name: "timemachine-linux", os: hostos.Linux, tool: "timemachine", args: []string{`{}`, `[1]`}},
	}
}

// --- network -------------------------------------------------------------

const ctStateNetRoute = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.1.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n"

const ctStateNetDNS = "DNS configuration\n\nresolver #1\n  search domain[0] : corp.example\n  nameserver[0] : 192.168.1.1\n  nameserver[1] : 1.1.1.1\n  flags    : Request A records\n\nresolver #2\n  domain   : local\n  nameserver[0] : 1.1.1.1\n  nameserver[1] : 2606:4700:4700::1111\n"

const ctStateNetProxy = "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n  }\n  HTTPEnable : 1\n  HTTPPort : 8080\n  HTTPProxy : proxy.corp.example\n  HTTPSEnable : 1\n  HTTPSPort : 0\n  HTTPSProxy : secure.corp.example\n  SOCKSEnable : 0\n  SOCKSProxy : socks.corp.example\n}\n"

const ctStateNetListen = "COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME\n" +
	"launchd       1   root   11u  IPv6 0x1111111111111111      0t0  TCP *:22 (LISTEN)\n" +
	"ControlCe   512   user    9u  IPv4 0x2222222222222221      0t0  TCP *:7000 (LISTEN)\n" +
	"node        730   user   21u  IPv4 0x3333333333333331      0t0  TCP 127.0.0.1:3000 (LISTEN)\n" +
	"postgres    810   user    7u  IPv4 0x4444444444444441      0t0  TCP 127.0.0.1:5432 (LISTEN)\n" +
	"com.docke   900   user   40u  IPv6 0x5555555555555551      0t0  TCP *:8080 (LISTEN)\n"

const ctStateNetIfconfig = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n" +
	"en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.1.42 netmask 0xffffff00 broadcast 192.168.1.255\n" +
	"utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n\tinet 100.64.0.1 --> 100.64.0.1 netmask 0xffffffff\n" +
	"utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n\tinet 10.8.0.2 --> 10.8.0.1 netmask 0xffffff00\n"

const ctStateNetLsof = "COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME\n" +
	"Google      400   user   13u  IPv4 0x1234567890abcdf0      0t0  TCP 192.168.1.42:50000->142.250.80.46:443 (ESTABLISHED)\n" +
	"Google      400   user   14u  IPv4 0x1234567890abcdf1      0t0  TCP 192.168.1.42:50001->142.250.80.47:443 (ESTABLISHED)\n" +
	"Google      400   user   23u  IPv4 0x1234567890abcdf2      0t0  UDP *:5353\n" +
	"ControlCe   512   user    9u  IPv4 0x2222222222222221      0t0  TCP *:7000 (LISTEN)\n" +
	"node        730   user   30u  IPv6 0x3333333333333333      0t0  TCP [2001:db8:1234:5678::42]:51000->[2606:4700:4700::1111]:443 (ESTABLISHED)\n" +
	"node        730   user   31u  IPv4 0x3333333333333334      0t0  TCP 192.168.1.42:51001->104.16.0.1:443 (CLOSE_WAIT)\n" +
	"ssh         820   user    3u  IPv4 0x7777777777777771      0t0  TCP 192.168.1.42:51022->203.0.113.9:22 (ESTABLISHED)\n" +
	"mDNSRespon  300   _mdns   8u  IPv4 0x8888888888888881      0t0  UDP 192.168.1.42:53001->192.168.1.1:53\n" +
	"com.apple.WebKit.Networking 610 user 20u IPv4 0x9999999999999991 0t0 TCP 192.168.1.42:51100->17.253.144.10:443 (SYN_SENT)\n"

const ctStateNetNetstat = "Active Internet connections (including servers)\n" +
	"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n" +
	"tcp4       0      0  192.168.1.42.50000     142.250.80.46.443      ESTABLISHED\n" +
	"tcp6       0      0  2001:db8::42.51000     2606:4700::1111.443    ESTABLISHED\n" +
	"tcp4       0      0  *.7000                 *.*                    LISTEN\n" +
	"tcp4       0      0  192.168.1.42.51001     104.16.0.1.443         CLOSE_WAIT\n" +
	"udp4       0      0  *.5353                 *.*\n" +
	"udp4       0      0  192.168.1.42.53001     192.168.1.1.53\n"

const ctStateNetNettop = ",bytes_in,bytes_out,\nGoogle Chrome H.400,999999,999999,\n,bytes_in,bytes_out,\n" +
	"Google Chrome H.400,52000,4100,\nnode.730,700,300,\nssh.820,1000,0,\nmDNSResponder.300,0,1000,\napsd.376,0,0,\nbad-row,1,2,\n"

const ctStateNetHosts = "##\n# Host Database\n##\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1             localhost\n" +
	"10.0.0.5        internal.corp.example.com # pinned\n192.168.50.10   dev-db.local devdb\n"

func ctStateNetDarwin() map[string]proc.Response {
	return map[string]proc.Response{
		"route -n get default":       ctStateOK(ctStateNetRoute),
		"scutil --dns":               ctStateOK(ctStateNetDNS),
		"scutil --proxy":             ctStateOK(ctStateNetProxy),
		"lsof -i -P -n -sTCP:LISTEN": ctStateOK(ctStateNetListen),
		"ifconfig":                   ctStateOK(ctStateNetIfconfig),
		"lsof -i -P -n":              ctStateOK(ctStateNetLsof),
		"nettop -P -L 2 -x -d -J bytes_in,bytes_out -t external": ctStateOK(ctStateNetNettop),
	}
}

func ctStateNetLinuxFiles() map[string]string {
	return map[string]string{
		"proc/net/route": "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
			"eth0\t0000FEA9\t00000000\t0001\t0\t0\t1000\t0000FFFF\t0\t0\t0\n" +
			"eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
		"etc/resolv.conf":                    "# Generated by NetworkManager\nsearch corp.example\nnameserver 127.0.0.53\nnameserver 1.1.1.1\nnameserver 127.0.0.53\noptions edns0\n",
		"etc/hosts":                          "127.0.0.1\tlocalhost\n127.0.1.1\tbuildbox\n::1     localhost ip6-localhost ip6-loopback\n10.1.2.3 registry.internal registry # mirror\n",
		"sys/class/net/eth0/operstate":       "up\n",
		"sys/class/net/lo/operstate":         "unknown\n",
		"sys/class/net/tailscale0/operstate": "unknown\n",
		"sys/class/net/wg0/operstate":        "up\n",
		"sys/class/net/tun9/operstate":       "down\n",
	}
}

func ctStateNetLinux() map[string]proc.Response {
	return map[string]proc.Response{
		"ss -tlnp": ctStateOK("State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n" +
			"LISTEN 0      128          0.0.0.0:22         0.0.0.0:*     users:((\"sshd\",pid=789,fd=3))\n" +
			"LISTEN 0      511             [::]:443           [::]:*     users:((\"nginx\",pid=1011,fd=6),(\"nginx\",pid=1012,fd=6))\n" +
			"LISTEN 0      128                *:9100             *:*\n"),
		"ss -ulnp": ctStateOK("State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
			"UNCONN 0      0      127.0.0.53%lo:53      0.0.0.0:*    users:((\"systemd-resolve\",pid=600,fd=13))\n"),
		"ss -tan": ctStateOK("State  Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n" +
			"ESTAB 0 0 10.0.0.5:22 10.0.0.9:51000\nESTAB 0 0 10.0.0.5:51002 140.82.112.3:443\nTIME-WAIT 0 0 10.0.0.5:80 10.0.0.3:40000\n"),
	}
}

// ctStatePS is a macOS `ps -axwwo ...` listing (and its comm listing) whose
// rows belong to apps or to none.
func ctStatePS() (listing, comm string) {
	rows := []struct {
		pid, ppid int
		cmd, comm string
	}{
		{1, 0, "/sbin/launchd", "/sbin/launchd"},
		{300, 1, "/usr/sbin/mDNSResponder", ""},
		{400, 1, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome --restore-last-session", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"},
		{512, 1, "/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter", ""},
		{730, 1, "/opt/homebrew/bin/node /Users/user/app/server.js", "/opt/homebrew/bin/node"},
		{820, 700, "/Applications/Termius.app/Contents/MacOS/Termius --ssh host", ""},
	}
	var ps, cm strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&ps, "%5d %5d %5.1f %8d %10d %5d %-14s %s %s\n", r.pid, r.ppid, 1.5, 20480+r.pid, 420000, 501, "user", "Mon Nov 23 07:00:00 2026", r.cmd)
		if r.comm != "" {
			fmt.Fprintf(&cm, "%5d %s\n", r.pid, r.comm)
		}
	}
	return ps.String(), cm.String()
}

func ctStateNetworkCases() []ctStateCase {
	darwin := func(mut func(map[string]proc.Response)) func() ctStateFixture {
		return func() ctStateFixture {
			cmds := ctStateNetDarwin()
			if mut != nil {
				mut(cmds)
			}
			return ctStateFixture{Fake: ctStateCmds(proc.NewFake(), cmds), Files: map[string]string{"etc/hosts": ctStateNetHosts}}
		}
	}
	linuxEnv := map[string]string{"HTTP_PROXY": "http://upper:3128", "http_proxy": "http://proxy.corp:3128", "HTTPS_PROXY": "http://secure.corp:3129", "ALL_PROXY": "socks5://socks.corp:1080"}
	linux := func() ctStateFixture {
		return ctStateFixture{Fake: ctStateCmds(proc.NewFake(), ctStateNetLinux()), Files: ctStateNetLinuxFiles()}
	}
	psFixture := func() ctStateFixture {
		cmds := ctStateNetDarwin()
		ps, comm := ctStatePS()
		cmds["ps -axwwo pid=,ppid=,pcpu=,rss=,vsz=,uid=,user=,lstart=,command="] = ctStateOK(ps)
		cmds["ps -axwwo pid=,comm="] = ctStateOK(comm)
		return ctStateFixture{Fake: ctStateCmds(proc.NewFake(), cmds), Files: map[string]string{"etc/hosts": ctStateNetHosts}}
	}
	return []ctStateCase{
		{name: "network-darwin", os: hostos.Darwin, tool: "network", fixture: darwin(nil), args: []string{
			`{}`,
			`{"operation":"state","include_raw":true}`,
			`{"operation":"connections"}`,
			`{"operation":"diagnose","host":"142.250","port":443}`,
			`{"operation":"diagnose","host":"nowhere.example","port":9,"include_raw":true}`,
			`{"operation":"diagnose"}`,
		}},
		{name: "network-darwin-netstat", os: hostos.Darwin, tool: "network", args: []string{`{"include_raw":true}`, `{"operation":"connections"}`, `{"operation":"diagnose","port":51001}`},
			fixture: darwin(func(m map[string]proc.Response) {
				m["lsof -i -P -n"] = ctStateExit(1, "", "lsof: boom\n")
				m["netstat -an"] = ctStateOK(ctStateNetNetstat)
				m["scutil --proxy"] = ctStateOK("<dictionary> {\n  HTTPEnable : 0\n}\n")
			})},
		{name: "network-darwin-failing", os: hostos.Darwin, tool: "network", args: []string{`{"include_raw":true}`, `{"operation":"connections"}`, `{"operation":"diagnose","host":"x","include_raw":true}`},
			fixture: func() ctStateFixture {
				cmds := ctStateNetDarwin()
				for line := range cmds {
					cmds[line] = ctStateExit(1, "", "boom\n")
				}
				return ctStateFixture{Fake: ctStateCmds(proc.NewFake(), cmds)}
			}},
		{name: "network-by-app", os: hostos.Darwin, tool: "network", fixture: psFixture, args: []string{
			`{"operation":"by_app","bundles":["/Applications/Google Chrome.app"],"paths":["/Applications/Termius.app"]}`,
			`{"operation":"by_app"}`,
			`{"operation":"by_app","paths":["/Applications/Missing.app"]}`,
		}},
		{name: "network-linux", os: hostos.Linux, tool: "network", env: linuxEnv, fixture: linux, args: []string{
			`{}`,
			`{"operation":"state","include_raw":true}`,
			`{"operation":"connections"}`,
			`{"operation":"by_app","paths":["/opt/app"]}`,
			`{"operation":"diagnose","host":"10.0.0.5","port":22,"include_raw":true}`,
		}},
		{name: "network-errors", os: hostos.Darwin, tool: "network", fixture: darwin(nil), args: []string{
			`{"operation":"firewall"}`,
			`{"operation":"capture_start"}`,
			`{"operation":"capture_stop"}`,
			`{"operation":"bogus"}`,
			`{"operation":"State"}`,
			`{"port":"443"}`,
			`{"include_raw":"yes"}`,
			`{"bundles":"x"}`,
			`{"paths":[1]}`,
			`[1]`,
		}},
	}
}
