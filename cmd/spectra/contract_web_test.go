package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/asar"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/detect"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
)

// The xattr-inspect and web cases read a fixture tree (tree.json over root/)
// through xattrFS and webFS, run `xattr` and detect's tools through a scripted
// runner recorded in calls.json, and inspect bundles the way the inspect cases
// do. whois and web processes run on a synthetic macOS process table
// (contractProcDarwinEnv) with sample and lsmp scripted beside ps.

const contractWebDL = contractInspectHome + "/Downloads"

// contractTreeRun records `spectra args...` through dispatch over the tree and
// runner build fills.
func contractTreeRun(t *testing.T, kind, name string, os hostos.Kind, args []string, build func(*ctTree, *proc.Fake)) {
	t.Helper()
	c := contracttest.New(t, kind, name)
	defer withContractLocal(t)()
	defer withContractHostOS(os)()
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	t.Setenv("HOME", contractInspectHome)
	t.Setenv("SPECTRA_DEBUG", "")
	tree := newCtTree("/")
	fake := proc.NewFake()
	if build != nil {
		build(tree, fake)
	}
	rec := &contracttest.Recorder{Inner: fake}
	now := contractProcTime(t)
	fsys := ctFS{tree}
	defer detect.SetFSForTest(ctDetectFS{fsys})()
	origDetect, origXRunner, origXFS, origWebFS, origAsar := inspectDetect, xattrRunner, xattrFS, webFS, webParseAsar
	defer func() {
		inspectDetect, xattrRunner, xattrFS, webFS, webParseAsar = origDetect, origXRunner, origXFS, origWebFS, origAsar
	}()
	inspectDetect = func(p string, o detect.Options) (detect.Result, error) {
		o.Runner = rec
		o.Now = func() time.Time { return now }
		o.SealCache = nil
		o.Gatekeeper = detect.NewGatekeeperAssessor(15*time.Second, 24*time.Hour, func() time.Time { return now })
		return detect.DetectWith(p, o)
	}
	xattrRunner, xattrFS, webFS = rec, fsys, fsys
	webParseAsar = func(p string) (*asar.Archive, error) {
		b, err := fsys.ReadFile(p)
		if err != nil {
			return nil, err
		}
		return asar.ParseReader(strings.NewReader(string(b)))
	}
	c.Input(t, map[string]any{
		"args": args, "os": os.String(), "now": contractProcNow, "tz_offset": contractProcTZ,
		"env": map[string]string{"HOME": contractInspectHome},
	})
	tree.write(t, c)
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	rec.SaveSorted(t, c)
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
}

// contractProcCmdRecord is contractProcRecord for commands that collect with
// options of their own (web processes attributes its bundle), with whois's
// sample and lsmp scripted on the same runner.
func contractProcCmdRecord(t *testing.T, kind, name string, env *contractProcEnv, args []string) {
	t.Helper()
	contractProcCmdRecordWith(t, kind, name, func(*testing.T, contracttest.Case) *contractProcEnv { return env }, args)
}

// contractProcCmdRecordWith is contractProcCmdRecord with an environment that
// writes into the case (a Linux /proc tree).
func contractProcCmdRecordWith(t *testing.T, kind, name string, mk func(*testing.T, contracttest.Case) *contractProcEnv, args []string) {
	t.Helper()
	c := contracttest.New(t, kind, name)
	env := mk(t, c)
	origCollect, origRunner, origLocal := collectProcesses, whoisRunner, time.Local
	defer func() { collectProcesses, whoisRunner, time.Local = origCollect, origRunner, origLocal }()
	time.Local = time.FixedZone("TEST", contractProcTZ)
	input := map[string]any{"os": "darwin"}
	kind2 := hostos.Darwin
	collectProcesses = func(context.Context, process.CollectOptions) []process.Info {
		t.Fatal("a flag error must not collect")
		return nil
	}
	if env != nil {
		input, kind2 = env.input, env.os
		whoisRunner = env.rec
		collectProcesses = func(ctx context.Context, o process.CollectOptions) []process.Info {
			opts := env.opts
			opts.BundlePaths = o.BundlePaths
			return process.CollectAll(ctx, opts)
		}
	}
	defer hostos.SetForTest(kind2)()
	input["args"] = args
	c.Input(t, input)
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
	if env != nil {
		env.rec.Save(t, c)
	}
}

// --- xattr-inspect ----------------------------------------------------------

// ctXattr is one fixture file: its `xattr` listing and `xattr -p` values.
type ctXattr struct {
	path   string
	names  []string
	values map[string]proc.Result // attr -> `xattr -p attr path`
	list   *proc.Result           // overrides the listing call
}

func ctXattrFiles() []ctXattr {
	ok := func(s string) proc.Result { return proc.Result{Stdout: []byte(s)} }
	long := "https://downloads.example.com/releases/stable/" + strings.Repeat("segment/", 8) + "Tool-1.2.3-universal.dmg"
	return []ctXattr{
		{
			path:  contractWebDL + "/tool.pkg",
			names: []string{"com.apple.quarantine", "com.apple.metadata:kMDItemWhereFroms", "com.apple.provenance", "com.apple.macl", "com.apple.FinderInfo"},
			values: map[string]proc.Result{
				"com.apple.quarantine":                 ok("0083;66d1a400;Safari;A1B2C3D4-0000-0000-0000-000000000000\n"),
				"com.apple.metadata:kMDItemWhereFroms": ok("bplist00\xa2\x01\x02_\x10\x1fhttps://dl.example.com/tool.pkg_\x10\x14https://example.com/ \x08\x0b\x2b\x00"),
			},
		},
		{path: contractWebDL + "/._tool.pkg", names: nil},
		{path: contractWebDL + "/notes.txt"},
		{
			path:  contractWebDL + "/garbage.dmg",
			names: []string{"com.apple.quarantine", "com.apple.metadata:kMDItemWhereFroms", "com.apple.cs.CodeDirectory", "com.apple.security.flags"},
			values: map[string]proc.Result{
				"com.apple.quarantine":                 ok("garbage"),
				"com.apple.metadata:kMDItemWhereFroms": ok("bplist00\x00file:///local/only\x00"),
			},
		},
		{path: contractWebDL + "/broken.bin", list: &proc.Result{ExitCode: 1, Stderr: []byte("xattr: [Errno 1] Operation not permitted\n")}},
		{
			path:   contractWebDL + "/quiet.bin",
			names:  []string{"com.apple.quarantine", "com.apple.metadata:kMDItemWhereFroms", "com.apple.lastuseddate#PS"},
			values: map[string]proc.Result{"com.apple.quarantine": {ExitCode: 1}, "com.apple.metadata:kMDItemWhereFroms": {ExitCode: 1}},
		},
		{
			path:  contractWebDL + "/sub/deep.zip",
			names: []string{"com.apple.quarantine", "com.apple.rootless"},
			values: map[string]proc.Result{
				"com.apple.quarantine": ok("0081;00000000;;\n"),
			},
		},
		{
			path:  contractWebDL + "/sub/long.dmg",
			names: []string{"com.apple.metadata:kMDItemWhereFroms", "com.apple.quarantine"},
			values: map[string]proc.Result{
				"com.apple.metadata:kMDItemWhereFroms": ok("\x00" + long + "   \x01" + long + "\x02http://plain.example.com/a b\x7fhttps://x.example/\xc3\xa9t\x00"),
				"com.apple.quarantine":                 ok("01c1;zz;Firefox Nightly;\n"),
			},
		},
		{path: contractWebDL + "/sub/a.txt"},
	}
}

// contractXattrTree places the fixture files and scripts their xattr calls.
func contractXattrTree(tree *ctTree, fake *proc.Fake) {
	for _, f := range ctXattrFiles() {
		tree.text(f.path, "data")
		list := proc.Result{}
		if len(f.names) > 0 {
			list.Stdout = []byte(strings.Join(f.names, "\n") + "\n")
		}
		if f.list != nil {
			list = *f.list
		}
		for _, p := range []string{f.path, strings.TrimPrefix(f.path, "/")} {
			fake.OnExact("xattr", []string{p}, proc.Response{Result: list})
			for _, a := range ctSorted(f.values) {
				fake.OnExact("xattr", []string{"-p", a, p}, proc.Response{Result: f.values[a]})
			}
		}
	}
	tree.link(contractWebDL+"/link.pkg", contractWebDL+"/tool.pkg")
	fake.OnExact("xattr", []string{contractWebDL + "/link.pkg"}, proc.Response{Result: proc.Result{Stdout: []byte("com.apple.provenance\n")}})
	tree.link(contractWebDL+"/sublink", contractWebDL+"/sub")
	tree.dir(contractWebDL + "/locked").Denied = true
	tree.dir(contractInspectHome + "/Locked").Denied = true
	tree.dir(contractInspectHome + "/Empty")
}

// TestContractXattrInspectCases records `spectra xattr-inspect`, JSON and
// text: single files, a directory walk (symlinks skipped, an unreadable
// subdirectory tolerated), unparseable values, failing xattr calls, missing
// and unreadable roots, the usage and flag errors, and Linux without xattr.
// Replayed by crates/cli/tests/contract.rs.
func TestContractXattrInspectCases(t *testing.T) {
	dl := contractWebDL
	scenarios := []struct {
		name string
		os   hostos.Kind
		args []string
	}{
		{"file", hostos.Darwin, []string{dl + "/tool.pkg"}},
		{"dir", hostos.Darwin, []string{dl}},
		{"dir-trailing-slash", hostos.Darwin, []string{dl + "/sub/"}},
		{"many", hostos.Darwin, []string{dl + "/notes.txt", dl + "/link.pkg", contractInspectHome + "/missing.dmg", dl + "/sublink", contractInspectHome + "/Empty"}},
		{"locked-root", hostos.Darwin, []string{contractInspectHome + "/Locked", dl + "/garbage.dmg"}},
		{"broken", hostos.Darwin, []string{dl + "/broken.bin"}},
		{"clean", hostos.Darwin, []string{dl + "/notes.txt", dl + "/sub/a.txt"}},
		{"relative", hostos.Darwin, []string{"Users/user/Downloads/sub"}},
		{"linux-no-xattr", hostos.Linux, []string{dl + "/tool.pkg"}},
	}
	for _, sc := range scenarios {
		for _, mode := range []string{"json", "text"} {
			args := []string{"xattr-inspect"}
			if mode == "json" {
				args = append(args, "--json")
			}
			args = append(args, sc.args...)
			build := contractXattrTree
			if sc.os == hostos.Linux {
				build = func(tree *ctTree, fake *proc.Fake) {
					tree.text(dl+"/tool.pkg", "data")
					fake.On(proc.MatchPrefix("xattr"), proc.Response{Err: errors.New(`exec: "xattr": executable file not found in $PATH`)})
				}
			}
			contractTreeRun(t, "xattr-inspect", mode+"-"+sc.name, sc.os, args, build)
		}
	}
	flags := []struct {
		name string
		args []string
	}{
		{"usage-no-paths", []string{"xattr-inspect", "--json"}},
		{"flag-help", []string{"xattr-inspect", "-h"}},
		{"flag-unknown", []string{"xattr-inspect", "--nope", dl}},
		{"flag-bad-bool", []string{"xattr-inspect", "--json=maybe", dl}},
	}
	for _, f := range flags {
		contractTreeRun(t, "xattr-inspect", f.name, hostos.Darwin, f.args, nil)
	}
}

// --- whois -------------------------------------------------------------------

const (
	contractWhoisPID     = 300
	contractWhoisService = "/usr/libexec/demoxpcd"
)

func contractWhoisRows() []contractProcRow {
	return []contractProcRow{
		{1, 0, 0.5, 20480, 420000, 0, "root", 72 * time.Hour, "/sbin/launchd", "/sbin/launchd"},
		{contractWhoisPID, 1, 87.5, 50000, 410000000, 0, "root", 2 * time.Hour, contractWhoisService, ""},
		{410, 1, 1.0, 9000, 409000000, 501, "user", 3 * time.Hour, "/bin/zsh -l", ""},
		{420, 410, 5.0, 300000, 412000000, 501, "user", 30 * time.Minute, "/Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild test -scheme Demo", ""},
		{430, 420, 2.0, 120000, 411000000, 501, "user", 20 * time.Minute, "/Users/user/Library/Developer/Xcode/DerivedData/Demo/Build/Products/DemoUITests-Runner.app/Contents/MacOS/DemoUITests-Runner --placeholder", ""},
		{440, 410, 0.5, 8000, 408000000, 501, "user", 10 * time.Minute, "/usr/local/bin/democli status", ""},
		{450, 450, 0.1, 1000, 400000000, 501, "user", 9 * time.Minute, "/usr/local/bin/selfparent", ""},
	}
}

func contractWhoisDetails() map[string]contractProcDetail {
	return map[string]contractProcDetail{
		"300": {ThreadCount: 9, BSDName: "demoxpcd", ExecutablePath: contractWhoisService},
		"420": {ThreadCount: 12, BSDName: "xcodebuild", ExecutablePath: "/Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild"},
		"430": {ThreadCount: 7, BSDName: "DemoUITests-Run", ExecutablePath: "/Users/user/Library/Developer/Xcode/DerivedData/Demo/Build/Products/DemoUITests-Runner.app/Contents/MacOS/DemoUITests-Runner"},
	}
}

func contractWhoisSample(name string, queues ...string) string {
	var b strings.Builder
	b.WriteString("Sampling process 300 for 3 seconds with 10 milliseconds of run time between samples\nSampling completed, processing symbols...\n")
	b.WriteString("Analysis of sampling demoxpcd (pid 300) every 10 milliseconds\n")
	if name != "" {
		b.WriteString("Process:         " + name + " [300]\n")
	}
	b.WriteString("Path:            " + contractWhoisService + "\nLoad Address:    0x100000000\nIdentifier:      demoxpcd\n\nCall graph:\n")
	b.WriteString("    2400 Thread_100001   DispatchQueue_1: com.apple.main-thread  (serial)\n    + 2400 start  (in dyld) + 6000  [0x180000000]\n")
	for _, q := range queues {
		b.WriteString(q + "\n")
	}
	b.WriteString("\nTotal number in stack (recursive counted multiple, when >=5):\n\nSort by top of stack, same collapsed (when >= 5):\n        __workq_kernreturn  (in libsystem_kernel.dylib)        1800\nBinary Images:\n")
	return b.String()
}

func contractWhoisQueues() []string {
	return []string{
		"    800 Thread_100002   DispatchQueue_3: com.apple.NSXPCConnection.user.anonymous.430  (serial)",
		"    + 800 start_wqthread  (in libsystem_pthread.dylib) + 8  [0x180001000]",
		"    + ! 200 Thread_100003   DispatchQueue_4: com.apple.NSXPCConnection.user.com.example.demo.440  (serial)",
		"    : | 150 Thread_100004   DispatchQueue_5: com.apple.NSXPCConnection.user.com.example.demo.999  (serial)",
		"    50 Thread_100005   DispatchQueue_6: com.apple.NSXPCConnection.user.anonymous.440",
		"    7 Thread_100006   DispatchQueue_7: com.apple.NSXPCConnection.m-user.com.apple.logd  (serial)",
		"    7 Thread_100007   DispatchQueue_8: com.apple.NSXPCConnection.user.anonymous.-3  (serial)",
		"    5 Thread_100008   DispatchQueue_9: com.apple.NSXPCConnection.user.anonymous." + strings.Repeat("9", 90),
		"    0 Thread_100009   DispatchQueue_10: com.apple.NSXPCConnection.user.anonymous.410",
		"    9 Thread_100010   DispatchQueue_11: com.apple.NSXPCConnection.user.anonymous.12x",
		"    3 Thread_100011   DispatchQueue_12: com.apple.NSXPCConnection.user.anonymous.450\t(serial)",
		"    4\tThread_100012 DispatchQueue_13: com.apple.NSXPCConnection.user.a.b.c com.apple.NSXPCConnection.user.anonymous.410",
	}
}

const contractWhoisLsmp = `Process (300) : demoxpcd
  name      ipc-object    rights     flags   boost  reqs  recv  send sonce oref  qlimit  msgcount  context            identifier  type
---------   ----------  ----------  -------- -----  ---- ----- ----- ----- ----  ------  --------  ------------------ ----------- ------------
0x00000103  0x1a2b3c4d  recv,send   --------     0  ---      1     1         Y        5         0  0x0000000000000000 0x00001003  (300) demoxpcd
                  +     send        --------        ---            1         <-                                       0x00001b03  (430) DemoUITests-Runner
                  +     send-once   --------        ---            1         <-                                       0x00001b03  (430) DemoUITests-Runner
                  +     send        --------        ---            2         <-                                       0x000e2fbf  (1) launchd
0x00000203  0x2b3c4d5e  send-once   --------        ---                     ->        5         0  0x0000000000000000 0x00000a03  (440) democli
0x00000303  0x3c4d5e6f  send        --------        ---            1         ->                                       0x00000000  (440) democli
0x00000403  0x4d5e6f70  send        --------        ---            3                                                  0x00000000  TASK-CONTROL SELF (300) demoxpcd
                  +     send        --------        ---            1         <-                                       0x00001c03  (300) demoxpcd
                  +     send        --------        ---            1         <-                                       0x00001c03  (777) gone
task_threads() failed: pid:0 error: (ipc/send) invalid destination port
`

// contractWhoisEnv is the macOS table with sample and lsmp scripted: sample
// answers sampleOut (or fails), lsmp answers lsmpOut (or fails).
func contractWhoisEnv(t *testing.T, sudo bool, secs string, sample, lsmp proc.Response) *contractProcEnv {
	t.Helper()
	env := contractProcDarwinEnv(t, contractWhoisRows(), contractWhoisDetails())
	fake, ok := env.rec.Inner.(*proc.Fake)
	if !ok {
		t.Fatal("contractProcDarwinEnv's runner is not a proc.Fake")
	}
	pid := "300"
	sampleArgs := []string{pid, secs, "10", "-file", "/dev/stdout"}
	lsmpArgs := []string{"-p", pid}
	if sudo {
		fake.OnExact("/usr/bin/sudo", append([]string{"-n", "/usr/bin/sample"}, sampleArgs...), sample)
		fake.OnExact("/usr/bin/sudo", append([]string{"-n", "/usr/bin/lsmp"}, lsmpArgs...), lsmp)
	} else {
		fake.OnExact("/usr/bin/sample", sampleArgs, sample)
		fake.OnExact("/usr/bin/lsmp", lsmpArgs, lsmp)
	}
	return env
}

// TestContractWhoisCases records `spectra whois`, JSON and text: clients from
// NSXPCConnection queue PIDs (chains, launchers, unknown PIDs), the lsmp
// fallback, no clients, sudo, the permission hints, tool failures, duration
// rounding, its usage and flag errors, and the Linux refusal. Replayed by
// crates/cli/tests/contract.rs.
func TestContractWhoisCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	ok := func(s string) proc.Response { return proc.Response{Result: proc.Result{Stdout: []byte(s)}} }
	fail := func(code int, stderr string) proc.Response {
		return proc.Response{Result: proc.Result{ExitCode: code, Stderr: []byte(stderr)}}
	}
	queues := contractWhoisSample("demoxpcd", contractWhoisQueues()...)
	noPID := contractWhoisSample("demoxpcd")
	scenarios := []struct {
		name         string
		sudo         bool
		secs         string
		sample, lsmp proc.Response
		args         []string
	}{
		{"queues", false, "3", ok(queues), fail(1, ""), nil},
		{"lsmp", false, "3", ok(noPID), ok(contractWhoisLsmp), nil},
		{"no-clients", false, "3", ok(noPID), fail(1, "lsmp: task_for_pid failed\n"), nil},
		{"no-name", false, "3", ok(contractWhoisSample("", contractWhoisQueues()[0])), fail(1, ""), nil},
		{"sudo-lsmp", true, "2", ok(noPID), ok(contractWhoisLsmp), []string{"--sudo", "--duration", "1500ms"}},
		{"sudo-password", true, "1", ok(noPID), fail(1, "sudo: a password is required\n"), []string{"--sudo", "--duration=400ms"}},
		{"sample-denied", false, "3", fail(255, "sample[1234]: sample cannot examine process 300 because you do not have appropriate privileges\n"), fail(1, ""), nil},
		{"sample-task-for-pid", false, "4", fail(1, "  task_for_pid failed  \n"), fail(1, ""), []string{"--duration", "4s"}},
		{"sample-other", false, "3", fail(3, "no such process\n"), fail(1, ""), []string{"--duration", "0"}},
		{"sample-spawn", false, "3", proc.Response{Err: errors.New("fork/exec /usr/bin/sample: no such file or directory")}, fail(1, ""), nil},
		{"sudo-sample-denied", true, "3", fail(1, "sample cannot examine process: appropriate privileges\n"), fail(1, ""), []string{"--sudo"}},
		{"lsmp-spawn", true, "3", ok(noPID), proc.Response{Err: errors.New("fork/exec /usr/bin/sudo: permission denied")}, []string{"-sudo"}},
	}
	for _, sc := range scenarios {
		for _, mode := range []string{"json", "text"} {
			args := []string{"whois"}
			if mode == "json" {
				args = append(args, "--json")
			}
			args = append(append(args, sc.args...), "300")
			contractProcCmdRecord(t, "whois", mode+"-"+sc.name, contractWhoisEnv(t, sc.sudo, sc.secs, sc.sample, sc.lsmp), args)
		}
	}
	flags := []struct {
		name string
		args []string
	}{
		{"usage-no-pid", []string{"whois", "--json"}},
		{"usage-two-pids", []string{"whois", "1", "2"}},
		{"bad-pid", []string{"whois", "abc"}},
		{"zero-pid", []string{"whois", "0"}},
		{"plus-pid", []string{"whois", "--json", "+0"}},
		{"flag-help", []string{"whois", "-h"}},
		{"flag-unknown", []string{"whois", "-5"}},
		{"flag-bad-duration", []string{"whois", "--duration", "soon", "1"}},
	}
	for _, f := range flags {
		contractProcCmdRecord(t, "whois", f.name, nil, f.args)
	}
	for _, args := range [][]string{{"whois", "--json", "300"}, {"whois", "300"}} {
		name := "linux-text"
		if len(args) == 3 {
			name = "linux-json"
		}
		c := contracttest.New(t, "whois", name)
		func() {
			defer hostos.SetForTest(hostos.Linux)()
			c.Input(t, map[string]any{"os": "linux", "args": args})
			var code int
			stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
			c.Expect(t, stdout, code)
			expectStderr(t, c, stderr)
		}()
	}
}

// --- web ---------------------------------------------------------------------

const ctFuseSentinel = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"

func ctFuseWire(version byte, statuses string) string {
	return "\xcf\xfa\xed\xfeframework bytes " + ctFuseSentinel + string([]byte{version, byte(len(statuses))}) + statuses + " trailing"
}

const ctFuseBin = "/Contents/Frameworks/Electron Framework.framework/Electron Framework"

func contractFusesTree(tree *ctTree, _ *proc.Fake) {
	apps := map[string]string{
		"Insecure":  ctFuseWire(1, "101100000"),
		"Hardened":  ctFuseWire(1, "000011011"),
		"Many":      ctFuseWire(1, "1r2x0110110"),
		"Truncated": "junk" + ctFuseSentinel + "\x01",
		"Counted":   ctFuseSentinel + "\x01\x14" + "00",
		"Plain":     "not an electron binary",
		"Zero":      ctFuseWire(2, ""),
	}
	for _, name := range ctSorted(apps) {
		tree.text("/Applications/"+name+".app"+ctFuseBin, apps[name])
	}
	tree.dir("/Applications/NoFramework.app/Contents/MacOS")
}

// ctAsar wraps a header-directory JSON string in the 16-byte pickle prefix,
// then the payload.
func ctAsar(header, payload string) string {
	buf := make([]byte, 16)
	binary.LittleEndian.PutUint32(buf[0:], 4)
	binary.LittleEndian.PutUint32(buf[4:], uint32(len(header)+8)) // #nosec G115 -- small fixture
	binary.LittleEndian.PutUint32(buf[8:], uint32(len(header)+4)) // #nosec G115 -- small fixture
	binary.LittleEndian.PutUint32(buf[12:], uint32(len(header)))  // #nosec G115 -- small fixture
	return string(buf) + header + payload
}

func ctAsarPrefix(n uint32) string {
	buf := make([]byte, 16)
	binary.LittleEndian.PutUint32(buf[12:], n)
	return string(buf)
}

// ctElectron is an Electron bundle for asar-diff: app.asar, unpacked node
// modules and an executable that embeds URLs.
func ctElectron(name, asarBytes, exe string, unpacked ...string) ctApp {
	files := map[string]string{"Contents/Resources/app.asar": asarBytes}
	for _, m := range unpacked {
		files["Contents/Resources/app.asar.unpacked/node_modules/"+m+"/package.json"] = `{"name":"` + m + `","version":"1.0.0"}`
	}
	return ctApp{
		name:  name,
		info:  map[string]any{"CFBundleIdentifier": "com.example." + strings.ToLower(name), "CFBundleShortVersionString": "1.0"},
		exe:   exe,
		files: files,
		dirs:  []string{"Contents/Frameworks/Electron Framework.framework"},
		otool: map[string]string{"Contents/MacOS/main": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n@rpath/Electron Framework.framework/Electron Framework"},
	}
}

const (
	ctOldHeader = `{"files":{"main.js":{"size":100,"offset":"0","integrity":{"algorithm":"SHA256","hash":"aaa"}},` +
		`"gone.js":{"size":10,"offset":"100","integrity":{"algorithm":"SHA256","hash":"xxx"}},"nosha.js":{"size":5,"offset":"110"},` +
		`"node_modules":{"files":{"keytar":{"files":{"build":{"files":{"keytar.node":{"size":2000,"offset":"115","unpacked":true,"integrity":{"algorithm":"SHA256","hash":"bbb"}}}}}},` +
		`"old":{"files":{"old.node":{"size":30,"unpacked":true},"link":{"link":"x"}}}}},"empty":{"files":{}},"nulldir":{"files":null}}}`
	ctNewHeader = `{"files":{"main.js":{"size":120,"offset":"0","integrity":{"algorithm":"SHA256","hash":"ccc"}},` +
		`"new.js":{"size":50,"offset":"120","integrity":{"hash":"ddd"},"executable":true},"nosha.js":{"size":6,"offset":"170"},` +
		`"node_modules":{"files":{"keytar":{"files":{"build":{"files":{"keytar.node":{"size":2000,"offset":"176","unpacked":true,"integrity":{"algorithm":"SHA256","hash":"bbb"}}}}}},` +
		`"pty":{"files":{"pty.node":{"size":64,"unpacked":true,"integrity":{"hash":"eee"}},"Pty.NODE":{"size":1}}}}}}}`
)

func contractAsarApps() []ctApp {
	return []ctApp{
		ctElectron("OldChat", ctAsar(ctOldHeader, " https://api.chat.example/v1 https://cdn.chat-static.example/a.js "),
			"launcher https://updates.chat.example/check", "keytar", "legacy"),
		ctElectron("NewChat", ctAsar(ctNewHeader, " https://api.chat.example/v2 https://telemetry.chat.example/t "),
			"launcher https://updates.chat.example/check https://www.w3.org/2000/svg", "keytar", "node-pty"),
		ctElectron("Same", ctAsar(ctOldHeader, " https://api.chat.example/v1 https://cdn.chat-static.example/a.js "),
			"launcher https://updates.chat.example/check", "keytar", "legacy"),
		ctElectron("Fewer", ctAsar(ctOldHeader, " https://api.chat.example/v1 "), "launcher", "keytar"),
		ctElectron("Short", "tiny", "x"),
		ctElectron("Empty", "", "x"),
		ctElectron("ZeroLen", ctAsarPrefix(0)+"{}", "x"),
		ctElectron("Huge", ctAsarPrefix(200<<20), "x"),
		ctElectron("Cut", ctAsarPrefix(64)+`{"files":{}}`, "x"),
		ctElectron("BadJSON", ctAsar(`{"files":{"a":{"size":1,}}}`, ""), "x"),
		ctElectron("BadType", ctAsar(`{"files":{"b":{"files":{"c":{"size":"7"}}},"a":{"size":true}}}`, ""), "x"),
		ctElectron("BadTop", ctAsar(`[1]`, ""), "x"),
		ctElectron("NullHeader", ctAsar(`null`, ""), "x"),
		ctElectron("Folded", ctAsar(`{"FILES":{"a.node":{"Size":3,"INTEGRITY":{"Hash":"f"}},"b.js":{"size":4,"size":5}},"files":{"c.js":{"size":1}}}`, ""), "x"),
	}
}

// contractAsarTree places the asar-diff bundles over inspect's host state.
func contractAsarTree(tree *ctTree, fake *proc.Fake) {
	contractInspectHost(tree, fake)
	for _, a := range contractAsarApps() {
		a.add(tree, fake)
	}
	tree.text("/Applications/Broken.app/Contents/Resources/app.asar", ctAsar(`{"files":{}}`, ""))
}

const ctMap = `{"version":3,"file":"out.js","sourceRoot":"webpack:///","sources":["src/a.ts","src/b.ts"],"names":["boot","render","x"],` +
	`"mappings":"AAAAA,EAAE,KAAKC;;AACA,CAAC,IAAIC,EAAC;C,,G;AAAA,AAAA,AACC"}`

func contractSymbolicateTree(tree *ctTree, _ *proc.Fake) {
	maps := map[string]string{
		"app.js.map":       ctMap,
		"noroot.js.map":    `{"sources":["only.js"],"names":[],"mappings":"AAAA,GAAG;;KACK"}`,
		"v2.js.map":        `{"version":2,"mappings":""}`,
		"bad.js.map":       `{"version":3,"mappings":"AAAA"`,
		"nothing.js.map":   `not json`,
		"badvlq.js.map":    `{"version":3,"mappings":"AA!A"}`,
		"latin.js.map":     `{"version":3,"mappings":"AAé"}`,
		"trunc.js.map":     `{"version":3,"mappings":"AAAg"}`,
		"fields.js.map":    `{"version":3,"mappings":"AA"}`,
		"type.js.map":      `{"version":"3","sources":[1]}`,
		"srcidx.js.map":    `{"version":3,"sources":["a.js"],"names":["n"],"mappings":"AEAA,CAAAC,CAAAD"}`,
		"nullsrc.js.map":   `{"version":3,"sources":["a.js",null],"names":null,"mappings":"AAAA,ACAA"}`,
		"unsorted.js.map":  `{"version":3,"sources":["a.js"],"names":[],"mappings":"KAAA,LAAC,EAAE,AAAA"}`,
		"folded.js.map":    `{"VERSION":3,"Sources":["f.js"],"MAPPINGS":"AAAA","sourceroot":"r/"}`,
		"trailing.js.map":  `{"version":3,"mappings":""} x`,
		"lit.js.map":       `{"version":3,"mappings":nope}`,
		"empty.js.map":     ``,
		"float.js.map":     `{"version":3.0}`,
		"neg.js.map":       `{"version":3,"sources":["a.js"],"mappings":"AAAA,DAAD,DDDD"}`,
		"control.js.map":   "{\"version\":3,\"mappings\":\"\x01\"}",
		"deepshift.js.map": `{"version":3,"sources":["a.js"],"mappings":"gggggggggggggggA,AAAA"}`,
	}
	for _, name := range ctSorted(maps) {
		tree.text("/Users/user/maps/"+name, maps[name])
	}
	tree.dir("/Users/user/maps/dir.map")
}

// contractLevelDBTree lays out Chromium-style stores under one profile.
func contractLevelDBTree(tree *ctTree, _ *proc.Fake) {
	base := "/Users/user/Library/Application Support/Chatter"
	idb := base + "/IndexedDB/https_app.chat.example_0.indexeddb.leveldb"
	tree.text(idb+"/CURRENT", "MANIFEST-000001\n")
	tree.file(idb+"/MANIFEST-000001", 200)
	tree.file(idb+"/000003.ldb", 4096)
	tree.file(idb+"/000004.sst", 8192)
	tree.file(idb+"/000005.log", 1024)
	tree.file(idb+"/LOCK", 0)
	tree.file(idb+"/LOG", 300)
	tree.dir(idb + "/lost")
	ls := base + "/Local Storage/leveldb"
	tree.text(ls+"/CURRENT", "MANIFEST-000009\n")
	tree.file(ls+"/000010.ldb", 10)
	tree.file(ls+"/000011.log", 150<<20)
	tree.file(ls+"/000012.log", 60<<20)
	ss := base + "/Session Storage"
	tree.text(ss+"/CURRENT", "  \n")
	tree.file(ss+"/000001.log", 60<<20)
	tree.file(ss+"/000002.log", 60<<20)
	sw := base + "/Service Worker/Database"
	tree.text(sw+"/CURRENT", "000003.ldb")
	for i := range 501 {
		tree.file(fmt.Sprintf("%s/%06d.ldb", sw, i), 100)
	}
	tree.file(base+"/Shared/CURRENT", 16) // listed but unreadable
	tree.link(base+"/Linked", ls)
	tree.text(base+"/notes.txt", "x")
	tree.file(base+"/Cache/data_0", 1000)
	tree.dir(base + "/Locked").Denied = true
	tree.file("/Users/user/store/000003.ldb", 10)
}

// TestContractWebCases records `spectra web`: asar-diff over synthetic
// Electron bundles (inspected for npm packages and endpoints), fuses,
// symbolicate and leveldb-health over fixture trees, JSON and text, with
// their failures, usage and flag errors and the Linux paths. Replayed by
// crates/cli/tests/contract.rs.
func TestContractWebCases(t *testing.T) {
	app := func(n string) string { return "/Applications/" + n + ".app" }
	type sc struct {
		name  string
		os    hostos.Kind
		args  []string
		build func(*ctTree, *proc.Fake)
	}
	both := []sc{
		{"asar-diff", hostos.Darwin, []string{"asar-diff", app("OldChat"), app("NewChat")}, contractAsarTree},
		{"asar-diff-reverse", hostos.Darwin, []string{"asar-diff", app("NewChat"), app("OldChat")}, contractAsarTree},
		{"asar-diff-same", hostos.Darwin, []string{"asar-diff", app("OldChat"), app("Same")}, contractAsarTree},
		{"asar-diff-removed-only", hostos.Darwin, []string{"asar-diff", app("OldChat"), app("Fewer")}, contractAsarTree},
		{"asar-diff-folded", hostos.Darwin, []string{"asar-diff", app("Folded"), app("NullHeader")}, contractAsarTree},
		{"fuses-insecure", hostos.Darwin, []string{"fuses", app("Insecure")}, contractFusesTree},
		{"fuses-hardened", hostos.Darwin, []string{"fuses", app("Hardened") + "/"}, contractFusesTree},
		{"fuses-many", hostos.Darwin, []string{"fuses", app("Many")}, contractFusesTree},
		{"fuses-zero", hostos.Darwin, []string{"fuses", app("Zero")}, contractFusesTree},
		{"fuses-linux", hostos.Linux, []string{"fuses", app("Insecure")}, contractFusesTree},
		{"symbolicate", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/app.js.map", "1:0", "1:3", "1:9", "3:0", "3:1", "3:6", "3:99", "4:0", "4:1", "5:2", "6:0", "6:1", "9:9", "0:0", "-1:4", "1:-2", "+1:0"}, contractSymbolicateTree},
		{"symbolicate-noroot", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/noroot.js.map", "1:0", "1:3", "1:2", "3:5", "3:4", "2:0"}, contractSymbolicateTree},
		{"symbolicate-srcidx", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/srcidx.js.map", "1:0", "1:1", "1:2"}, contractSymbolicateTree},
		{"symbolicate-nullsrc", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/nullsrc.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-unsorted", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/unsorted.js.map", "1:0", "1:2", "1:5", "1:6", "1:7"}, contractSymbolicateTree},
		{"symbolicate-folded", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/folded.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-neg", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/neg.js.map", "1:0", "1:1"}, contractSymbolicateTree},
		{"symbolicate-deepshift", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/deepshift.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-linux", hostos.Linux, []string{"symbolicate", "/Users/user/maps/noroot.js.map", "3:5"}, contractSymbolicateTree},
		{"leveldb", hostos.Darwin, []string{"leveldb-health", "/Users/user/Library/Application Support/Chatter"}, contractLevelDBTree},
		{"leveldb-explicit", hostos.Darwin, []string{"leveldb-health", "/Users/user/store", "/Users/user/missing", "/Users/user/Library/Application Support/Chatter/Session Storage", "/Users/user/Library/Application Support/Chatter/Locked"}, contractLevelDBTree},
		{"leveldb-linux", hostos.Linux, []string{"leveldb-health", "/Users/user/Library/Application Support/Chatter/Local Storage/leveldb/"}, contractLevelDBTree},
	}
	for _, s := range both {
		for _, mode := range []string{"json", "text"} {
			args := []string{"web", s.args[0]}
			if mode == "json" {
				args = append(args, "--json")
			}
			args = append(args, s.args[1:]...)
			contractTreeRun(t, "web", mode+"-"+s.name, s.os, args, s.build)
		}
	}
	once := []sc{
		{"asar-diff-missing-asar", hostos.Darwin, []string{"asar-diff", app("OldChat"), app("Nowhere")}, contractAsarTree},
		{"asar-diff-short", hostos.Darwin, []string{"asar-diff", "--json", app("Short"), app("OldChat")}, contractAsarTree},
		{"asar-diff-empty", hostos.Darwin, []string{"asar-diff", app("Empty"), app("OldChat")}, contractAsarTree},
		{"asar-diff-zero-len", hostos.Darwin, []string{"asar-diff", app("ZeroLen"), app("OldChat")}, contractAsarTree},
		{"asar-diff-huge", hostos.Darwin, []string{"asar-diff", app("OldChat"), app("Huge")}, contractAsarTree},
		{"asar-diff-cut", hostos.Darwin, []string{"asar-diff", app("Cut"), app("OldChat")}, contractAsarTree},
		{"asar-diff-bad-json", hostos.Darwin, []string{"asar-diff", app("BadJSON"), app("OldChat")}, contractAsarTree},
		{"asar-diff-bad-type", hostos.Darwin, []string{"asar-diff", app("BadType"), app("OldChat")}, contractAsarTree},
		{"asar-diff-bad-top", hostos.Darwin, []string{"asar-diff", app("BadTop"), app("OldChat")}, contractAsarTree},
		{"asar-diff-no-bundle", hostos.Darwin, []string{"asar-diff", "--json", app("OldChat"), app("Broken")}, contractAsarTree},
		{"asar-diff-linux", hostos.Linux, []string{"asar-diff", "--json", app("OldChat"), app("NewChat")}, contractAsarTree},
		{"asar-diff-one-arg", hostos.Darwin, []string{"asar-diff", app("OldChat")}, nil},
		{"asar-diff-help", hostos.Darwin, []string{"asar-diff", "-h"}, nil},
		{"asar-diff-flag-unknown", hostos.Darwin, []string{"asar-diff", "--nope", "a", "b"}, nil},
		{"fuses-no-framework", hostos.Darwin, []string{"fuses", app("NoFramework")}, contractFusesTree},
		{"fuses-plain", hostos.Darwin, []string{"fuses", "--json", app("Plain")}, contractFusesTree},
		{"fuses-truncated", hostos.Darwin, []string{"fuses", app("Truncated")}, contractFusesTree},
		{"fuses-counted", hostos.Darwin, []string{"fuses", app("Counted")}, contractFusesTree},
		{"fuses-no-args", hostos.Darwin, []string{"fuses"}, nil},
		{"fuses-two-args", hostos.Darwin, []string{"fuses", "--json", "a", "b"}, nil},
		{"fuses-help", hostos.Darwin, []string{"fuses", "--help"}, nil},
		{"symbolicate-missing", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/missing.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-dir", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/dir.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-v2", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/v2.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-bad-json", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/bad.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-not-json", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/nothing.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-trailing", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/trailing.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-literal", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/lit.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-empty", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/empty.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-float", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/float.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-type", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/type.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-bad-vlq", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/badvlq.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-latin", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/latin.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-control", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/control.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-truncated", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/trunc.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-fields", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/fields.js.map", "1:0"}, contractSymbolicateTree},
		{"symbolicate-bad-position", hostos.Darwin, []string{"symbolicate", "--json", "/Users/user/maps/app.js.map", "1:0", "nope"}, contractSymbolicateTree},
		{"symbolicate-bad-line", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/app.js.map", "x:1"}, contractSymbolicateTree},
		{"symbolicate-bad-column", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/app.js.map", "1:99999999999999999999"}, contractSymbolicateTree},
		{"symbolicate-three-parts", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/app.js.map", "1:2:3"}, contractSymbolicateTree},
		{"symbolicate-one-arg", hostos.Darwin, []string{"symbolicate", "/Users/user/maps/app.js.map"}, nil},
		{"symbolicate-help", hostos.Darwin, []string{"symbolicate", "-help"}, nil},
		{"leveldb-no-args", hostos.Darwin, []string{"leveldb-health", "--json"}, nil},
		{"leveldb-flag-unknown", hostos.Darwin, []string{"leveldb-health", "--deep", "x"}, nil},
		{"leveldb-help", hostos.Darwin, []string{"leveldb-health", "-h"}, nil},
		{"no-subcommand", hostos.Darwin, nil, nil},
		{"json-first", hostos.Darwin, []string{"--json"}, nil},
		{"unknown-subcommand", hostos.Darwin, []string{"bogus", "x"}, nil},
		{"quoted-subcommand", hostos.Linux, []string{"wé\"b\x01"}, nil},
	}
	for _, s := range once {
		contractTreeRun(t, "web", s.name, s.os, append([]string{"web"}, s.args...), s.build)
	}
}

// --- web processes ---------------------------------------------------------

const ctElecApp = "/Applications/Elec Chat.app"

func ctElecHelper(kind, args string) string {
	return ctElecApp + "/Contents/Frameworks/Elec Chat Helper (" + kind + ").app/Contents/MacOS/Elec Chat Helper (" + kind + ") " + args
}

func contractWebProcRows(renderers []int64) []contractProcRow {
	rows := []contractProcRow{
		{1, 0, 0.5, 20480, 420000, 0, "root", 72 * time.Hour, "/sbin/launchd", "/sbin/launchd"},
		{500, 1, 10.0, 307200, 450000000, 501, "user", 5 * time.Hour, ctElecApp + "/Contents/MacOS/Elec Chat", ctElecApp + "/Contents/MacOS/Elec Chat"},
		{501, 500, 4.0, 204800, 440000000, 501, "user", 5 * time.Hour, ctElecHelper("GPU", "--type=gpu-process --gpu-preferences=AAAA"), ""},
		{502, 500, 1.0, 51200, 430000000, 501, "user", 5 * time.Hour, ctElecHelper("Plugin", "--type=utility --utility-sub-type=network.mojom.NetworkService --lang=en-US"), ""},
		{503, 500, 1.0, 51200, 430000000, 501, "user", 5 * time.Hour, ctElecHelper("Plugin", "--type=utility --utility-sub-type=storage.mojom.StorageService"), ""},
		{504, 500, 0.1, 2048, 420000000, 501, "user", 5 * time.Hour, ctElecApp + "/Contents/Frameworks/Electron Framework.framework/Helpers/chrome_crashpad_handler --type=crashpad-handler --database=/x", ""},
		{505, 500, 0.1, 307200, 420000000, 501, "user", 5 * time.Hour, ctElecHelper("Plugin", "--type=zygote"), ""},
		{900, 1, 3.0, 99999, 410000000, 501, "user", 2 * time.Hour, "/Applications/Other.app/Contents/MacOS/Other --type=renderer", ""},
	}
	for i, rss := range renderers {
		pid := 600 + i
		args := "--type=renderer --renderer-client-id=" + strconv.Itoa(i+4) + " --enable-sandbox"
		if i == 1 {
			args = "--type=renderer --enable-sandbox"
		}
		rows = append(rows, contractProcRow{pid, 500, 2.0, rss, 430000000, 501, "user", time.Duration(i+1) * time.Hour, ctElecHelper("Renderer", args), ""})
	}
	return rows
}

func contractWebProcDetails() map[string]contractProcDetail {
	return map[string]contractProcDetail{
		"500": {ThreadCount: 40, BSDName: "Elec Chat", ExecutablePath: ctElecApp + "/Contents/MacOS/Elec Chat"},
	}
}

// TestContractWebProcessesCases records `spectra web processes`, JSON and
// text, on a synthetic macOS table: every Chromium role, an outlier renderer
// and none, a tie in role memory, no processes, usage and flag errors, and a
// Linux /proc tree. Replayed by crates/cli/tests/contract.rs.
func TestContractWebProcessesCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	scenarios := []struct {
		name      string
		renderers []int64
		app       string
	}{
		{"outlier", []int64{204800, 215040, 1228800, 194560, 209920}, ctElecApp},
		{"balanced", []int64{204800, 215040, 194560}, ctElecApp},
		{"two-renderers", []int64{1024000, 10240}, ctElecApp + "/"},
		{"zero-median", []int64{0, 0, 0, 5000}, ctElecApp},
		{"edge-multiple", []int64{1000, 1000, 2500}, ctElecApp},
		{"relative", []int64{1000}, "Elec Chat.app"},
	}
	for _, sc := range scenarios {
		for _, mode := range []string{"json", "text"} {
			args := []string{"web", "processes"}
			if mode == "json" {
				args = append(args, "--json")
			}
			args = append(args, sc.app)
			env := contractProcDarwinEnv(t, contractWebProcRows(sc.renderers), contractWebProcDetails())
			contractProcCmdRecord(t, "web-processes", mode+"-"+sc.name, env, args)
		}
	}
	none := contractProcDarwinEnv(t, contractWebProcRows(nil), contractWebProcDetails())
	contractProcCmdRecord(t, "web-processes", "none", none, []string{"web", "processes", "/Applications/Missing.app"})
	for _, f := range []struct {
		name string
		args []string
	}{
		{"no-args", []string{"web", "processes"}},
		{"two-args", []string{"web", "processes", "--json", "a", "b"}},
		{"flag-help", []string{"web", "processes", "-h"}},
		{"flag-unknown", []string{"web", "processes", "--top", "3", "x"}},
	} {
		contractProcCmdRecord(t, "web-processes", f.name, nil, f.args)
	}
	contractProcCmdRecordWith(t, "web-processes", "linux", contractProcLinuxEnv, []string{"web", "processes", "/opt/app.app"})
}
