package main

import (
	"bytes"
	"context"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/corefile"
	"github.com/kaeawc/spectra/internal/crashready"
	"github.com/kaeawc/spectra/internal/crashreport"
	"github.com/kaeawc/spectra/internal/detect"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
)

// Every crash fixture is synthetic: placeholder apps, paths under the
// contract home /Users/user, made-up UUIDs and incident ids.
const (
	ctCrashReports = contractMacHome + "/Library/Logs/DiagnosticReports"
	ctCrashApp     = "/Applications/Chatter.app/Contents/MacOS/Chatter"
	ctCrashEngine  = "/Applications/Chatter.app/Contents/Frameworks/Engine.framework/Versions/A/Engine"
	ctCrashPlugin  = "/Applications/Chatter.app/Contents/PlugIns/Gone.bundle/Contents/MacOS/Gone"
	ctCrashStrip   = "/Applications/Chatter.app/Contents/Frameworks/Stripped.framework/Versions/A/Stripped"
	ctCrashLocked  = "/Applications/Chatter.app/Contents/Frameworks/Locked.framework/Versions/A/Locked"
	ctCrashDSYM    = contractMacHome + "/Builds/Stripped.framework.dSYM"
	ctCrashSource  = contractMacHome + "/src/Chatter/main.swift"
	ctCrashUUIDApp = "11111111-2222-3333-4444-555555555555"
	ctCrashUUIDEng = "33333333-4444-5555-6666-777777777777"
	ctCrashUUIDGon = "22222222-3333-4444-5555-666666666666"
	ctCrashUUIDStr = "44444444-5555-6666-7777-888888888888"
	ctCrashUUIDLck = "55555555-6666-7777-8888-999999999999"
)

// ctCrashMachO is a little-endian 64-bit Mach-O of type typ whose load
// commands are LC_UUID and, with dwarf, an empty __DWARF segment.
func ctCrashMachO(cpu macho.Cpu, sub, typ uint32, uuid string, dwarf bool) string {
	raw, err := hex.DecodeString(strings.ReplaceAll(uuid, "-", ""))
	if err != nil || len(raw) != 16 {
		panic("bad uuid " + uuid)
	}
	le := binary.LittleEndian
	ncmds, size := uint32(1), uint32(24)
	if dwarf {
		ncmds, size = 2, 24+72
	}
	var b bytes.Buffer
	_ = binary.Write(&b, le, []uint32{macho.Magic64, uint32(cpu), sub, typ, ncmds, size, 0, 0})
	_ = binary.Write(&b, le, []uint32{0x1b, 24})
	b.Write(raw)
	if dwarf {
		_ = binary.Write(&b, le, []uint32{uint32(macho.LoadCmdSegment64), 72})
		name := make([]byte, 16)
		copy(name, "__DWARF")
		b.Write(name)
		b.Write(make([]byte, 72-8-16))
	}
	return b.String()
}

type ctCrashSlice struct {
	cpu  macho.Cpu
	sub  uint32
	data string
}

func ctCrashFat(slices ...ctCrashSlice) string {
	be := binary.BigEndian
	var b bytes.Buffer
	_ = binary.Write(&b, be, []uint32{macho.MagicFat, uint32(len(slices))})
	off := 4096
	for _, s := range slices {
		_ = binary.Write(&b, be, []uint32{uint32(s.cpu), s.sub, uint32(off), uint32(len(s.data)), 12})
		off += 4096
	}
	for _, s := range slices {
		b.Write(make([]byte, 4096-b.Len()%4096))
		b.WriteString(s.data)
	}
	return b.String()
}

// ctCrashIPS is an .ips report: the one-line header, then body.
func ctCrashIPS(app, version, when, bugType, incident, body string) string {
	return fmt.Sprintf(`{"app_name":%q,"app_version":%q,"bundleID":"com.example.%s","timestamp":%q,"os_version":"macOS 15.6.1 (24G90)","bug_type":%q,"incident_id":%q,"name":%q}`+"\n%s\n",
		app, version, strings.ToLower(app), when, bugType, incident, app, body)
}

// ctCrashFramesBody is a pretty-printed body (as macOS writes them) whose
// frames reach every image kind: a binary with DWARF, a shared-cache dylib,
// a rebuilt framework, a missing plugin, a stripped framework found by
// Spotlight, an absent system framework, an unreadable binary and nameless
// images.
func ctCrashFramesBody(exc string) string {
	return `{
  "procName" : "Chatter",
  "procPath" : "` + ctCrashApp + `",
  "pid" : 7050,
  "exception" : {"type" : "` + exc + `", "signal" : "SIGSEGV", "codes" : "0x0000000000000001, 0x0000000000000000", "subtype" : "KERN_INVALID_ADDRESS at 0x0000000000000000"},
  "termination" : {"flags" : 0, "namespace" : "SIGNAL", "indicator" : "Segmentation fault: 11", "code" : 11, "byProc" : "exc handler", "byPid" : 7050},
  "faultingThread" : 1,
  "sharedCache" : {"base" : 6442450944, "size" : 1073741824, "uuid" : "9a8b7c6d-5e4f-3a2b-1c0d-e9f8a7b6c5d4"},
  "threads" : [
    {"id" : 9001, "queue" : "com.apple.main-thread", "frames" : [
      {"imageIndex" : 0, "imageOffset" : 16384, "symbol" : "main", "symbolLocation" : 0},
      {"imageIndex" : 1, "imageOffset" : 4660, "symbol" : "start", "symbolLocation" : 2840}
    ]},
    {"id" : 9002, "queue" : "sync.queue", "triggered" : true, "frames" : [
      {"imageIndex" : 1, "imageOffset" : 37580, "symbol" : "__pthread_kill", "symbolLocation" : 8},
      {"imageIndex" : 2, "imageOffset" : 74000, "symbol" : "Engine.run()", "symbolLocation" : 120},
      {"imageIndex" : 3, "imageOffset" : 4660},
      {"imageIndex" : 0, "imageOffset" : 171856},
      {"imageIndex" : 4, "imageOffset" : 512},
      {"imageIndex" : 5, "imageOffset" : 64},
      {"imageIndex" : 6, "imageOffset" : 32},
      {"imageIndex" : 0, "imageOffset" : 16384},
      {"imageIndex" : -1, "imageOffset" : 123456789},
      {"imageIndex" : 7, "imageOffset" : 4096}
    ]},
    {"id" : 9003, "name" : "Worker <io> & more", "frames" : []}
  ],
  "usedImages" : [
    {"source" : "P", "arch" : "arm64", "base" : 4294967296, "size" : 524288, "uuid" : "` + ctCrashUUIDApp + `", "path" : "` + ctCrashApp + `", "name" : "Chatter"},
    {"source" : "P", "arch" : "arm64e", "base" : 6678003712, "size" : 241664, "uuid" : "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "path" : "/usr/lib/system/libsystem_kernel.dylib", "name" : "libsystem_kernel.dylib"},
    {"source" : "P", "arch" : "arm64", "base" : 4312793088, "size" : 131072, "uuid" : "` + ctCrashUUIDEng + `", "path" : "` + ctCrashEngine + `", "name" : "Engine"},
    {"source" : "P", "arch" : "arm64", "base" : 4311744512, "size" : 16384, "uuid" : "` + ctCrashUUIDGon + `", "path" : "` + ctCrashPlugin + `", "name" : "Gone"},
    {"source" : "P", "arch" : "arm64", "base" : 4313841664, "size" : 16384, "uuid" : "` + ctCrashUUIDStr + `", "path" : "` + ctCrashStrip + `", "name" : "Stripped"},
    {"source" : "P", "arch" : "arm64e", "base" : 8589934592, "size" : 16384, "uuid" : "66666666-0000-0000-0000-000000000000", "path" : "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", "name" : "AppKit"},
    {"source" : "P", "arch" : "arm64", "base" : 4314890240, "size" : 16384, "uuid" : "` + ctCrashUUIDLck + `", "path" : "` + ctCrashLocked + `", "name" : "Locked"},
    {"size" : 0, "source" : "A", "base" : 0, "uuid" : "00000000-0000-0000-0000-000000000000"}
  ]
}`
}

func ctCrashSimpleBody(proc, exc, signal, subtype, indicator, frame string) string {
	return fmt.Sprintf(`{"procName":%q,"pid":42,"exception":{"type":%q,"signal":%q,"subtype":%q,"codes":"0x0"},"termination":{"namespace":"SIGNAL","indicator":%q},"faultingThread":0,"threads":[{"queue":"work","triggered":true,"frames":[{"imageIndex":0,"imageOffset":10,"symbol":%q,"symbolLocation":3}]}],"usedImages":[{"name":%q}]}`,
		proc, exc, signal, subtype, indicator, frame, proc)
}

// ctCrashReportsTree fills DiagnosticReports: repeated, distinct and
// resource-limit crashes, jetsam and hang reports, Retired/ and dotfile
// reports, a long Unicode process name, an unparseable timestamp, a legacy
// report, broken JSON, a dangling link, an unreadable directory and files
// the sweep ignores.
func ctCrashReportsTree(tree *ctTree) {
	d := ctCrashReports + "/"
	frames := ctCrashFramesBody("EXC_BAD_ACCESS")
	tree.text(d+"Chatter-2026-11-20-093000.ips", ctCrashIPS("Chatter", "3.0", "2026-11-20 09:30:00.00 -0800", "309", "INC-CHAT-1", frames))
	tree.text(d+"Chatter-2026-11-22-101500.ips", ctCrashIPS("Chatter", "3.0.1", "2026-11-22 10:15:00.00 -0600", "309", "INC-CHAT-2", frames))
	tree.text(d+"Chatter-2026-11-21-235959.ips", ctCrashIPS("Chatter", "3.0", "2026-11-21 23:59:59.00 +0100", "309", "INC-CHAT-3", frames))
	tree.text(d+"Ledger-2026-11-19-080000.ips", ctCrashIPS("Ledger", "1.2", "2026-11-19 08:00:00.00 -0500", "309", "INC-LEDGER", ctCrashSimpleBody("Ledger", "EXC_CRASH", "SIGABRT", "", "Abort trap: 6", "abort")))
	tree.text(d+"Helper-2026-11-18-120000.ips", ctCrashIPS("Helper", "", "2026-11-18 12:00:00.00 +0000", "309", "INC-HELPER", ctCrashSimpleBody("Helper", "EXC_RESOURCE", "", "CPU (Limit 80% Was 95% over 180s)", "CPU", "busyLoop")))
	tree.text(d+"Hungry-2026-11-23-070000.ips", ctCrashIPS("Hungry", "9", "2026-11-23 07:00:00.00 -0600", "309", "INC-HUNGRY", ctCrashSimpleBody("Hungry", "EXC_RESOURCE", "", "MEMORY (Limit 1500 MB Observed 1620 MB)", "MEMORY", "grow")))
	tree.text(d+"Gulp-2026-11-17-010203.ips", ctCrashIPS("Gulp", "", "2026-11-17 01:02:03.00 -0600", "309", "INC-GULP", ctCrashSimpleBody("Gulp", "EXC_RESOURCE", "", "MEMORY", "", "eat")))
	tree.text(d+"JetsamEvent-2026-11-16-111111.ips", ctCrashIPS("Jetted", "", "2026-11-16 11:11:11.00 -0600", "298", "INC-JETSAM", `{"procName":"Jetted"}`))
	tree.text(d+"Spinner-2026-11-15-121212.hang.ips", ctCrashIPS("Spinner", "2", "2026-11-15 12:12:12.00 -0600", "288", "INC-HANG", ctCrashSimpleBody("Spinner", "", "", "", "", "spin")))
	tree.text(d+"Retired/Old-2026-01-02-030405.ips", ctCrashIPS("Old", "0.1", "2026-01-02 03:04:05.00 -0600", "109", "INC-OLD", ctCrashSimpleBody("Old", "EXC_BREAKPOINT", "SIGTRAP", "", "Trace/BPT trap: 5", "fatalError")))
	tree.text(d+".Hidden-2026-11-14-000000.ips", ctCrashIPS("Hidden", "", "2026-11-14 00:00:00.00 -0600", "999", "", ctCrashSimpleBody("Hidden", "EXC_GUARD", "", "", "", "guard")))
	tree.text(d+"Café-2026-11-13-131313.ips", ctCrashIPS("Café Ünïcode Ëditor With A Very Long Name Indeed", "1", "2026-11-13 13:13:13.00 -0600", "385", "INC-CAFE", ctCrashSimpleBody("Café Ünïcode Ëditor With A Very Long Name Indeed", "EXC_ARITHMETIC", "SIGFPE", "", "", "divide")))
	tree.text(d+"NoTime-unknown.ips", ctCrashIPS("NoTime", "", "sometime yesterday", "309", "INC-NOTIME", ctCrashSimpleBody("NoTime", "EXC_BAD_INSTRUCTION", "SIGILL", "", "", "trap")))
	tree.text(d+"Legacy-2019.ips", "Process:         Legacy [1]\nIdentifier:      com.example.legacy\n")
	tree.text(d+"Broken-2026.ips", "{\"app_name\":\"Broken\"}\n{\"pid\":\"seven\"}\n")
	tree.text(d+"Old.crash", "Process: Foo [1]\n")
	tree.text(d+"power.diag", "{}\n")
	tree.link(d+"Linked-2026.ips", "/nowhere/Linked.ips")
	tree.dir(d + "Locked").Denied = true
}

// ctCrashBinaries places the images the frames report checks on disk.
func ctCrashBinaries(tree *ctTree) {
	tree.text(ctCrashApp, ctCrashMachO(macho.CpuArm64, 0, uint32(macho.TypeExec), ctCrashUUIDApp, true))
	tree.text(ctCrashEngine, ctCrashFat(
		ctCrashSlice{macho.CpuAmd64, 3, ctCrashMachO(macho.CpuAmd64, 3, uint32(macho.TypeDylib), ctCrashUUIDEng, false)},
		ctCrashSlice{macho.CpuArm64, 0, ctCrashMachO(macho.CpuArm64, 0, uint32(macho.TypeDylib), "99999999-4444-5555-6666-777777777777", false)},
	))
	tree.text(ctCrashStrip, ctCrashMachO(macho.CpuArm64, 0, uint32(macho.TypeDylib), ctCrashUUIDStr, false))
	tree.text(ctCrashLocked, ctCrashMachO(macho.CpuArm64, 0, uint32(macho.TypeDylib), ctCrashUUIDLck, false)).Denied = true
	tree.text(ctCrashDSYM+"/Contents/Resources/DWARF/Stripped", ctCrashMachO(macho.CpuArm64, 0, 10, ctCrashUUIDStr, true))
	tree.text(ctCrashSource, "// main\n")
}

// ctCrashSourceCalls scripts atos and mdfind for --source-lines over the
// frames report.
func ctCrashSourceCalls(fake *proc.Fake) {
	fake.OnExact("atos", []string{"-o", ctCrashApp, "-l", "0x100000000", "-arch", "arm64", "-fullPath", "0x100004000", "0x100029f50"},
		ctOK("main (in Chatter) ("+ctCrashSource+":42)\n-[Sync flush] (in Chatter) ("+contractMacHome+"/src/Chatter/Sync.m:120:7)\n"))
	fake.OnExact("atos", []string{"-o", ctCrashDSYM + "/Contents/Resources/DWARF/Stripped", "-l", "0x101200000", "-arch", "arm64", "-fullPath", "0x101200200"},
		ctOK("helper (in Stripped) (Helper.c:9)\n"))
	fake.OnExact("mdfind", []string{"com_apple_xcode_dsym_uuids == " + strings.ToUpper(ctCrashUUIDEng)}, ctOK("\n"))
	fake.OnExact("mdfind", []string{"com_apple_xcode_dsym_uuids == " + strings.ToUpper(ctCrashUUIDGon)}, ctOK(""))
	fake.OnExact("mdfind", []string{"com_apple_xcode_dsym_uuids == " + strings.ToUpper(ctCrashUUIDLck)}, ctExit(1, "", "mdfind: query failed\n"))
	fake.OnExact("mdfind", []string{"com_apple_xcode_dsym_uuids == " + strings.ToUpper(ctCrashUUIDStr)}, ctOK("/relative/ignored.dSYM\n"+ctCrashDSYM+"\n"))
}

// ctCrashLimit is the RLIMIT_CORE a readiness case reads.
type ctCrashLimit struct {
	Soft  uint64 `json:"soft"`
	Hard  uint64 `json:"hard"`
	Error string `json:"error"`
}

type ctCrashReaderAt struct{ *bytes.Reader }

func (ctCrashReaderAt) Close() error { return nil }

// ctCrashSourceFS is crashreport.SourceFS over the tree.
type ctCrashSourceFS struct{ fsys ctFS }

func (f ctCrashSourceFS) Open(p string) (crashreport.BinaryFile, error) {
	b, err := f.fsys.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return ctCrashReaderAt{bytes.NewReader(b)}, nil
}
func (f ctCrashSourceFS) Stat(p string) (os.FileInfo, error)      { return f.fsys.Stat(p) }
func (f ctCrashSourceFS) ReadDir(p string) ([]os.DirEntry, error) { return f.fsys.ReadDir(p) }

// ctCrashRun is liveHost's runner over the recorder: stdout, or the exit
// error text exec gives.
func ctCrashRun(rec proc.Runner) func(string, ...string) ([]byte, error) {
	return func(name string, args ...string) ([]byte, error) {
		res, err := rec.Run(context.Background(), proc.Cmd{Name: name, Args: args})
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("exit status %d", res.ExitCode)
		}
		return res.Stdout, nil
	}
}

// ctCrashSeams replays `spectra crash` over the tree, the recorder and limit,
// and inspects apps as the inspect cases do.
func ctCrashSeams(limit ctCrashLimit) contractMacSeams {
	return func(rec proc.Runner, now time.Time, fsys ctFS) func() {
		origEnv, origDetect := crashSeams, inspectDetect
		fsRestore := detect.SetFSForTest(ctDetectFS{fsys})
		crashSeams = func() crashEnv {
			home, _ := os.UserHomeDir()
			src := ctCrashSourceFS{fsys}
			rlimit := func() (uint64, uint64, error) {
				if limit.Error != "" {
					return 0, 0, fmt.Errorf("%s", limit.Error)
				}
				return limit.Soft, limit.Hard, nil
			}
			cores := func() bool {
				fi, err := fsys.Stat("/cores")
				return err == nil && fi.IsDir()
			}
			return crashEnv{
				fsys:   fsys,
				open:   src.Open,
				source: crashreport.SourceLineOptions{Runner: rec, FS: src, Home: home},
				host:   crashready.NewHost(ctCrashRun(rec), rlimit, cores),
			}
		}
		inspectDetect = func(p string, o detect.Options) (detect.Result, error) {
			o.Runner = rec
			o.Now = func() time.Time { return now }
			o.SealCache = nil
			o.Gatekeeper = detect.NewGatekeeperAssessor(15*time.Second, 24*time.Hour, func() time.Time { return now })
			return detect.DetectWith(p, o)
		}
		return func() {
			crashSeams, inspectDetect = origEnv, origDetect
			fsRestore()
		}
	}
}

type ctCrashScenario struct {
	name  string
	os    hostos.Kind
	args  []string
	env   map[string]string
	tree  func(*ctTree, *proc.Fake)
	limit ctCrashLimit
}

func ctCrashRunAll(t *testing.T, kind string, scenarios []ctCrashScenario) {
	t.Helper()
	for _, s := range scenarios {
		tree := newCtTree("/")
		tree.dir("/Users/user")
		fake := proc.NewFake()
		if s.tree != nil {
			s.tree(tree, fake)
		}
		osKind := s.os
		if osKind == hostos.Unknown {
			osKind = hostos.Darwin
		}
		sc := contractMacCase{name: s.name, os: osKind, args: s.args, env: s.env, input: map[string]any{"core_limit": s.limit}}
		contractMacRun(t, kind, sc, tree, fake, ctCrashSeams(s.limit))
	}
}

func ctCrashSweepTree(tree *ctTree, _ *proc.Fake) { ctCrashReportsTree(tree) }

// TestContractCrashSweepCases records `spectra crash list`, `signatures` and
// `oom` over a DiagnosticReports tree, JSON and text: limits, an explicit
// --dir, empty and missing directories, no home, flag errors and Linux,
// where only --dir works. Replayed by crates/cli/tests/contract.rs.
func TestContractCrashSweepCases(t *testing.T) {
	empty := func(tree *ctTree, _ *proc.Fake) { tree.dir(ctCrashReports) }
	for _, sub := range []string{"list", "signatures", "oom"} {
		kind := "crash-" + sub
		ctCrashRunAll(t, kind, []ctCrashScenario{
			{name: "json-default", args: []string{"crash", sub, "--json"}, tree: ctCrashSweepTree},
			{name: "text-default", args: []string{"crash", sub}, tree: ctCrashSweepTree},
			{name: "json-limit", args: []string{"crash", sub, "--json", "--limit", "2"}, tree: ctCrashSweepTree},
			{name: "text-limit-zero", args: []string{"crash", sub, "-limit=0"}, tree: ctCrashSweepTree},
			{name: "text-limit-negative", args: []string{"crash", sub, "--limit", "-1"}, tree: ctCrashSweepTree},
			{name: "text-dir-retired", args: []string{"crash", sub, "--dir", ctCrashReports + "/Retired"}, tree: ctCrashSweepTree},
			{name: "json-dir-retired", args: []string{"crash", sub, "--json", "--dir", ctCrashReports + "/Retired/"}, tree: ctCrashSweepTree},
			{name: "json-dir-file", args: []string{"crash", sub, "--json", "--dir", ctCrashReports + "/Ledger-2026-11-19-080000.ips"}, tree: ctCrashSweepTree},
			{name: "json-empty", args: []string{"crash", sub, "--json"}, tree: empty},
			{name: "text-empty", args: []string{"crash", sub}, tree: empty},
			{name: "text-missing", args: []string{"crash", sub}},
			{name: "json-missing", args: []string{"crash", sub, "--json", "--dir", "/nowhere"}},
			{name: "no-home", args: []string{"crash", sub}, env: map[string]string{"HOME": ""}, tree: ctCrashSweepTree},
			{name: "no-home-dir", args: []string{"crash", sub, "--json", "--dir", ctCrashReports}, env: map[string]string{"HOME": ""}, tree: ctCrashSweepTree},
			{name: "flag-help", args: []string{"crash", sub, "-h"}},
			{name: "flag-unknown", args: []string{"crash", sub, "--bogus"}},
			{name: "flag-bad-int", args: []string{"crash", sub, "--limit", "many"}},
			{name: "flag-positional", args: []string{"crash", sub, "extra"}},
			{name: "linux-default", os: hostos.Linux, args: []string{"crash", sub, "--json"}, tree: ctCrashSweepTree},
			{name: "linux-dir", os: hostos.Linux, args: []string{"crash", sub, "--dir", ctCrashReports}, tree: ctCrashSweepTree},
		})
	}
}

// TestContractCrashInspectCases records `spectra crash inspect` and
// `resource` on single reports: text with and without --all, JSON with every
// image-on-disk verdict, --source-lines through recorded atos and mdfind (and
// its refusal on Linux), resource kills, legacy, missing, broken and
// mistyped reports, and flag errors. Replayed by crates/cli/tests/contract.rs.
func TestContractCrashInspectCases(t *testing.T) {
	d := ctCrashReports + "/"
	chatter := d + "Chatter-2026-11-20-093000.ips"
	full := func(tree *ctTree, fake *proc.Fake) {
		ctCrashReportsTree(tree)
		ctCrashBinaries(tree)
		ctCrashSourceCalls(fake)
		tree.text(d+"Mistyped.ips", "{}\n{\"threads\":[{\"frames\":[{\"imageOffset\":\"x\"}]}]}\n")
		tree.text(d+"Empty.ips", "  \n")
		tree.text(d+"OneLine.ips", "{\"app_name\":\"X\"}")
		tree.text(d+"Null.ips", "{}\nnull\n")
	}
	var scenarios []ctCrashScenario
	for _, sub := range []string{"inspect", "resource"} {
		for _, rep := range []struct{ name, file string }{
			{"chatter", chatter}, {"helper", d + "Helper-2026-11-18-120000.ips"}, {"hungry", d + "Hungry-2026-11-23-070000.ips"},
			{"gulp", d + "Gulp-2026-11-17-010203.ips"}, {"jetsam", d + "JetsamEvent-2026-11-16-111111.ips"},
			{"legacy", d + "Legacy-2019.ips"}, {"broken", d + "Broken-2026.ips"}, {"mistyped", d + "Mistyped.ips"},
			{"empty", d + "Empty.ips"}, {"one-line", d + "OneLine.ips"}, {"null", d + "Null.ips"}, {"missing", d + "Missing.ips"},
		} {
			scenarios = append(scenarios,
				ctCrashScenario{name: sub + "-text-" + rep.name, args: []string{"crash", sub, rep.file}, tree: full},
				ctCrashScenario{name: sub + "-json-" + rep.name, args: []string{"crash", sub, "--json", rep.file}, tree: full},
			)
		}
		scenarios = append(scenarios,
			ctCrashScenario{name: sub + "-flag-help", args: []string{"crash", sub, "-h"}},
			ctCrashScenario{name: sub + "-flag-unknown", args: []string{"crash", sub, "--bogus", chatter}},
			ctCrashScenario{name: sub + "-no-path", args: []string{"crash", sub}},
			ctCrashScenario{name: sub + "-two-paths", args: []string{"crash", sub, "a.ips", "b.ips"}},
			ctCrashScenario{name: sub + "-linux", os: hostos.Linux, args: []string{"crash", sub, chatter}, tree: full},
		)
	}
	scenarios = append(scenarios,
		ctCrashScenario{name: "inspect-text-all", args: []string{"crash", "inspect", "--all", chatter}, tree: full},
		ctCrashScenario{name: "inspect-text-source-lines", args: []string{"crash", "inspect", "--all", "--source-lines", chatter}, tree: full},
		ctCrashScenario{name: "inspect-json-source-lines", args: []string{"crash", "inspect", "--json", "--source-lines", chatter}, tree: full},
		ctCrashScenario{name: "inspect-json-source-lines-no-home", args: []string{"crash", "inspect", "--json", "--source-lines", chatter}, env: map[string]string{"HOME": ""}, tree: full},
		ctCrashScenario{name: "inspect-json-no-binaries", args: []string{"crash", "inspect", "--json", chatter}, tree: func(tree *ctTree, _ *proc.Fake) { ctCrashReportsTree(tree) }},
		ctCrashScenario{name: "inspect-linux-source-lines", os: hostos.Linux, args: []string{"crash", "inspect", "--source-lines", chatter}, tree: full},
		ctCrashScenario{name: "inspect-linux-json-source-lines", os: hostos.Linux, args: []string{"crash", "inspect", "--json", "--source-lines", chatter}, tree: full},
		ctCrashScenario{name: "unknown-subcommand", args: []string{"crash", "bogus"}},
	)
	ctCrashRunAll(t, "crash-inspect", scenarios)
}

// ctCrashReadinessApps are bundles readiness inspects: hardened without
// get-task-allow, debuggable, and plain.
func ctCrashReadinessApps() []ctApp {
	return []ctApp{
		{name: "Locked In", sign: ctDevID("/Applications/Locked In.app", "com.example.lockedin", true), ents: ctEntitlements("com.apple.security.network.client")},
		{name: "Debuggee", sign: ctDevID("/Applications/Debuggee.app", "com.example.debuggee", false), ents: ctEntitlements("com.apple.security.get-task-allow")},
		{name: "Plain"},
	}
}

// TestContractCrashReadinessCases records `spectra crash readiness` over
// recorded sysctl and defaults answers, an RLIMIT_CORE and /cores, JSON and
// text: cores disabled and enabled, failing reads, apps of each signing
// shape, a bundle that cannot be inspected, flag errors and the Linux
// refusal. Replayed by crates/cli/tests/contract.rs.
func TestContractCrashReadinessCases(t *testing.T) {
	const macInf = 1<<63 - 1
	disabled := func(tree *ctTree, fake *proc.Fake) {
		fake.OnExact("sysctl", []string{"-n", "kern.coredump"}, ctOK("0\n"))
		fake.OnExact("defaults", []string{"read", "com.apple.CrashReporter", "DialogType"}, ctExit(1, "", "The domain/default pair of (com.apple.CrashReporter, DialogType) does not exist\n"))
	}
	enabled := func(tree *ctTree, fake *proc.Fake) {
		fake.OnExact("sysctl", []string{"-n", "kern.coredump"}, ctOK("1\n"))
		fake.OnExact("sysctl", []string{"-n", "kern.corefile"}, ctOK("/cores/core.%P\n"))
		fake.OnExact("defaults", []string{"read", "com.apple.CrashReporter", "DialogType"}, ctOK("crashreport\n"))
		tree.dir("/cores")
	}
	enabledNoCores := func(tree *ctTree, fake *proc.Fake) {
		fake.OnExact("sysctl", []string{"-n", "kern.coredump"}, ctOK(" 1 \n"))
		fake.OnExact("sysctl", []string{"-n", "kern.corefile"}, ctExit(1, "", "sysctl: unknown oid 'kern.corefile'\n"))
		fake.OnExact("defaults", []string{"read", "com.apple.CrashReporter", "DialogType"}, ctOK("  \n"))
		tree.text("/cores", "not a directory")
	}
	failing := func(tree *ctTree, fake *proc.Fake) {
		fake.OnExact("sysctl", []string{"-n", "kern.coredump"}, proc.Response{Err: fmt.Errorf(`exec: "sysctl": executable file not found in $PATH`)})
		fake.OnExact("defaults", []string{"read", "com.apple.CrashReporter", "DialogType"}, ctOK("none\n"))
	}
	withApps := func(base func(*ctTree, *proc.Fake)) func(*ctTree, *proc.Fake) {
		return func(tree *ctTree, fake *proc.Fake) {
			base(tree, fake)
			contractInspectHost(tree, fake)
			for _, a := range ctCrashReadinessApps() {
				a.add(tree, fake)
			}
		}
	}
	soft0 := ctCrashLimit{Soft: 0, Hard: macInf}
	unlimited := ctCrashLimit{Soft: macInf, Hard: macInf}
	allBits := ctCrashLimit{Soft: 1<<64 - 1, Hard: 1<<64 - 1}
	var scenarios []ctCrashScenario
	for _, mode := range []struct {
		prefix string
		args   []string
	}{{"json-", []string{"--json"}}, {"text-", nil}} {
		args := func(extra ...string) []string {
			return append(append([]string{"crash", "readiness"}, mode.args...), extra...)
		}
		scenarios = append(scenarios,
			ctCrashScenario{name: mode.prefix + "disabled", args: args(), tree: disabled, limit: soft0},
			ctCrashScenario{name: mode.prefix + "enabled", args: args(), tree: enabled, limit: unlimited},
			ctCrashScenario{name: mode.prefix + "enabled-no-cores", args: args(), tree: enabledNoCores, limit: ctCrashLimit{Soft: 1048576, Hard: macInf}},
			ctCrashScenario{name: mode.prefix + "failing", args: args(), tree: failing, limit: ctCrashLimit{Error: "operation not permitted"}},
			ctCrashScenario{name: mode.prefix + "all-bits", args: args(), tree: enabled, limit: allBits},
			ctCrashScenario{name: mode.prefix + "app-hardened", args: args("/Applications/Locked In.app"), tree: withApps(enabled), limit: unlimited},
			ctCrashScenario{name: mode.prefix + "app-debuggable", args: args("/Applications/Debuggee.app"), tree: withApps(disabled), limit: soft0},
			ctCrashScenario{name: mode.prefix + "app-plain", args: args("/Applications/Plain.app", "ignored"), tree: withApps(enabled), limit: unlimited},
			ctCrashScenario{name: mode.prefix + "app-missing", args: args("/Applications/Nowhere.app"), tree: withApps(enabled), limit: unlimited},
			ctCrashScenario{name: mode.prefix + "app-not-bundle", args: args("/Users/user"), tree: withApps(enabled), limit: unlimited},
		)
	}
	scenarios = append(scenarios,
		ctCrashScenario{name: "bare-crash", args: []string{"crash"}, tree: enabled, limit: unlimited},
		ctCrashScenario{name: "flag-json-first", args: []string{"crash", "--json"}, tree: disabled, limit: soft0},
		ctCrashScenario{name: "flag-help", args: []string{"crash", "readiness", "-h"}},
		ctCrashScenario{name: "flag-unknown", args: []string{"crash", "readiness", "--bogus"}},
		ctCrashScenario{name: "linux-json", os: hostos.Linux, args: []string{"crash", "readiness", "--json"}, tree: enabled, limit: unlimited},
		ctCrashScenario{name: "linux-bare", os: hostos.Linux, args: []string{"crash"}},
	)
	ctCrashRunAll(t, "crash-readiness", scenarios)
}

const (
	ctCoreJava = "/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home/bin/java"
	ctCoreDir  = "/cores"
)

// ctCoreTree holds synthetic cores: a JVM core that embeds an on-disk java,
// one whose embedded java is gone, a native core, Mach-O, universal and ELF
// images, an empty file and a directory.
func ctCoreTree(tree *ctTree, _ *proc.Fake) {
	tree.text(ctCoreJava, "#!/bin/sh\n")
	tree.text("/usr/lib/dyld", "dyld")
	tree.text("/opt/tool/bin/tool", "#!/bin/sh\n")
	tree.text(ctCoreDir+"/core.101", "HotSpot java.lang.Thread\x00/usr/lib/dyld\x00/opt/lib/libjvm.dylib\x00"+ctCoreJava+"\x00")
	tree.text(ctCoreDir+"/core.102", "OpenJDK 64-Bit\x00/gone/bin/java\x00")
	tree.text(ctCoreDir+"/core.103", "plain native crash /opt/tool/bin/tool\x00")
	tree.text(ctCoreDir+"/core.104", ctCrashMachO(macho.CpuArm64, 0, 4, ctCrashUUIDApp, false))
	tree.text(ctCoreDir+"/core.105", ctCrashMachO(macho.CpuAmd64, 3, uint32(macho.TypeExec), ctCrashUUIDApp, false))
	tree.text(ctCoreDir+"/core.106", ctCrashFat(
		ctCrashSlice{macho.CpuAmd64, 3, ctCrashMachO(macho.CpuAmd64, 3, 4, ctCrashUUIDApp, false)},
		ctCrashSlice{macho.CpuArm64, 0, ctCrashMachO(macho.CpuArm64, 0, 4, ctCrashUUIDEng, false)},
	))
	tree.text(ctCoreDir+"/core.107", ctCrashFat(ctCrashSlice{macho.CpuArm64, 0, ctCrashMachO(macho.CpuArm64, 0, uint32(macho.TypeDylib), ctCrashUUIDApp, false)}))
	tree.text(ctCoreDir+"/core.108", "\x7fELF\x02\x01\x01 synthetic HotSpot core")
	tree.text(ctCoreDir+"/core.109", "")
	tree.dir(ctCoreDir + "/core.dir")
	tree.text(ctCoreDir+"/My Core", "java.lang.Thread")
}

// ctCoreExecutables are the tree's runnable files: ctFS has no modes.
var ctCoreExecutables = []string{ctCoreJava, "/opt/tool/bin/tool"}

// ctCoreSeams replays `spectra core` over the tree, its executables and the
// recorder, with jhsdb's output streamed through as the real runner does.
func ctCoreSeams(rec proc.Runner, _ time.Time, fsys ctFS) func() {
	origInspector, origRun := coreInspector, coreRunCommand
	exec := map[string]bool{}
	for _, p := range ctCoreExecutables {
		exec[p] = true
	}
	coreInspector = func() corefile.Inspector {
		return corefile.Inspector{
			Analyzers: []corefile.Analyzer{corefile.JVMAnalyzer{}},
			FS:        fsys,
			Executable: func(p string) bool {
				fi, err := fsys.Stat(p)
				return err == nil && fi.Mode().IsRegular() && exec[p]
			},
		}
	}
	coreRunCommand = func(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) error {
		res, err := rec.Run(ctx, proc.Cmd{Name: name, Args: args})
		_, _ = stdout.Write(res.Stdout)
		_, _ = stderr.Write(res.Stderr)
		if err != nil {
			return fmt.Errorf("jhsdb: %w", err)
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("jhsdb: exit status %d", res.ExitCode)
		}
		return nil
	}
	return func() { coreInspector, coreRunCommand = origInspector, origRun }
}

// TestContractCoreCases records `spectra core inspect` and `core run` over
// synthetic cores, JSON and text: auto-resolved, explicit and missing
// executables, every format, jhsdb's output and failures, unsupported
// actions, usage and flag errors, on macOS and Linux. Replayed by
// crates/cli/tests/contract.rs.
func TestContractCoreCases(t *testing.T) {
	jstack := []string{"jstack", "--exe", ctCoreJava, "--core", ctCoreDir + "/core.101"}
	histo := []string{"jmap", "--histo", "--exe", ctCoreJava, "--core", ctCoreDir + "/core.101"}
	run := func(tree *ctTree, fake *proc.Fake) {
		ctCoreTree(tree, fake)
		fake.OnExact("jhsdb", jstack, ctOK("Attaching to core "+ctCoreDir+"/core.101 ...\n\"main\" #1 prio=5\n"))
		fake.OnExact("jhsdb", histo, ctExit(1, "partial histogram\n", "Error: core file is truncated\n"))
		fake.OnExact("jhsdb", []string{"jstack", "--exe", "/explicit/java", "--core", ctCoreDir + "/core.103"}, proc.Response{Result: proc.Result{ExitCode: -1}, Err: fmt.Errorf(`exec: "jhsdb": executable file not found in $PATH`)})
	}
	type scenario struct {
		name string
		os   hostos.Kind
		args []string
	}
	var scenarios []scenario
	for _, c := range []string{"core.101", "core.102", "core.103", "core.104", "core.105", "core.106", "core.107", "core.108", "core.109", "core.dir", "core.none", "My Core"} {
		slug := strings.ReplaceAll(strings.ToLower(c), " ", "-")
		scenarios = append(scenarios,
			scenario{name: "inspect-text-" + slug, args: []string{"core", "inspect", ctCoreDir + "/" + c}},
			scenario{name: "inspect-json-" + slug, args: []string{"core", "inspect", "--json", ctCoreDir + "/" + c}},
		)
	}
	scenarios = append(scenarios,
		scenario{name: "inspect-text-exe-quoted", args: []string{"core", "inspect", "--exe", contractMacHome + "/My JDK/bin/java", ctCoreDir + "/My Core"}},
		scenario{name: "inspect-json-exe", args: []string{"core", "inspect", "-json", "-exe", "/explicit/java", ctCoreDir + "/core.103"}},
		scenario{name: "inspect-text-exe-jdk-path", args: []string{"core", "inspect", "--exe", "/opt/JDK-17/bin/server", ctCoreDir + "/core.104"}},
		scenario{name: "inspect-usage", args: []string{"core", "inspect"}},
		scenario{name: "inspect-two-paths", args: []string{"core", "inspect", "a", "b"}},
		scenario{name: "inspect-flag-help", args: []string{"core", "inspect", "-h"}},
		scenario{name: "inspect-flag-unknown", args: []string{"core", "inspect", "--bogus", "x"}},
		scenario{name: "run-jstack", args: []string{"core", "run", "jstack", ctCoreDir + "/core.101"}},
		scenario{name: "run-jmap-histo-fails", args: []string{"core", "run", "jmap-histo", ctCoreDir + "/core.101"}},
		scenario{name: "run-no-jhsdb", args: []string{"core", "run", "--exe", "/explicit/java", "jstack", ctCoreDir + "/core.103"}},
		scenario{name: "run-unsupported-action", args: []string{"core", "run", "jstat", ctCoreDir + "/core.101"}},
		scenario{name: "run-no-executable", args: []string{"core", "run", "jstack", ctCoreDir + "/core.102"}},
		scenario{name: "run-missing-core", args: []string{"core", "run", "jstack", ctCoreDir + "/core.none"}},
		scenario{name: "run-native-no-jvm", args: []string{"core", "run", "jstack", ctCoreDir + "/core.103"}},
		scenario{name: "run-usage", args: []string{"core", "run", "jstack"}},
		scenario{name: "run-flag-help", args: []string{"core", "run", "-h"}},
		scenario{name: "usage", args: []string{"core"}},
		scenario{name: "usage-unknown", args: []string{"core", "bogus"}},
		scenario{name: "linux-inspect-json", os: hostos.Linux, args: []string{"core", "inspect", "--json", ctCoreDir + "/core.101"}},
		scenario{name: "linux-run-jstack", os: hostos.Linux, args: []string{"core", "run", "jstack", ctCoreDir + "/core.101"}},
	)
	for _, s := range scenarios {
		tree := newCtTree("/")
		fake := proc.NewFake()
		run(tree, fake)
		osKind := s.os
		if osKind == hostos.Unknown {
			osKind = hostos.Darwin
		}
		sc := contractMacCase{name: s.name, os: osKind, args: s.args, input: map[string]any{"executables": ctCoreExecutables}}
		contractMacRun(t, "core", sc, tree, fake, ctCoreSeams)
	}
}

// ctSymSeams replays `spectra symbolicate` with stdin and atos through the
// recorder as symbolicate.HostRunner runs it (proc.Output).
func ctSymSeams(stdin string) contractMacSeams {
	return func(rec proc.Runner, _ time.Time, _ ctFS) func() {
		origIn, origRun := symbolicateStdin, symbolicateRunner
		symbolicateStdin = strings.NewReader(stdin)
		symbolicateRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return proc.Output(ctx, rec, name, args...)
		}
		return func() { symbolicateStdin, symbolicateRunner = origIn, origRun }
	}
}

// TestContractSymbolicateCases records `spectra symbolicate` over recorded
// atos answers, JSON and text: arguments and stdin, an architecture, resolved,
// offset-only, echoed and blank lines, atos failures, bad load addresses,
// missing flags and addresses, flag errors and the Linux refusal. Replayed by
// crates/cli/tests/contract.rs.
func TestContractSymbolicateCases(t *testing.T) {
	const bin = "/Applications/Chatter.app/Contents/MacOS/Chatter"
	atos := func(fake *proc.Fake, arch string, addrs []string, resp proc.Response) {
		args := []string{"-o", bin, "-l", "0x100000000"}
		if arch != "" {
			args = append(args, "-arch", arch)
		}
		fake.OnExact("atos", append(args, addrs...), resp)
	}
	addrs := []string{"0x100004000", "0x100029f50", "0x10002a000", "0x10002b000", "0x10002c000"}
	out := "main (in Chatter) (main.swift:42)\n-[Sync flush] (in Chatter) + 214\n0x10002a000\n\nhelper (in Chatter) (/src/My Dir/helper.c:9:3)\n"
	fake := func() *proc.Fake {
		f := proc.NewFake()
		atos(f, "", addrs, ctOK(out))
		atos(f, "arm64", addrs[:2], ctOK("main (in Chatter) (main.swift:42)\n"))
		atos(f, "", []string{"0xdead"}, ctExit(1, "", "atos cannot load symbols for the file "+bin+" for architecture arm64.\n"))
		atos(f, "x86_64", []string{"0x1"}, proc.Response{Result: proc.Result{ExitCode: -1}, Err: fmt.Errorf(`exec: "atos": executable file not found in $PATH`)})
		atos(f, "", []string{"0x100004000"}, ctOK("<b>&amp;</b>\n"))
		return f
	}
	type scenario struct {
		name  string
		os    hostos.Kind
		args  []string
		stdin string
	}
	base := []string{"symbolicate", "-o", bin, "-l", "0x100000000"}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }
	scenarios := []scenario{
		{name: "text-args", args: with(addrs...)},
		{name: "json-args", args: with(append([]string{"--json"}, addrs...)...)},
		{name: "text-stdin", args: with(), stdin: strings.Join(addrs, "\n") + "\n"},
		{name: "json-stdin-messy", args: with("--json"), stdin: "  0x100004000\r\n\n\t0x100029f50 \n0x10002a000\n0x10002b000\n0x10002c000"},
		{name: "text-arch", args: with("--arch", "arm64", "0x100004000", "0x100029f50")},
		{name: "json-arch", args: with("-arch=arm64", "--json", "0x100004000", "0x100029f50")},
		{name: "json-html", args: with("--json", "0x100004000")},
		{name: "atos-fails", args: with("0xdead")},
		{name: "atos-missing", args: with("--arch", "x86_64", "0x1")},
		{name: "bad-load", args: []string{"symbolicate", "-o", bin, "-l", "nope", "0x1"}},
		{name: "bare-hex-load-unscripted", args: []string{"symbolicate", "-o", bin, "-l", "100000000", "0x1"}},
		{name: "no-binary", args: []string{"symbolicate", "-l", "0x1", "0x2"}},
		{name: "no-load", args: []string{"symbolicate", "-o", bin, "0x2"}},
		{name: "no-addresses", args: with(), stdin: "\n  \n"},
		{name: "flag-help", args: []string{"symbolicate", "-h"}},
		{name: "flag-unknown", args: []string{"symbolicate", "--bogus"}},
		{name: "linux-json", os: hostos.Linux, args: with("--json", "0x1")},
		{name: "linux-text", os: hostos.Linux, args: with("0x1")},
	}
	for _, s := range scenarios {
		osKind := s.os
		if osKind == hostos.Unknown {
			osKind = hostos.Darwin
		}
		sc := contractMacCase{name: s.name, os: osKind, args: s.args, input: map[string]any{"stdin": s.stdin}}
		contractMacRun(t, "symbolicate", sc, newCtTree("/"), fake(), ctSymSeams(s.stdin))
	}
}
