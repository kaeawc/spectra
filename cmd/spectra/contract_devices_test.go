package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/devices"
	"github.com/kaeawc/spectra/internal/hostload"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
)

const (
	contractDevicesSDK  = "/Users/user/Library/Android/sdk"
	contractDevicesADB  = contractDevicesSDK + "/platform-tools/adb"
	contractDevicesUDID = "1B2C3D4E-0000-1111-2222-333344445555"
)

// contractDevicesLookPath is exec.LookPath over a case's root/ tree and PATH.
func contractDevicesLookPath(root string, env map[string]string) func(string) (string, error) {
	isExec := func(p string) bool {
		fi, err := os.Stat(filepath.Join(root, p))
		return err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0
	}
	return func(file string) (string, error) {
		if strings.Contains(file, "/") {
			if isExec(file) {
				return file, nil
			}
			return "", errors.New("not found")
		}
		for _, dir := range filepath.SplitList(env["PATH"]) {
			if dir == "" {
				dir = "."
			}
			p := filepath.Join(dir, file)
			if isExec(p) {
				if !filepath.IsAbs(p) {
					return "", errors.New("relative path")
				}
				return p, nil
			}
		}
		return "", errors.New("executable file not found in $PATH")
	}
}

// contractDevicesHost is one recorded machine.
type contractDevicesHost struct {
	env     map[string]string
	files   map[string]string // executables under root/
	answers map[string]proc.Response
	linux   [][]contractLoadLinuxProc
	rows    []contractProcRow
	cwds    map[int]string
}

func contractDevicesRows(server bool) []contractProcRow {
	rows, _ := contractLoadDarwinRows()
	rows = append(rows,
		contractProcRow{820, 1, 0.5, 8000, 405000000, 501, "user", 4 * time.Minute, contractDevicesSDK + "/emulator/emulator @Tablet -ports 5556,5557", ""},
		contractProcRow{821, 820, 40.0, 2100000, 450000000, 501, "user", 4 * time.Minute, contractDevicesSDK + "/emulator/qemu/darwin-aarch64/qemu-system-aarch64 -avd Tablet -ports 5556,5557", ""},
		contractProcRow{830, 1, 0.0, 9000, 405000000, 501, "user", 3 * time.Hour, contractDevicesSDK + "/emulator/qemu/darwin-aarch64/qemu-system-aarch64 -avd Wear -port=5560", ""},
	)
	if server {
		rows = append(rows, contractProcRow{850, 1, 0.1, 4000, 404000000, 501, "user", 5 * time.Hour, contractDevicesADB + " -L tcp:5037 fork-server server --reply-fd 4", ""})
	}
	return rows
}

const contractDevicesADBOut = `* daemon not running; starting now at tcp:5037
* daemon started successfully
List of devices attached
emulator-5554          device product:sdk_gphone64_arm64 model:sdk_gphone64_arm64 device:emu64a transport_id:1
emulator-5556          device product:sdk_tablet model:Tablet device:emu_tab transport_id:2
emulator-5558          offline transport_id:3
emulator-5560          device model:Wear transport_id:4
192.168.1.20:5555      device product:panther model:Pixel_7 device:panther transport_id:5
adb-28141FDH200ABC-x1y2z3._adb-tls-connect._tcp device product:oriole model:Pixel_6 device:oriole transport_id:6
R58M123ABC             unauthorized usb:1-1 transport_id:7
lonely

`

const contractDevicesSimctl = `{
  "devices" : {
    "com.apple.CoreSimulator.SimRuntime.iOS-17-2" : [
      {"udid" : "` + contractDevicesUDID + `", "name" : "iPhone 15", "state" : "Booted", "isAvailable" : true},
      {"udid" : "0A0B0C0D-9999-8888-7777-666655554444", "name" : "iPhone SE (3rd generation)", "state" : "Shutdown"}
    ],
    "com.apple.CoreSimulator.SimRuntime.watchOS-10-2" : [
      {"udid" : "FFFF0000-1111-2222-3333-444455556666", "name" : "Apple Watch Series 9 (45mm)", "state" : "Booted"}
    ],
    "com.apple.CoreSimulator.SimRuntime.xrOS" : [
      {"udid" : "00000000-AAAA-BBBB-CCCC-DDDDEEEEFFFF", "name" : "Apple Vision Pro", "state" : "Shutting Down"}
    ],
    "com.apple.CoreSimulator.SimRuntime.tvOS-17-2" : []
  }
}
`

func contractDevicesOut(stdout string) proc.Response {
	return proc.Response{Result: proc.Result{Stdout: []byte(stdout)}}
}

func contractDevicesDarwin(server bool) contractDevicesHost {
	_, cwds := contractLoadDarwinRows()
	cwds[820] = "/Users/user/wts/lane2"
	return contractDevicesHost{
		env: map[string]string{"PATH": "/usr/local/bin:" + contractDevicesSDK + "/platform-tools:/usr/bin", "HOME": "/Users/user"},
		files: map[string]string{
			contractDevicesADB: "#!/bin/sh\n",
			"/usr/bin/xcrun":   "#!/bin/sh\n",
		},
		answers: map[string]proc.Response{
			contractToolchainKey(contractDevicesADB, []string{"devices", "-l"}):                               contractDevicesOut(contractDevicesADBOut),
			contractToolchainKey(contractDevicesADB, []string{"-s", "emulator-5554", "emu", "avd", "name"}):   contractDevicesOut("Pixel_7\r\nOK\r\n"),
			contractToolchainKey(contractDevicesADB, []string{"-s", "emulator-5558", "emu", "avd", "name"}):   contractDevicesOut("KO: unknown command\n"),
			contractToolchainKey("/usr/bin/xcrun", []string{"simctl", "list", "devices", "booted", "--json"}): contractDevicesOut(contractDevicesSimctl),
			contractToolchainKey("/usr/bin/xcrun", []string{"simctl", "list", "devices", "--json"}):           contractDevicesOut(contractDevicesSimctl),
		},
		rows: contractDevicesRows(server),
		cwds: cwds,
	}
}

func contractDevicesLinux() contractDevicesHost {
	table := append(contractLoadLinuxTable(),
		contractLoadLinuxProc{150, 1, "adb", []string{"/opt/android/platform-tools/adb", "-L", "tcp:5037", "fork-server", "server"}, 10, 0, 16000000, 1000, "/"},
		contractLoadLinuxProc{112, 110, "qemu-system-x86", []string{"/opt/android/emulator/qemu/linux-x86_64/qemu-system-x86_64", "-avd", "Pixel_7", "-port", "5554"}, 10, 0, 16000020, 1000, "/"},
	)
	return contractDevicesHost{
		env:   map[string]string{"PATH": "/usr/bin", "ANDROID_SDK_ROOT": "/opt/android"},
		files: map[string]string{"/opt/android/platform-tools/adb": "not marked executable\n"},
		answers: map[string]proc.Response{
			contractToolchainKey("/opt/android/platform-tools/adb", []string{"devices", "-l"}): contractDevicesOut("List of devices attached\nemulator-5554\tdevice product:sdk_gphone64_x86_64 model:sdk_gphone64_x86_64 device:emu64x transport_id:1\n"),
		},
		linux: [][]contractLoadLinuxProc{table},
	}
}

func contractDevicesRecord(t *testing.T, name string, h contractDevicesHost, args []string) {
	t.Helper()
	c := contracttest.New(t, "devices", name)
	files := map[string]string{}
	for k, v := range h.files {
		files[strings.TrimPrefix(k, "/")] = v
	}
	var env *contractProcEnv
	var cwdsFn func(context.Context, []int) map[int]string
	if h.linux != nil {
		lh := contractLoadHost{}
		tree, links := lh.linuxTree(h.linux[0], false, "", "", files)
		root := caseRoot(t, c, tree)
		contractProcLinks(t, root, links)
		rec := &contracttest.Recorder{Inner: contractDevicesFake(h.answers, nil)}
		now := contractProcTime(t)
		env = &contractProcEnv{
			os: hostos.Linux, rec: rec,
			opts: process.CollectOptions{
				OS: hostos.Linux, Runner: rec, Now: func() time.Time { return now }, ProcFS: filepath.Join(root, "proc"), PageSize: 4096,
				MemoryBytes: func() uint64 { return 0 }, LookupUser: contractProcPasswd(filepath.Join(root, "etc", "passwd")),
				DetailCollector: func([]process.Info) map[int]process.Details { return map[int]process.Details{} },
			},
			input: map[string]any{"os": "linux", "now": contractProcNow, "tz_offset": contractProcTZ, "page_size": 4096},
		}
		readlink := func(p string) (string, error) { return os.Readlink(filepath.Join(root, filepath.FromSlash(p))) }
		cwdsFn = hostload.Host{OS: hostos.Linux, Runner: rec, Readlink: readlink}.Cwds
	} else {
		if len(files) > 0 {
			caseRoot(t, c, files)
		}
		env = contractProcDarwinEnv(t, h.rows, map[string]contractProcDetail{})
		listing, comm := contractProcPS(contractProcTime(t), h.rows)
		env.rec.Inner = contractDevicesFake(h.answers, map[string]string{
			contractToolchainKey("ps", strings.Fields(contractProcPSArgs)):    listing,
			contractToolchainKey("ps", strings.Fields(contractProcCommArgs)):  comm,
			contractToolchainKey("lsof", []string{"-a", "-d", "cwd", "-Fpn"}): contractLoadLsof(h.cwds),
		})
		env.opts.Runner = env.rec
		cwdsFn = hostload.Host{OS: hostos.Darwin, Runner: env.rec}.Cwds
	}
	root := filepath.Join(c.Dir, "root")
	contractToolchainExecs(t, root, contractDevicesExecs(h))
	env.input["env"] = h.env
	orig := newDevicesOptions
	defer func() { newDevicesOptions = orig }()
	newDevicesOptions = func() devices.Options {
		now := contractProcTime(t)
		return devices.Options{
			OS: env.os, Runner: env.rec,
			Procs:    func(ctx context.Context) []process.Info { return process.CollectAll(ctx, env.opts) },
			Cwds:     cwdsFn,
			LookPath: contractDevicesLookPath(root, h.env),
			Getenv:   func(k string) string { return h.env[k] },
			Stat:     func(p string) (os.FileInfo, error) { return os.Stat(filepath.Join(root, p)) },
			Now:      func() time.Time { return now },
		}
	}
	contractProcRun(t, c, env, args, func() (int, []byte, []byte) {
		var code int
		stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
		return code, stdout, stderr
	})
}

// contractDevicesExecs are the host's files marked executable: on macOS all of
// them, on Linux none (findADB's ANDROID_SDK_ROOT fallback needs none).
func contractDevicesExecs(h contractDevicesHost) []string {
	if h.linux != nil {
		return nil
	}
	var out []string
	for k := range h.files {
		out = append(out, k)
	}
	return out
}

// contractDevicesFake answers adb, xcrun, ps and lsof from tables.
func contractDevicesFake(answers map[string]proc.Response, text map[string]string) *proc.Fake {
	fake := proc.NewFake()
	for k, r := range answers {
		parts := strings.Split(k, "\x00")
		fake.OnExact(parts[0], parts[1:], r)
	}
	for k, s := range text {
		parts := strings.Split(k, "\x00")
		fake.OnExact(parts[0], parts[1:], contractDevicesOut(s))
	}
	return fake
}

// TestContractDevicesCases records `spectra devices` (JSON and text) on macOS
// adb, simctl, ps and lsof answers and a Linux /proc tree: emulators named by
// console port or by asking the console, remote and USB devices, booted and
// all simulators, devices by --root, adb without a server, missing and failing
// tools, and its flag errors. Replayed by crates/cli/tests/contract.rs.
func TestContractDevicesCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	noServer := contractDevicesDarwin(false)
	noTools := contractDevicesDarwin(true)
	noTools.env = map[string]string{"PATH": "/usr/bin:", "ANDROID_HOME": "/nonexistent"}
	noTools.files = map[string]string{"/usr/bin/.keep": ""}
	failing := contractDevicesDarwin(true)
	failing.answers = map[string]proc.Response{
		contractToolchainKey(contractDevicesADB, []string{"devices", "-l"}):                               {Result: proc.Result{ExitCode: 1, Stderr: []byte("error: protocol fault (couldn't read status): Connection reset by peer\n")}},
		contractToolchainKey("/usr/bin/xcrun", []string{"simctl", "list", "devices", "booted", "--json"}): {Result: proc.Result{ExitCode: 72, Stderr: []byte("xcrun: error: unable to find utility \"simctl\", not a developer tool or in PATH\n")}},
		contractToolchainKey("/usr/bin/xcrun", []string{"simctl", "list", "devices", "--json"}):           {Err: errors.New("signal: killed")},
	}
	badJSON := contractDevicesDarwin(true)
	badJSON.answers[contractToolchainKey("/usr/bin/xcrun", []string{"simctl", "list", "devices", "booted", "--json"})] = contractDevicesOut("xcrun: note: not JSON\n")
	badJSON.answers[contractToolchainKey("/usr/bin/xcrun", []string{"simctl", "list", "devices", "--json"})] = contractDevicesOut(`{"devices": {"x": [{"udid": "a"}], "y": [`)
	// Well-formed JSON with the wrong types: Go's UnmarshalTypeError texts (#863).
	types := contractDevicesDarwin(true)
	types.answers[contractToolchainKey("/usr/bin/xcrun", []string{"simctl", "list", "devices", "booted", "--json"})] = contractDevicesOut(`{"devices": {"com.apple.CoreSimulator.SimRuntime.iOS-17-2": [{"udid": 5, "name": "iPhone 15", "state": "Booted"}]}}`)
	types.answers[contractToolchainKey("/usr/bin/xcrun", []string{"simctl", "list", "devices", "--json"})] = contractDevicesOut(`{"devices": {"com.apple.CoreSimulator.SimRuntime.iOS-17-2": {"udid": "a"}}}`)
	socket := contractDevicesDarwin(false)
	socket.env["ADB_SERVER_SOCKET"] = "tcp:10.0.0.5:5037"
	hosts := map[string]contractDevicesHost{
		"darwin":           contractDevicesDarwin(true),
		"darwin-no-server": noServer,
		"darwin-no-tools":  noTools,
		"darwin-failing":   failing,
		"darwin-bad-json":  badJSON,
		"darwin-bad-types": types,
		"darwin-socket":    socket,
		"linux":            contractDevicesLinux(),
	}
	variants := map[string][]string{
		"":          nil,
		"-roots":    {"--root", "/Users/user/wts/lane1", "--root=/Users/user/wts/lane2/", "--root", ""},
		"-all":      {"--all-simulators"},
		"-startadb": {"--start-adb"},
	}
	for hostName, h := range hosts {
		for vName, extra := range variants {
			if vName == "-startadb" && hostName != "darwin-no-server" {
				continue
			}
			if vName == "-roots" && hostName != "darwin" && hostName != "linux" {
				continue
			}
			for _, mode := range []string{"json", "text"} {
				args := append([]string{"devices"}, extra...)
				if mode == "json" {
					args = append(args, "--json")
				}
				contractDevicesRecord(t, mode+"-"+hostName+vName, h, args)
			}
		}
	}
	for name, args := range map[string][]string{
		"flag-help":       {"-h"},
		"flag-unknown":    {"--nope"},
		"flag-extra-arg":  {"extra"},
		"flag-bad-bool":   {"--start-adb=maybe"},
		"flag-root-empty": {"--root"},
	} {
		contractDevicesRecord(t, name, contractDevicesDarwin(true), append([]string{"devices"}, args...))
	}
}
