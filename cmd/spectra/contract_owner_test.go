package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/owner"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
)

const (
	// contractOwnerSelf is the pid `spectra owner` runs as: in no table.
	contractOwnerSelf = 4242
	contractOwnerCwd  = "/srv/work"
)

// contractOwnerFS is owner.FS over a case's root/ tree, with errors naming the
// logical path (what the Rust replay's RootedFs reports).
type contractOwnerFS struct{ contractProcFS }

func (f contractOwnerFS) ReadDir(path string) ([]os.DirEntry, error) {
	ents, err := os.ReadDir(f.host(path))
	if err != nil {
		return nil, contractProcPathErr("open", path, err)
	}
	return ents, nil
}

func (f contractOwnerFS) Readlink(path string) (string, error) {
	t, err := os.Readlink(f.host(path))
	if err != nil {
		return "", contractProcPathErr("readlink", path, err)
	}
	return t, nil
}

func (f contractOwnerFS) ReadFile(path string) ([]byte, error) {
	b, err := os.ReadFile(f.host(path)) // #nosec G304 -- fixture under contract/cases
	if err != nil {
		return nil, contractProcPathErr("open", path, err)
	}
	return b, nil
}

func (f contractOwnerFS) SameFile(a, b os.FileInfo) bool { return os.SameFile(a, b) }

// contractOwnerHost is one host `spectra owner` is recorded on: the process
// table env, who runs it, and its working directory.
type contractOwnerHost struct {
	env  *contractProcEnv
	euid int
}

// contractOwnerRecord records `spectra owner args...` on h as case owner/name.
func contractOwnerRecord(t *testing.T, name string, h contractOwnerHost, c contracttest.Case, args []string) {
	t.Helper()
	origFinder, origGetwd := newOwnerFinder, ownerGetwd
	defer func() { newOwnerFinder, ownerGetwd = origFinder, origGetwd }()
	root := filepath.Join(c.Dir, "root")
	env := h.env
	newOwnerFinder = func() owner.Finder {
		return owner.Finder{
			OS: env.os, Runner: env.rec, FS: contractOwnerFS{contractProcFS{root: root}},
			IsRoot: func() bool { return h.euid == 0 }, UID: func() int { return h.euid }, SelfPID: func() int { return contractOwnerSelf },
			Procs: func(ctx context.Context) []process.Info { return process.CollectAll(ctx, env.opts) },
		}
	}
	ownerGetwd = func() (string, error) { return contractOwnerCwd, nil }
	env.input["euid"], env.input["self_pid"], env.input["cwd"] = h.euid, contractOwnerSelf, contractOwnerCwd
	contractProcRun(t, c, env, args, func() (int, []byte, []byte) {
		var code int
		stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
		return code, stdout, stderr
	})
}

// contractOwnerFiles are the paths the macOS cases look up: they must exist
// under root/ for owner to look at them.
func contractOwnerFiles() map[string]string {
	return map[string]string{
		"Users/user/wts/lane1/pkg/out.log": "log\n",
		"Users/user/wts/lane2/cli.js":      "js\n",
		"Users/user/wts/lane 3/.keep":      "",
		"Users/user/empty/.keep":           "",
		"Users/user/notdir":                "file\n",
	}
}

func contractOwnerLsofCwd(cwds map[int]string, ppids map[int]int, cmds map[int]string) string {
	var b strings.Builder
	for _, pid := range contractOwnerSortedPIDs(cwds) {
		b.WriteString("p" + strconv.Itoa(pid) + "\n")
		if pp, ok := ppids[pid]; ok {
			b.WriteString("R" + strconv.Itoa(pp) + "\n")
		}
		if c, ok := cmds[pid]; ok {
			b.WriteString("c" + c + "\n")
		}
		b.WriteString("fcwd\nn" + cwds[pid] + "\n")
	}
	return b.String()
}

func contractOwnerSortedPIDs(m map[int]string) []int {
	var pids []int
	for pid := range m {
		pids = append(pids, pid)
	}
	for i := range pids {
		for j := i + 1; j < len(pids); j++ {
			if pids[j] < pids[i] {
				pids[i], pids[j] = pids[j], pids[i]
			}
		}
	}
	return pids
}

func contractOwnerDarwin(t *testing.T, c contracttest.Case, euid int, lsofCwds string) contractOwnerHost {
	t.Helper()
	caseRoot(t, c, contractOwnerFiles())
	rows, _ := contractLoadDarwinRows()
	env := contractProcDarwinEnv(t, rows, contractProcDarwinDetails())
	fake := env.rec.Inner.(*proc.Fake)
	ok := func(s string) proc.Response { return proc.Response{Result: proc.Result{Stdout: []byte(s)}} }
	fake.OnExact("lsof", []string{"-nP", "-iTCP:8080", "-F", "pcLfatnPT"}, ok(
		"p710\ncgo\nLuser\nf12\ntIPv4\nPTCP\nn*:8080\nTST=LISTEN\nTQR=0\n"+
			"p730\ncnode\nLuser\nf14\ntIPv4\nPTCP\nn127.0.0.1:5555->127.0.0.1:8080\nTST=ESTABLISHED\n"+
			"f15\ntIPv4\nPTCP\nn127.0.0.1:8080->127.0.0.1:5556\nTST=ESTABLISHED\n"))
	fake.OnExact("lsof", []string{"-nP", "-iUDP:8080", "-F", "pcLfatnPT"}, proc.Response{Result: proc.Result{ExitCode: 1}})
	fake.OnExact("lsof", []string{"-nP", "-iTCP:9999", "-F", "pcLfatnPT"}, proc.Response{Result: proc.Result{ExitCode: 1}})
	fake.OnExact("lsof", []string{"-nP", "-iUDP:9999", "-F", "pcLfatnPT"}, proc.Response{Result: proc.Result{ExitCode: 1}})
	fake.OnExact("lsof", []string{"-nP", "-iUDP:5353", "-F", "pcLfatnPT"}, ok("p88\ncmDNSResponder\nLroot\nf7\ntIPv6\nPUDP\nn[::1]:5353\n"))
	fake.OnExact("lsof", []string{"-nP", "-iTCP:5353", "-F", "pcLfatnPT"}, proc.Response{Result: proc.Result{ExitCode: 1}})
	fake.OnExact("lsof", []string{"-nP", "-iTCP:7070", "-F", "pcLfatnPT"}, proc.Response{Result: proc.Result{ExitCode: 1, Stderr: []byte("lsof: WARNING: boom\n")}})
	fake.OnExact("lsof", []string{"-nP", "-iUDP:7070", "-F", "pcLfatnPT"}, proc.Response{Result: proc.Result{ExitCode: 1}})
	fake.OnExact("lsof", []string{"-nP", "-F", "pcLfatn", "--", "/Users/user/wts/lane1/pkg/out.log"}, ok(
		"p710\ncgo\nLuser\nf3\nau\ntREG\nn/Users/user/wts/lane1/pkg/out.log\n"+
			"f4\nar\ntREG\nn/Users/user/wts/lane1/pkg/other.log\n"+
			"p720\ncclang\nLuser\nftxt\ntREG\nn/Users/user/wts/lane1/pkg/out.log\nf9w\naw\ntREG\nn/Users/user/wts/lane1/pkg/out.log\n"+
			"p730\ncnode\nLuser\nfcwd\ntDIR\nn/Users/user/wts/lane1/pkg/out.log\n"))
	fake.OnExact("lsof", []string{"-w", "-nP", "-a", "-d", "cwd", "-FpRcn"}, ok(lsofCwds))
	return contractOwnerHost{env: env, euid: euid}
}

// contractOwnerDarwinCwds is the cwd table the macOS --under cases read: two
// lanes, a path with a space, an escaped one, and a pid the process table
// does not list.
func contractOwnerDarwinCwds() string {
	cwds := map[int]string{
		1: "/", 700: "/Users/user/wts/lane1", 710: "/Users/user/wts/lane1/pkg", 720: "/Users/user/wts/lane1/pkg/build",
		730: "/Users/user/wts/lane2", 650: "/Users/user", 800: "/Users/user/wts/lane 3", 801: "/Users/user/wts/lane\\\\x203",
		4242: "/Users/user/wts/lane1", 777: "/Users/user/wts/lane2/pkg",
	}
	return contractOwnerLsofCwd(cwds, map[int]int{777: 700}, map[int]string{777: "ghost"})
}

func contractOwnerLinuxTree(c contracttest.Case, t *testing.T) *contractProcEnv {
	t.Helper()
	files, links := contractProcLinuxTree()
	for k, v := range map[string]string{
		"srv/data/db.sqlite":       "db\n",
		"srv/run/app.sock":         "sock\n",
		"srv/work/lane1/pkg/.keep": "",
		"srv/work/lane2/.keep":     "",
		"srv/notdir":               "file\n",
		"proc/101/fdinfo/3":        "pos:\t0\nflags:\t0100002\nmnt_id:\t1\n",
		"proc/102/fdinfo/7":        "pos:\t0\nflags:\t0100000\n",
		"proc/101/fdinfo/4":        "flags:\t02000000\n",
		"proc/net/unix":            "Num       RefCount Protocol Flags    Type St Inode Path\n0000: 00000002 00000000 00010000 0001 01 777 /srv/run/app.sock\n0001: 00000002 00000000 00010000 0001 01 778 /srv/run/other.sock\n",
	} {
		files[k] = v
	}
	for k, v := range map[string]string{
		"proc/100/cwd":  "/srv/work/lane1",
		"proc/101/cwd":  "/srv/work/lane1/pkg",
		"proc/102/cwd":  "/srv/work/lane2",
		"proc/105/cwd":  "/srv/work/lane1 (deleted)",
		"proc/101/fd/3": "/srv/data/db.sqlite",
		"proc/101/fd/4": "socket:[777]",
		"proc/102/fd/7": "/srv/data/db.sqlite",
		"proc/102/exe":  "/usr/bin/node",
	} {
		links[k] = v
	}
	root := caseRoot(t, c, files)
	contractProcLinks(t, root, links)
	return contractProcLinuxEnv(t, c)
}

func TestContractOwnerCases(t *testing.T) {
	t.Setenv("SPECTRA_DEBUG", "")
	ok := func(s string) proc.Response { return proc.Response{Result: proc.Result{Stdout: []byte(s)}} }
	both := func(name string, record func(mode string, flag []string)) {
		record("json-"+name, []string{"--json"})
		record("text-"+name, nil)
	}

	darwin := func(name string, euid int, cwds string, args ...string) {
		both(name, func(n string, flag []string) {
			c := contracttest.New(t, "owner", n)
			h := contractOwnerDarwin(t, c, euid, cwds)
			contractOwnerRecord(t, n, h, c, append(append([]string{"owner"}, flag...), args...))
		})
	}
	cwds := contractOwnerDarwinCwds()
	darwin("darwin-pid", 501, cwds, "700")
	darwin("darwin-pid-missing", 501, cwds, "99999")
	darwin("darwin-port", 501, cwds, ":8080")
	darwin("darwin-port-root", 0, cwds, "tcp:8080")
	darwin("darwin-port-none", 501, cwds, ":9999")
	darwin("darwin-port-udp", 0, cwds, "udp:5353")
	darwin("darwin-path", 501, cwds, "/Users/user/wts/lane1/pkg/out.log")
	darwin("darwin-under", 501, cwds, "--under", "/Users/user/wts/lane1", "/Users/user/wts/lane2")
	darwin("darwin-under-space", 0, cwds, "--under", "/Users/user/wts/lane 3")
	darwin("darwin-under-none-root", 0, cwds, "--under", "/Users/user/empty")
	// Without root the table is partial: pid 1 has no cwd line, so the answer is "none
	// visible", exit 4, never "none".
	noRoot := contractOwnerLsofCwd(map[int]string{700: "/Users/user/wts/lane1"}, nil, nil)
	darwin("darwin-under-incomplete-none", 501, noRoot, "--under", "/Users/user/empty")
	darwin("darwin-under-incomplete-some", 501, noRoot, "--under", "/Users/user/wts/lane1")

	for name, tc := range map[string]struct {
		euid int
		args []string
		fn   func(*proc.Fake)
	}{
		"text-darwin-path-missing":    {501, []string{"/Users/user/nowhere"}, nil},
		"text-darwin-lsof-error":      {501, []string{":7070"}, nil},
		"text-darwin-under-missing":   {501, []string{"--under", "/Users/user/nowhere"}, nil},
		"text-darwin-under-not-dir":   {501, []string{"--under", "/Users/user/notdir"}, nil},
		"text-darwin-under-relative":  {501, []string{"--under", "../Users/user/wts/lane1"}, nil},
		"text-darwin-path-relative":   {501, []string{"./nowhere.txt"}, nil},
		"text-darwin-under-lsof-fail": {501, []string{"--under", "/Users/user/empty"}, func(f *proc.Fake) {}},
		// proc.OS's error for an lsof the --timeout context killed (#863).
		"text-darwin-port-lsof-killed":  {501, []string{":6060"}, nil},
		"text-darwin-under-lsof-killed": {501, []string{"--under", "/Users/user/empty"}, nil},
	} {
		c := contracttest.New(t, "owner", name)
		lsofCwds := cwds
		h := contractOwnerDarwin(t, c, tc.euid, lsofCwds)
		killed := proc.Response{Result: proc.Result{ExitCode: -1}, Err: errors.New("lsof: context deadline exceeded")}
		if name == "text-darwin-port-lsof-killed" {
			h.env.rec.Inner.(*proc.Fake).OnExact("lsof", []string{"-nP", "-iTCP:6060", "-F", "pcLfatnPT"}, killed)
		}
		if strings.HasSuffix(name, "under-lsof-fail") || strings.HasSuffix(name, "under-lsof-killed") {
			h.env.rec.Inner = proc.NewFake()
			rows, _ := contractLoadDarwinRows()
			listing, comm := contractProcPS(contractProcTime(t), rows)
			f := h.env.rec.Inner.(*proc.Fake)
			f.OnExact("ps", strings.Fields(contractProcPSArgs), ok(listing))
			f.OnExact("ps", strings.Fields(contractProcCommArgs), ok(comm))
			fail := proc.Response{Result: proc.Result{ExitCode: 1, Stdout: []byte("p1\n"), Stderr: []byte("lsof: boom\n")}}
			if strings.HasSuffix(name, "killed") {
				fail = killed
			}
			f.OnExact("lsof", []string{"-w", "-nP", "-a", "-d", "cwd", "-FpRcn"}, fail)
			h.env.opts.Runner = h.env.rec
		}
		contractOwnerRecord(t, name, h, c, append([]string{"owner"}, tc.args...))
	}

	linux := func(name string, euid int, setup func(*proc.Fake), args ...string) {
		both(name, func(n string, flag []string) {
			c := contracttest.New(t, "owner", n)
			env := contractOwnerLinuxTree(c, t)
			if setup != nil {
				setup(env.rec.Inner.(*proc.Fake))
			}
			contractOwnerRecord(t, n, contractOwnerHost{env: env, euid: euid}, c, append(append([]string{"owner"}, flag...), args...))
		})
	}
	ss := func(f *proc.Fake) {
		f.OnExact("ss", []string{"-H", "-lntup"}, ok("tcp LISTEN 0 511 0.0.0.0:8080 0.0.0.0:* users:((\"python3\",pid=101,fd=6),(\"python3\",pid=102,fd=6))\n"+
			"tcp LISTEN 0 511 [::]:8080 [::]:*\nudp UNCONN 0 0 *:53 *:*\n"))
		f.OnExact("ss", []string{"-H", "-ntup"}, ok("tcp ESTAB 0 0 10.0.0.2:8080 10.0.0.9:4444 users:((\"node\",pid=102,fd=9))\n"))
	}
	linux("linux-pid", 1000, nil, "101")
	linux("linux-pid-missing", 1000, nil, "99999")
	linux("linux-port", 1000, ss, ":8080")
	linux("linux-port-root", 0, ss, "tcp:8080")
	linux("linux-path-fd", 1000, nil, "/srv/data/db.sqlite")
	linux("linux-path-socket", 0, nil, "/srv/run/app.sock")
	linux("linux-path-cwd", 0, nil, "/srv/work/lane1")
	linux("linux-under", 1000, nil, "--under", "/srv/work")
	linux("linux-under-lane1", 0, nil, "--under", "/srv/work/lane1")
	linux("linux-under-none", 0, nil, "--under", "/srv/work/lane2/missing-subtree")

	for name, args := range map[string][]string{
		"flag-help":                   {"-h"},
		"flag-unknown":                {"--nope"},
		"flag-timeout-zero":           {"--timeout", "0s", "1"},
		"flag-timeout-invalid":        {"--timeout", "soon", "1"},
		"flag-no-target":              {},
		"flag-two-targets":            {"1", "2"},
		"flag-bad-target":             {"garbage"},
		"flag-empty-target":           {" "},
		"flag-pid-zero":               {"0"},
		"flag-port-zero":              {":0"},
		"flag-port-big":               {"tcp:65536"},
		"flag-port-word":              {"tcp:abc"},
		"flag-under-no-dirs":          {"--under"},
		"flag-under-timeout-zero":     {"--under", "--timeout=-1s", "/x"},
		"flag-interspersed-separator": {"--", "-weird"},
	} {
		c := contracttest.New(t, "owner", name)
		h := contractOwnerDarwin(t, c, 501, cwds)
		contractOwnerRecord(t, name, h, c, append([]string{"owner"}, args...))
	}
}
