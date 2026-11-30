package mcp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/cache"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/corefile"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/memstate"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/storagestate"
	"github.com/kaeawc/spectra/internal/sysinfo"
	"github.com/kaeawc/spectra/internal/syslimits"
	"github.com/kaeawc/spectra/internal/toolchain"
)

// The host group (tool-host-* cases): power, memory, system, storage, cache,
// core and toolchain. Each case runs the real Go collector of its package over
// the fixtures of the CLI case that already records the same function
// (contract/cases/<kind>/<name>), through the Collectors seams of this package;
// crates/mcp/tests/tools_host.rs replays it into the Rust handlers.

// ctHostUTC renders local times in UTC, whatever zone the recording runs in.
func ctHostUTC(t *testing.T) {
	t.Helper()
	orig := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = orig })
}

// ctHostSession is a handshake and one call of tool per argument object.
func ctHostSession(tool string, args ...string) []string {
	lines := make([]string, len(args))
	for i, a := range args {
		lines[i] = ctMCPCall(i+1, tool, a)
	}
	return ctMCPSession(lines...)
}

// ctHostRecorder replays the calls of a CLI case and records the ones made.
func ctHostRecorder(t testing.TB, cli contracttest.Case) *contracttest.Recorder {
	t.Helper()
	return &contracttest.Recorder{Inner: cli.Runner(t)}
}

// ctHostCmdRunner is a collector-shaped runner (sysinfo.CmdRunner,
// syslimits.CmdRunner) over a recorder: a non-zero exit is "exit status N".
func ctHostCmdRunner(rec *contracttest.Recorder) func(string, ...string) ([]byte, error) {
	return func(name string, args ...string) ([]byte, error) {
		res, err := rec.Run(context.Background(), proc.Cmd{Name: name, Args: args})
		if err != nil {
			return res.Stdout, err
		}
		if res.ExitCode != 0 {
			return res.Stdout, fmt.Errorf("exit status %d", res.ExitCode)
		}
		return res.Stdout, nil
	}
}

// ctHostPut copies the fields of a CLI case's case.json the Rust replay needs.
func ctHostPut(host map[string]any, in map[string]json.RawMessage, keys ...string) {
	for _, k := range keys {
		if raw, ok := in[k]; ok {
			host[k] = raw
		}
	}
}

// ctHostOSName is the OS of a CLI case's case.json.
func ctHostOSName(in map[string]json.RawMessage) string {
	var name string
	_ = json.Unmarshal(in["os"], &name)
	return name
}

// --- memory -----------------------------------------------------------------

type ctHostMemory func() (memstate.MemoryState, error)

func (f ctHostMemory) Collect() (memstate.MemoryState, error) { return f() }

// ctHostMemoryLinux reads the /proc tree of a CLI memory case.
func ctHostMemoryLinux(cliName string, host map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		cli := ctHostCLI(t, "memory", cliName)
		ctHostCopy(t, cli, c, "root")
		var pageSize uint64
		ctHostField(t, ctHostInput(t, cli), "page_size", &pageSize)
		host["os"], host["page_size"] = "linux", pageSize
		root := filepath.Join(c.Dir, "root")
		cols.Memory = ctHostMemory(func() (memstate.MemoryState, error) {
			return memstate.CollectLinux(memstate.Options{ProcRoot: filepath.Join(root, "proc"), PageSize: pageSize, Now: func() time.Time { return reportNow }})
		})
	}
}

// ctHostMemoryDarwin replays the raw reading of a CLI memory case.
func ctHostMemoryDarwin(cliName string, host map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
	return func(t *testing.T, _ contracttest.Case, cols *Collectors, _ *Server) {
		var sample memstate.DarwinSample
		ctHostField(t, ctHostInput(t, ctHostCLI(t, "memory", cliName)), "darwin_sample", &sample)
		host["os"], host["darwin_sample"] = "darwin", sample
		cols.Memory = ctHostMemory(func() (memstate.MemoryState, error) { return memstate.FromDarwinSample(sample, reportNow), nil })
	}
}

// --- process table and system limits -----------------------------------------------------

// ctHostDetail is one libproc answer in a CLI case's case.json.
type ctHostDetail struct {
	ThreadCount    int    `json:"thread_count"`
	BSDName        string `json:"bsd_name"`
	ExecutablePath string `json:"executable_path"`
}

// ctHostProcs collects the macOS process table a CLI case recorded.
type ctHostProcs struct{ opts process.CollectOptions }

func (p ctHostProcs) CollectProcesses(ctx context.Context, o process.CollectOptions) []process.Info {
	opts := p.opts
	opts.Deep, opts.BundlePaths = o.Deep, o.BundlePaths
	return process.CollectAll(ctx, opts)
}

func (ctHostProcs) SampleProcess(context.Context, int, int, int) (string, error) { return "", nil }

// ctHostProcOpts is the process collection of a CLI case on macOS.
func ctHostProcOpts(t testing.TB, rec *contracttest.Recorder, in map[string]json.RawMessage) process.CollectOptions {
	t.Helper()
	var memory uint64
	var details map[string]ctHostDetail
	ctHostField(t, in, "memory_bytes", &memory)
	ctHostField(t, in, "details", &details)
	byPID := map[int]process.Details{}
	for k, d := range details {
		pid, err := strconv.Atoi(k)
		if err != nil {
			t.Fatal(err)
		}
		byPID[pid] = process.Details{ThreadCount: d.ThreadCount, BSDName: d.BSDName, ExecutablePath: d.ExecutablePath}
	}
	return process.CollectOptions{
		OS: hostos.Darwin, Runner: rec, Now: func() time.Time { return reportNow },
		MemoryBytes:     func() uint64 { return memory },
		DetailCollector: func([]process.Info) map[int]process.Details { return byPID },
	}
}

// ctHostSystem is syslimits over a replayed host.
type ctHostSystem struct {
	uid   int
	run   syslimits.CmdRunner
	procs process.CollectOptions
}

func (s ctHostSystem) Collect(_ context.Context, opts syslimits.Options) syslimits.SystemLimits {
	opts.Run, opts.UID, opts.Now = s.run, s.uid, func() time.Time { return reportNow }
	return syslimits.Collect(opts)
}

// CollectTopHolders is syslimits.CollectTopHolders with the user the case recorded
// (the real one asks os.Getuid).
func (s ctHostSystem) CollectTopHolders(ctx context.Context, limit int, opts process.CollectOptions) syslimits.TopHolders {
	o := s.procs
	o.Deep, o.BundlePaths = true, opts.BundlePaths
	return syslimits.TopHoldersOf(process.CollectAll(ctx, o), limit, s.uid)
}

// ctHostSystemSetup replays a CLI system case: limits (sysctl, lsof, ps) and,
// when it has a process table, top holders.
func ctHostSystemSetup(cliName string, host map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		cli := ctHostCLI(t, "system", cliName)
		rec := ctHostRecorder(t, cli)
		in := ctHostInput(t, cli)
		var uid int
		ctHostField(t, in, "uid", &uid)
		host["os"], host["uid"] = ctHostOSName(in), uid
		ctHostPut(host, in, "memory_bytes", "details")
		opts := ctHostProcOpts(t, rec, in)
		cols.System = ctHostSystem{uid: uid, run: ctHostCmdRunner(rec), procs: opts}
		t.Cleanup(func() { ctHostSaveCalls(t, rec, c) })
	}
}

// --- power -----------------------------------------------------------------------------

// ctHostPower is battery/thermal state from pmset and top (macOS) or the
// power_supply tree (Linux), and energy sampling over replayed rusage.
type ctHostPower struct {
	os     hostos.Kind
	root   string
	run    func(string, ...string) ([]byte, error)
	reader sysinfo.RusageReader
}

func (p ctHostPower) CollectPower(context.Context) sysinfo.PowerState {
	if p.os == hostos.Linux {
		return sysinfo.CollectPowerLinux(filepath.Join(p.root, "sys", "class", "power_supply"))
	}
	return sysinfo.PowerCollector{Source: sysinfo.CommandPowerSource{Run: p.run}}.Collect()
}

func (p ctHostPower) CollectAssertions(context.Context) []sysinfo.PowerAssertion {
	return sysinfo.CollectAssertions(p.run)
}

func (p ctHostPower) SampleEnergy(ctx context.Context, interval time.Duration, pids []int) ([]sysinfo.EnergyDelta, error) {
	return sysinfo.EnergySampler{Interval: interval, Reader: p.reader, Sleeper: func(context.Context, time.Duration) error { return nil }}.Sample(ctx, pids)
}

// ctHostRusage replays the rusage of a CLI case: pid -> [before, after], read
// in that order; a pid it does not know is one the caller may not read.
func ctHostRusage(t testing.TB, in map[string]json.RawMessage, unsupported bool) sysinfo.RusageReader {
	t.Helper()
	snaps := map[int][]sysinfo.ProcRusage{}
	var raw map[string][]sysinfo.ProcRusage
	ctHostField(t, in, "rusage", &raw)
	for k, v := range raw {
		pid, err := strconv.Atoi(k)
		if err != nil {
			t.Fatal(err)
		}
		snaps[pid] = v
	}
	reads := map[int]int{}
	return func(pid int) (sysinfo.ProcRusage, error) {
		if unsupported {
			return sysinfo.ProcRusage{}, sysinfo.ErrRusageUnsupported
		}
		s, ok := snaps[pid]
		if !ok {
			return sysinfo.ProcRusage{}, sysinfo.ErrRusagePermission
		}
		i := min(reads[pid], 1)
		reads[pid]++
		r := s[i]
		r.PID = pid
		return r, nil
	}
}

// ctHostPowerSetup replays a CLI power case: its pmset and top answers, or its
// power_supply tree on Linux. unsupported makes every rusage read fail as it
// does where proc_pid_rusage does not exist.
func ctHostPowerSetup(powerCase string, unsupported bool, host map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		cli := ctHostCLI(t, "power", powerCase)
		rec := ctHostRecorder(t, cli)
		p := ctHostPower{os: hostos.Darwin, run: ctHostCmdRunner(rec)}
		host["os"], host["rusage_unsupported"] = ctHostOSName(ctHostInput(t, cli)), unsupported
		if ctHostOSName(ctHostInput(t, cli)) == "linux" {
			ctHostCopy(t, cli, c, "root")
			p.os, p.root = hostos.Linux, filepath.Join(c.Dir, "root")
		}
		if unsupported {
			p.reader = ctHostRusage(t, nil, true)
		}
		cols.Power = p
		t.Cleanup(func() { ctHostSaveCalls(t, rec, c) })
	}
}

// ctHostImpactSetup replays a CLI impact case: its process table, rusage
// snapshots and `pmset -g assertions`.
func ctHostImpactSetup(impactCase string, host map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		cli := ctHostCLI(t, "impact", impactCase)
		in := ctHostInput(t, cli)
		host["os"] = ctHostOSName(in)
		ctHostPut(host, in, "rusage", "memory_bytes", "details")
		rec := ctHostRecorder(t, cli)
		cols.Processes = ctHostProcs{opts: ctHostProcOpts(t, rec, in)}
		cols.Power = ctHostPower{os: hostos.Darwin, run: ctHostCmdRunner(rec), reader: ctHostRusage(t, in, false)}
		t.Cleanup(func() { ctHostSaveCalls(t, rec, c) })
	}
}

// --- storage ---------------------------------------------------------------------------

// ctHostStorage is storagestate over a replayed host.
type ctHostStorage struct {
	os        hostos.Kind
	tree      *ctHostTree
	env       map[string]string
	mounts    []storagestate.DarwinMount
	mountsErr string
	rec       *contracttest.Recorder
}

func (s ctHostStorage) Collect(opts storagestate.CollectOptions) storagestate.State {
	opts.OS = s.os
	opts.FS = ctHostFS{s.tree}
	opts.Home = s.env["HOME"]
	opts.Getenv = func(k string) string { return s.env[k] }
	opts.Now = func() time.Time { return reportNow }
	opts.CmdRunner = func(name string, args ...string) ([]byte, error) {
		return proc.Output(context.Background(), s.rec, name, args...)
	}
	opts.Mounts = func() ([]storagestate.DarwinMount, error) {
		if s.mountsErr != "" {
			return nil, errors.New(s.mountsErr)
		}
		return s.mounts, nil
	}
	return storagestate.Collect(opts)
}

// ctHostStorageTree is a fixture tree of the case with extra nodes added (the
// CLI trees hold no .app bundle); the result is the case's own tree.json.
func ctHostStorageTree(t *testing.T, cli, c contracttest.Case, extra []ctHostNode) *ctHostTree {
	t.Helper()
	ctHostCopy(t, cli, c, "root")
	tr := ctHostLoadTree(t, cli.Dir)
	tr.Nodes = append(tr.Nodes, extra...)
	tr.reindex()
	ctHostJSON(t, c, "tree.json", map[string]any{"cwd": tr.Cwd, "nodes": tr.Nodes})
	tr.root = filepath.Join(c.Dir, "root")
	return tr
}

// ctHostApps are .app bundles for the storage tool's `paths`.
func ctHostApps(home string) []ctHostNode {
	file := func(p string, size int64) ctHostNode {
		return ctHostNode{Path: p, Type: "file", Size: size, Blocks: (size + 4095) / 4096 * 8, Dev: 1, Ino: 9000 + int64(len(p)), MTime: 1_780_000_000}
	}
	dir := func(p string) ctHostNode {
		return ctHostNode{Path: p, Type: "dir", Blocks: 8, Dev: 1, Ino: 8000 + int64(len(p)), MTime: 1_780_000_000}
	}
	return []ctHostNode{
		dir("/Applications"), dir("/Applications/Big.app"), dir("/Applications/Big.app/Contents"), dir("/Applications/Big.app/Contents/MacOS"),
		file("/Applications/Big.app/Contents/MacOS/Big", 400_000), file("/Applications/Big.app/Contents/Info.plist", 1_500),
		dir("/Applications/Small & Co.app"), dir("/Applications/Small & Co.app/Contents"),
		file("/Applications/Small & Co.app/Contents/Info.plist", 900),
		dir(home + "/Applications"), dir(home + "/Applications/Mine.app"), file(home+"/Applications/Mine.app/main", 70_000),
	}
}

func ctHostStorageSetup(cliName string, extra bool, host map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		ctHostUTC(t)
		storagestate.ResetMountRoleCacheForTest()
		cli := ctHostCLI(t, "storage", cliName)
		in := ctHostInput(t, cli)
		var env map[string]string
		var m struct {
			Mounts []storagestate.DarwinMount `json:"mounts"`
			Error  string                     `json:"error"`
		}
		ctHostField(t, in, "env", &env)
		ctHostField(t, in, "mounts", &m)
		host["os"] = ctHostOSName(in)
		ctHostPut(host, in, "mounts")
		var nodes []ctHostNode
		if extra {
			nodes = ctHostApps(env["HOME"])
		}
		kind := hostos.Darwin
		if ctHostOSName(in) == "linux" {
			kind = hostos.Linux
		}
		rec := ctHostRecorder(t, cli)
		cols.Storage = ctHostStorage{os: kind, tree: ctHostStorageTree(t, cli, c, nodes), env: env, mounts: m.Mounts, mountsErr: m.Error, rec: rec}
		ctHostJSON(t, c, "env.json", env)
		t.Cleanup(func() { ctHostSaveCalls(t, rec, c) })
	}
}

// --- toolchain -------------------------------------------------------------------------

// ctHostToolchainFS serves absolute paths from a case's root/ tree.
type ctHostToolchainFS struct{ root string }

func (f ctHostToolchainFS) host(name string) string {
	return filepath.Join(f.root, filepath.FromSlash(name))
}

func (f ctHostToolchainFS) ReadDir(name string) ([]os.DirEntry, error) {
	return os.ReadDir(f.host(name))
}
func (f ctHostToolchainFS) Stat(name string) (os.FileInfo, error) { return os.Stat(f.host(name)) }
func (f ctHostToolchainFS) ReadFile(name string) ([]byte, error) {
	return os.ReadFile(f.host(name)) // #nosec G304 -- path is under contract/cases
}

// ctHostToolchain is toolchain.Collect over a replayed machine.
type ctHostToolchain struct{ opts toolchain.CollectOptions }

func (c ctHostToolchain) CollectToolchains(ctx context.Context, _ toolchain.CollectOptions) toolchain.Toolchains {
	return toolchain.Collect(ctx, c.opts)
}

// ctHostToolchainSetup replays a CLI toolchain machine (its root/ tree, command
// answers and environment); override sets or (with "-") removes variables.
func ctHostToolchainSetup(cliName string, override map[string]string, host map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		cli := ctHostCLI(t, "toolchain", cliName)
		in := ctHostInput(t, cli)
		host["os"] = ctHostOSName(in)
		ctHostPut(host, in, "arch")
		ctHostCopy(t, cli, c, "root")
		var cliEnv map[string]string
		ctHostField(t, in, "env", &cliEnv)
		for k, v := range override {
			if v == "-" {
				delete(cliEnv, k)
			} else {
				cliEnv[k] = v
			}
		}
		ctHostJSON(t, c, "env.json", cliEnv)
		kind := hostos.Darwin
		if ctHostOSName(in) == "linux" {
			kind = hostos.Linux
		}
		rec := ctHostRecorder(t, cli)
		run := ctHostCmdRunner(rec)
		cols.Toolchain = ctHostToolchain{opts: toolchain.CollectOptions{
			OS: kind, Arch: "arm64", FS: ctHostToolchainFS{root: filepath.Join(c.Dir, "root")}, CmdRunner: run,
			EnvLookup: func(k string) (string, bool) { v, ok := cliEnv[k]; return v, ok },
		}}
		t.Cleanup(func() { ctHostSaveCalls(t, rec, c) })
	}
}

// --- core ------------------------------------------------------------------------------

// ctHostCore is corefile.Inspector over a tree, with the case's executables.
type ctHostCore struct {
	tree *ctHostTree
	exec map[string]bool
}

func (c ctHostCore) Inspect(ctx context.Context, path, executablePath string) (corefile.Report, error) {
	fsys := ctHostFS{c.tree}
	return corefile.Inspector{
		FS: fsys,
		Executable: func(p string) bool {
			fi, err := fsys.Stat(p)
			return err == nil && fi.Mode().IsRegular() && c.exec[p]
		},
	}.Inspect(ctx, path, executablePath)
}

func ctHostCoreSetup(host map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		ctHostCoreInto(t, c, cols, host)
	}
}

func ctHostCoreInto(t *testing.T, c contracttest.Case, cols *Collectors, host map[string]any) {
	cli := ctHostCLI(t, "core", "inspect-json-core.101")
	ctHostCopy(t, cli, c, "root", "tree.json")
	var executables []string
	ctHostField(t, ctHostInput(t, cli), "executables", &executables)
	host["os"], host["executables"] = "darwin", executables
	exec := map[string]bool{}
	for _, p := range executables {
		exec[p] = true
	}
	tr := ctHostLoadTree(t, c.Dir)
	cols.CoreFiles = ctHostCore{tree: tr, exec: exec}
}

// --- cache -----------------------------------------------------------------------------

// ctHostCacheFile is one cache file in case.json: a path under the versioned
// root as the host sees it, its size (zero-filled) and mtime.
type ctHostCacheFile struct {
	Path  string `json:"path"`
	Size  int    `json:"size"`
	MTime string `json:"mtime"`
}

func ctHostCacheEntry(root, kind, key string) string {
	h := hex.EncodeToString(cache.Key([]byte(key)))
	return filepath.ToSlash(filepath.Join(root, kind, h[:2], h[2:]))
}

// ctHostCacheSeed is a cache with entries in several kinds, a leftover temp
// file and one kind with a single big entry.
func ctHostCacheSeed(root string) []ctHostCacheFile {
	return []ctHostCacheFile{
		{Path: ctHostCacheEntry(root, cache.KindDetect, "Slack.app"), Size: 2048, MTime: "2026-11-22T08:15:00Z"},
		{Path: ctHostCacheEntry(root, cache.KindDetect, "Zoom.app"), Size: 900, MTime: "2026-11-23T09:30:45Z"},
		{Path: ctHostCacheEntry(root, cache.KindDetect, "Xcode.app"), Size: 1_500_000, MTime: "2026-11-01T00:00:00Z"},
		{Path: ctHostCacheEntry(root, cache.KindToolchain, "toolchain"), Size: 12_345, MTime: "2026-11-23T09:59:00Z"},
		{Path: ctHostCacheEntry(root, cache.KindStorage, "storage-v2"), Size: 700, MTime: "2026-11-23T09:59:30Z"},
		{Path: filepath.ToSlash(filepath.Join(root, cache.KindStorage, "ab", ".tmp-123")), Size: 10, MTime: "2026-11-20T00:00:00Z"},
		{Path: ctHostCacheEntry(root, cache.KindHprof, "heap"), Size: 3 << 30, MTime: "2026-10-31T23:59:59Z"},
		{Path: ctHostCacheEntry(root, cache.KindClassify, "/usr/bin/java"), Size: 64, MTime: "2026-11-23T10:00:00Z"},
	}
}

// ctHostCacheSetup materializes files (sparse) under a scratch cache root that
// Go's os.UserCacheDir finds on any OS: XDG_CACHE_HOME on Linux, and on macOS
// $HOME/Library/Caches, a link to the same directory. The handler resolves its
// root itself, so the environment is what points it there.
func ctHostCacheSetup(env map[string]string, root string, files []ctHostCacheFile) func(*testing.T, contracttest.Case, *Collectors, *Server) {
	return func(t *testing.T, c contracttest.Case, _ *Collectors, _ *Server) {
		ctHostUTC(t)
		scratch := t.TempDir()
		xdg, home := filepath.Join(scratch, "xdg"), filepath.Join(scratch, "home")
		if err := os.MkdirAll(filepath.Join(home, "Library"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(xdg, filepath.Join(home, "Library", "Caches")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(xdg, 0o750); err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			p := filepath.Join(xdg, strings.TrimPrefix(f.Path, strings.TrimSuffix(root, "/spectra/v1")))
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				t.Fatal(err)
			}
			fh, err := os.Create(p) // #nosec G304 -- under t.TempDir
			if err != nil {
				t.Fatal(err)
			}
			if err := fh.Truncate(int64(f.Size)); err != nil {
				t.Fatal(err)
			}
			if err := fh.Close(); err != nil {
				t.Fatal(err)
			}
			at, err := time.Parse(time.RFC3339, f.MTime)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p, at, at); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("HOME", home)
		t.Setenv("XDG_CACHE_HOME", xdg)
		origDefault := cache.Default
		cache.Default = cache.NewRegistry()
		t.Cleanup(func() { cache.Default = origDefault })
		ctHostJSON(t, c, "env.json", env)
	}
}

// --- the cases ---------------------------------------------------------------------------

// ctHostAdd registers a host case; Setup fills host, which case.json records.
func ctHostAdd(name string, os hostos.Kind, requests []string, setup func(host map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server)) {
	host := map[string]any{}
	spec := ctMCPSpec{Requests: requests, OS: os, Host: host}
	if setup != nil {
		spec.Setup = setup(host)
	}
	ctMCPAddTool("tool-host-"+name, spec)
}

func init() {
	memory()
	system()
	power()
	storage()
	toolchainCases()
	coreCases()
	cacheCases()
}

func memory() {
	args := []string{`{}`, `null`, `[1]`, `"x"`}
	for _, m := range [][2]string{{"linux", "json-linux"}, {"linux-nopsi", "json-linux-nopsi"}} {
		ctHostAdd("memory-"+m[0], hostos.Linux, ctHostSession("memory", args...),
			func(h map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
				return ctHostMemoryLinux(m[1], h)
			})
	}
	for _, m := range [][2]string{{"darwin", "json-darwin"}, {"darwin-fallback", "json-darwin-fallback"}} {
		ctHostAdd("memory-"+m[0], hostos.Darwin, ctHostSession("memory", `{}`),
			func(h map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
				return ctHostMemoryDarwin(m[1], h)
			})
	}
	// A meminfo without MemTotal: an upstream error with no path in it.
	ctHostAdd("memory-no-memtotal", hostos.Linux, ctHostSession("memory", `{}`),
		func(h map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
			return ctHostMemoryLinux("linux-no-memtotal", h)
		})
	// A macOS build without the Mach readings (no cgo): memstate.ErrNotSupported, structured.
	ctHostAdd("memory-unsupported", hostos.Darwin, ctHostSession("memory", `{}`),
		func(h map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
			return func(_ *testing.T, _ contracttest.Case, cols *Collectors, _ *Server) {
				h["os"] = "darwin"
				cols.Memory = ctHostMemory(func() (memstate.MemoryState, error) { return memstate.MemoryState{}, memstate.ErrNotSupported })
			}
		})
}

func system() {
	for _, s := range []struct {
		name, cli string
		os        hostos.Kind
		args      []string
	}{
		{"darwin", "json-darwin", hostos.Darwin, []string{`{}`, `{"operation":"limits"}`, `{"operation":"limits","limit":99}`}},
		{"darwin-saturated", "json-darwin-saturated", hostos.Darwin, []string{`{}`}},
		{"darwin-partial", "json-darwin-partial", hostos.Darwin, []string{`{"operation":"limits"}`}},
		{"linux", "json-linux", hostos.Linux, []string{`{}`}},
		{"top", "json-darwin-top", hostos.Darwin, []string{`{"operation":"top"}`, `{"operation":"top","limit":2}`, `{"operation":"top","limit":-3}`, `{"operation":"limits"}`}},
	} {
		ctHostAdd("system-"+s.name, s.os, ctHostSession("system", s.args...),
			func(h map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
				return ctHostSystemSetup(s.cli, h)
			})
	}
	ctHostAdd("system-errors", hostos.Linux, ctHostSession("system", `{"operation":"bogus"}`, `{"limit":"3"}`, `{"operation":7}`, `[1]`, `{"limit":1.5}`), nil)
}

func power() {
	for _, p := range []struct{ name, cli string }{
		{"darwin", "json-darwin"},
		{"darwin-throttled", "json-darwin-battery-throttled"},
		{"darwin-no-battery", "json-darwin-no-battery"},
	} {
		args := []string{`{}`}
		if p.name == "darwin" {
			args = append(args, `{"operation":"state"}`)
		}
		ctHostAdd("power-"+p.name, hostos.Darwin, ctHostSession("power", args...),
			func(h map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
				return ctHostPowerSetup(p.cli, false, h)
			})
	}
	// On Linux the state comes from /sys/class/power_supply and energy sampling is unsupported.
	ctHostAdd("power-linux", hostos.Linux, ctHostSession("power", `{}`, `{"operation":"impact","pids":[1,2]}`),
		func(h map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
			return ctHostPowerSetup("json-linux-battery", true, h)
		})
	ctHostAdd("power-linux-ac", hostos.Linux, ctHostSession("power", `{"operation":"state"}`),
		func(h map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
			return ctHostPowerSetup("json-linux-ac-no-battery", false, h)
		})
	impact := func(h map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
		return ctHostImpactSetup("json-live-darwin", h)
	}
	ctHostAdd("power-impact-table", hostos.Darwin, ctHostSession("power", `{"operation":"impact"}`), impact)
	ctHostAdd("power-impact-pids", hostos.Darwin,
		ctHostSession("power", `{"operation":"impact","pids":[400,401,88,999],"duration_seconds":3,"limit":2}`), impact)
	ctHostAdd("power-errors", hostos.Linux,
		ctHostSession("power", `{"operation":"bogus"}`, `{"pids":"1"}`, `{"duration_seconds":"x"}`, `[]`, `{"operation":["state"]}`, `{"limit":2.5}`), nil)
}

func storage() {
	for _, s := range []struct {
		name, cli string
		os        hostos.Kind
		extra     bool
		args      []string
	}{
		{"darwin", "json-darwin", hostos.Darwin, true, []string{
			`{}`, `{"limit":2}`,
			`{"paths":["/Applications/Big.app","/Applications/Small & Co.app","/Users/user/Applications/Mine.app","/Applications/Missing.app"],"limit":3}`,
		}},
		{"darwin-empty-home", "json-darwin-empty-home", hostos.Darwin, false, []string{`{"limit":0}`}},
		{"linux", "json-linux", hostos.Linux, false, []string{`{}`, `{"limit":-1}`}},
	} {
		ctHostAdd("storage-"+s.name, s.os, ctHostSession("storage", s.args...),
			func(h map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
				return ctHostStorageSetup(s.cli, s.extra, h)
			})
	}
	ctHostAdd("storage-errors", hostos.Linux, ctHostSession("storage", `{"paths":"x"}`, `{"limit":"3"}`, `[]`, `{"paths":[1]}`), nil)
}

func toolchainCases() {
	darwin := ctHostSession("toolchain", `{}`, `{"operation":"scan","include_raw":true}`, `{"operation":"jdk"}`, `{"operation":"runtimes"}`,
		`{"operation":"build_tools"}`, `{"operation":"brew"}`)
	ctHostAdd("toolchain-darwin", hostos.Darwin, darwin,
		func(h map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
			return ctHostToolchainSetup("json-darwin", nil, h)
		})
	// One JDK major installed twice and a JAVA_HOME that is one of them: one signal.
	ctHostAdd("toolchain-linux", hostos.Linux,
		ctHostSession("toolchain", `{"operation":"drift"}`, `{"operation":"drift","include_raw":true}`, `{"operation":"jdk"}`, `{"operation":"scan"}`),
		func(h map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
			return ctHostToolchainSetup("json-linux", nil, h)
		})
	ctHostAdd("toolchain-java-home", hostos.Linux,
		ctHostSession("toolchain", `{"operation":"drift"}`, `{"operation":"drift","include_raw":true}`),
		func(h map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
			return ctHostToolchainSetup("json-linux", map[string]string{"JAVA_HOME": "/opt/missing/jdk"}, h)
		})
	// Nothing installed: the empty lists are nil in Go, so they marshal as null.
	ctHostAdd("toolchain-empty", hostos.Darwin,
		ctHostSession("toolchain", `{}`, `{"operation":"jdk"}`, `{"operation":"runtimes"}`, `{"operation":"build_tools"}`, `{"operation":"brew"}`,
			`{"operation":"drift"}`, `{"operation":"nope"}`),
		func(h map[string]any) func(*testing.T, contracttest.Case, *Collectors, *Server) {
			return ctHostToolchainSetup("json-empty", nil, h)
		})
	ctHostAdd("toolchain-errors", hostos.Linux, ctHostSession("toolchain", `{"include_raw":"yes"}`, `[1]`, `{"operation":3}`), nil)
}

func coreCases() {
	ctHostAdd("core", hostos.Darwin, ctHostSession("core",
		`{"path":"/cores/core.101"}`,
		`{"path":"/cores/core.103","executable":"/explicit/java"}`,
		`{"path":"/cores/My Core","executable":"/Users/user/My JDK/bin/java"}`,
		`{"path":"/cores/core.104"}`,
		`{"path":"/cores/core.108"}`,
		`{"path":"/cores/core.109"}`,
		`{}`,
		`{"path":""}`,
		`{"path":"/cores/core.none"}`,
		`{"path":"/cores/core.dir"}`,
		`{"path":5}`,
		`{"path":"/cores/core.101","executable":["x"]}`,
	), ctHostCoreSetup)
}

func cacheCases() {
	linuxRoot := "/home/user/.cache/spectra/v1"
	linuxEnv := map[string]string{"HOME": "/home/user"}
	linuxFiles := ctHostCacheSeed(linuxRoot)
	ctMCPAddTool("tool-host-cache-linux", ctMCPSpec{
		Requests: ctHostSession("cache",
			`{}`, `{"operation":"stats"}`, `{"operation":"clear","kind":"detect"}`, `{"operation":"stats"}`,
			`{"operation":"clear","kind":"bogus"}`, `{"operation":"clear"}`, `{"operation":"stats"}`,
			`{"operation":"purge"}`, `{"operation":9}`, `[]`),
		OS:    hostos.Linux,
		Host:  map[string]any{"os": "linux", "files": linuxFiles},
		Setup: ctHostCacheSetup(linuxEnv, linuxRoot, linuxFiles),
	})
	darwinRoot := "/Users/user/Library/Caches/spectra/v1"
	darwinFiles := ctHostCacheSeed(darwinRoot)
	ctMCPAddTool("tool-host-cache-darwin", ctMCPSpec{
		Requests: ctHostSession("cache", `{"operation":"stats"}`, `{"operation":"clear","kind":"seal"}`, `{"operation":"clear","kind":"hprof"}`, `{"operation":"stats"}`),
		OS:       hostos.Darwin,
		Host:     map[string]any{"os": "darwin", "files": darwinFiles},
		Setup:    ctHostCacheSetup(map[string]string{"HOME": "/Users/user"}, darwinRoot, darwinFiles),
	})
}
