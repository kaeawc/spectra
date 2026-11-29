package mcp

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/clock"
	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/detect"
	"github.com/kaeawc/spectra/internal/fsutil"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/idgen"
	"github.com/kaeawc/spectra/internal/jvm"
	"github.com/kaeawc/spectra/internal/memstate"
	"github.com/kaeawc/spectra/internal/netstate"
	"github.com/kaeawc/spectra/internal/plistread"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/services"
	"github.com/kaeawc/spectra/internal/snapshot"
	"github.com/kaeawc/spectra/internal/storagestate"
	"github.com/kaeawc/spectra/internal/store"
	"github.com/kaeawc/spectra/internal/sysinfo"
	"github.com/kaeawc/spectra/internal/syslimits"
	"github.com/kaeawc/spectra/internal/timemachine"
	"github.com/kaeawc/spectra/internal/toolchain"
	"github.com/kaeawc/spectra/internal/updates"
)

// The apps tool cases (process, inspect_app, snapshot) run the real Go package
// functions (process.CollectAll, detect.DetectWith, snapshot.Build, the store)
// over fixtures copied from the CLI recorders in cmd/spectra/contract_*_test.go,
// so the Rust replay (crates/mcp/tests/tools_apps.rs) builds the same Ctx the
// matching CLI cases use (crates/cli/tests/contract.rs).

// ctAppsTimeMachinePrefs is contractTMPrefs.
const ctAppsTimeMachinePrefs = "/Library/Preferences/com.apple.TimeMachine.plist"

// ---- copied from contract_tree_test.go
// ctAppsNode is one path of a fixture tree. A git checkout cannot hold what a disk
// walk reports (a sparse file's blocks, a second hard link, an empty or
// unreadable directory, a time stamp), so a case's tree is a manifest
// (tree.json) that the Go collectors read through a fsutil.ReadFS and the Rust
// replay serves through spectra_contract::TreeFs.
type ctAppsNode struct {
	Path      string `json:"path"`
	Type      string `json:"type"` // dir | file | symlink
	Size      int64  `json:"size,omitempty"`
	Blocks    int64  `json:"blocks,omitempty"`
	Nlink     int64  `json:"nlink,omitempty"`
	Dev       int64  `json:"dev,omitempty"`
	Ino       int64  `json:"ino,omitempty"`
	MTime     int64  `json:"mtime,omitempty"`
	MTimeNsec int64  `json:"mtime_nsec,omitempty"`
	Target    string `json:"target,omitempty"`
	// Denied is a directory that cannot be listed or a file that cannot be read.
	Denied bool `json:"denied,omitempty"`
}

const ctAppsMTime = 1_780_000_000

// ctAppsTree is a fixture filesystem: the manifest, the working directory, and the
// bytes of the files that are read (not just sized).
type ctAppsTree struct {
	cwd     string
	nodes   map[string]*ctAppsNode
	content map[string]string
	nextIno int64
}

func newCtAppsTree(cwd string) *ctAppsTree {
	return &ctAppsTree{cwd: cwd, nodes: map[string]*ctAppsNode{}, content: map[string]string{}, nextIno: 100}
}

func (t *ctAppsTree) add(n ctAppsNode) *ctAppsNode {
	n.Path = path.Clean(n.Path)
	if n.Dev == 0 {
		n.Dev = 1
	}
	if n.Ino == 0 {
		t.nextIno++
		n.Ino = t.nextIno
	}
	if n.MTime == 0 {
		n.MTime = ctAppsMTime
	}
	t.ensureParents(n.Path)
	t.nodes[n.Path] = &n
	return &n
}

func (t *ctAppsTree) ensureParents(p string) {
	for d := path.Dir(p); d != "/" && d != "."; d = path.Dir(d) {
		if _, ok := t.nodes[d]; ok {
			return
		}
		t.nextIno++
		t.nodes[d] = &ctAppsNode{Path: d, Type: "dir", Blocks: 8, Dev: 1, Ino: t.nextIno, MTime: ctAppsMTime}
	}
}

func (t *ctAppsTree) dir(p string) *ctAppsNode {
	return t.add(ctAppsNode{Path: p, Type: "dir", Blocks: 8})
}

// file adds a regular file whose allocation is its size rounded up to 4 KiB.
func (t *ctAppsTree) file(p string, size int64) *ctAppsNode {
	return t.add(ctAppsNode{Path: p, Type: "file", Size: size, Blocks: (size + 4095) / 4096 * 8})
}

// sparse adds a file that allocates less than its length.
func (t *ctAppsTree) sparse(p string, size, blocks int64) *ctAppsNode {
	return t.add(ctAppsNode{Path: p, Type: "file", Size: size, Blocks: blocks})
}

func (t *ctAppsTree) link(p, target string) *ctAppsNode {
	return t.add(ctAppsNode{Path: p, Type: "symlink", Size: int64(len(target)), Target: target})
}

// hardlink adds a second name for the file at orig.
func (t *ctAppsTree) hardlink(p, orig string) *ctAppsNode {
	o := t.nodes[orig]
	o.Nlink = 2
	n := *o
	n.Path = p
	t.ensureParents(n.Path)
	t.nodes[n.Path] = &n
	return &n
}

// text adds a file whose content is read.
func (t *ctAppsTree) text(p, content string) *ctAppsNode {
	t.content[path.Clean(p)] = content
	return t.file(p, int64(len(content)))
}

// write stores the manifest as tree.json and the file contents under root/.
func (t *ctAppsTree) write(tb *testing.T, c contracttest.Case) {
	tb.Helper()
	names := make([]string, 0, len(t.nodes))
	for name := range t.nodes {
		names = append(names, name)
	}
	sort.Strings(names)
	nodes := make([]ctAppsNode, 0, len(names))
	for _, name := range names {
		nodes = append(nodes, *t.nodes[name])
	}
	b, err := json.MarshalIndent(map[string]any{"cwd": t.cwd, "nodes": nodes}, "", "  ")
	if err != nil {
		tb.Fatal(err)
	}
	ctAppsCaseFile(tb, c, "tree.json", append(b, '\n'))
	if len(t.content) > 0 {
		files := make(map[string]string, len(t.content))
		for p, s := range t.content {
			files[strings.TrimPrefix(p, "/")] = s
		}
		ctAppsCaseRoot(tb, c, files)
	}
}

// ctAppsCaseFile writes (or checks) one file of a case, following contracttest's
// -contract-update rule.
func ctAppsCaseFile(tb testing.TB, c contracttest.Case, name string, content []byte) {
	tb.Helper()
	p := filepath.Join(c.Dir, name)
	if *contracttest.Update {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			tb.Fatal(err)
		}
		if err := os.WriteFile(p, content, 0o600); err != nil {
			tb.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(p) // #nosec G304 -- path is under contract/cases
	if err != nil {
		tb.Fatalf("%s: %v (write it with -contract-update)", p, err)
	}
	if string(got) != string(content) {
		tb.Fatalf("%s no longer matches the Go build; rewrite it with -contract-update and port the change to Rust", p)
	}
}

// ctAppsFS serves a ctAppsTree as a fsutil.ReadFS.
type ctAppsFS struct{ t *ctAppsTree }

// abs resolves a relative path against the working directory, as the kernel does.
func (f ctAppsFS) abs(p string) string {
	if strings.HasPrefix(p, "/") {
		return path.Clean(p)
	}
	return path.Join(f.t.cwd, p)
}

func (f ctAppsFS) node(p string) (*ctAppsNode, bool) {
	n, ok := f.t.nodes[f.abs(p)]
	return n, ok
}

func ctAppsPathErr(op, p string, errno syscall.Errno) error {
	return &fs.PathError{Op: op, Path: p, Err: errno}
}

func (f ctAppsFS) Lstat(p string) (os.FileInfo, error) {
	n, ok := f.node(p)
	if !ok {
		return nil, ctAppsPathErr("lstat", p, syscall.ENOENT)
	}
	return ctAppsInfo{n}, nil
}

// follow resolves symlinks (targets are absolute) as stat and open do.
func (f ctAppsFS) follow(p string) (*ctAppsNode, bool) {
	cur := f.abs(p)
	for range 40 {
		n, ok := f.t.nodes[cur]
		if !ok {
			return nil, false
		}
		if n.Type != "symlink" {
			return n, true
		}
		cur = n.Target
	}
	return nil, false
}

func (f ctAppsFS) Stat(p string) (os.FileInfo, error) {
	n, ok := f.follow(p)
	if !ok {
		return nil, ctAppsPathErr("stat", p, syscall.ENOENT)
	}
	return ctAppsInfo{n}, nil
}

func (f ctAppsFS) ReadFile(p string) ([]byte, error) {
	if n, ok := f.t.nodes[path.Clean(p)]; ok && n.Denied && n.Type == "file" {
		return nil, ctAppsPathErr("open", p, syscall.EACCES)
	}
	s, ok := f.t.content[path.Clean(p)]
	if !ok {
		return nil, ctAppsPathErr("open", p, syscall.ENOENT)
	}
	return []byte(s), nil
}

func (f ctAppsFS) entries(p string) ([]os.DirEntry, error) {
	n, ok := f.follow(p)
	if !ok {
		return nil, ctAppsPathErr("open", p, syscall.ENOENT)
	}
	if n.Denied {
		return nil, ctAppsPathErr("open", p, syscall.EACCES)
	}
	if n.Type != "dir" {
		return nil, ctAppsPathErr("readdirent", p, syscall.ENOTDIR)
	}
	prefix := n.Path + "/"
	if n.Path == "/" {
		prefix = "/"
	}
	var out []os.DirEntry
	for name, c := range f.t.nodes {
		rest, ok := strings.CutPrefix(name, prefix)
		if ok && rest != "" && !strings.Contains(rest, "/") {
			out = append(out, fs.FileInfoToDirEntry(ctAppsInfo{c}))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

func (f ctAppsFS) ReadDir(p string) ([]os.DirEntry, error) { return f.entries(p) }

type ctAppsDir struct {
	entries []os.DirEntry
	pos     int
}

func (d *ctAppsDir) ReadDir(n int) ([]fs.DirEntry, error) {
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

func (*ctAppsDir) Close() error { return nil }

func (f ctAppsFS) OpenDir(p string) (fsutil.DirHandle, error) {
	entries, err := f.entries(p)
	if err != nil {
		return nil, err
	}
	return &ctAppsDir{entries: entries}, nil
}

func (f ctAppsFS) Getwd() (string, error) { return f.t.cwd, nil }

// EvalSymlinks is filepath.EvalSymlinks over the tree (Go's walkSymlinks).
func (f ctAppsFS) EvalSymlinks(p string) (string, error) {
	dest := ""
	if strings.HasPrefix(p, "/") {
		dest = "/"
	}
	links := 0
	for start, end := len(dest), 0; start < len(p); start = end {
		for start < len(p) && p[start] == '/' {
			start++
		}
		end = start
		for end < len(p) && p[end] != '/' {
			end++
		}
		comp := p[start:end]
		switch comp {
		case "":
			return path.Clean(dest), nil
		case ".":
		case "..":
			dest = ctAppsParent(dest)
		default:
			if len(dest) > 0 && !strings.HasSuffix(dest, "/") {
				dest += "/"
			}
			dest += comp
			n, ok := f.node(dest)
			if !ok {
				return "", ctAppsPathErr("lstat", dest, syscall.ENOENT)
			}
			if n.Type != "symlink" {
				if n.Type != "dir" && end < len(p) {
					return "", syscall.ENOTDIR
				}
				continue
			}
			if links++; links > 255 {
				return "", errors.New("EvalSymlinks: too many links")
			}
			p = n.Target + p[end:]
			if strings.HasPrefix(n.Target, "/") {
				dest = "/"
			} else if i := strings.LastIndex(dest, "/"); i > 0 {
				dest = dest[:i]
			} else if i == 0 {
				dest = "/"
			} else {
				dest = ""
			}
			end = 0
		}
	}
	return path.Clean(dest), nil
}

// ctAppsParent drops the last element of a resolved path.
func ctAppsParent(dest string) string {
	if i := strings.LastIndex(dest, "/"); i > 0 {
		return dest[:i]
	} else if i == 0 {
		return "/"
	}
	return ".."
}

// ctAppsInfo is a node as an os.FileInfo whose Sys carries the Stat_t the walkers read.
type ctAppsInfo struct{ n *ctAppsNode }

func (i ctAppsInfo) Name() string {
	if i.n.Path == "/" {
		return "/"
	}
	return path.Base(i.n.Path)
}
func (i ctAppsInfo) Size() int64 { return i.n.Size }
func (i ctAppsInfo) Mode() fs.FileMode {
	switch i.n.Type {
	case "dir":
		return fs.ModeDir | 0o755
	case "symlink":
		return fs.ModeSymlink | 0o777
	}
	return 0o644
}
func (i ctAppsInfo) ModTime() time.Time { return time.Unix(i.n.MTime, i.n.MTimeNsec) }
func (i ctAppsInfo) IsDir() bool        { return i.n.Type == "dir" }
func (i ctAppsInfo) Sys() any {
	var st syscall.Stat_t
	ctAppsSetNum(&st.Blocks, i.n.Blocks)
	ctAppsSetNum(&st.Nlink, max(i.n.Nlink, 1))
	ctAppsSetNum(&st.Dev, i.n.Dev)
	ctAppsSetNum(&st.Ino, i.n.Ino)
	return &st
}

// ctAppsSetNum stores v in a Stat_t field whose width and signedness differ per OS.
func ctAppsSetNum[T ~int16 | ~int32 | ~int64 | ~uint16 | ~uint32 | ~uint64](p *T, v int64) { *p = T(v) }

// ---- copied from contract_memory_test.go
// ctAppsCaseRoot writes (or checks) files under the case's root/ tree, the
// filesystem the Rust replay serves at absolute paths, and returns its path.
func ctAppsCaseRoot(t *testing.T, c contracttest.Case, files map[string]string) string {
	t.Helper()
	root := filepath.Join(c.Dir, "root")
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		path := filepath.Join(root, filepath.FromSlash(name))
		if *contracttest.Update {
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := fsutil.WriteFileAtomic(path, []byte(files[name]), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path) // #nosec G304 -- path is under contract/cases
		if err != nil {
			t.Fatalf("%s: %v (write it with -contract-update)", path, err)
		}
		if string(got) != files[name] {
			t.Fatalf("%s no longer matches the test fixture; rewrite it with -contract-update", path)
		}
	}
	return root
}

const ctAppsLinuxMeminfo = `MemTotal:        4000000 kB
MemFree:         1000000 kB
MemAvailable:    3000000 kB
Buffers:           50000 kB
Cached:          2000000 kB
Active:          1100000 kB
Inactive:        1500000 kB
Active(file):    1000000 kB
Inactive(file):  1000000 kB
Unevictable:           4 kB
SwapTotal:       2000000 kB
SwapFree:        1500000 kB
Zswap:            100000 kB
Zswapped:         300000 kB
AnonPages:        400000 kB
HugePages_Total:       0
`

// ---- copied from contract_power_test.go
// ctAppsCmdRunner is a collector-shaped runner (sysinfo.CmdRunner,
// powerlog.Runner) over a recorder: a non-zero exit is "exit status N", as
// proc.BoundedOutput reports it.
func ctAppsCmdRunner(rec *contracttest.Recorder) func(string, ...string) ([]byte, error) {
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

// ---- copied from contract_inspect_test.go
const (
	ctAppsInspectHome = "/Users/user"
	ctAppsInspectTCC  = "SELECT hex(client), hex(service) FROM access WHERE auth_value >= 2 AND typeof(client) = 'text';"
	ctAppsInspectPS   = "pid=,rss=,lstart=,comm="
	ctAppsInspectELF  = "\x7fELF placeholder"
)

// ctAppsDetectFS is a ctAppsTree as detect's filesystem: ctAppsFS plus streaming opens of
// the files whose content the tree holds.
type ctAppsDetectFS struct{ ctAppsFS }

type ctAppsFile struct{ *bytes.Reader }

func (ctAppsFile) Close() error { return nil }

func (f ctAppsDetectFS) Open(p string) (detect.File, error) {
	b, err := f.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return ctAppsFile{bytes.NewReader(b)}, nil
}

var _ io.ReaderAt = ctAppsFile{}

// ctAppsApp is one synthetic bundle under /Applications.
type ctAppsApp struct {
	name  string
	info  map[string]any    // Info.plist keys besides CFBundleExecutable
	noExe bool              // no CFBundleExecutable
	exe   string            // main executable content
	files map[string]string // bundle-relative files with content
	sized map[string]int64  // bundle-relative files known by size only
	dirs  []string          // bundle-relative directories
	otool map[string]string // bundle-relative binary -> linked libraries, one per line
	arch  string            // `file` output after "<exe>: "
	sign  string            // codesign -dv stderr; "" is unsigned
	ents  string            // codesign entitlements XML; "" fails
	// verify is the `codesign --verify` answer; nil is not scripted.
	verify *proc.Result
	spctl  *proc.Result
	plists map[string]map[string]any // bundle-relative plist -> plutil json
	xml    string                    // plutil xml1 of Info.plist
}

func (a ctAppsApp) path() string { return "/Applications/" + a.name + ".app" }

const (
	ctAppsCDHash     = "0123456789abcdef0123456789abcdef01234567"
	ctAppsTeam       = "ABCDE12345"
	ctAppsSignFlags  = "CodeDirectory v=20500 size=1234 flags=0x10000(runtime) hashes=28+7 location=embedded\n"
	ctAppsSignHeader = "Executable=%s/Contents/MacOS/main\nIdentifier=%s\nFormat=app bundle with Mach-O universal (x86_64 arm64)\n"
)

func ctAppsSigned(app, id string, flags string, authorities []string, stapled bool) string {
	var b strings.Builder
	b.WriteString(strings.ReplaceAll(strings.ReplaceAll(ctAppsSignHeader, "%s/", app+"/"), "Identifier=%s", "Identifier="+id))
	b.WriteString(flags)
	b.WriteString("Hash type=sha256 size=32\nCDHash=" + ctAppsCDHash + "\nSignature size=9000\n")
	for _, a := range authorities {
		b.WriteString("Authority=" + a + "\n")
	}
	if stapled {
		b.WriteString("Notarization Ticket=stapled\n")
	}
	b.WriteString("TeamIdentifier=" + ctAppsTeam + "\nSealed Resources version=2 rules=13 files=120\nInternal requirements count=1 size=200\n")
	return b.String()
}

func ctAppsDevID(app, id string, stapled bool) string {
	return ctAppsSigned(app, id, ctAppsSignFlags, []string{"Developer ID Application: Example Corp (" + ctAppsTeam + ")", "Developer ID Certification Authority", "Apple Root CA"}, stapled)
}

func ctAppsEntitlements(keys ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>`)
	for _, k := range keys {
		if strings.HasPrefix(k, "<") {
			b.WriteString(k)
			continue
		}
		b.WriteString("<key>" + k + "</key><true/>")
	}
	b.WriteString("</dict></plist>")
	return b.String()
}

func ctAppsOtool(path, libs string) string {
	var b strings.Builder
	b.WriteString(path + ":\n")
	for _, l := range strings.Split(strings.TrimSpace(libs), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			b.WriteString("\t" + l + " (compatibility version 1.0.0, current version 1.0.0)\n")
		}
	}
	return b.String()
}

func ctAppsRust(n int) string { return strings.Repeat("core::panicking::panic_fmt\n", n) }

// ctAppsInspectApps are the bundles: one per framework layer detect
// classifies, plus the metadata, signing and sub-detection shapes.
func ctAppsInspectApps() []ctAppsApp {
	devIDVerified := &proc.Result{}
	return []ctAppsApp{
		{
			name: "Chatter",
			info: map[string]any{
				"CFBundleIdentifier": "com.chatter.desktop", "CFBundleShortVersionString": "4.41.0", "CFBundleVersion": "441000",
				"NSMicrophoneUsageDescription": "Chatter uses the microphone for calls.", "NSCameraUsageDescription": "Chatter uses the camera for video <calls> & more.",
				"LSMinimumSystemVersion": "11.0", "NSHighResolutionCapable": true,
			},
			exe: "launcher https://updates.chatter.example/check?x=1 https://www.w3.org/2000/svg",
			files: map[string]string{
				"Contents/Resources/app.asar": strings.Repeat("x", 300) + "https://API.Chatter.example/v1 http://cdn.chatter-static.example/a.js https://json-schema.org/draft",
				"Contents/Resources/app.asar.unpacked/node_modules/node-pty/package.json":                                        `{"name":"node-pty","version":"1.0.0"}`,
				"Contents/Resources/app.asar.unpacked/node_modules/node-pty/build/Release/pty.node":                              "native addon",
				"Contents/Resources/app.asar.unpacked/node_modules/keytar/package.json":                                          `{"name":"keytar","version":"7.9.0"}`,
				"Contents/Resources/app.asar.unpacked/node_modules/keytar/build/Release/keytar.node":                             "native addon",
				"Contents/Resources/app.asar.unpacked/node_modules/keytar/build/Release/libKeytarSwift.dylib":                    "sidecar",
				"Contents/Resources/app.asar.unpacked/node_modules/keytar/keytar.node.dSYM/Contents/Resources/DWARF/keytar.node": "debug",
				"Contents/Resources/app.asar.unpacked/node_modules/rustmod/package.json":                                         `{"name":"rustmod"}`,
				"Contents/Resources/app.asar.unpacked/node_modules/rustmod/index.node":                                           "rust addon",
				"Contents/Resources/app.asar.unpacked/node_modules/rustmod/librustmod_core.dylib":                                ctAppsRust(60),
				"Contents/Resources/app.asar.unpacked/node_modules/@scope/pkg/index.js":                                          "module.exports = 1",
				"Contents/Resources/app/node_modules/plain/plain.node":                                                           "plain",
			},
			dirs: []string{
				"Contents/Frameworks/Electron Framework.framework", "Contents/Frameworks/Squirrel.framework", "Contents/Frameworks/Mantle.framework",
				"Contents/Frameworks/Chatter Helper.app", "Contents/Frameworks/Chatter Helper (GPU).app", "Contents/Frameworks/Chatter Helper (Renderer).app",
			},
			plists: map[string]map[string]any{
				"Contents/Frameworks/Electron Framework.framework/Resources/Info.plist": {"CFBundleVersion": "31.2.0"},
			},
			otool: map[string]string{
				"Contents/MacOS/main": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n@rpath/Electron Framework.framework/Electron Framework",
				"Contents/Resources/app.asar.unpacked/node_modules/node-pty/build/Release/pty.node":  "/usr/lib/libc++.1.dylib\n/usr/lib/libSystem.B.dylib",
				"Contents/Resources/app.asar.unpacked/node_modules/keytar/build/Release/keytar.node": "@rpath/libKeytarSwift.dylib\n@rpath/libMissing.dylib\n/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/System/Library/Frameworks/Combine.framework/Versions/A/Combine",
				"Contents/Resources/app.asar.unpacked/node_modules/rustmod/index.node":               "@rpath/librustmod_core.dylib\n/usr/lib/libSystem.B.dylib",
			},
			arch:   "Mach-O universal binary with 2 architectures: [x86_64:Mach-O 64-bit executable x86_64] [arm64]",
			sign:   ctAppsDevID("/Applications/Chatter.app", "com.chatter.desktop", true),
			ents:   ctAppsEntitlements("com.apple.security.cs.allow-jit", "com.apple.security.network.client", "com.apple.security.device.audio-input", "com.apple.security.cs.disable-library-validation", "com.apple.security.files.user-selected.read-write"),
			verify: devIDVerified,
			spctl:  &proc.Result{ExitCode: 0, Stderr: []byte("/Applications/Chatter.app: accepted\nsource=Notarized Developer ID\norigin=Developer ID Application: Example Corp (" + ctAppsTeam + ")\n")},
		},
		{
			name: "Notes Pro",
			info: map[string]any{
				"CFBundleIdentifier": "com.notespro.mac", "CFBundleShortVersionString": "2.0", "CFBundleVersion": "2.0",
				"SUFeedURL": "https://notespro.example/appcast.xml?a=1&b=2", "NSAppleEventsUsageDescription": "Automate Notes.",
				"NSLocationUsageDescription": 7,
			},
			exe:  "swift app",
			dirs: []string{"Contents/Frameworks/Sparkle.framework", "Contents/XPCServices/Renderer.xpc", "Contents/XPCServices/Indexer.xpc", "Contents/PlugIns/Share.appex", "Contents/PlugIns/Widget.appex"},
			otool: map[string]string{"Contents/MacOS/main": `/System/Library/Frameworks/SwiftUI.framework/Versions/A/SwiftUI
/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit
/System/Library/Frameworks/AppIntents.framework/Versions/A/AppIntents
/System/Library/Frameworks/ScreenCaptureKit.framework/Versions/A/ScreenCaptureKit
/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/SkyLight
/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation
@rpath/Sparkle.framework/Versions/B/Sparkle
/usr/lib/swift/libswiftCore.dylib
/usr/lib/swift/libswiftFoundation.dylib
/usr/lib/swift/libswiftCore.dylib
/usr/lib/libSystem.B.dylib`},
			arch: "Mach-O 64-bit executable arm64",
			sign: ctAppsDevID("/Applications/Notes Pro.app", "com.notespro.mac", false),
			ents: ctAppsEntitlements("com.apple.security.app-sandbox", "com.apple.security.network.client", "<key>com.apple.security.device.camera</key><false/>",
				"<key>com.apple.security.application-groups</key>\n<array>\n\t<string>group.com.notespro.shared</string>\n\t<string> ABCDE12345.com.notespro </string>\n\t<string>group.com.notespro.shared</string>\n</array>"),
		},
		{
			name: "Ledger",
			info: map[string]any{"CFBundleIdentifier": "com.ledger.books", "CFBundleShortVersionString": "5.1", "CFBundleVersion": "510"},
			dirs: []string{"Contents/_MASReceipt"},
			files: map[string]string{
				"Contents/_MASReceipt/receipt": "receipt",
			},
			otool:  map[string]string{"Contents/MacOS/main": "/System/Library/Frameworks/Cocoa.framework/Versions/A/Cocoa\n/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation\n/usr/lib/libobjc.A.dylib"},
			arch:   "Mach-O universal binary with 2 architectures: [x86_64:Mach-O 64-bit executable x86_64] [arm64]",
			sign:   ctAppsSigned("/Applications/Ledger.app", "com.ledger.books", "CodeDirectory v=20400 size=1234 flags=0x0(none) hashes=28+7 location=embedded\n", []string{"Apple Mac OS Application Signing", "Apple Worldwide Developer Relations Certification Authority", "Apple Root CA"}, false),
			ents:   ctAppsEntitlements("com.apple.security.app-sandbox", "com.apple.security.automation.apple-events", "<key>com.apple.security.temporary-exception.apple-events</key><array><string>com.apple.mail</string></array>"),
			verify: &proc.Result{ExitCode: 1, Stderr: []byte("/Applications/Ledger.app: resource fork, Finder information, or similar detritus not allowed\nIn subcomponent: /Applications/Ledger.app/Contents/Frameworks/X.framework\n")},
			xml: `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDocumentTypes</key>
	<array>
		<dict>
			<key>CFBundleTypeExtensions</key>
			<array>
				<string>ledger</string>
				<string>ldg</string>
				<string>ledger</string>
			</array>
			<key>CFBundleTypeName</key>
			<string>Ledger Book</string>
			<key>CFBundleTypeRole</key>
			<string>Editor</string>
		</dict>
		<dict>
			<key>CFBundleTypeName</key>
			<string> CSV &amp; Text </string>
			<key>CFBundleTypeRole</key>
			<string>Viewer</string>
		</dict>
		<dict>
			<key>LSItemContentTypes</key>
			<array>
				<string>public.data</string>
			</array>
		</dict>
	</array>
	<key>CFBundleExecutable</key>
	<string>main</string>
	<key>CFBundleURLTypes</key>
	<array>
		<dict>
			<key>CFBundleURLName</key>
			<string>Ledger</string>
			<key>CFBundleURLSchemes</key>
			<array>
				<string>ledger</string>
				<string>ledger-sync</string>
			</array>
		</dict>
	</array>
	<key>NSMainNibFile</key>
	<string>MainMenu</string>
	<key>NSPrincipalClass</key>
	<string>NSApplication</string>
	<key>NSServices</key>
	<array>
		<dict>
			<key>NSMenuItem</key>
			<dict>
				<key>default</key>
				<string>Import to Ledger</string>
			</dict>
			<key>NSMessage</key>
			<string>importText</string>
			<key>NSPortName</key>
			<string>Ledger</string>
		</dict>
		<dict>
			<key>NSMessage</key>
			<string>quickEntry</string>
		</dict>
	</array>
</dict>
</plist>
`,
		},
		{
			name:  "WebShell",
			files: map[string]string{"Contents/Resources/web/index.html": "<html></html>"},
			otool: map[string]string{"Contents/MacOS/main": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit"},
			arch:  "Mach-O 64-bit executable x86_64",
			sign:  "Executable=/Applications/WebShell.app/Contents/MacOS/main\nIdentifier=main\nCodeDirectory v=20400 size=500 flags=0x2(adhoc) hashes=10+2 location=embedded\nCDHash=" + ctAppsCDHash + "\nSignature=adhoc\nTeamIdentifier=not set\n",
		},
		{
			name: "Pixelate",
			info: map[string]any{"CFBundleIdentifier": "io.pixelate.app", "CFBundleShortVersionString": "1.6.0", "CFBundleVersion": "1.6.0"},
			exe:  ctAppsRust(120) + "RUST_BACKTRACE",
			files: map[string]string{
				"Contents/Resources/tauri.conf.json": `{"package":{"productName":"Pixelate","version":"1.6.0"}}`,
			},
			otool:  map[string]string{"Contents/MacOS/main": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit\n/System/Library/Frameworks/Metal.framework/Versions/A/Metal\n/System/Library/Frameworks/Security.framework/Versions/A/Security\n/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"},
			arch:   "Mach-O 64-bit executable arm64",
			sign:   ctAppsDevID("/Applications/Pixelate.app", "io.pixelate.app", true),
			verify: &proc.Result{ExitCode: 1, Stderr: []byte("/Applications/Pixelate.app: a sealed resource is missing or invalid\nfile modified: /Applications/Pixelate.app/Contents/Resources/icon.icns\n")},
			spctl:  &proc.Result{ExitCode: 3, Stderr: []byte("/Applications/Pixelate.app: rejected\nsource=Notarized Developer ID\n")},
		},
		{
			name:   "Raycastish",
			info:   map[string]any{"CFBundleIdentifier": "com.raycastish.app"},
			exe:    ctAppsRust(150),
			files:  map[string]string{"Contents/Resources/tauri.conf.json5": `{"version":"2.2.0"}`},
			arch:   "Mach-O 64-bit executable arm64",
			sign:   ctAppsSigned("/Applications/Raycastish.app", "com.raycastish.app", ctAppsSignFlags, []string{"Software Signing", "Apple Code Signing Certification Authority", "Apple Root CA"}, false),
			verify: &proc.Result{ExitCode: 1, Stderr: []byte("/Applications/Raycastish.app: code has no resources but signature indicates they must be present\n")},
			spctl:  &proc.Result{ExitCode: 1, Stderr: []byte("/Applications/Raycastish.app: a sealed resource is missing or invalid\n")},
		},
		{
			name:  "Wailsy",
			exe:   "\xff Go buildinf:\x08\x02 github.com/wailsapp/wails/v2/pkg/application",
			otool: map[string]string{"Contents/MacOS/main": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit"},
			arch:  "Mach-O 64-bit executable x86_64",
			sign:  "/Applications/Wailsy.app: code object is not signed at all\n",
		},
		{
			name:  "Ollamaish",
			exe:   "\xff Go buildinf:\x08\x02 github.com/ollamaish/app",
			otool: map[string]string{"Contents/MacOS/main": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit"},
			arch:  "Mach-O 64-bit executable arm64",
		},
		{
			name: "GoTool",
			exe:  "\xff Go buildinf: plain go",
			arch: "Mach-O 64-bit executable arm64",
		},
		{
			name: "Composer",
			info: map[string]any{"CFBundleIdentifier": "org.example.composer"},
			files: map[string]string{
				"Contents/runtime/Contents/Home/lib/server/libjvm.dylib": "jvm",
				"Contents/app/libskiko-macos-arm64.dylib":                "skiko",
				"Contents/app/composer.jar":                              "jar",
				"Contents/app/kotlin-stdlib.jar":                         "jar",
			},
			otool: map[string]string{"Contents/MacOS/main": "/System/Library/Frameworks/Cocoa.framework/Versions/A/Cocoa"},
		},
		{
			name: "Analyzer",
			files: map[string]string{
				"Contents/Eclipse/plugins/liba.jar": "", "Contents/Eclipse/plugins/libb.jar": "", "Contents/Eclipse/plugins/libc.jar": "",
				"Contents/Eclipse/plugins/libd.jar": "", "Contents/Eclipse/plugins/libe.jar": "", "Contents/Eclipse/plugins/libf.jar": "",
				"Contents/Eclipse/plugins/org.eclipse.osgi_3.18.jar": "",
			},
		},
		{
			name:  "Installer4",
			dirs:  []string{"Contents/jre"},
			files: map[string]string{"Contents/Resources/app/.install4j/i4jruntime.jar": ""},
		},
		{
			name:  "NetBeansy",
			dirs:  []string{"Contents/PlugIns/jdk"},
			files: map[string]string{"Contents/Resources/netbeans/lib/org-netbeans-core.jar": ""},
		},
		{
			name:  "SwingApp",
			sized: map[string]int64{"Contents/Java/lib/server/libjvm.dylib": 18_000_000, "Contents/Java/lib/zz/server/libjvm.dylib": 18_000_000},
			files: map[string]string{"Contents/Java/app.jar": "jar"},
		},
		{
			name:   "Fluttery",
			info:   map[string]any{"CFBundleIdentifier": "com.fluttery.app"},
			dirs:   []string{"Contents/Frameworks/FlutterMacOS.framework"},
			plists: map[string]map[string]any{"Contents/Frameworks/FlutterMacOS.framework/Resources/Info.plist": {"CFBundleVersion": "1.0", "CFBundleShortVersionString": "3.22.0"}},
		},
		{
			name: "Qtty",
			info: map[string]any{"CFBundleIdentifier": "org.qtty.viewer", "CFBundleShortVersionString": "0.9"},
			exe:  "#!/bin/sh\nexport PYTHONPATH=\"$RES/lib\"\nexec \"/opt/homebrew/bin/python3.12\" main.py\n",
			dirs: []string{"Contents/Frameworks/QtCore.framework", "Contents/Frameworks/Python.framework", "Contents/Resources/lib/python"},
			files: map[string]string{
				"Contents/Resources/__boot__.py":                                                                "import sys",
				"Contents/Resources/site.py":                                                                    "",
				"Contents/Frameworks/Python.framework/Resources/Info.plist":                                     "CFBundleShortVersionString = 3.11.9\n",
				"Contents/Resources/lib/python3.11/site-packages/requests-2.31.0.dist-info/METADATA":            "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n",
				"Contents/Resources/lib/python3.11/site-packages/PyQt6-6.7.0.dist-info/METADATA":                "Name: PyQt6\nVersion: 6.7.0\n",
				"Contents/Resources/lib/python3.11/site-packages/attrs-23.1.0.egg-info/PKG-INFO":                "Name: attrs\nVersion: 23.1.0\n",
				"Contents/Resources/lib/python3.11/site-packages/notes/METADATA":                                "Name: ignored\n",
				"Contents/Resources/lib/python3.11/lib-dynload/_ssl.cpython-311-darwin.so":                      "ssl ext",
				"Contents/Resources/lib/python3.11/site-packages/keyring/keychain_bridge.cpython-311-darwin.so": "kc ext",
				"Contents/Resources/lib/python3.11/site-packages/plain/_speedups.so":                            "x",
			},
			plists: map[string]map[string]any{"Contents/Frameworks/QtCore.framework/Resources/Info.plist": {"CFBundleVersion": "6.7.2"}},
			otool: map[string]string{
				"Contents/Resources/lib/python3.11/lib-dynload/_ssl.cpython-311-darwin.so":                      "/System/Library/Frameworks/Security.framework/Versions/A/Security\n/usr/lib/libc++.1.dylib\n@rpath/libpython3.11.dylib",
				"Contents/Resources/lib/python3.11/site-packages/keyring/keychain_bridge.cpython-311-darwin.so": "/System/Library/Frameworks/CoreLocation.framework/Versions/A/CoreLocation\n/System/Library/Frameworks/ScreenCaptureKit.framework/Versions/A/ScreenCaptureKit\n/usr/lib/swift/libswiftCore.dylib",
			},
		},
		{
			name: "Reactor",
			dirs: []string{"Contents/Frameworks/hermes.framework"},
		},
		{
			name:  "Catalyst",
			info:  map[string]any{"CFBundleIdentifier": "com.catalyst.ipad"},
			otool: map[string]string{"Contents/MacOS/main": "/System/iOSSupport/System/Library/Frameworks/UIKit.framework/Versions/A/UIKit\n/System/iOSSupport/System/Library/Frameworks/SwiftUI.framework/Versions/A/SwiftUI\n/usr/lib/swift/libswiftUIKit.dylib"},
		},
		{
			name:  "CatalystObjC",
			otool: map[string]string{"Contents/MacOS/main": "/System/Library/PrivateFrameworks/UIKitMacHelper.framework/Versions/A/UIKitMacHelper"},
		},
		{
			name:  "Swifty",
			otool: map[string]string{"Contents/MacOS/main": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/usr/lib/swift/libswiftAppKit.dylib\n/usr/lib/swift/libswiftCore.dylib"},
		},
		{
			name: "Browsr",
			info: map[string]any{"CFBundleIdentifier": "com.browsr.app"},
			dirs: []string{"Contents/Frameworks/Sparkle.framework"},
			files: map[string]string{
				"Contents/Frameworks/Browsr Framework.framework/Versions/Current/Browsr Framework": "real browser",
				"Contents/Frameworks/Other.framework/Other":                                        "x",
			},
			otool: map[string]string{"Contents/Frameworks/Browsr Framework.framework/Versions/Current/Browsr Framework": "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit\n/System/Library/Frameworks/Metal.framework/Versions/A/Metal"},
		},
		{name: "Mystery", exe: "\x00\x01"},
		{name: "NoExec", noExe: true, dirs: []string{"Contents/Frameworks/React.framework"}},
		{name: "Ghost", info: map[string]any{"CFBundleExecutable": "gone"}},
	}
}

// ctAppsInspectHost is the system state every case shares: the user's
// LaunchAgents and the system's LaunchDaemons, both TCC databases, user data
// under ~/Library and the process table.
func ctAppsInspectHost(t *ctAppsTree, fake *proc.Fake) {
	agents := map[string]string{
		ctAppsInspectHome + "/Library/LaunchAgents/com.chatter.desktop.ShipIt.plist": `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>com.chatter.desktop.ShipIt</string><key>RunAtLoad</key>
	<true/><key>KeepAlive</key><false/></dict></plist>`,
		ctAppsInspectHome + "/Library/LaunchAgents/org.other.agent.plist": `<plist><dict><key>ProgramArguments</key><array><string>/usr/local/bin/other</string></array></dict></plist>`,
		"/Library/LaunchDaemons/org.helper.notes.plist":                   `<plist><dict><key>ProgramArguments</key><array><string>/Applications/Notes Pro.app/Contents/MacOS/helper</string></array><key>KeepAlive</key><true/><key>RunAtLoad</key><false/></dict></plist>`,
		"/Library/LaunchAgents/com.chatter.updater.plist":                 `<plist><dict><key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>`,
	}
	for _, p := range ctAppsSorted(agents) {
		xml := agents[p]
		t.text(p, "bplist00")
		fake.OnExact("plutil", []string{"-convert", "xml1", "-o", "-", p}, proc.Response{Result: proc.Result{Stdout: []byte(xml)}})
	}
	t.text(ctAppsInspectHome+"/Library/LaunchAgents/notes.txt", "not a plist")
	userTCC := ctAppsInspectHome + "/Library/Application Support/com.apple.TCC/TCC.db"
	sysTCC := "/Library/Application Support/com.apple.TCC/TCC.db"
	t.file(userTCC, 65536)
	t.file(sysTCC, 65536)
	row := func(client, service string) string {
		return strings.ToUpper(hex.EncodeToString([]byte(client))) + "|" + strings.ToUpper(hex.EncodeToString([]byte(service)))
	}
	rows := []string{
		row("com.chatter.desktop", "kTCCServiceMicrophone"), row("com.chatter.desktop", "kTCCServiceScreenCapture"),
		row("com.chatter.desktop", "kTCCServiceMicrophone"), row("com.notespro.mac", "kTCCServiceAppleEvents"),
		row("com.other", "kTCCServiceCamera"), "garbage",
	}
	fake.OnExact("sqlite3", []string{userTCC, ctAppsInspectTCC}, proc.Response{Result: proc.Result{Stdout: []byte(strings.Join(rows, "\n") + "\n")}})
	fake.OnExact("sqlite3", []string{sysTCC, ctAppsInspectTCC}, proc.Response{Result: proc.Result{ExitCode: 1, Stderr: []byte("Error: unable to open database \"" + sysTCC + "\": authorization denied\n")}})

	lib := ctAppsInspectHome + "/Library/"
	t.sparse(lib+"Application Support/Chatter/IndexedDB/data.ldb", 900_000, 1760)
	t.file(lib+"Application Support/Chatter/Preferences", 2_000)
	t.file(lib+"Caches/com.chatter.desktop/Cache_Data/f_000001", 3_500_000)
	t.file(lib+"Logs/Chatter/main.log", 40_000)
	t.dir(lib + "WebKit/com.chatter.desktop")
	t.file(lib+"Preferences/com.chatter.desktop.plist", 1234)
	t.file(lib+"Containers/com.notespro.mac/Data/Library/notes.db", 5_000_000)
	t.file(lib+"Group Containers/com.notespro.mac/shared.db", 10_000)
	t.file(lib+"HTTPStorages/com.notespro.mac/httpstorages.sqlite", 8_000)
	t.file(lib+"Preferences/Notes Pro.plist", 900)

	ps := strings.Join([]string{
		"    1  20480 Sun Nov 22 09:00:00 2026 /sbin/launchd",
		"  501 204800 Mon Nov 23 08:00:00 2026 /Applications/Chatter.app/Contents/MacOS/Chatter",
		"  502 102400 Mon Nov 23 07:30:00 2026 /Applications/Chatter.app/Contents/Frameworks/Chatter Helper (GPU).app/Contents/MacOS/Chatter Helper (GPU)",
		"  503  51200 Bad Nov 99 99:99:99 2026 /Applications/Chatter.app/Contents/Frameworks/Chatter Helper.app/Contents/MacOS/Chatter Helper",
		"  600  30000 Thu Nov 19 06:00:00 2026 /Applications/Notes Pro.app/Contents/MacOS/main",
		"  601  10000 Mon Nov 23 09:59:30 2026 /Applications/Notes Pro.app/Contents/XPCServices/Renderer.xpc/Contents/MacOS/Renderer",
		"  700   4000 Mon Nov 23 09:59:00 2026 /Applications/Chatter Two.app/Contents/MacOS/x",
		"  bad  4000 Mon Nov 23 09:59:00 2026 /Applications/Chatter.app/Contents/MacOS/y",
		"  704   4000 short",
	}, "\n") + "\n"
	fake.OnExact("ps", []string{"-axwwo", ctAppsInspectPS}, proc.Response{Result: proc.Result{Stdout: []byte(ps)}})
}

// add places app in the tree and scripts its tools.
func (a ctAppsApp) add(t *ctAppsTree, fake *proc.Fake) {
	app := a.path()
	for _, d := range []string{"Contents/MacOS", "Contents/Resources", "Contents/Frameworks"} {
		t.dir(app + "/" + d)
	}
	for _, d := range a.dirs {
		t.dir(app + "/" + d)
	}
	exeName := "main"
	info := map[string]any{"CFBundleExecutable": exeName}
	if a.noExe {
		delete(info, "CFBundleExecutable")
	}
	for k, v := range a.info {
		info[k] = v
	}
	if v, ok := info["CFBundleExecutable"].(string); ok {
		exeName = v
	}
	t.text(app+"/Contents/Info.plist", `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>main</string>
</dict></plist>
`)
	exe := a.exe
	if exe == "" {
		exe = ctAppsInspectELF
	}
	t.text(app+"/Contents/MacOS/main", exe)
	for _, p := range ctAppsSorted(a.files) {
		t.text(app+"/"+p, a.files[p])
	}
	for _, p := range ctAppsSorted(a.sized) {
		t.file(app+"/"+p, a.sized[p])
	}
	out := func(name string, args []string, r proc.Result) {
		fake.OnExact(name, args, proc.Response{Result: r})
	}
	plist := func(p string, dict map[string]any) {
		b, err := json.Marshal(dict)
		if err != nil {
			panic(err)
		}
		out("plutil", []string{"-convert", "json", "-o", "-", p}, proc.Result{Stdout: b})
	}
	plist(app+"/Contents/Info.plist", info)
	for _, p := range ctAppsSorted(a.plists) {
		dict := a.plists[p]
		t.text(app+"/"+p, "bplist00")
		plist(app+"/"+p, dict)
	}
	if a.xml != "" {
		out("plutil", []string{"-convert", "xml1", "-o", "-", app + "/Contents/Info.plist"}, proc.Result{Stdout: []byte(a.xml)})
	}
	for p, libs := range a.otool {
		out("otool", []string{"-L", app + "/" + p}, proc.Result{Stdout: []byte(ctAppsOtool(app+"/"+p, libs))})
	}
	exePath := app + "/Contents/MacOS/" + exeName
	if a.arch != "" {
		out("file", []string{exePath}, proc.Result{Stdout: []byte(exePath + ": " + a.arch + "\n")})
	}
	sign := a.sign
	if sign == "" {
		sign = app + ": code object is not signed at all\n"
	}
	code := 0
	if strings.HasSuffix(sign, "not signed at all\n") {
		code = 1
	}
	out("codesign", []string{"-dv", "--verbose=4", app}, proc.Result{Stderr: []byte(sign), ExitCode: code})
	if a.ents != "" {
		out("codesign", []string{"-d", "--entitlements", ":-", app}, proc.Result{Stdout: []byte(a.ents), Stderr: []byte("Executable=" + exePath + "\n")})
	} else {
		out("codesign", []string{"-d", "--entitlements", ":-", app}, proc.Result{ExitCode: 1, Stderr: []byte(app + ": code object is not signed at all\n")})
	}
	if a.verify != nil {
		out("codesign", []string{"--verify", app}, *a.verify)
	}
	if a.spctl != nil {
		out("spctl", []string{"--assess", "-v", "--type", "exec", app}, *a.spctl)
	}
}

// ctAppsSorted is m's keys in order, so the tree's inode numbers are stable.
func ctAppsSorted[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ---- copied from contract_process_test.go
// ctAppsProcNow is the collection time the process and lineage cases
// inject; ctAppsProcTZ is the local zone (seconds east of UTC) they render
// start times in.
const (
	ctAppsProcNow = "2026-11-23T10:00:00Z"
	ctAppsProcTZ  = -21600
)

const (
	ctAppsProcPSArgs   = "-axwwo pid=,ppid=,pcpu=,rss=,vsz=,uid=,user=,lstart=,command="
	ctAppsProcCommArgs = "-axwwo pid=,comm="
	ctAppsProcMemBytes = 17179869184
)

// ctAppsProcDetail is one libproc answer (process.Details) in case.json.
type ctAppsProcDetail struct {
	ThreadCount    int    `json:"thread_count"`
	BSDName        string `json:"bsd_name"`
	ExecutablePath string `json:"executable_path"`
}

// ctAppsProcRow is one row of a synthetic macOS ps listing.
type ctAppsProcRow struct {
	pid, ppid int
	cpu       float64
	rss, vsz  int64
	uid       int
	user      string
	ago       time.Duration // start time before ctAppsProcNow; 0 = unparseable lstart
	cmd       string
	comm      string // argv[0] for the comm listing; empty = not listed
}

func ctAppsProcTime(t *testing.T) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, ctAppsProcNow)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func ctAppsProcPS(now time.Time, rows []ctAppsProcRow) (listing, comm string) {
	var ps, cm strings.Builder
	for _, r := range rows {
		lstart := "Xyz Nov 23 07:00:00 2026"
		if r.ago > 0 {
			lstart = now.Add(-r.ago).UTC().Format("Mon Jan _2 15:04:05 2006")
		}
		fmt.Fprintf(&ps, "%5d %5d %5.1f %8d %10d %5d %-14s %s %s\n", r.pid, r.ppid, r.cpu, r.rss, r.vsz, r.uid, r.user, lstart, r.cmd)
		if r.comm != "" {
			fmt.Fprintf(&cm, "%5d %s\n", r.pid, r.comm)
		}
	}
	ps.WriteString("  999 short row\n")
	return ps.String(), cm.String()
}

const (
	ctAppsProcSimUDID = "0A1B2C3D-1111-2222-3333-444455556666"
	ctAppsProcChrome  = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
)

// ctAppsProcDarwinRows is the macOS table most process and lineage cases
// share. RSS, VSZ, CPU, start times and command names are distinct so every
// --sort key orders it without ties.
func ctAppsProcDarwinRows() []ctAppsProcRow {
	sim := "/Library/Developer/CoreSimulator/Devices/" + ctAppsProcSimUDID
	return []ctAppsProcRow{
		{1, 0, 0.6, 20480, 420000, 0, "root", 72 * time.Hour, "/sbin/launchd", "/sbin/launchd"},
		{88, 1, 12.3, 812000, 41000000, 88, "_windowserver", 71 * time.Hour, "/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer -daemon", ""},
		{400, 1, 25.4, 1536000, 451000000, 501, "user", 5 * time.Hour, ctAppsProcChrome + " --restore-last-session", ctAppsProcChrome},
		{401, 400, 41.7, 640000, 452000000, 501, "user", 4*time.Hour + 30*time.Minute, "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer) --type=renderer", "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)"},
		{500, 1, 5.2, 2100000, 433000000, 501, "user", 3 * time.Hour, "/Applications/Xcode.app/Contents/MacOS/Xcode", ""},
		{510, 500, 88.8, 302000, 412000000, 501, "user", 20 * time.Minute, "/Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild build -scheme App", ""},
		{600, 1, 3.3, 41000, 410000000, 501, "user", 2 * time.Hour, "/Library/Developer/CoreSimulator/Runtimes/iOS.simruntime/RuntimeRoot/sbin/launchd_sim " + sim + "/data/var/run/launchd_bootstrap.plist", ""},
		{610, 600, 18.1, 205000, 415000000, 501, "user", 110 * time.Minute, "/Library/Developer/CoreSimulator/Runtimes/iOS.simruntime/RuntimeRoot/System/Library/CoreServices/SpringBoard.app/SpringBoard", ""},
		{650, 1, 1.1, 98000, 409000000, 501, "user", 48 * time.Hour, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", ""},
		{700, 650, 0.2, 6100, 408000000, 501, "user", 47 * time.Hour, "-zsh", "-zsh"},
		{710, 700, 150.5, 1800000, 440000000, 501, "user", 90 * time.Minute, "/usr/bin/java -cp gradle-launcher.jar org.gradle.launcher.daemon.bootstrap.GradleDaemon 8.10", ""},
		{720, 710, 97.9, 52000, 407000000, 501, "user", 2 * time.Minute, "/usr/bin/clang -c src/main.c -o build/main.o", ""},
		{730, 700, 7.7, 401000, 421000000, 501, "user", 26 * time.Hour, "/opt/homebrew/bin/node /Users/user/.npm-global/lib/node_modules/@anthropic-ai/claude-code/cli.js", "/opt/homebrew/bin/node"},
		{740, 700, 0.0, 0, 0, 501, "user", 25 * time.Hour, "<defunct>", ""},
		{750, 1, 0.4, 7300, 406000000, 501, "user", 0, "/usr/local/bin/stale-agent --serve", "/usr/local/bin/recycled"},
	}
}

func ctAppsProcDarwinDetails() map[string]ctAppsProcDetail {
	return map[string]ctAppsProcDetail{
		"1":   {ThreadCount: 4, BSDName: "launchd", ExecutablePath: "/sbin/launchd"},
		"88":  {ThreadCount: 21, BSDName: "WindowServer", ExecutablePath: "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer"},
		"400": {ThreadCount: 42, BSDName: "Google Chrome", ExecutablePath: ctAppsProcChrome},
		"401": {ThreadCount: 17},
		"500": {BSDName: "Xcode"},
		"730": {ThreadCount: 11, BSDName: "node", ExecutablePath: "/opt/homebrew/bin/node"},
	}
}

func ctAppsProcDetailMap(in map[string]ctAppsProcDetail) map[int]process.Details {
	out := make(map[int]process.Details, len(in))
	for k, d := range in {
		pid, err := strconv.Atoi(k)
		if err != nil {
			panic(err)
		}
		out[pid] = process.Details{ThreadCount: d.ThreadCount, BSDName: d.BSDName, ExecutablePath: d.ExecutablePath}
	}
	return out
}

// ctAppsProcLsof is `lsof -p` output for the macOS table: descriptors of
// every type, listening and outbound TCP, log files and a cwd with spaces.
const ctAppsProcLsof = `COMMAND     PID   USER   FD     TYPE             DEVICE SIZE/OFF      NODE NAME
launchd       1   root  cwd      DIR               1,16      640         2 /
launchd       1   root    3u  KQUEUE                                       count=0, state=0xa
Google      400   user  cwd      DIR               1,16      640    123456 /Users/user/my project
Google      400   user   12u    IPv4 0x1234567890abcdef      0t0       TCP 127.0.0.1:9222 (LISTEN)
Google      400   user   13u    IPv4 0x1234567890abcdf0      0t0       TCP 10.0.0.2:50000->142.250.0.1:443 (ESTABLISHED)
Google      400   user   14u    IPv6 0x1234567890abcdf1      0t0       TCP *:8080 (LISTEN)
Google      400   user   15w     REG               1,16    10240    777777 /Users/user/Library/Logs/Chrome/chrome.log
Google      400   user   16w     REG               1,16    10240    777777 /Users/user/Library/Logs/Chrome/chrome.log
Google      400   user   17r     REG               1,16     2048    777778 /Applications/Google Chrome.app/Contents/Info.plist
Google      400   user   18u     CHR               16,2      0t0       909 /dev/ttys002
Google      400   user   19     PIPE 0x1111111111111111    16384           ->0x2222222222222222
Google      400   user   20u  KQUEUE                                       count=0, state=0x8
Google      400   user   21u    unix 0x3333333333333333      0t0           ->0x4444444444444444
Google      400   user   22u     CHR                3,2      0t0       333 /dev/null
Google      400   user   23u    IPv4 0x1234567890abcdf2      0t0       UDP *:5353
-zsh        700   user  cwd      DIR               1,16      960    222222 /Users/user
-zsh        700   user    0u     CHR               16,3      0t0      1011 /dev/ttys003
-zsh        700   user   10w     REG               1,16        0    888888 /tmp/zsh-history.log (deleted)
java        710   user   40u    IPv6 0x1234567890abcdf3      0t0       TCP [::1]:52000->[::1]:52001 (ESTABLISHED)
`

func ctAppsProcFake(listing, comm string) *proc.Fake {
	fake := proc.NewFake()
	fake.OnExact("ps", strings.Fields(ctAppsProcPSArgs), proc.Response{Result: proc.Result{Stdout: []byte(listing)}})
	fake.OnExact("ps", strings.Fields(ctAppsProcCommArgs), proc.Response{Result: proc.Result{Stdout: []byte(comm)}})
	fake.On(proc.MatchPrefix("lsof", "-p"), proc.Response{Result: proc.Result{Stdout: []byte(ctAppsProcLsof)}})
	return fake
}

// ctAppsProcEnv is one recording environment: the OS, the collect and
// classify seams, and what case.json records about them.
type ctAppsProcEnv struct {
	os       hostos.Kind
	opts     process.CollectOptions
	rec      *contracttest.Recorder
	classify func(ctx context.Context, procs []process.Info) error
	input    map[string]any
}

func ctAppsProcDarwinEnv(t *testing.T, rows []ctAppsProcRow, details map[string]ctAppsProcDetail) *ctAppsProcEnv {
	t.Helper()
	now := ctAppsProcTime(t)
	listing, comm := ctAppsProcPS(now, rows)
	rec := &contracttest.Recorder{Inner: ctAppsProcFake(listing, comm)}
	dm := ctAppsProcDetailMap(details)
	return &ctAppsProcEnv{
		os:  hostos.Darwin,
		rec: rec,
		opts: process.CollectOptions{
			OS: hostos.Darwin, Runner: rec, Now: func() time.Time { return now },
			MemoryBytes:     func() uint64 { return ctAppsProcMemBytes },
			DetailCollector: func([]process.Info) map[int]process.Details { return dm },
		},
		input: map[string]any{"os": "darwin", "now": ctAppsProcNow, "tz_offset": ctAppsProcTZ, "memory_bytes": ctAppsProcMemBytes, "details": details},
	}
}

// --- Linux /proc tree ---------------------------------------------------

// ctAppsProcStat is a /proc/<pid>/stat line with the fields the collector
// reads; the rest are plausible constants.
func ctAppsProcStat(pid int, comm, state string, ppid int, utime, stime int64, threads int, start, vsize, rss int64) string {
	return fmt.Sprintf("%d (%s) %s %d %d %d 0 -1 4194560 100 0 0 0 %d %d 0 0 20 0 %d 0 %d %d %d 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0\n",
		pid, comm, state, ppid, pid, pid, utime, stime, threads, start, vsize, rss)
}

func ctAppsProcStatus(name string, uid int) string {
	return fmt.Sprintf("Name:\t%s\nState:\tS (sleeping)\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\n", name, uid, uid, uid, uid, uid, uid, uid, uid)
}

// ctAppsProcLinuxTree is a /proc tree (files, and exe symlinks) plus
// /etc/passwd. Exe targets that a --classify run would read do not exist
// on any host.
func ctAppsProcLinuxTree() (files, links map[string]string) {
	files = map[string]string{
		"proc/stat":  "cpu  1 2 3 4\nbtime 1795248000\nprocesses 900\n",
		"etc/passwd": "# fixture\nroot:x:0:0:root:/root:/bin/bash\n\nuser:x:1000:1000:Fixture User:/home/user:/bin/bash\n",
	}
	links = map[string]string{}
	add := func(pid int, comm, state string, ppid int, utime, stime int64, threads int, start, vsize, rss int64, cmdline []string, uid int, exe string) {
		p := "proc/" + strconv.Itoa(pid) + "/"
		files[p+"stat"] = ctAppsProcStat(pid, comm, state, ppid, utime, stime, threads, start, vsize, rss)
		if len(cmdline) > 0 {
			files[p+"cmdline"] = strings.Join(cmdline, "\x00") + "\x00"
		} else {
			files[p+"cmdline"] = ""
		}
		files[p+"status"] = ctAppsProcStatus(comm, uid)
		if exe != "" {
			links[p+"exe"] = exe
		}
	}
	// btime is 2026-11-21T08:00:00Z; start ticks are 100/s after it.
	add(1, "init", "S", 0, 500, 300, 1, 10, 170000000, 3100, []string{"/sbin/init", "splash"}, 0, "/opt/spectra-fixture-missing/init")
	add(2, "kthreadd", "S", 0, 0, 10, 1, 11, 0, 0, nil, 0, "")
	add(3, "kworker/0:1-events", "I", 2, 0, 250, 1, 12, 0, 1, nil, 0, "")
	add(100, "bash", "S", 1, 120, 80, 1, 360000, 9100000, 1302, []string{"-bash"}, 1000, "/usr/bin/bash")
	add(101, "python3", "S", 100, 9000, 1000, 3, 14000000, 31000000, 24576, []string{"python3", "/home/user/app.py", "--port", "8000"}, 1000, "/usr/bin/python3.12 (deleted)")
	add(102, "node", "R", 100, 360000, 40000, 11, 15000000, 1100000000, 102400, []string{"node", "/home/user/my tools/node_modules/@anthropic-ai/claude-code/cli.js"}, 1000, "/usr/bin/node")
	add(103, "cron", "S", 1, 20, 30, 1, 400, 8000000, 812, []string{"/usr/sbin/cron", "-f"}, 0, "")
	add(105, "worker (x) y", "S", 1, 10, 10, 2, 16000000, 52000000, 2048, []string{"/opt/app/bin/worker", "--id", "7"}, 1001, "/opt/spectra-fixture-missing/worker")
	add(106, "sleep", "Z", 100, 0, 0, 1, 16500000, 0, 2, nil, 1000, "")
	files["proc/104/stat"] = "104 garbage without fields\n"
	files["proc/104/cmdline"] = "x\x00"
	files["proc/self"] = "not a pid directory\n"
	return files, links
}

func ctAppsProcLinuxEnv(t *testing.T, c contracttest.Case) *ctAppsProcEnv {
	t.Helper()
	files, links := ctAppsProcLinuxTree()
	root := ctAppsCaseRoot(t, c, files)
	ctAppsProcLinks(t, root, links)
	now := ctAppsProcTime(t)
	rec := &contracttest.Recorder{Inner: proc.NewFake()}
	return &ctAppsProcEnv{
		os:  hostos.Linux,
		rec: rec,
		opts: process.CollectOptions{
			OS: hostos.Linux, Runner: rec, Now: func() time.Time { return now },
			ProcFS: filepath.Join(root, "proc"), PageSize: 4096,
			// A Linux build has no physical-memory reading (memory_other.go):
			// without this the recording host's hw.memsize would leak in.
			MemoryBytes: func() uint64 { return 0 },
			LookupUser:  ctAppsProcPasswd(filepath.Join(root, "etc", "passwd")),
		},
		input: map[string]any{"os": "linux", "now": ctAppsProcNow, "tz_offset": ctAppsProcTZ, "page_size": 4096},
	}
}

// ctAppsProcLinks writes (or checks) the symlinks of a case's root/ tree.
func ctAppsProcLinks(t *testing.T, root string, links map[string]string) {
	t.Helper()
	names := make([]string, 0, len(links))
	for name := range links {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		path := filepath.Join(root, filepath.FromSlash(name))
		if *contracttest.Update {
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(path)
			if err := os.Symlink(links[name], path); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.Readlink(path)
		if err != nil {
			t.Fatalf("%s: %v (write it with -contract-update)", path, err)
		}
		if got != links[name] {
			t.Fatalf("%s points at %q, want %q; rewrite it with -contract-update", path, got, links[name])
		}
	}
}

// ctAppsProcPasswd resolves uids from a passwd file the way Go's pure-Go
// os/user does: name:password:uid:..., comments and blank lines skipped.
func ctAppsProcPasswd(path string) func(int) (string, error) {
	return func(uid int) (string, error) {
		data, err := os.ReadFile(path) // #nosec G304 -- fixture under contract/cases
		if err != nil {
			return "", err
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.Split(line, ":")
			if len(parts) >= 3 && parts[2] == strconv.Itoa(uid) {
				return parts[0], nil
			}
		}
		return "", fmt.Errorf("user: unknown userid %d", uid)
	}
}

func ctAppsProcSplitCmdline(data []byte) []string {
	s := strings.TrimRight(string(data), "\x00")
	if s == "" {
		return nil
	}
	args := strings.Split(s, "\x00")
	if len(args) > 4096 {
		return nil
	}
	return args
}

// ctAppsProcArgv is process.argvFor's check: argv only when it still
// matches the listed command line.
func ctAppsProcArgv(argv []string, full string) []string {
	if len(argv) == 0 || strings.Join(strings.Fields(strings.Join(argv, " ")), " ") != strings.Join(strings.Fields(full), " ") {
		return nil
	}
	return argv
}

// ---- copied from contract_snapshot_create_test.go
const (
	ctAppsSnapshotCreateHostname = "fixture-host"
	ctAppsSnapshotCreateUID      = 501
	ctAppsSnapshotCreateArch     = "arm64"
	// ctAppsSnapshotCreateBoot is kern.boottime: 2026-11-21T08:00:00Z.
	ctAppsSnapshotCreateBoot = 1795248000
)

// ctAppsSnapshotCreateHost is one recording environment for `spectra snapshot`.
type ctAppsSnapshotCreateHost struct {
	os        hostos.Kind
	home      string
	tree      *ctAppsTree
	rec       *contracttest.Recorder
	fake      *proc.Fake
	procOpts  process.CollectOptions
	details   map[string]ctAppsProcDetail
	memBytes  uint64
	pageSize  uint64
	darwin    *memstate.DarwinSample
	mounts    []storagestate.DarwinMount
	mountsErr string
	bootTime  bool
	hostOK    bool
}

func ctAppsSnapshotCreateLinux(t *testing.T) *ctAppsSnapshotCreateHost {
	t.Helper()
	tree := ctAppsStorageLinuxTree()
	files, _ := ctAppsProcLinuxTree()
	for _, p := range ctAppsSorted(files) {
		tree.text("/"+p, files[p])
	}
	tree.text("/etc/os-release", "NAME=\"Fixture Linux\"\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Fixture Linux 24.04 LTS\"\n")
	tree.text("/proc/cpuinfo", "processor\t: 0\nmodel name\t: Fixture CPU @ 3.00GHz\n\nprocessor\t: 1\nmodel name\t: Fixture CPU @ 3.00GHz\n")
	tree.text("/proc/meminfo", ctAppsLinuxMeminfo)
	tree.text("/proc/uptime", "93600.25 180000.50\n")
	tree.text("/etc/machine-id", "0123456789abcdef0123456789abcdef\n")
	fake := proc.NewFake()
	for _, call := range ctAppsStorageLinuxCalls() {
		fake.OnExact(call.name, call.args, proc.Response{Result: proc.Result{Stdout: []byte(call.out)}})
	}
	fake.OnExact("jps", []string{"-l"}, proc.Response{Err: errors.New("exec: \"jps\": executable file not found in $PATH")})
	return &ctAppsSnapshotCreateHost{
		os: hostos.Linux, home: "/home/user", tree: tree, rec: &contracttest.Recorder{Inner: fake}, fake: fake,
		details: map[string]ctAppsProcDetail{}, pageSize: 4096, hostOK: true,
	}
}

// ctAppsSnapshotCreateHostRunner is the host collector's CommandRunner.
type ctAppsSnapshotCreateHostRunner struct{ rec proc.Runner }

func (r ctAppsSnapshotCreateHostRunner) Run(name string, args ...string) (string, error) {
	out, err := proc.Output(context.Background(), r.rec, name, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func (h *ctAppsSnapshotCreateHost) root(c contracttest.Case) string {
	return filepath.Join(c.Dir, "root")
}

// tmOptions mirrors ctAppsTimeMachineSeams over h's tree.
func (h *ctAppsSnapshotCreateHost) tmOptions(now time.Time) timemachine.Options {
	fsys := ctAppsFS{h.tree}
	return timemachine.Options{
		Runner: timemachine.CommandRunnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, error) {
			res, err := h.rec.Run(ctx, proc.Cmd{Name: name, Args: args})
			out := append(append([]byte{}, res.Stdout...), res.Stderr...)
			if err != nil {
				return out, err
			}
			if res.ExitCode != 0 {
				return out, fmt.Errorf("exit status %d", res.ExitCode)
			}
			return out, nil
		}),
		Now: func() time.Time { return now },
		ReadPrefs: func() (plistread.TMPrefs, error) {
			data, err := fsys.ReadFile(ctAppsTimeMachinePrefs)
			if err != nil {
				if errors.Is(err, fs.ErrPermission) {
					return plistread.TMPrefs{}, fmt.Errorf("%s: %w", ctAppsTimeMachinePrefs, plistread.ErrNeedsFullDiskAccess)
				}
				return plistread.TMPrefs{}, err
			}
			v, err := plistread.Decode(data)
			if err != nil {
				return plistread.TMPrefs{}, err
			}
			return plistread.TimeMachinePrefsFromValue(v), nil
		},
	}
}

func (h *ctAppsSnapshotCreateHost) hostCollector(root string, now time.Time) snapshot.HostCollector {
	local := func() time.Time { return now.In(time.Local) }
	o := snapshot.HostCollectOptions{
		OS: h.os, Arch: ctAppsSnapshotCreateArch, Runner: ctAppsSnapshotCreateHostRunner{h.rec}, Now: local,
		Hostname: func() (string, error) { return "", errors.New("hostname: unavailable") },
		BootTime: func() (time.Time, error) { return time.Time{}, errors.New("sysctl kern.boottime: unavailable") },
		LoadAverages: func(time.Time) (snapshot.LoadAverages, error) {
			return snapshot.LoadAverages{}, errors.New("vm.loadavg: unavailable")
		},
		MemoryCollect: func() (memstate.MemoryState, error) { return memstate.MemoryState{}, errors.New("memory: unavailable") },
		TMCollect: func() (timemachine.TimeMachineState, error) {
			return timemachine.CollectWithOptions(context.Background(), h.tmOptions(now))
		},
		ReadFile: func(p string) ([]byte, error) { return os.ReadFile(filepath.Join(root, p)) }, // #nosec G304 -- fixture under contract/cases
	}
	if h.hostOK {
		o.Hostname = func() (string, error) { return ctAppsSnapshotCreateHostname, nil }
		o.LoadAverages = func(at time.Time) (snapshot.LoadAverages, error) {
			return snapshot.LoadAverages{OneMinute: 2.5, FiveMinute: 1.75, FifteenMinute: 1.25, At: at}, nil
		}
	}
	if h.bootTime {
		o.BootTime = func() (time.Time, error) { return time.Unix(ctAppsSnapshotCreateBoot, 0), nil }
	}
	switch {
	case h.darwin != nil:
		sample := *h.darwin
		o.MemoryCollect = func() (memstate.MemoryState, error) { return memstate.FromDarwinSample(sample, now), nil }
	case h.os == hostos.Linux:
		o.MemoryCollect = func() (memstate.MemoryState, error) {
			return memstate.CollectLinux(memstate.Options{ProcRoot: filepath.Join(root, "proc"), PageSize: h.pageSize, Now: func() time.Time { return now }})
		}
	}
	return snapshot.LiveHostCollector{Options: o}
}

func (h *ctAppsSnapshotCreateHost) processOptions(root string, now time.Time) process.CollectOptions {
	if h.os == hostos.Darwin {
		return h.procOpts
	}
	return process.CollectOptions{
		OS: hostos.Linux, Runner: h.rec, Now: func() time.Time { return now },
		ProcFS: filepath.Join(root, "proc"), PageSize: int64(h.pageSize),
		MemoryBytes: func() uint64 { return 0 },
		LookupUser:  ctAppsProcPasswd(filepath.Join(root, "etc", "passwd")),
	}
}

// hook is the snapshotBuildHook that points every collector at h.
func (h *ctAppsSnapshotCreateHost) hook(c contracttest.Case, now time.Time) func(*snapshot.Options) {
	root := h.root(c)
	run := ctAppsCmdRunner(h.rec)
	fsys := ctAppsFS{h.tree}
	getenv := func(k string) string {
		if k == "HOME" {
			return h.home
		}
		return ""
	}
	return func(o *snapshot.Options) {
		o.Clock = clock.NewFake(now)
		o.HostCollector = h.hostCollector(root, now)
		o.ReadAppDir = func(dir string) ([]string, error) {
			entries, err := fsys.ReadDir(dir)
			if err != nil {
				return nil, nil //nolint:nilerr // a missing app dir lists nothing, as scanApps treats it
			}
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				names = append(names, e.Name())
			}
			return names, nil
		}
		o.DetectOpts.Runner = h.rec
		o.DetectOpts.Now = func() time.Time { return now }
		o.DetectOpts.SealCache = nil
		o.DetectOpts.Gatekeeper = detect.NewGatekeeperAssessor(15*time.Second, 24*time.Hour, func() time.Time { return now })
		o.ToolchainOpts = toolchain.CollectOptions{
			OS: h.os, Arch: ctAppsSnapshotCreateArch, FS: fsys, CmdRunner: run,
			EnvLookup: func(k string) (string, bool) { v := getenv(k); return v, v != "" },
		}
		o.ProcessOpts = h.processOptions(root, now)
		o.SysinfoCmdRunner = run
		o.SyslimitsOpts = syslimits.Options{Run: run, UID: ctAppsSnapshotCreateUID, Now: func() time.Time { return now }}
		o.NetCmdRunner = run
		o.NetworkCollect = func() netstate.State { return netstate.CollectOn(netstate.Host{Root: root, Getenv: getenv}, run) }
		o.StorageOpts = storagestate.CollectOptions{
			OS: h.os, Home: h.home, FS: fsys, Getenv: getenv, Now: func() time.Time { return now }, CmdRunner: run,
			Mounts: func() ([]storagestate.DarwinMount, error) {
				if h.mountsErr != "" {
					return nil, errors.New(h.mountsErr)
				}
				return h.mounts, nil
			},
		}
		o.ServicesOpts = services.Options{
			Runner: services.RunnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, error) {
				return proc.Output(ctx, h.rec, name, args...)
			}),
			Now: func() time.Time { return now },
			FS:  fsys,
		}
		o.UpdatesOpts = updates.Query{OS: h.os, FS: fsys}
		o.UpdatesHistory = func(ctx context.Context) (updates.InstallHistory, error) {
			return updates.CollectWith(ctx, func(ctx context.Context, name string, args ...string) ([]byte, error) {
				return proc.Output(ctx, h.rec, name, args...)
			}, func() time.Time { return now.In(time.Local) })
		}
		o.JVMOpts = jvm.CollectOptions{CmdRunner: run}
		o.JVMTelemetryOpts.Clock = func() time.Time { return now }
		if h.os == hostos.Linux {
			o.PowerCollect = func() sysinfo.PowerState {
				return sysinfo.CollectPowerLinux(filepath.Join(root, "sys", "class", "power_supply"))
			}
			o.SysctlsCollect = func() map[string]string { return sysinfo.CollectSysctlsLinux(filepath.Join(root, "proc", "sys")) }
		}
	}
}

// input is what case.json records for the Rust replay.
func (h *ctAppsSnapshotCreateHost) input(args []string) map[string]any {
	host := map[string]any{"ok": h.hostOK, "hostname": ctAppsSnapshotCreateHostname, "boot_time": ""}
	if h.bootTime {
		host["boot_time"] = time.Unix(ctAppsSnapshotCreateBoot, 0).UTC().Format(time.RFC3339)
	}
	if h.hostOK {
		host["load_averages"] = map[string]any{"one_minute": 2.5, "five_minute": 1.75, "fifteen_minute": 1.25}
	}
	return map[string]any{
		"args": args, "os": h.os.String(), "now": ctAppsProcNow, "tz_offset": ctAppsProcTZ,
		"env": map[string]string{"HOME": h.home}, "arch": ctAppsSnapshotCreateArch, "uid": ctAppsSnapshotCreateUID,
		"memory":    map[string]any{"darwin_sample": h.darwin, "page_size": h.pageSize},
		"processes": map[string]any{"memory_bytes": h.memBytes, "details": h.details, "page_size": h.pageSize},
		"mounts":    map[string]any{"mounts": h.mounts, "error": h.mountsErr},
		"host":      host,
	}
}

// ---- copied from contract_snapshot_test.go
// ctAppsSnapshotSeed is the database a snapshot case starts from, in case.json:
// the Rust replay writes the same rows through its own store.
type ctAppsSnapshotSeed struct {
	Snapshots []ctAppsSnapshotSeedRow `json:"snapshots"`
}

// ctAppsSnapshotSeedRow is one stored snapshot (store.SnapshotInput) and its
// process rows. SnapshotJSON is the stored blob, empty for none.
type ctAppsSnapshotSeedRow struct {
	ID           string                   `json:"id"`
	MachineUUID  string                   `json:"machine_uuid"`
	TakenAt      string                   `json:"taken_at"`
	Kind         string                   `json:"kind"`
	Tag          string                   `json:"tag"`
	Name         string                   `json:"name"`
	SpectraVer   string                   `json:"spectra_ver"`
	Hostname     string                   `json:"hostname"`
	OSName       string                   `json:"os_name"`
	OSVersion    string                   `json:"os_version"`
	Apps         []ctAppsSnapshotSeedApp  `json:"apps"`
	Processes    []ctAppsSnapshotSeedProc `json:"processes"`
	SnapshotJSON string                   `json:"snapshot_json"`
}

type ctAppsSnapshotSeedApp struct {
	BundleID      string   `json:"bundle_id"`
	AppName       string   `json:"app_name"`
	AppPath       string   `json:"app_path"`
	UI            string   `json:"ui"`
	Runtime       string   `json:"runtime"`
	Packaging     string   `json:"packaging"`
	Confidence    string   `json:"confidence"`
	AppVersion    string   `json:"app_version"`
	Architectures []string `json:"architectures"`
}

type ctAppsSnapshotSeedProc struct {
	PID     int     `json:"pid"`
	PPID    int     `json:"ppid"`
	Command string  `json:"command"`
	RSSKiB  int64   `json:"rss_kib"`
	CPUPct  float64 `json:"cpu_pct"`
}

func ctAppsSnapshotTime(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return at.UTC()
}

// ctAppsSnapshotWriteSeed stores seed at path through the Go store.
func ctAppsSnapshotWriteSeed(t *testing.T, path string, seed *ctAppsSnapshotSeed) {
	t.Helper()
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	for _, r := range seed.Snapshots {
		in := store.SnapshotInput{
			ID: r.ID, MachineUUID: r.MachineUUID, TakenAt: ctAppsSnapshotTime(t, r.TakenAt), Kind: r.Kind, Tag: r.Tag,
			Name: r.Name, SpectraVer: r.SpectraVer, Hostname: r.Hostname, OSName: r.OSName, OSVersion: r.OSVersion,
			SnapshotJSON: []byte(r.SnapshotJSON),
		}
		for _, a := range r.Apps {
			in.Apps = append(in.Apps, store.AppInput{
				BundleID: a.BundleID, AppName: a.AppName, AppPath: a.AppPath, UI: a.UI, Runtime: a.Runtime,
				Packaging: a.Packaging, Confidence: a.Confidence, AppVersion: a.AppVersion, Architectures: a.Architectures,
				ResultJSON: detect.Result{Path: a.AppPath, UI: a.UI, BundleID: a.BundleID},
			})
		}
		if err := db.SaveSnapshot(ctx, in); err != nil {
			t.Fatal(err)
		}
		var procs []store.ProcessSnapshotRow
		for _, p := range r.Processes {
			procs = append(procs, store.ProcessSnapshotRow{PID: p.PID, PPID: p.PPID, Command: p.Command, RSSKiB: p.RSSKiB, CPUPct: p.CPUPct})
		}
		if err := db.SaveSnapshotProcesses(ctx, r.ID, procs); err != nil {
			t.Fatal(err)
		}
	}
}

// ctAppsSnapshotDarwinBlob is a stored macOS snapshot with every section the text
// summary prints.
func ctAppsSnapshotDarwinBlob(t *testing.T, id, kind, tag, takenAt string) string {
	t.Helper()
	at := ctAppsSnapshotTime(t, takenAt)
	s := snapshot.Snapshot{
		ID: id, TakenAt: at, Kind: snapshot.Kind(kind), Tag: tag,
		Host: snapshot.HostInfo{
			Hostname: "build-mac", MachineUUID: "00000000-0000-4000-8000-0000000000AA", OSName: "macOS", OSVersion: "15.6.1",
			OSBuild: "24G90", CPUBrand: "Apple M2 Pro", CPUCores: 12, RAMBytes: 32 << 30, Architecture: "arm64",
			UptimeSeconds: 93_784, SpectraVersion: "0.9.0",
			Memory: memstate.MemoryState{
				PhysicalBytes: 32 << 30, Wired: 3 << 30, Anonymous: 11 << 30, CompressorOccupied: 1 << 30,
				CompressorStored: 3 << 30, CompressorRatio: 3, Swap: memstate.SwapUsage{UsedBytes: 512 << 20},
				PressureLevel: memstate.PressureNormal, PressureFreePercent: 41, FreePagesPercent: 12, CollectedAt: at,
			},
			TimeMachine: timemachine.TimeMachineState{
				Destinations:   []timemachine.TMDestination{{ID: "dest-1", Name: "Backup <Drive>"}},
				LocalSnapshots: []timemachine.TMLocalSnapshot{{Name: "a"}, {Name: "b"}},
				CollectedAt:    at,
			},
		},
		HostFacts: snapshot.HostFacts{
			Hostname: "build-mac", KernelVersion: "Darwin Kernel Version 24.6.0", Architecture: "arm64",
			OSProductName: "macOS", OSProductVersion: "15.6.1", BootTime: at.Add(-26 * time.Hour), BootUUID: "11111111-2222-4333-8444-555555555555",
			Uptime:        26 * time.Hour,
			LoadAverages:  snapshot.LoadAverages{OneMinute: 2.5, FiveMinute: 1.255, FifteenMinute: 0.75, At: at},
			RecentReboots: []snapshot.RebootEvent{{At: at.Add(-26 * time.Hour)}},
		},
		Apps: []detect.Result{
			{Path: "/Applications/Slack.app", UI: "Electron", Runtime: "Node+Chromium", BundleID: "com.tinyspeck.slackmacgap"},
			{Path: "/Applications/Xcode.app", UI: "AppKit", Runtime: "ObjC"},
			{Path: "/Applications/Zed.app", UI: "Electron", Runtime: "Rust"},
		},
		Toolchains: toolchain.Toolchains{
			JDKs:       []toolchain.JDKInstall{{InstallID: "jdk-21", Path: "/Library/Java/JavaVirtualMachines/jdk-21.jdk/Contents/Home", Source: "system", VersionMajor: 21}},
			Node:       []toolchain.RuntimeInstall{{Version: "20.11.0", Source: "nvm", Path: "/Users/user/.nvm/v20"}, {Version: "22.1.0", Source: "nvm", Path: "/Users/user/.nvm/v22", Active: true}},
			Go:         []toolchain.RuntimeInstall{{Version: "1.26.6", Source: "brew", Path: "/opt/homebrew/bin/go"}},
			Brew:       toolchain.BrewInventory{Formulae: []toolchain.BrewFormula{{Name: "git", Version: "2.47.0"}}},
			BuildTools: []toolchain.BuildTool{{Name: "gradle", Version: "8.10", Source: "brew"}},
		},
		Network: netstate.State{
			VPNActive: true, EstablishedConnectionsCount: 42,
			ListeningPorts: []netstate.ListeningPort{{Port: 5432, Proto: "tcp"}, {Port: 8080, Proto: "tcp"}},
		},
		Power: sysinfo.PowerState{OnBattery: true, BatteryPct: 81, ThermalPressure: "fair"},
		// A collected inventory has a (possibly empty) job list, never nil.
		Services: services.LaunchInventory{Jobs: []services.LaunchJob{}},
		Sysctls:  map[string]string{"kern.maxfiles": "245760"},
		Warnings: []string{"jvm: jps not found in PATH — JVM discovery unavailable; JVM findings may be incomplete"},
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ctAppsSnapshotLinuxBlob is a stored Linux snapshot: no apps, Linux memory.
func ctAppsSnapshotLinuxBlob(t *testing.T, id, takenAt string) string {
	t.Helper()
	at := ctAppsSnapshotTime(t, takenAt)
	s := snapshot.Snapshot{
		ID: id, TakenAt: at, Kind: snapshot.KindLive,
		Host: snapshot.HostInfo{
			Hostname: "ci-runner", MachineUUID: "0123456789abcdef0123456789abcdef", OSName: "Ubuntu", OSVersion: "24.04",
			CPUBrand: "AMD EPYC 7763", CPUCores: 4, RAMBytes: 16 << 30, Architecture: "amd64", UptimeSeconds: 600,
			Memory: memstate.MemoryState{
				OS: "linux", PhysicalBytes: 16 << 30, AvailableBytes: 9 << 30, Anonymous: 5 << 30, FileBacked: 2 << 30,
				PressureLevel: memstate.PressureNormal, PressureFreePercent: 56.25, PressureReason: "MemAvailable 56% of RAM", CollectedAt: at,
			},
		},
		HostFacts: snapshot.HostFacts{Hostname: "ci-runner", Architecture: "amd64", OSProductName: "Ubuntu", Uptime: 10 * time.Minute},
		Power:     sysinfo.PowerState{ThermalPressure: "nominal"},
		Services:  services.LaunchInventory{Jobs: []services.LaunchJob{}},
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ctAppsSnapshotStore is a database with live, tagged and baseline snapshots
// across two machines, with and without stored JSON.
func ctAppsSnapshotStore(t *testing.T) *ctAppsSnapshotSeed {
	t.Helper()
	mac := "00000000-0000-4000-8000-0000000000AA"
	apps := []ctAppsSnapshotSeedApp{
		{BundleID: "com.tinyspeck.slackmacgap", AppName: "Slack", AppPath: "/Applications/Slack.app", UI: "Electron", Runtime: "Node+Chromium", Packaging: "Squirrel", Confidence: "high", AppVersion: "4.41.105", Architectures: []string{"arm64", "x86_64"}},
		{BundleID: "com.example.averyveryverylongapplicationname", AppName: "A Very Very Very Long Application Name", AppPath: "/Applications/A Very Very Very Long Application Name.app", UI: "ComposeDesktopWithAVeryLongName", Runtime: "JVM", Packaging: "jpackage", Confidence: "medium"},
	}
	return &ctAppsSnapshotSeed{Snapshots: []ctAppsSnapshotSeedRow{
		{ID: "snap-20261120T090000Z-0001", MachineUUID: mac, TakenAt: "2026-11-20T09:00:00Z", Kind: "baseline", Name: "release-1.2 before upgrade", SpectraVer: "0.9.0", Hostname: "build-mac", OSName: "macOS", OSVersion: "15.6.1",
			SnapshotJSON: ctAppsSnapshotDarwinBlob(t, "snap-20261120T090000Z-0001", "baseline", "", "2026-11-20T09:00:00Z")},
		{ID: "snap-20261121T090000Z-0002", MachineUUID: mac, TakenAt: "2026-11-21T09:00:00.5Z", Kind: "live", SpectraVer: "0.9.0", Hostname: "build-mac", OSName: "macOS", OSVersion: "15.6.1",
			Apps: apps, Processes: []ctAppsSnapshotSeedProc{{PID: 100, PPID: 1, Command: "/Applications/Slack.app/Contents/MacOS/Slack", RSSKiB: 400_000, CPUPct: 3.5}}},
		{ID: "snap-20261122T090000Z-0003", MachineUUID: mac, TakenAt: "2026-11-22T09:00:00Z", Kind: "live", Tag: "auto", SpectraVer: "0.9.0", Hostname: "build-mac", OSName: "macOS", OSVersion: "15.6.1",
			SnapshotJSON: ctAppsSnapshotDarwinBlob(t, "snap-20261122T090000Z-0003", "live", "auto", "2026-11-22T09:00:00Z")},
		{ID: "snap-20261122T100000Z-0004", MachineUUID: mac, TakenAt: "2026-11-22T10:00:00Z", Kind: "baseline", SpectraVer: "0.9.0", Hostname: "build-mac", OSName: "macOS", OSVersion: "15.6.1"},
		{ID: "snap-20261123T080000Z-0005", MachineUUID: mac, TakenAt: "2026-11-23T08:00:00Z", Kind: "live", SpectraVer: "0.9.0", Hostname: "build-mac", OSName: "macOS", OSVersion: "15.6.1"},
		{ID: "snap-20261123T090000Z-0006", MachineUUID: "0123456789abcdef0123456789abcdef", TakenAt: "2026-11-23T09:00:00Z", Kind: "live", SpectraVer: "0.9.1", Hostname: "ci-runner", OSName: "Ubuntu", OSVersion: "24.04",
			SnapshotJSON: ctAppsSnapshotLinuxBlob(t, "snap-20261123T090000Z-0006", "2026-11-23T09:00:00Z")},
		{ID: "snap-20261123T093000Z-0007", MachineUUID: mac, TakenAt: "2026-11-23T09:30:00Z", Kind: "live", SpectraVer: "0.9.0", Hostname: "build-mac", OSName: "macOS", OSVersion: "15.6.1",
			SnapshotJSON: "[1,2]"},
	}}
}

// ctAppsSnapshotLiveOnly is a database with live snapshots only.
func ctAppsSnapshotLiveOnly() *ctAppsSnapshotSeed {
	row := func(id, at string) ctAppsSnapshotSeedRow {
		return ctAppsSnapshotSeedRow{ID: id, MachineUUID: "m-1", TakenAt: at, Kind: "live", SpectraVer: "0.9.0", Hostname: "h", OSName: "macOS", OSVersion: "15.6.1"}
	}
	return &ctAppsSnapshotSeed{Snapshots: []ctAppsSnapshotSeedRow{
		row("snap-a", "2026-11-21T09:00:00Z"), row("snap-b", "2026-11-22T09:00:00Z"), row("snap-c", "2026-11-23T09:00:00Z"),
	}}
}

// ---- copied from contract_storage_test.go
const (
	ctAppsStorageLinuxDF = "Filesystem     1024-blocks      Used Available Capacity Mounted on\n" +
		"/dev/nvme0n1p2   488384032 200000000 263000000      44% /\n" +
		"tmpfs             16384000         0  16384000       0% /dev/shm\n" +
		"/dev/loop3           56320     56320         0     100% /snap/core\n" +
		"/dev/nvme0n1p1      523248     12000    511248       3% /boot/efi\n" +
		"/dev/sdb1          1000000    250000    750000      25% /mnt/my\n"
	ctAppsStorageLinuxProcMounts = "/dev/nvme0n1p2 / ext4 rw,relatime 0 0\n" +
		"tmpfs /dev/shm tmpfs rw,nosuid 0 0\n" +
		"/dev/nvme0n1p1 /boot/efi vfat rw 0 0\n" +
		"/dev/sdb1 /mnt/my\\040disk xfs rw 0 0\n"
)

func ctAppsStorageLinuxTree() *ctAppsTree {
	t := newCtAppsTree("/home/user")
	t.dir("/home/user")
	t.file("/home/user/.cache/pip/http/a", 12_000)
	t.file("/home/user/.cache/mozilla/b.bin", 30_000)
	t.add(ctAppsNode{Path: "/home/user/.cache/private", Type: "dir", Blocks: 8, Denied: true})
	t.file("/var/log/syslog", 70_000).MTime = ctAppsMTime + 9
	t.file("/var/log/apt/history.log", 6_000)
	t.file("/home/user/.local/state/app/run.log", 2_000)
	t.file("/xdg/state/other/x.log", 1_000)
	t.file("/xdg/cache/c/blob", 8_000)
	t.text("/proc/mounts", ctAppsStorageLinuxProcMounts)
	return t
}

// ctAppsStorageCall is one subprocess answer.
type ctAppsStorageCall struct {
	name string
	args []string
	out  string
	err  string
}

func ctAppsStorageLinuxCalls() []ctAppsStorageCall {
	return []ctAppsStorageCall{{name: "df", args: []string{"-Pk"}, out: ctAppsStorageLinuxDF}}
}

// ---- the recorder

// ctAppsOut is what one command prints and how it exits.
type ctAppsOut struct {
	out    string
	stderr string
	exit   int
}

func ctAppsInstall(fake *proc.Fake, cmds map[string]ctAppsOut) {
	for line, o := range cmds {
		f := strings.Fields(line)
		fake.OnExact(f[0], f[1:], proc.Response{Result: proc.Result{Stdout: []byte(o.out), Stderr: []byte(o.stderr), ExitCode: o.exit}})
	}
}

// ctAppsPin fixes what a case's output must not take from the machine: the
// zone process start times print in, and the server's clock.
func ctAppsPin(t *testing.T, cols *Collectors) {
	t.Helper()
	orig := time.Local
	time.Local = time.FixedZone("TEST", ctAppsProcTZ)
	t.Cleanup(func() { time.Local = orig })
	cols.Clock = clock.NewFake(ctAppsProcTime(t))
}

// ctAppsSaveCalls writes (or checks) calls.json once the transcript has run.
func ctAppsSaveCalls(t *testing.T, c contracttest.Case, rec *contracttest.Recorder) {
	t.Helper()
	t.Cleanup(func() { rec.SaveSorted(t, c) })
}

// ctAppsProcesses is the process collector over replayed tools: the recording
// seams of base plus the bundles and depth of each call.
type ctAppsProcesses struct{ base process.CollectOptions }

func (p ctAppsProcesses) CollectProcesses(ctx context.Context, o process.CollectOptions) []process.Info {
	opts := p.base
	opts.BundlePaths, opts.Deep = o.BundlePaths, o.Deep
	return process.CollectAll(ctx, opts)
}

// SampleProcess is the real one off macOS, which refuses before it runs
// anything; a macOS case never samples (that would run sample(1)).
func (p ctAppsProcesses) SampleProcess(ctx context.Context, pid, durationSec, intervalMS int) (string, error) {
	if hostos.Current() == hostos.Darwin {
		return "", errors.New("ctApps: sample(1) is not recorded")
	}
	return sampleProcess(ctx, pid, durationSec, intervalMS)
}

// ctAppsInspector is detect over the fixture tree and replayed tools.
type ctAppsInspector struct {
	rec *contracttest.Recorder
	now time.Time
}

func (a ctAppsInspector) InspectApp(p string, o detect.Options) (detect.Result, error) {
	o.Runner = a.rec
	o.Now = func() time.Time { return a.now }
	o.SealCache = nil
	o.Gatekeeper = detect.NewGatekeeperAssessor(15*time.Second, 24*time.Hour, func() time.Time { return a.now })
	return detect.DetectWith(p, o)
}

// ctAppsNetwork reads the network state and sockets through the recorder.
type ctAppsNetwork struct {
	root string
	rec  *contracttest.Recorder
}

func (n ctAppsNetwork) CollectNetworkState(context.Context) netstate.State {
	return netstate.CollectOn(netstate.Host{Root: n.root, Getenv: func(string) string { return "" }}, ctAppsCmdRunner(n.rec))
}

func (n ctAppsNetwork) CollectConnections(context.Context) []netstate.Connection {
	return netstate.CollectConnections(ctAppsCmdRunner(n.rec))
}

// ctAppsSnapshots builds a snapshot with every collector pointed at the fixtures.
type ctAppsSnapshots struct{ hook func(*snapshot.Options) }

func (s ctAppsSnapshots) BuildSnapshot(ctx context.Context, opts snapshot.Options) snapshot.Snapshot {
	s.hook(&opts)
	return snapshot.Build(ctx, opts)
}

// ctAppsStubSnapshots answers at once, for the job cases that never read it.
type ctAppsStubSnapshots struct{}

func (ctAppsStubSnapshots) BuildSnapshot(context.Context, snapshot.Options) snapshot.Snapshot {
	return snapshot.Snapshot{ID: "snap-stub", Kind: snapshot.KindLive}
}

// ---- hosts

// ctAppsLinuxProcessHost is the /proc tree of the process CLI cases.
func ctAppsLinuxProcessHost() map[string]any {
	return map[string]any{"now": ctAppsProcNow, "tz_offset": ctAppsProcTZ, "page_size": 4096}
}

func ctAppsLinuxProcessSetup(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
	ctAppsPin(t, cols)
	env := ctAppsProcLinuxEnv(t, c)
	cols.Processes = ctAppsProcesses{base: env.opts}
	ctAppsSaveCalls(t, c, env.rec)
}

// ctAppsDarwinRows is the macOS table of the process cases, plus a bundle that
// is not running.
func ctAppsDarwinRows() []ctAppsProcRow { return ctAppsProcDarwinRows() }

func ctAppsDarwinProcessHost() map[string]any {
	return map[string]any{
		"now": ctAppsProcNow, "tz_offset": ctAppsProcTZ,
		"processes": map[string]any{"memory_bytes": ctAppsProcMemBytes, "details": ctAppsProcDarwinDetails()},
	}
}

func ctAppsDarwinProcessSetup(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
	ctAppsPin(t, cols)
	env := ctAppsProcDarwinEnv(t, ctAppsDarwinRows(), ctAppsProcDarwinDetails())
	cols.Processes = ctAppsProcesses{base: env.opts}
	ctAppsSaveCalls(t, c, env.rec)
}

// ctAppsChatterRows is a process table with one running app (Chatter and two
// of its helpers, two of equal size) beside others.
func ctAppsChatterRows() []ctAppsProcRow {
	chatter := "/Applications/Chatter.app/Contents/"
	return []ctAppsProcRow{
		{1, 0, 0.6, 20480, 420000, 0, "root", 72 * time.Hour, "/sbin/launchd", "/sbin/launchd"},
		{501, 1, 12.5, 204800, 5100000, 501, "user", 6 * time.Hour, chatter + "MacOS/Chatter --restore", chatter + "MacOS/Chatter"},
		{502, 501, 3.25, 102400, 4400000, 501, "user", 5 * time.Hour, chatter + "Frameworks/Chatter Helper (GPU).app/Contents/MacOS/Chatter Helper (GPU) --type=gpu-process", ""},
		{503, 501, 0.5, 102400, 4300000, 501, "user", 4 * time.Hour, chatter + "Frameworks/Chatter Helper.app/Contents/MacOS/Chatter Helper --type=utility", ""},
		{600, 1, 1.5, 30000, 410000, 501, "user", 2 * time.Hour, "/Applications/Notes Pro.app/Contents/MacOS/main", ""},
		{700, 1, 0.1, 4000, 408000, 501, "user", 3 * time.Hour, "/usr/sbin/cfprefsd agent", ""},
	}
}

func ctAppsChatterDetails() map[string]ctAppsProcDetail {
	return map[string]ctAppsProcDetail{
		"1":   {ThreadCount: 4, BSDName: "launchd", ExecutablePath: "/sbin/launchd"},
		"501": {ThreadCount: 24, BSDName: "Chatter", ExecutablePath: "/Applications/Chatter.app/Contents/MacOS/Chatter"},
		"502": {ThreadCount: 11},
		"503": {ThreadCount: 6},
	}
}

const ctAppsChatterLsof = `COMMAND     PID   USER   FD     TYPE             DEVICE SIZE/OFF      NODE NAME
Chatter     501   user  cwd      DIR               1,16      640    123456 /Users/user/Library/Application Support/Chatter
Chatter     501   user   12u    IPv4 0x1234567890abcdef      0t0       TCP 127.0.0.1:47321 (LISTEN)
Chatter     501   user   13u    IPv4 0x1234567890abcdf0      0t0       TCP 192.168.1.42:50000->203.0.113.10:443 (ESTABLISHED)
Chatter     501   user   15w     REG               1,16    10240    777777 /Users/user/Library/Logs/Chatter/main.log
Chatter     501   user   17r     REG               1,16     2048    777778 /Applications/Chatter.app/Contents/Info.plist
Chatter     502   user   14u    IPv4 0x1234567890abcdf1      0t0       TCP 127.0.0.1:9222 (LISTEN)
Chatter     502   user   16u  KQUEUE                                       count=0, state=0x8
Chatter     503   user   18u     CHR               16,2      0t0       909 /dev/ttys002
`

func ctAppsNetworkAnswers() map[string]ctAppsOut {
	return map[string]ctAppsOut{
		"route -n get default": {out: "   route to: default\ndestination: default\n    gateway: 192.168.1.1\n  interface: en0\n"},
		"scutil --dns":         {out: "DNS configuration\n\nresolver #1\n  nameserver[0] : 192.168.1.1\n  nameserver[1] : 1.1.1.1\n"},
		"scutil --proxy":       {out: "<dictionary> {\n  HTTPEnable : 0\n}\n"},
		"lsof -i -P -n -sTCP:LISTEN": {out: "COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME\n" +
			"Chatter     501   user   12u  IPv4 0x1234567890abcdef      0t0  TCP 127.0.0.1:47321 (LISTEN)\n" +
			"Chatter     501   user   13u  IPv6 0x1234567890abcdee      0t0  TCP *:8080 (LISTEN)\n" +
			"Chatter     502   user   14u  IPv4 0x1234567890abcdf1      0t0  TCP 127.0.0.1:9222 (LISTEN)\n" +
			"cfprefsd    700   user    5u  IPv4 0x2222222222222221      0t0  TCP *:7000 (LISTEN)\n"},
		"ifconfig": {out: "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n" +
			"en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.1.42 netmask 0xffffff00 broadcast 192.168.1.255\n"},
		"lsof -i -P -n": {out: "COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME\n" +
			"Chatter     501   user   13u  IPv4 0x1234567890abcdf0      0t0  TCP 192.168.1.42:50000->203.0.113.10:443 (ESTABLISHED)\n" +
			"Chatter     501   user   19u  IPv4 0x1234567890abcdf2      0t0  TCP 192.168.1.42:50001->203.0.113.9:443 (ESTABLISHED)\n" +
			"Chatter     502   user   20u  IPv4 0x1234567890abcdf3      0t0  UDP *:5353\n" +
			"Chatter     503   user   21u  IPv4 0x1234567890abcdf4      0t0  TCP 192.168.1.42:50002->203.0.113.10:443 (CLOSE_WAIT)\n" +
			"ssh         820   user    3u  IPv4 0x7777777777777771      0t0  TCP 192.168.1.42:51022->203.0.113.99:22 (ESTABLISHED)\n"},
		"nettop -P -L 2 -x -d -J bytes_in,bytes_out -t external": {out: ",bytes_in,bytes_out,\nChatter.501,1000,500,\n,bytes_in,bytes_out,\nChatter.501,2048,512,\nssh.820,0,0,\n"},
	}
}

// ctAppsSampleReport is what a replayed sample(1) wrote to its report file.
const ctAppsSampleReport = "Sampling process 20 for 3 seconds with 25 millisecond of run time between samples\nCall graph:\n    1 main <&> (in Chatter)\n"

// ctAppsSampling answers process sample from the canned report: the Go handler
// reaches sample(1) through this seam, so a recorded case never runs it. The
// Rust replay runs the same capture over a scripted runner and report file.
type ctAppsSampling struct{ ctAppsProcesses }

func (ctAppsSampling) SampleProcess(_ context.Context, pid, _, _ int) (string, error) {
	if pid == 99 {
		return "", errors.New("sample pid 99: exit status 1: sample cannot examine process 99")
	}
	return ctAppsSampleReport, nil
}

func ctAppsSampleSetup(t *testing.T, _ contracttest.Case, cols *Collectors, srv *Server) {
	ctAppsPin(t, cols)
	srv.SetArtifactDir(t.TempDir())
	orig := idgen.Default
	idgen.Default = idgen.NewSequence("abcdefgh")
	t.Cleanup(func() { idgen.Default = orig })
	cols.Processes = ctAppsSampling{}
}

const ctAppsHosts = "127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1             localhost\n10.0.0.5        internal.corp.example.com # pinned\n"

// ctAppsDarwinWorld is a macOS host: bundles in /Applications, the process
// table, lsof and the network tools, every tool replayed through a recorder.
type ctAppsDarwinWorld struct {
	tree *ctAppsTree
	rec  *contracttest.Recorder
	opts process.CollectOptions
}

func ctAppsNewDarwinWorld(t *testing.T, apps []string, rows []ctAppsProcRow, details map[string]ctAppsProcDetail) *ctAppsDarwinWorld {
	t.Helper()
	now := ctAppsProcTime(t)
	tree := newCtAppsTree("/")
	fake := proc.NewFake()
	ctAppsInspectHost(tree, fake)
	tree.dir("/Applications/Utilities")
	byName := map[string]ctAppsApp{}
	for _, a := range ctAppsInspectApps() {
		byName[a.name] = a
	}
	for _, n := range apps {
		a, ok := byName[n]
		if !ok {
			t.Fatalf("no synthetic bundle %q", n)
		}
		a.add(tree, fake)
	}
	tree.text("/etc/hosts", ctAppsHosts)
	listing, comm := ctAppsProcPS(now, rows)
	fake.OnExact("ps", strings.Fields(ctAppsProcPSArgs), proc.Response{Result: proc.Result{Stdout: []byte(listing)}})
	fake.OnExact("ps", strings.Fields(ctAppsProcCommArgs), proc.Response{Result: proc.Result{Stdout: []byte(comm)}})
	fake.On(proc.MatchPrefix("lsof", "-p"), proc.Response{Result: proc.Result{Stdout: []byte(ctAppsChatterLsof)}})
	ctAppsInstall(fake, ctAppsNetworkAnswers())
	rec := &contracttest.Recorder{Inner: fake}
	dm := ctAppsProcDetailMap(details)
	return &ctAppsDarwinWorld{tree: tree, rec: rec, opts: process.CollectOptions{
		OS: hostos.Darwin, Runner: rec, Now: func() time.Time { return now },
		MemoryBytes:     func() uint64 { return ctAppsProcMemBytes },
		DetailCollector: func([]process.Info) map[int]process.Details { return dm },
	}}
}

// ctAppsInspectSetup serves inspect_app, and the processes and sockets of its
// deep mode, from a macOS host with the named bundles installed.
func ctAppsInspectSetup(apps ...string) func(*testing.T, contracttest.Case, *Collectors, *Server) {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		ctAppsPin(t, cols)
		t.Setenv("HOME", ctAppsInspectHome)
		w := ctAppsNewDarwinWorld(t, apps, ctAppsChatterRows(), ctAppsChatterDetails())
		restore := detect.SetFSForTest(ctAppsDetectFS{ctAppsFS{w.tree}})
		t.Cleanup(restore)
		w.tree.write(t, c)
		cols.Apps = ctAppsInspector{rec: w.rec, now: ctAppsProcTime(t)}
		cols.Processes = ctAppsProcesses{base: w.opts}
		cols.Network = ctAppsNetwork{root: filepath.Join(c.Dir, "root"), rec: w.rec}
		ctAppsSaveCalls(t, c, w.rec)
	}
}

func ctAppsInspectHostJSON() map[string]any {
	return map[string]any{
		"now": ctAppsProcNow, "tz_offset": ctAppsProcTZ, "env": map[string]string{"HOME": ctAppsInspectHome},
		"processes": map[string]any{"memory_bytes": ctAppsProcMemBytes, "details": ctAppsChatterDetails()},
	}
}

// ---- snapshot hosts

// ctAppsSnapshotHostJSON is what the Rust replay needs of ctAppsSnapshotCreateLinux.
func ctAppsSnapshotHostJSON() map[string]any {
	return map[string]any{
		"os": "linux", "now": ctAppsProcNow, "tz_offset": ctAppsProcTZ,
		"env": map[string]string{"HOME": "/home/user"}, "arch": ctAppsSnapshotCreateArch, "uid": ctAppsSnapshotCreateUID,
		"memory":    map[string]any{"darwin_sample": nil, "page_size": 4096},
		"processes": map[string]any{"memory_bytes": 0, "details": map[string]any{}, "page_size": 4096},
		"mounts":    map[string]any{"mounts": nil, "error": ""},
		"host": map[string]any{
			"ok": true, "hostname": ctAppsSnapshotCreateHostname, "boot_time": "",
			"load_averages": map[string]any{"one_minute": 2.5, "five_minute": 1.75, "fifteen_minute": 1.25},
		},
	}
}

// ctAppsSnapshotLinuxSetup builds snapshots of the CLI's Linux host (/etc,
// /proc and df) and stores them in a database under a scratch home.
func ctAppsSnapshotLinuxSetup(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
	ctAppsPin(t, cols)
	t.Setenv("HOME", t.TempDir())
	ctAppsInstallHooks(t, c, cols)
}

func ctAppsInstallHooks(t *testing.T, c contracttest.Case, cols *Collectors) {
	t.Helper()
	storagestate.ResetMountRoleCacheForTest()
	h := ctAppsSnapshotCreateLinux(t)
	restore := detect.SetFSForTest(ctAppsDetectFS{ctAppsFS{h.tree}})
	t.Cleanup(restore)
	h.tree.write(t, c)
	cols.Snapshots = ctAppsSnapshots{hook: h.hook(c, ctAppsProcTime(t))}
	ctAppsSaveCalls(t, c, h.rec)
}

// ctAppsStoreSeed is the database of the snapshot list and get cases.
func ctAppsStoreSeed(t *testing.T) *ctAppsSnapshotSeed { return ctAppsSnapshotStore(t) }

// ctAppsStoreHost is the seed the Rust replay writes into its own database.
func ctAppsStoreHost() map[string]any {
	// The seed holds blobs that need a *testing.T to build; see ctAppsStoreSetup.
	return map[string]any{"now": ctAppsProcNow, "tz_offset": ctAppsProcTZ, "env": map[string]string{"HOME": "/Users/user"}}
}

// ctAppsStoreSetup seeds the database under a scratch home and, when host is
// not nil, records the seed in the case's host document.
func ctAppsStoreSetup(seedFor func(*testing.T) *ctAppsSnapshotSeed, home string) func(*testing.T, contracttest.Case, *Collectors, *Server) {
	return func(t *testing.T, c contracttest.Case, cols *Collectors, _ *Server) {
		ctAppsPin(t, cols)
		scratch := t.TempDir()
		t.Setenv("HOME", scratch)
		if home == "" {
			t.Setenv("HOME", "")
			return
		}
		if seed := seedFor(t); seed != nil {
			ctAppsSnapshotWriteSeed(t, filepath.Join(scratch, ".spectra", "spectra.db"), seed)
		}
	}
}

// ctAppsStoreSeedFile is the seed document the Rust replay reads: it is
// written beside the case, because the blobs of the seed need a *testing.T.
func ctAppsStoreSeedJSON(t *testing.T, c contracttest.Case, seed *ctAppsSnapshotSeed) {
	t.Helper()
	b, err := json.MarshalIndent(seed, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	ctAppsCaseFile(t, c, "seed.json", append(b, '\n'))
}

// ---- cases

func init() {
	darwinOnlyProcess := ctMCPSession(
		ctMCPCall(1, "process", `{}`),
		ctMCPCall(2, "process", `{"operation":"list","limit":4,"include_raw":true}`),
		ctMCPCall(3, "process", `{"operation":"list","bundles":["/Applications/Xcode.app","/Applications/Google Chrome.app"],"limit":6,"deep":true,"include_raw":true}`),
		ctMCPCall(4, "process", `{"operation":"tree","paths":["/Applications/Xcode.app"]}`),
		ctMCPCall(5, "process", `{"operation":"by_app","paths":["/Applications/Xcode.app"],"bundles":["/Applications/Google Chrome.app"],"deep":true}`),
		ctMCPCall(6, "process", `{"operation":"by_app","bundles":["/Applications/Xcode.app"],"include_raw":true}`),
		ctMCPCall(7, "process", `{"operation":"by_app"}`),
		ctMCPCall(8, "process", `{"operation":"by_app","bundles":["/Applications/Nothing.app"],"include_raw":true}`),
		ctMCPCall(9, "process", `{"operation":"sample"}`),
		ctMCPCall(10, "process", `{"operation":"sample","pid":400,"duration_seconds":61}`),
		ctMCPCall(11, "process", `{"operation":"history"}`),
	)
	ctMCPAddTool("tool-apps-process-darwin", ctMCPSpec{
		Requests: darwinOnlyProcess, OS: hostos.Darwin, Host: ctAppsDarwinProcessHost(), Setup: ctAppsDarwinProcessSetup,
	})

	ctMCPAddTool("tool-apps-process-sample-darwin", ctMCPSpec{
		Requests: ctMCPSession(
			ctMCPCall(1, "process", `{"operation":"sample","pid":20,"duration_seconds":3,"interval_millis":25,"include_raw":true}`),
			ctMCPCall(2, "process", `{"operation":"sample","pid":20}`),
			ctMCPCall(3, "process", `{"operation":"sample","pid":99,"duration_seconds":60}`),
			ctMCPCall(4, "process", `{"operation":"sample","pid":20,"duration_seconds":0,"interval_millis":-1}`),
		),
		OS: hostos.Darwin, Host: map[string]any{
			"now": ctAppsProcNow, "tz_offset": ctAppsProcTZ,
			"sample": map[string]any{"report": ctAppsSampleReport, "failures": map[string]string{"99": "sample cannot examine process 99"}},
		},
		Setup: ctAppsSampleSetup,
	})

	ctMCPAddTool("tool-apps-process-linux", ctMCPSpec{
		Requests: ctMCPSession(
			ctMCPCall(1, "process", `{}`),
			ctMCPCall(2, "process", `{"operation":"list","limit":3,"include_raw":true}`),
			ctMCPCall(3, "process", `{"operation":"list","limit":-2,"bundles":["/opt/x.app"],"paths":["/opt/y.app"]}`),
			ctMCPCall(4, "process", `{"operation":"tree"}`),
			ctMCPCall(5, "process", `{"operation":"by_app","paths":["/opt/app.app"]}`),
			ctMCPCall(6, "process", `{"operation":"sample"}`),
			ctMCPCall(7, "process", `{"operation":"sample","pid":100,"duration_seconds":61}`),
			ctMCPCall(8, "process", `{"operation":"sample","pid":100,"duration_seconds":-1}`),
			ctMCPCall(9, "process", `{"operation":"sample","pid":100,"duration_seconds":5,"interval_millis":20}`),
			ctMCPCall(10, "process", `{"operation":"history"}`),
			ctMCPCall(11, "process", `{"operation":"history","pid":-3,"limit":5}`),
			ctMCPCall(12, "process", `{"operation":"nope"}`),
			ctMCPCall(13, "process", `{"pid":"x"}`),
			ctMCPCall(14, "process", `[1]`),
			ctMCPCall(15, "process", `{"operation":"list","limit":"two","deep":"yes","pid":1.5}`),
			ctMCPCall(16, "process", `null`),
		),
		Host: ctAppsLinuxProcessHost(), Setup: ctAppsLinuxProcessSetup,
	})

	ctMCPAddTool("tool-apps-inspect-darwin", ctMCPSpec{
		Requests: ctMCPSession(
			ctMCPCall(1, "inspect_app", `{"paths":["/Applications/Chatter.app"],"include_raw":true}`),
			ctMCPCall(2, "inspect_app", `{"paths":["/Applications/Notes Pro.app","/Applications/Missing.app","/Applications/Ledger.app","/Applications/Mystery.app"]}`),
			ctMCPCall(3, "inspect_app", `{"paths":["/Applications/Chatter.app"],"deep":true,"network":true,"assess_gatekeeper":true}`),
			ctMCPCall(4, "inspect_app", `{"paths":["/Applications/Ledger.app","/Applications/Missing.app"],"deep":true}`),
			ctMCPCall(5, "inspect_app", `{}`),
			ctMCPCall(6, "inspect_app", `{"paths":[]}`),
			ctMCPCall(7, "inspect_app", `{"paths":5}`),
			ctMCPCall(8, "inspect_app", `"x"`),
		),
		OS: hostos.Darwin, Host: ctAppsInspectHostJSON(), Setup: ctAppsInspectSetup("Chatter", "Notes Pro", "Ledger", "Mystery"),
	})

	ctMCPAddTool("tool-apps-inspect-linux", ctMCPSpec{
		Requests: ctMCPSession(
			ctMCPCall(1, "inspect_app", `{}`),
			ctMCPCall(2, "inspect_app", `{"paths":["/Applications/X.app"],"deep":true}`),
			ctMCPCall(3, "inspect_app", `{"paths":5}`),
		),
		Setup: func(t *testing.T, _ contracttest.Case, cols *Collectors, _ *Server) { ctAppsPin(t, cols) },
	})

	ctMCPAddTool("tool-apps-snapshot-linux", ctMCPSpec{
		Requests: ctMCPSession(
			ctMCPCall(1, "snapshot", `{}`),
			ctMCPCall(2, "snapshot", `{"operation":"create","skip_apps":true,"limit_summary":2,"include_raw":true}`),
			ctMCPCall(3, "snapshot", `{"operation":"baseline","store":true,"name":"golden"}`),
			ctMCPCall(4, "snapshot", `{"operation":"list"}`),
			ctMCPCall(5, "snapshot", `{"operation":"get","id":"snap-20261123T100000Z-0000","include_raw":true}`),
			ctMCPCall(6, "snapshot", `{"operation":"get","id":"snap-20261123T100000Z-0000","limit_summary":1}`),
			ctMCPCall(7, "snapshot", `{"operation":"get"}`),
			ctMCPCall(8, "snapshot", `{"operation":"get","id":"snap-missing"}`),
			ctMCPCall(9, "snapshot", `{"operation":"diff","id_a":"a"}`),
			ctMCPCall(10, "snapshot", `{"operation":"diff"}`),
			ctMCPCall(11, "snapshot", `{"operation":"bogus"}`),
			ctMCPCall(12, "snapshot", `{"network":"yes","store":1}`),
			ctMCPCall(13, "snapshot", `[true]`),
		),
		Host: ctAppsSnapshotHostJSON(), Setup: ctAppsSnapshotLinuxSetup,
	})

	ctMCPAddTool("tool-apps-snapshot-store", ctMCPSpec{
		Requests: ctMCPSession(
			ctMCPCall(1, "snapshot", `{"operation":"list"}`),
			ctMCPCall(2, "snapshot", `{"operation":"list","kind":"00000000-0000-4000-8000-0000000000AA"}`),
			ctMCPCall(3, "snapshot", `{"operation":"list","kind":"live"}`),
			ctMCPCall(4, "snapshot", `{"operation":"get","id":"snap-20261120T090000Z-0001"}`),
			ctMCPCall(5, "snapshot", `{"operation":"get","id":"snap-20261122T090000Z-0003","include_raw":true,"limit_summary":1}`),
			ctMCPCall(6, "snapshot", `{"operation":"get","id":"snap-20261123T090000Z-0006","limit_summary":-4}`),
			ctMCPCall(7, "snapshot", `{"operation":"get","id":"snap-20261121T090000Z-0002"}`),
			ctMCPCall(8, "snapshot", `{"operation":"get","id":"snap-20261123T093000Z-0007"}`),
			ctMCPCall(9, "snapshot", `{"operation":"get","id":"snap-missing"}`),
			ctMCPCall(10, "snapshot", `{"operation":"get"}`),
			ctMCPCall(11, "snapshot", `{"operation":"diff","id_a":"snap-20261120T090000Z-0001","id_b":""}`),
			ctMCPCall(12, "snapshot", `{"operation":"list","kind":5}`),
		),
		Host: ctAppsStoreHost(),
		Setup: func(t *testing.T, c contracttest.Case, cols *Collectors, srv *Server) {
			seed := ctAppsSnapshotStore(t)
			ctAppsStoreSeedJSON(t, c, seed)
			ctAppsStoreSetup(func(*testing.T) *ctAppsSnapshotSeed { return seed }, "x")(t, c, cols, srv)
		},
	})

	ctMCPAddTool("tool-apps-snapshot-nohome", ctMCPSpec{
		Requests: ctMCPSession(
			ctMCPCall(1, "snapshot", `{"operation":"list"}`),
			ctMCPCall(2, "snapshot", `{"operation":"get","id":"snap-x"}`),
		),
		Host:  map[string]any{"now": ctAppsProcNow, "tz_offset": ctAppsProcTZ},
		Setup: ctAppsStoreSetup(nil, ""),
	})

	ctMCPAddTool("tool-apps-jobs", ctMCPSpec{
		Requests: ctMCPSession(
			ctMCPCall(1, "job_start", `{"tool":"process","arguments":{"operation":"sample","pid":7,"duration_seconds":2}}`),
			ctMCPCall(2, "job_start", `{"tool":"process","arguments":{"operation":"list"}}`),
			ctMCPCall(3, "job_start", `{"tool":"process","arguments":{}}`),
			ctMCPCall(4, "job_start", `{"tool":"process"}`),
			ctMCPCall(5, "job_start", `{"tool":"process","arguments":{"operation":"sample"}}`),
			ctMCPCall(6, "job_start", `{"tool":"process","arguments":{"operation":"sample","pid":1,"duration_seconds":99}}`),
			ctMCPCall(7, "job_start", `{"tool":"process","arguments":{"operation":7}}`),
			ctMCPCall(8, "job_start", `{"tool":"process","arguments":{"pid":"x"}}`),
			ctMCPCall(9, "job_start", `{"tool":"snapshot","arguments":{"operation":"baseline","skip_apps":true}}`),
			ctMCPCall(10, "job_start", `{"tool":"snapshot","arguments":{"operation":"list"}}`),
			ctMCPCall(11, "job_start", `{"tool":"snapshot","arguments":{"operation":"diff","id_a":"a","id_b":"b"}}`),
			ctMCPCall(12, "job_start", `{"tool":"snapshot","arguments":{"operation":5}}`),
			ctMCPCall(13, "job_start", `{"tool":"snapshot","arguments":{"store":"yes"}}`),
			ctMCPCall(14, "job_start", `{"tool":"inspect_app","arguments":{}}`),
		),
		Host: map[string]any{"now": ctAppsProcNow, "tz_offset": ctAppsProcTZ},
		Setup: func(t *testing.T, _ contracttest.Case, cols *Collectors, _ *Server) {
			ctAppsPin(t, cols)
			t.Setenv("HOME", t.TempDir())
			cols.Processes = ctAppsProcesses{}
			cols.Snapshots = ctAppsStubSnapshots{}
		},
	})
}
