package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/diskusage"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/process"
	"github.com/kaeawc/spectra/internal/uninstall"
)

// The uninstall cases run `spectra uninstall` through dispatch over a fixture
// tree: tree.json over root/ (as the inspect cases), plus owners.json with
// every path's uid, gid and permission bits, which a git checkout cannot hold.
// codesign, mdfind, pkgutil, kill and launchctl answer from a script and are
// recorded in calls.json; the process tables successive reads return are in
// case.json. Every rename and mkdir the fixture filesystem sees, and every
// kill and launchctl call, is written in order to mutations.json, so the
// replay checks the exact changes apply makes. Nothing touches the real disk.

const (
	ctUnHome    = "/Users/user"
	ctUnUID     = 501
	ctUnGID     = 20
	ctUnSelfPID = 4242
	ctUnPlan    = "/tmp/plan.json"
	ctUnNow     = "2026-11-20T12:00:00Z"
	ctUnTeam    = "ABCDE12345"
	ctUnFinder  = "/System/Library/CoreServices/Finder.app"
)

// ctUnGIDs are the user's groups: staff, admin (which may write
// /Applications), and two more a macOS user has.
var ctUnGIDs = []int64{ctUnGID, 80, 12, 61}

// ctMutation is one change (or attempt) in mutations.json; the Rust replay's
// spectra_macos::mutlog::Mutation.
type ctMutation struct {
	Op    string   `json:"op"`
	Path  string   `json:"path,omitempty"`
	To    string   `json:"to,omitempty"`
	Mode  string   `json:"mode,omitempty"`
	Name  string   `json:"name,omitempty"`
	Args  []string `json:"args,omitempty"`
	Data  string   `json:"data,omitempty"`
	Error string   `json:"error,omitempty"`
}

// ctOwner is a path's owner and permission bits in owners.json.
type ctOwner struct {
	UID  int64  `json:"uid"`
	GID  int64  `json:"gid"`
	Perm uint32 `json:"perm"`
}

// ctProc is one process in a recorded table.
type ctProc struct {
	PID             int    `json:"pid"`
	Command         string `json:"command"`
	ExecutablePath  string `json:"executable_path"`
	FullCommandLine string `json:"full_command_line,omitempty"`
	StartTime       string `json:"start_time"`
}

// ctUninstallFS is the fixture as uninstall.FS. Its rules are
// spectra_macos::uninstall::memfs::MemFs's: every link on the way is followed
// (the last one only by stat), a rename moves the subtree and fails when the
// source or the destination's folder is missing, the destination exists or
// the source is listed in failRename, and mkdir fails when anything exists
// there or the parent is missing.
type ctUninstallFS struct {
	t          *ctTree
	owners     map[string]ctOwner
	log        *[]ctMutation
	failRename map[string]bool
}

func ctUnKey(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

func (f *ctUninstallFS) canonical(p string, followLast bool) (string, error) {
	var pending []string
	for _, c := range strings.Split(ctUnKey(p), "/") {
		if c != "" {
			pending = append([]string{c}, pending...)
		}
	}
	cur, hops := "/", 0
	for len(pending) > 0 {
		comp := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if comp == ".." {
			cur = path.Dir(cur)
			continue
		}
		last := len(pending) == 0
		cand := "/" + comp
		if cur != "/" {
			cand = cur + "/" + comp
		}
		n, ok := f.t.nodes[cand]
		if !ok {
			if last {
				return cand, nil
			}
			return "", syscall.ENOENT
		}
		if n.Type == "symlink" && (!last || followLast) {
			if hops++; hops > 40 {
				return "", syscall.ELOOP
			}
			if strings.HasPrefix(n.Target, "/") {
				cur = "/"
			}
			parts := strings.Split(n.Target, "/")
			for i := len(parts) - 1; i >= 0; i-- {
				if parts[i] != "" && parts[i] != "." {
					pending = append(pending, parts[i])
				}
			}
			continue
		}
		if !last && n.Type != "dir" {
			return "", syscall.ENOTDIR
		}
		cur = cand
	}
	return cur, nil
}

func (f *ctUninstallFS) lnode(op, p string) (string, *ctNode, error) {
	k, err := f.canonical(p, false)
	if err != nil {
		return "", nil, &fs.PathError{Op: op, Path: p, Err: err}
	}
	n, ok := f.t.nodes[k]
	if !ok {
		return "", nil, &fs.PathError{Op: op, Path: p, Err: syscall.ENOENT}
	}
	return k, n, nil
}

func (f *ctUninstallFS) snode(op, p string) (string, *ctNode, error) {
	k, err := f.canonical(p, true)
	if err != nil {
		return "", nil, &fs.PathError{Op: op, Path: p, Err: err}
	}
	n, ok := f.t.nodes[k]
	if !ok {
		return "", nil, &fs.PathError{Op: op, Path: p, Err: syscall.ENOENT}
	}
	return k, n, nil
}

func (f *ctUninstallFS) Meta(p string) (uninstall.Meta, error) {
	k, n, err := f.lnode("lstat", p)
	if err != nil {
		return uninstall.Meta{}, err
	}
	o := f.owners[k]
	mode := fs.FileMode(o.Perm)
	switch n.Type {
	case "dir":
		mode |= fs.ModeDir
	case "symlink":
		mode |= fs.ModeSymlink
	}
	return uninstall.Meta{Mode: mode, UID: o.UID, GID: o.GID}, nil
}

func (f *ctUninstallFS) ReadDir(p string) ([]fs.DirEntry, error) {
	k, n, err := f.snode("open", p)
	if err != nil {
		return nil, err
	}
	if n.Denied {
		return nil, &fs.PathError{Op: "open", Path: p, Err: syscall.EACCES}
	}
	if n.Type != "dir" {
		return nil, &fs.PathError{Op: "readdirent", Path: p, Err: syscall.ENOTDIR}
	}
	prefix := k + "/"
	if k == "/" {
		prefix = "/"
	}
	var out []fs.DirEntry
	for name, c := range f.t.nodes {
		if rest, ok := strings.CutPrefix(name, prefix); ok && rest != "" && !strings.Contains(rest, "/") {
			out = append(out, fs.FileInfoToDirEntry(ctInfo{c}))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

func (f *ctUninstallFS) ReadFile(p string) ([]byte, error) {
	k, n, err := f.snode("open", p)
	if err != nil {
		return nil, err
	}
	if n.Type == "dir" {
		return nil, &fs.PathError{Op: "read", Path: p, Err: syscall.EISDIR}
	}
	return []byte(f.t.content[k]), nil
}

func (f *ctUninstallFS) logOp(m ctMutation, err error) {
	if err != nil {
		m.Error = err.Error()
	}
	*f.log = append(*f.log, m)
}

func (f *ctUninstallFS) Rename(oldpath, newpath string) error {
	err := f.rename(oldpath, newpath)
	f.logOp(ctMutation{Op: "rename", Path: oldpath, To: newpath}, err)
	return err
}

func (f *ctUninstallFS) rename(oldpath, newpath string) error {
	fail := func(errno syscall.Errno) error {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: errno}
	}
	if f.failRename[oldpath] {
		return fail(syscall.EPERM)
	}
	from, err1 := f.canonical(oldpath, false)
	to, err2 := f.canonical(newpath, false)
	if err1 != nil || err2 != nil {
		return fail(syscall.ENOENT)
	}
	if _, ok := f.t.nodes[from]; !ok {
		return fail(syscall.ENOENT)
	}
	parent, ok := f.t.nodes[path.Dir(to)]
	switch {
	case !ok:
		return fail(syscall.ENOENT)
	case parent.Type != "dir":
		return fail(syscall.ENOTDIR)
	}
	if _, ok := f.t.nodes[to]; ok {
		return fail(syscall.EEXIST)
	}
	for _, p := range ctSorted(f.t.nodes) {
		if p != from && !strings.HasPrefix(p, from+"/") {
			continue
		}
		dest := to + p[len(from):]
		n := f.t.nodes[p]
		delete(f.t.nodes, p)
		n.Path = dest
		f.t.nodes[dest] = n
		if c, ok := f.t.content[p]; ok {
			delete(f.t.content, p)
			f.t.content[dest] = c
		}
		o := f.owners[p]
		delete(f.owners, p)
		f.owners[dest] = o
	}
	return nil
}

func (f *ctUninstallFS) Mkdir(p string, perm fs.FileMode) error {
	err := f.mkdir(p, perm)
	f.logOp(ctMutation{Op: "mkdir", Path: p, Mode: fmt.Sprintf("%#o", perm)}, err)
	return err
}

func (f *ctUninstallFS) mkdir(p string, perm fs.FileMode) error {
	fail := func(errno syscall.Errno) error { return &fs.PathError{Op: "mkdir", Path: p, Err: errno} }
	k, err := f.canonical(p, false)
	if err != nil {
		return fail(syscall.ENOENT)
	}
	if _, ok := f.t.nodes[k]; ok {
		return fail(syscall.EEXIST)
	}
	parent, ok := f.t.nodes[path.Dir(k)]
	switch {
	case !ok:
		return fail(syscall.ENOENT)
	case parent.Type != "dir":
		return fail(syscall.ENOTDIR)
	}
	f.t.add(ctNode{Path: k, Type: "dir", Blocks: 8})
	f.owners[k] = ctOwner{UID: ctUnUID, GID: ctUnGID, Perm: uint32(perm.Perm())}
	return nil
}

func (f *ctUninstallFS) Readlink(p string) (string, error) {
	_, n, err := f.lnode("readlink", p)
	if err != nil {
		return "", err
	}
	if n.Type != "symlink" {
		return "", &fs.PathError{Op: "readlink", Path: p, Err: syscall.EINVAL}
	}
	return n.Target, nil
}

func (f *ctUninstallFS) EvalSymlinks(p string) (string, error) { return ctFS{f.t}.EvalSymlinks(p) }

func (f *ctUninstallFS) Size(p string) uint64 {
	_, n, err := f.lnode("lstat", p)
	if err != nil {
		return 0
	}
	if n.Type != "dir" {
		if n.Blocks > 0 {
			return uint64(n.Blocks) * 512
		}
		if n.Type == "file" && n.Size > 0 {
			return uint64(n.Size)
		}
		return 0
	}
	res, err := diskusage.Walk(context.Background(), p, diskusage.Options{Top: 1, FS: ctFS{f.t}})
	if err != nil {
		return 0
	}
	return res.TotalBytes
}

// ctUnRunner answers by exact command line, then by the longest prefix, and
// exits 1 for anything unscripted.
type ctUnRunner struct {
	exact  map[string]proc.Result
	prefix map[string]proc.Result
}

func (r *ctUnRunner) Run(_ context.Context, c proc.Cmd) (proc.Result, error) {
	key := strings.Join(append([]string{c.Name}, c.Args...), " ")
	if res, ok := r.exact[key]; ok {
		return res, nil
	}
	best, found := "", false
	for p := range r.prefix {
		if strings.HasPrefix(key, p) && len(p) >= len(best) {
			best, found = p, true
		}
	}
	if found {
		return r.prefix[best], nil
	}
	return proc.Result{ExitCode: 1}, nil
}

// ctLogRunner writes every kill and launchctl call to the mutation log.
type ctLogRunner struct {
	inner proc.Runner
	log   *[]ctMutation
}

func (r ctLogRunner) Run(ctx context.Context, c proc.Cmd) (proc.Result, error) {
	if c.Name == "kill" || c.Name == "launchctl" {
		*r.log = append(*r.log, ctMutation{Op: "run", Name: c.Name, Args: append([]string{}, c.Args...)})
	}
	return r.inner.Run(ctx, c)
}

// ctUn is a fixture host being built.
type ctUn struct {
	t      *ctTree
	owners map[string]ctOwner
	run    *ctUnRunner
	// rootOwned paths (and everything below them) belong to root:wheel.
	rootOwned []string
}

func newCtUn() *ctUn {
	u := &ctUn{t: newCtTree("/"), owners: map[string]ctOwner{}, run: &ctUnRunner{exact: map[string]proc.Result{}, prefix: map[string]proc.Result{}}}
	u.t.nodes["/"] = &ctNode{Path: "/", Type: "dir", Blocks: 8, Dev: 1, Ino: 2, MTime: ctMTime}
	u.t.dir("/Applications")
	u.t.dir("/Applications/Utilities")
	u.t.dir(ctUnHome + "/.Trash")
	u.t.dir(ctUnHome + "/Library/Caches")
	u.t.dir(ctUnHome + "/Library/Preferences")
	u.t.dir("/Library/Application Support")
	u.t.dir("/var/db/receipts")
	u.t.dir("/tmp")
	u.app("/System/Library/CoreServices", "Finder", "com.apple.finder", "")
	u.app("/System/Applications", "Calculator", "com.apple.calculator", "")
	u.rootOwned = []string{"/Library", "/System", "/var"}
	u.spotlight()
	u.prefix(proc.Result{}, "launchctl", "bootout")
	return u
}

func (u *ctUn) exact(r proc.Result, name string, args ...string) {
	u.run.exact[strings.Join(append([]string{name}, args...), " ")] = r
}

func (u *ctUn) prefix(r proc.Result, name string, args ...string) {
	u.run.prefix[strings.Join(append([]string{name}, args...), " ")] = r
}

// ctPlist is an XML plist with keys in the given order and extra raw XML.
func ctUninstallPlist(kv [][2]string, extra string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>`)
	for _, p := range kv {
		fmt.Fprintf(&b, "<key>%s</key><string>%s</string>", p[0], p[1])
	}
	b.WriteString(extra)
	b.WriteString(`</dict></plist>`)
	return b.String()
}

// app writes a minimal bundle at dir/name.app with the given bundle id.
func (u *ctUn) app(dir, name, id, extra string) string {
	p := dir + "/" + name + ".app"
	u.t.text(p+"/Contents/Info.plist", ctUninstallPlist([][2]string{{"CFBundleIdentifier", id}, {"CFBundleName", name}, {"CFBundleShortVersionString", "1.0"}}, extra))
	u.t.text(p+"/Contents/MacOS/"+name, "bin")
	return p
}

func (u *ctUn) helper(bundle, sub, name, id string) {
	u.t.text(bundle+"/Contents/"+sub+"/"+name+"/Contents/Info.plist", ctUninstallPlist([][2]string{{"CFBundleIdentifier", id}}, ""))
}

func (u *ctUn) launchd(p, label, program, extra string) string {
	kv := [][2]string{{"Label", label}}
	if program != "" {
		kv = append(kv, [2]string{"Program", program})
	}
	u.t.text(p, ctUninstallPlist(kv, extra))
	return p
}

// signing scripts a verified signature with team and the given app groups.
func (u *ctUn) signing(bundle, team string, groups ...string) {
	if team != "" {
		u.exact(proc.Result{}, "codesign", "--verify", "--strict", bundle)
	}
	u.exact(proc.Result{Stderr: []byte("Identifier=x\nTeamIdentifier=" + team + "\n")}, "codesign", "-dv", bundle)
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>com.apple.security.application-groups</key><array>`)
	for _, g := range groups {
		fmt.Fprintf(&b, "<string>%s</string>", g)
	}
	b.WriteString(`</array></dict></plist>`)
	u.exact(proc.Result{Stdout: []byte(b.String())}, "codesign", "-d", "--entitlements", ":-", bundle)
}

// spotlight makes mdfind answer every query with hits plus the canary.
func (u *ctUn) spotlight(hits ...string) {
	u.prefix(proc.Result{Stdout: []byte(strings.Join(append(hits, ctUnFinder), "\n") + "\n")}, "mdfind")
}

func (u *ctUn) ownersFor() map[string]ctOwner {
	out := map[string]ctOwner{}
	for p, n := range u.t.nodes {
		if o, ok := u.owners[p]; ok {
			out[p] = o
			continue
		}
		perm := uint32(0o644)
		if n.Type != "file" {
			perm = 0o755
		}
		o := ctOwner{UID: ctUnUID, GID: ctUnGID, Perm: perm}
		switch p {
		case "/", "/Users":
			o.UID, o.GID = 0, 0
		case "/Applications":
			o.UID, o.GID, o.Perm = 0, 80, 0o775
		}
		for _, r := range u.rootOwned {
			if p == r || strings.HasPrefix(p, r+"/") {
				o.UID, o.GID = 0, 0
			}
		}
		out[p] = o
	}
	return out
}

// ctUnRich is an app with something in every location: helpers, declared
// jobs, a verified team with app groups, a receipt, root-owned system items,
// a name-only match and lookalikes that must not match.
func ctUnRich(u *ctUn) string {
	app := u.app("/Applications", "Foo", "com.foo.app",
		`<key>CFBundleDisplayName</key><string>Foo Display</string><key>SMPrivilegedExecutables</key><dict><key>com.foo.app.privhelper</key><string>identifier x</string></dict>`)
	u.helper(app, "Frameworks", "Foo Helper.app", "com.foo.app.helper")
	u.helper(app, "PlugIns", "Share.appex", "com.github.Squirrel")
	u.t.text(app+"/Contents/Library/LaunchServices/com.foo.app.privhelper", "tool")
	u.t.file(app+"/Contents/Resources/big.bin", 3<<20)
	other := u.app("/Applications", "Bar", "com.foo.bar", "")
	u.signing(app, ctUnTeam, ctUnTeam+".com.foo.app", ctUnTeam+".suite", "group.com.foo.app", "group.com.foo")
	u.signing(other, ctUnTeam, ctUnTeam+".suite")
	lib := ctUnHome + "/Library/"
	u.t.dir(lib + "Application Support/com.foo.app")
	u.t.file(lib+"Application Support/com.foo.app/data.db", 5000)
	u.t.dir(lib + "Application Support/Foo")
	u.t.dir(lib + "Application Support/com.foo")
	u.t.dir(lib + "Caches/com.foo.app")
	u.t.file(lib+"Caches/com.foo.app/Cache.db", 70000)
	u.t.dir(lib + "Caches/com.foo.app.helper")
	u.t.dir(lib + "Caches/com.foo.application")
	u.t.dir(lib + "Caches/com.github.Squirrel")
	u.t.text(lib+"Preferences/com.foo.app.plist", "prefs")
	u.t.text(lib+"Preferences/com.foo.application.plist", "x")
	u.t.text(lib+"Preferences/ByHost/com.foo.app.0123456789AB-CDEF.plist", "x")
	u.t.text(lib+"Preferences/ByHost/com.foo.app.helper2.0123456789AB.plist", "x")
	u.t.dir(lib + "Containers/com.foo.app/Data")
	u.t.dir(lib + "Saved Application State/com.foo.app.savedState")
	u.t.text(lib+"HTTPStorages/com.foo.app.binarycookies", "c")
	u.t.dir(lib + "WebKit/com.foo.app")
	u.t.dir(lib + "Logs/com.foo.app")
	for _, g := range []string{ctUnTeam + ".com.foo.app", ctUnTeam + ".suite", ctUnTeam + ".unlisted", "group.com.foo.app", "group.com.foo", "ZZZZZ99999.com.foo.app"} {
		u.t.dir(lib + "Group Containers/" + g)
	}
	u.launchd(lib+"LaunchAgents/com.foo.app.agent.plist", "com.foo.app.agent", app+"/Contents/MacOS/Foo", "")
	u.launchd(lib+"LaunchAgents/whatever.plist", "com.vendor.updater", app+"/Contents/MacOS/Foo", "")
	u.launchd(lib+"LaunchAgents/com.foo.other.plist", "com.foo.other", "/opt/foo/other", "")
	u.t.dir("/Library/Application Support/com.foo.app")
	u.t.text("/Library/PrivilegedHelperTools/com.foo.app.privhelper", "bin")
	u.launchd("/Library/LaunchDaemons/com.foo.app.privhelper.plist", "com.foo.app.privhelper", "/Library/PrivilegedHelperTools/com.foo.app.privhelper", "")
	u.launchd("/Library/LaunchDaemons/com.foo.app.daemon.plist", "com.foo.app.daemon", "/usr/local/bin/food",
		`<key>AssociatedBundleIdentifiers</key><array><string>com.foo.app</string></array>`)
	u.t.text("/Library/Foo/tool", "bin")
	u.t.text("/Library/Shared/lib.dylib", "lib")
	u.t.text("/var/db/receipts/com.foo.pkg.bom", "bom")
	u.t.text("/var/db/receipts/com.foo.pkg.plist", "plist")
	u.exact(proc.Result{Stdout: []byte("volume: /\npath: " + app + "\n\npkgid: com.foo.pkg\npkg-version: 1\n")}, "pkgutil", "--file-info", app)
	u.exact(proc.Result{Stdout: []byte("package-id: com.foo.pkg\nvolume: /\nlocation: \n")}, "pkgutil", "--pkg-info", "com.foo.pkg")
	u.exact(proc.Result{Stdout: []byte("Applications\nApplications/Foo.app\nApplications/Foo.app/Contents\nLibrary\nLibrary/Foo\nLibrary/Foo/tool\nLibrary/Shared/lib.dylib\n../etc/passwd\n")},
		"pkgutil", "--files", "com.foo.pkg")
	u.exact(proc.Result{Stdout: []byte("pkgid: com.foo.pkg\n")}, "pkgutil", "--file-info", "/Library/Foo/tool")
	u.exact(proc.Result{Stdout: []byte("pkgid: com.foo.pkg\npkgid: com.other.pkg\n")}, "pkgutil", "--file-info", "/Library/Shared/lib.dylib")
	return app
}

// ctUnSimple is an app with a bundle, user data, an own launch agent and a
// root-owned support folder.
func ctUnSimple(u *ctUn) string {
	app := u.app("/Applications", "Foo", "com.foo.app", "")
	lib := ctUnHome + "/Library/"
	u.t.dir(lib + "Application Support/com.foo.app")
	u.t.file(lib+"Application Support/com.foo.app/data.db", 5000)
	u.t.dir(lib + "Caches/com.foo.app")
	u.t.text(lib+"Preferences/com.foo.app.plist", "prefs")
	u.launchd(lib+"LaunchAgents/com.foo.app.agent.plist", "com.foo.app.agent", app+"/Contents/MacOS/Foo", "")
	u.t.dir("/Library/Application Support/com.foo.app")
	return app
}

// ctUnScenario is one recorded command over a fixture.
type ctUnScenario struct {
	name  string
	os    hostos.Kind
	args  []string
	build func(u *ctUn)
	// plan, when set, is planned (unrecorded) before the run and saved as
	// ctUnPlan, after edit changes it; planRaw is a literal plan file.
	plan    string
	edit    func(p *uninstall.Plan)
	planRaw string
	// after changes the fixture between the plan and the run.
	after      func(u *ctUn)
	procs      [][]ctProc
	planProcs  [][]ctProc
	failRename []string
	uid        int64
	home       string
}

func ctUnProcs(tables [][]ctProc) func(context.Context) []process.Info {
	n := 0
	return func(context.Context) []process.Info {
		if len(tables) == 0 {
			return nil
		}
		i := min(n, len(tables)-1)
		n++
		var out []process.Info
		for _, p := range tables[i] {
			st, err := time.Parse(time.RFC3339, p.StartTime)
			if err != nil {
				panic(err)
			}
			out = append(out, process.Info{PID: p.PID, Command: p.Command, ExecutablePath: p.ExecutablePath, FullCommandLine: p.FullCommandLine, StartTime: st})
		}
		return out
	}
}

func ctUnOptions(fsys *ctUninstallFS, runner proc.Runner, procs [][]ctProc, uid int64, home string) func() uninstall.Options {
	return func() uninstall.Options {
		now, err := time.Parse(time.RFC3339, ctUnNow)
		if err != nil {
			panic(err)
		}
		return uninstall.Options{
			Home: home, UID: uid, GIDs: ctUnGIDs, Runner: runner, FS: fsys,
			Procs:   ctUnProcs(procs),
			Now:     func() time.Time { return now },
			Sleep:   func(_ context.Context, d time.Duration) { now = now.Add(d) },
			SelfPID: ctUnSelfPID,
		}
	}
}

func contractUninstallRun(t *testing.T, kind string, sc ctUnScenario) {
	t.Helper()
	c := contracttest.New(t, kind, sc.name)
	defer withContractLocal(t)()
	if sc.os == 0 {
		sc.os = hostos.Darwin
	}
	defer withContractHostOS(sc.os)()
	t.Setenv("SPECTRA_DEBUG", "")
	uid, home := sc.uid, sc.home
	if uid == 0 {
		uid = ctUnUID
	} else if uid < 0 {
		uid = 0
	}
	if home == "" {
		home = ctUnHome
	}
	u := newCtUn()
	if sc.build != nil {
		sc.build(u)
	}
	var log []ctMutation
	fsys := &ctUninstallFS{t: u.t, owners: u.ownersFor(), log: &log, failRename: map[string]bool{}}
	origOpts, origRead := uninstallOptions, uninstallReadFile
	defer func() { uninstallOptions, uninstallReadFile = origOpts, origRead }()
	uninstallReadFile = fsys.ReadFile
	if sc.plan != "" {
		uninstallOptions = ctUnOptions(fsys, u.run, sc.planProcs, uid, home)
		var out bytes.Buffer
		if code := runUninstallWithIO([]string{"plan", "-json", sc.plan}, &out, os.Stderr, uninstallOptions); code != 0 {
			t.Fatalf("%s: plan exit %d", sc.name, code)
		}
		raw := out.Bytes()
		if sc.edit != nil {
			var p uninstall.Plan
			if err := json.Unmarshal(raw, &p); err != nil {
				t.Fatal(err)
			}
			sc.edit(&p)
			b, err := json.MarshalIndent(p, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			raw = append(b, '\n')
		}
		u.t.text(ctUnPlan, string(raw))
	}
	if sc.planRaw != "" {
		u.t.text(ctUnPlan, sc.planRaw)
	}
	if sc.after != nil {
		sc.after(u)
	}
	log = nil
	fsys.owners = u.ownersFor()
	for _, p := range sc.failRename {
		fsys.failRename[p] = true
	}
	rec := &contracttest.Recorder{Inner: u.run}
	uninstallOptions = ctUnOptions(fsys, ctLogRunner{inner: rec, log: &log}, sc.procs, uid, home)
	env := map[string]string{}
	if home != "" {
		env["HOME"] = home
	}
	t.Setenv("HOME", home)
	c.Input(t, map[string]any{
		"args": sc.args, "os": sc.os.String(), "now": ctUnNow, "uid": uid, "gids": ctUnGIDs, "self_pid": ctUnSelfPID,
		"env": env, "procs": sc.procs, "fail_rename": sc.failRename,
	})
	u.t.write(t, c)
	ob, err := json.MarshalIndent(fsys.owners, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	caseFile(t, c, "owners.json", append(ob, '\n'))
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(sc.args) })
	rec.Save(t, c)
	mb, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	caseFile(t, c, "mutations.json", append(mb, '\n'))
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
}

const ctUnApp = "/Applications/Foo.app"

func ctUnRunning(pid int, exe, start string) ctProc {
	return ctProc{PID: pid, Command: path.Base(exe), ExecutablePath: exe, StartTime: start}
}

// TestContractUninstallCases records `spectra uninstall plan` and `apply`:
// JSON and text plans of every match kind, the refusals (system apps,
// symlinked bundles, unusable ids, shared, Apple and short ids, symlinked
// locations, Spotlight down), dry runs and real applies with their exact
// renames, mkdir and launchctl/kill calls, --quit with its re-checks, the
// timeout and a relaunch, drift, tampered and broken plan files, --leftovers,
// a root-owned or immovable bundle with and without --data-only, a failed
// bootout, low-confidence items, root, usage and flag errors and the Linux
// refusal. Replayed by crates/cli/tests/contract.rs.
func TestContractUninstallCases(t *testing.T) {
	rich := func(u *ctUn) { ctUnRich(u) }
	simple := func(u *ctUn) { ctUnSimple(u) }
	exe := ctUnApp + "/Contents/MacOS/Foo"
	hourAgo := "2026-11-20T11:00:00Z"
	running := []ctProc{ctUnRunning(100, exe, hourAgo), ctUnRunning(101, ctUnApp+"/Contents/Frameworks/Foo Helper.app/Contents/MacOS/Foo Helper", "2026-11-20T05:00:00-06:00"), ctUnRunning(200, "/bin/bash", hourAgo)}
	apply := func(extra ...string) []string {
		return append([]string{"uninstall", "apply", "--plan", ctUnPlan}, extra...)
	}
	lib := ctUnHome + "/Library/"
	scenarios := []ctUnScenario{
		{name: "plan-json-rich", args: []string{"uninstall", "plan", "-json", ctUnApp}, build: rich, procs: [][]ctProc{running}},
		{name: "plan-text-rich", args: []string{"uninstall", "plan", ctUnApp}, build: rich, procs: [][]ctProc{running}},
		{name: "plan-json-bundle-id", args: []string{"uninstall", "plan", "com.foo.app", "--json"}, build: simple},
		{name: "plan-text-simple", args: []string{"uninstall", "plan", ctUnApp}, build: simple},
		{name: "plan-not-found", args: []string{"uninstall", "plan", "com.missing.app"}, build: simple},
		{name: "plan-not-found-app", args: []string{"uninstall", "plan", "Missing.app"}, build: simple},
		{name: "plan-system-app", args: []string{"uninstall", "plan", "/System/Applications/Calculator.app"}},
		{name: "plan-not-a-bundle", args: []string{"uninstall", "plan", "/Applications/Nope.app"}},
		{name: "plan-symlinked-system", args: []string{"uninstall", "plan", "/Applications/Calculator.app"}, build: func(u *ctUn) {
			u.t.link("/Applications/Calculator.app", "/System/Applications/Calculator.app")
		}},
		{name: "plan-symlinked-elsewhere", args: []string{"uninstall", "plan", "/Applications/Tool.app"}, build: func(u *ctUn) {
			u.app("/opt/apps", "Tool", "com.example.tool", "")
			u.t.link("/Applications/Tool.app", "/opt/apps/Tool.app")
		}},
		{name: "plan-unsafe-id", args: []string{"uninstall", "plan", "/Applications/Evil.app"}, build: func(u *ctUn) { u.app("/Applications", "Evil", "..", "") }},
		{name: "plan-no-info", args: []string{"uninstall", "plan", "/Applications/Empty.app"}, build: func(u *ctUn) { u.t.dir("/Applications/Empty.app/Contents") }},
		{name: "plan-text-no-spotlight", args: []string{"uninstall", "plan", ctUnApp}, build: func(u *ctUn) {
			ctUnSimple(u)
			u.prefix(proc.Result{ExitCode: 1}, "mdfind")
		}},
		{name: "plan-json-no-canary", args: []string{"uninstall", "plan", "--json", ctUnHome + "/Downloads/Archive Utility.app"}, build: func(u *ctUn) {
			b := u.app(ctUnHome+"/Downloads", "Archive Utility", "com.apple.archiveutility", "")
			u.exact(proc.Result{}, "codesign", "--verify", "--strict", "-R=anchor apple", b)
			u.t.text(lib+"Preferences/com.apple.archiveutility.plist", "x")
			u.t.dir(lib + "Containers/com.apple.archiveutility")
			u.prefix(proc.Result{}, "mdfind")
		}},
		{name: "plan-json-duplicate", args: []string{"uninstall", "plan", "--json", ctUnHome + "/Downloads/Copy.app"}, build: func(u *ctUn) {
			u.app("/Applications/Vendor Suite", "Real", "com.foo.app", "")
			u.t.dir(lib + "Application Support/com.foo.app")
			u.app(ctUnHome+"/Downloads", "Copy", "com.foo.app", "")
		}},
		{name: "plan-text-shared-ids", args: []string{"uninstall", "plan", ctUnHome + "/Downloads/Evil.app"}, build: func(u *ctUn) {
			u.app("/Applications", "Browser", "com.google.Chrome", "")
			u.t.dir(lib + "Caches/com.google.Chrome")
			evil := u.app(ctUnHome+"/Downloads", "Evil", "com.google", "")
			u.helper(evil, "PlugIns", "X.appex", "com.google.Chrome")
		}},
		{name: "plan-json-apple-unsigned", args: []string{"uninstall", "plan", "--json", "/Applications/Evil.app"}, build: func(u *ctUn) {
			u.t.dir(lib + "Caches/com.apple.Safari")
			u.t.dir(lib + "Group Containers/group.com.apple.Safari")
			evil := u.app("/Applications", "Evil", "com.apple.Safari", "")
			u.signing(evil, "", "group.com.apple.Safari")
		}},
		{name: "plan-json-short-id", args: []string{"uninstall", "plan", "--json", "/Applications/Short.app"}, build: func(u *ctUn) {
			u.app("/Applications", "Short", "com.short", "")
			u.t.dir(lib + "Caches/com.short")
		}},
		{name: "plan-text-symlinked-caches", args: []string{"uninstall", "plan", ctUnApp}, build: func(u *ctUn) {
			u.app("/Applications", "Foo", "com.foo.app", "")
			delete(u.t.nodes, ctUnHome+"/Library/Caches")
			u.t.dir("/opt/elsewhere/com.foo.app")
			u.t.link(ctUnHome+"/Library/Caches", "/opt/elsewhere")
		}},
		{name: "plan-json-symlink-item", args: []string{"uninstall", "plan", "--json", ctUnApp}, build: func(u *ctUn) {
			u.app("/Applications", "Foo", "com.foo.app", "")
			u.t.file("/opt/elsewhere/big", 1<<16)
			u.t.link(lib+"Caches/com.foo.app", "/opt/elsewhere")
		}},
		{name: "plan-root-owned-bundle", args: []string{"uninstall", "plan", ctUnApp}, build: func(u *ctUn) {
			ctUnSimple(u)
			u.rootOwned = append(u.rootOwned, ctUnApp)
		}},
		{name: "usage-none", args: []string{"uninstall"}},
		{name: "usage-help", args: []string{"uninstall", "help"}},
		{name: "usage-dash-h", args: []string{"uninstall", "-h"}},
		{name: "usage-unknown", args: []string{"uninstall", "bogus"}},
		{name: "plan-flag-help", args: []string{"uninstall", "plan", "-h"}},
		{name: "plan-flag-unknown", args: []string{"uninstall", "plan", "--bogus", ctUnApp}},
		{name: "plan-no-target", args: []string{"uninstall", "plan", "--json"}},
		{name: "plan-two-targets", args: []string{"uninstall", "plan", ctUnApp, "com.foo.app"}},
		{name: "plan-linux-json", os: hostos.Linux, args: []string{"uninstall", "plan", "--json", ctUnApp}},
		{name: "plan-linux-text", os: hostos.Linux, args: []string{"uninstall", "plan", ctUnApp}},

		{name: "apply-dry-run-text", args: apply("--dry-run"), build: rich, plan: ctUnApp},
		{name: "apply-dry-run-json", args: apply("--dry-run", "-json"), build: rich, plan: ctUnApp},
		{name: "apply-json-rich", args: apply("-json"), build: rich, plan: ctUnApp},
		{name: "apply-text-rich", args: apply(), build: rich, plan: ctUnApp},
		{name: "apply-text-simple", args: apply(), build: func(u *ctUn) {
			ctUnSimple(u)
			u.t.text(ctUnHome+"/.Trash/com.foo.app", "already in the trash")
		}, plan: ctUnApp},
		{name: "apply-json-user-only", args: apply("--json"), build: func(u *ctUn) {
			ctUnSimple(u)
			delete(u.t.nodes, "/Library/Application Support/com.foo.app")
		}, plan: ctUnApp},
		{name: "apply-trash-folder-taken", args: apply("--json"), build: func(u *ctUn) {
			ctUnSimple(u)
			u.t.text(ctUnHome+"/.Trash/com.foo.app uninstalled 2026-11-20 120000/com.foo.app", "pre-existing")
		}, plan: ctUnApp},
		{name: "apply-running", args: apply(), build: simple, plan: ctUnApp, procs: [][]ctProc{running}},
		{name: "apply-running-json", args: apply("-json"), build: simple, plan: ctUnApp, procs: [][]ctProc{running}},
		{name: "apply-quit", args: apply("--quit"), build: func(u *ctUn) {
			ctUnSimple(u)
			u.exact(proc.Result{}, "kill", "-TERM", "100")
			u.exact(proc.Result{}, "kill", "-TERM", "101")
		}, plan: ctUnApp, procs: [][]ctProc{running, running, running[:1], {running[2]}}},
		{name: "apply-quit-recycled-pid", args: apply("--quit", "--json"), build: func(u *ctUn) {
			ctUnSimple(u)
			u.exact(proc.Result{}, "kill", "-TERM", "100")
		}, plan: ctUnApp, procs: [][]ctProc{running, running, {running[0], ctUnRunning(101, ctUnApp+"/Contents/MacOS/Foo", "2026-11-20T11:05:00Z")}, nil}},
		{name: "apply-quit-timeout", args: apply("--quit"), build: func(u *ctUn) {
			ctUnSimple(u)
			u.exact(proc.Result{}, "kill", "-TERM", "100")
		}, plan: ctUnApp, procs: [][]ctProc{running[:1]}},
		{name: "apply-quit-kill-fails", args: apply("--quit"), build: func(u *ctUn) {
			ctUnSimple(u)
			u.exact(proc.Result{ExitCode: 1, Stderr: []byte("kill: 100: Operation not permitted\n")}, "kill", "-TERM", "100")
		}, plan: ctUnApp, procs: [][]ctProc{running[:1]}},
		{name: "apply-quit-relaunch", args: apply("--quit", "--json"), build: simple, plan: ctUnApp, procs: [][]ctProc{
			running[:1], running[:1], nil, {ctUnRunning(300, ctUnHome+"/.Trash/com.foo.app uninstalled 2026-11-20 120000/Foo.app/Contents/MacOS/Foo", "2026-11-20T12:00:00Z")},
		}, after: func(u *ctUn) { u.exact(proc.Result{}, "kill", "-TERM", "100") }},
		{name: "apply-quit-dry-run", args: apply("--quit", "--dry-run"), build: simple, plan: ctUnApp, procs: [][]ctProc{running}},
		{name: "apply-drift", args: apply(), build: simple, plan: ctUnApp, after: func(u *ctUn) {
			delete(u.t.nodes, lib+"Caches/com.foo.app")
			u.t.file(lib+"Application Support/com.foo.app/grew.bin", 3<<20)
		}},
		{name: "apply-owner-drift", args: apply("--json"), build: simple, plan: ctUnApp, after: func(u *ctUn) {
			u.rootOwned = append(u.rootOwned, lib+"Preferences/com.foo.app.plist")
		}},
		{name: "apply-foreign-item", args: apply(), build: func(u *ctUn) {
			ctUnSimple(u)
			u.app("/Applications", "Bar", "com.bar.app", "")
			u.t.dir(lib + "Application Support/com.bar.app")
		}, plan: ctUnApp, edit: func(p *uninstall.Plan) {
			p.Items = append(p.Items, uninstall.Item{Path: lib + "Application Support/com.bar.app", Kind: uninstall.KindSupport, Reason: uninstall.ReasonBundleID, Confidence: uninstall.ConfidenceHigh, Action: uninstall.ActionTrash})
		}},
		{name: "apply-protected-item", args: apply("--json"), build: simple, plan: ctUnApp, edit: func(p *uninstall.Plan) {
			p.Items = append(p.Items, uninstall.Item{Path: lib + "Caches", Kind: uninstall.KindCache, Reason: uninstall.ReasonBundleID, Confidence: uninstall.ConfidenceHigh, Action: uninstall.ActionTrash})
		}},
		{name: "apply-other-user", args: apply(), build: simple, plan: ctUnApp, edit: func(p *uninstall.Plan) { p.UID++ }},
		{name: "apply-widened-helper", args: apply(), build: simple, plan: ctUnApp, edit: func(p *uninstall.Plan) {
			p.App.HelperIDs = append(p.App.HelperIDs, "com.bar.app")
		}},
		{name: "apply-duplicate-path", args: apply(), build: simple, plan: ctUnApp, edit: func(p *uninstall.Plan) {
			p.Items = append(p.Items, p.Items[0])
		}},
		{name: "apply-other-app-path", args: apply(), build: func(u *ctUn) {
			ctUnSimple(u)
			u.app("/Applications", "Bar", "com.bar.app", "")
		}, plan: ctUnApp, edit: func(p *uninstall.Plan) { p.App.Path = "/Applications/Bar.app" }},
		{name: "apply-bundle-missing", args: apply(), build: simple, plan: ctUnApp, after: func(u *ctUn) { ctUnRemove(u, ctUnApp) }},
		{name: "apply-leftovers", args: apply("--leftovers", "--json"), build: func(u *ctUn) {
			ctUnSimple(u)
			app := ctUnApp
			u.helper(app, "Frameworks", "Foo Helper.app", "com.foo.app.helper")
			u.t.dir(lib + "Caches/com.foo.app.helper")
		}, plan: ctUnApp, after: func(u *ctUn) { ctUnRemove(u, ctUnApp) }},
		{name: "apply-leftovers-text", args: apply("--leftovers", "--data-only"), build: simple, plan: ctUnApp, after: func(u *ctUn) { ctUnRemove(u, ctUnApp) }},
		{name: "apply-leftovers-installed", args: apply("--leftovers"), build: simple, plan: ctUnApp},
		{name: "apply-leftovers-no-spotlight", args: apply("--leftovers"), build: simple, plan: ctUnApp, after: func(u *ctUn) {
			ctUnRemove(u, ctUnApp)
			u.prefix(proc.Result{}, "mdfind")
		}},
		{name: "apply-leftovers-installed-elsewhere", args: apply("--leftovers"), build: simple, plan: ctUnApp, after: func(u *ctUn) {
			ctUnRemove(u, ctUnApp)
			u.app("/Volumes/Data/Apps", "Foo", "com.foo.app", "")
			u.spotlight("/Volumes/Data/Apps/Foo.app")
		}},
		{name: "apply-leftovers-apple", args: apply("--leftovers"), build: simple, plan: ctUnApp, edit: func(p *uninstall.Plan) {
			p.App.Path, p.App.BundleID = "/Applications/Gone.app", "com.apple.Safari"
		}},
		{name: "apply-leftovers-short", args: apply("--leftovers"), build: simple, plan: ctUnApp, edit: func(p *uninstall.Plan) {
			p.App.Path, p.App.BundleID = "/Applications/Gone.app", "com.foo"
		}},
		{name: "apply-root-owned-bundle", args: apply(), build: func(u *ctUn) {
			ctUnSimple(u)
			u.rootOwned = append(u.rootOwned, ctUnApp)
		}, plan: ctUnApp},
		{name: "apply-root-owned-bundle-data-only", args: apply("--data-only", "--json"), build: func(u *ctUn) {
			ctUnSimple(u)
			u.rootOwned = append(u.rootOwned, ctUnApp)
		}, plan: ctUnApp},
		{name: "apply-bundle-move-fails", args: apply(), build: simple, plan: ctUnApp, failRename: []string{ctUnApp}},
		{name: "apply-bundle-move-fails-data-only", args: apply("--data-only"), build: simple, plan: ctUnApp, failRename: []string{ctUnApp}},
		{name: "apply-item-move-fails", args: apply("--json"), build: simple, plan: ctUnApp, failRename: []string{lib + "Caches/com.foo.app"}},
		{name: "apply-bootout-fails", args: apply(), build: simple, plan: ctUnApp, after: func(u *ctUn) {
			u.prefix(proc.Result{ExitCode: 5, Stderr: []byte("Boot-out failed: 5: Input/output error\n")}, "launchctl", "bootout")
		}},
		{name: "apply-bootout-not-loaded", args: apply("--json"), build: simple, plan: ctUnApp, after: func(u *ctUn) {
			u.prefix(proc.Result{ExitCode: 3, Stderr: []byte("Boot-out failed: 3: No such process\n")}, "launchctl", "bootout")
		}},
		{name: "apply-bootout-silent-failure", args: apply("--json"), build: simple, plan: ctUnApp, after: func(u *ctUn) {
			u.prefix(proc.Result{ExitCode: 5}, "launchctl", "bootout")
		}},
		{name: "apply-low-confidence", args: apply("--include-low-confidence"), build: func(u *ctUn) {
			u.app("/Applications", "Foo", "com.foo.app", "")
			u.t.dir(lib + "Application Support/Foo")
		}, plan: ctUnApp},
		{name: "apply-low-confidence-skipped", args: apply("--dry-run"), build: func(u *ctUn) {
			u.app("/Applications", "Foo", "com.foo.app", "")
			u.t.dir(lib + "Application Support/Foo")
		}, plan: ctUnApp},
		{name: "apply-symlink-item", args: apply("--json"), build: func(u *ctUn) {
			u.app("/Applications", "Foo", "com.foo.app", "")
			u.t.text("/opt/elsewhere/keep", "keep me")
			u.t.link(lib+"Caches/com.foo.app", "/opt/elsewhere")
		}, plan: ctUnApp},
		{name: "apply-location-symlinked-after-plan", args: apply(), build: func(u *ctUn) {
			u.app("/Applications", "Foo", "com.foo.app", "")
			u.t.dir(lib + "Caches/com.foo.app")
		}, plan: ctUnApp, after: func(u *ctUn) {
			ctUnRemove(u, lib+"Caches")
			u.t.dir("/opt/elsewhere/com.foo.app")
			u.t.link(lib+"Caches", "/opt/elsewhere")
		}},
		{name: "apply-no-trash", args: apply(), build: simple, plan: ctUnApp, after: func(u *ctUn) { ctUnRemove(u, ctUnHome+"/.Trash") }},
		{name: "apply-as-root", args: apply(), build: simple, plan: ctUnApp, uid: -1, home: ctUnHome},
		{name: "apply-missing-plan", args: apply()},
		{name: "apply-plan-is-dir", args: []string{"uninstall", "apply", "--plan", "/tmp"}},
		{name: "apply-bad-schema", args: apply(), planRaw: `{"schema":"other"}`},
		{name: "apply-bad-json", args: apply(), planRaw: `{"schema": "spectra.uninstall.plan/v1",`},
		{name: "apply-bad-type", args: apply(), planRaw: `{"schema":"spectra.uninstall.plan/v1","uid":"501","items":[{"size_bytes":-1}]}`},
		{name: "apply-bad-time", args: apply(), planRaw: `{"schema":"spectra.uninstall.plan/v1","created_at":"2026-11-20 12:00:00Z"}`},
		{name: "apply-no-flag", args: []string{"uninstall", "apply"}},
		{name: "apply-positional", args: []string{"uninstall", "apply", "x", "--plan", ctUnPlan}},
		{name: "apply-flag-unknown", args: apply("--bogus")},
		{name: "apply-flag-help", args: []string{"uninstall", "apply", "-help"}},
		{name: "apply-linux", os: hostos.Linux, args: apply("--json")},
	}
	for _, sc := range scenarios {
		contractUninstallRun(t, "uninstall", sc)
	}
}

// ctUnRemove deletes p and everything below it from the fixture.
func ctUnRemove(u *ctUn, p string) {
	for _, k := range ctSorted(u.t.nodes) {
		if k == p || strings.HasPrefix(k, p+"/") {
			delete(u.t.nodes, k)
			delete(u.t.content, k)
		}
	}
}
