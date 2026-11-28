package main

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"howett.net/plist"

	"github.com/kaeawc/spectra/internal/classify"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/startup"
)

// The startup cases list and change startup items over launchd plists, apps
// and a BTM store in a fixture tree, with launchctl, sfltool and codesign
// answered by a stateful launchd model (so a change's re-read sees its effect)
// and recorded in calls.json. The identity (euid, homes, login names, file
// owner, GeneratedUID) is injected and written to case.json as "accounts".

const (
	ctUserUUID   = "11111111-2222-3333-4444-555555555501"
	ctOtherUUID  = "11111111-2222-3333-4444-555555555502"
	ctNobodyUUID = "FFFFEEEE-DDDD-CCCC-BBBB-AAAAFFFFFFFE"
	ctBTMDir     = "/private/var/db/com.apple.backgroundtaskmanagement"
)

// ctStartupFS is a ctTree as startup's filesystem: classify's regular-file
// rules over ctFS.
type ctStartupFS struct{ ctFS }

func (f ctStartupFS) Open(p string) (classify.ReadAtCloser, error) {
	fi, err := f.Stat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "open", Path: p, Err: classify.ErrNotRegular}
	}
	b, err := f.ctFS.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return ctFile{bytes.NewReader(b)}, nil
}

func (f ctStartupFS) ReadFile(p string, limit int64) ([]byte, error) {
	file, err := f.Open(p)
	if err != nil {
		return nil, err
	}
	b, _ := f.ctFS.ReadFile(p)
	_ = file.Close()
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: %w (%d bytes)", p, classify.ErrTooLarge, limit)
	}
	return b, nil
}

// ctLaunchd models launchd's disabled and loaded state per domain, so a
// change followed by a re-read sees the new state, and answers sfltool and
// codesign.
type ctLaunchd struct {
	mu       sync.Mutex
	disabled map[string]map[string]bool
	loaded   map[string]map[string][2]string // label -> pid, last exit
	plists   map[string]string               // plist path -> label, for bootstrap
	btm      string
	fail     map[string]proc.Result // verbs that exit non-zero without changing state
	result   map[string]proc.Result // what a verb returns after changing state
	stuck    bool                   // disable and bootout exit 0 but change nothing
	keep     bool                   // bootout leaves the job loaded (still stopping)
}

func newCtLaunchd() *ctLaunchd {
	return &ctLaunchd{
		disabled: map[string]map[string]bool{"gui/501": {}, "system": {}},
		loaded:   map[string]map[string][2]string{"gui/501": {}, "system": {}},
		plists:   map[string]string{},
		fail:     map[string]proc.Result{},
		result:   map[string]proc.Result{},
	}
}

func ctSortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (l *ctLaunchd) Run(_ context.Context, c proc.Cmd) (proc.Result, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch c.Name {
	case "codesign":
		if len(c.Args) > 0 && c.Args[0] == "-dv" {
			exe := c.Args[len(c.Args)-1]
			return proc.Result{Stderr: []byte("Executable=" + exe + "\nIdentifier=com.example\nFormat=Mach-O thin (arm64)\nCodeDirectory v=20500 size=100 flags=0x10000(runtime) hashes=1+0 location=embedded\nAuthority=Developer ID Application: Example (TEAM123456)\nAuthority=Developer ID Certification Authority\nAuthority=Apple Root CA\nTeamIdentifier=TEAM123456\n")}, nil
		}
		return proc.Result{}, nil
	case "/usr/bin/sfltool":
		if r, ok := l.fail["dumpbtm"]; ok {
			return r, nil
		}
		return proc.Result{Stdout: []byte(l.btm)}, nil
	case "/bin/launchctl":
		return l.launchctl(c.Args), nil
	}
	return proc.Result{ExitCode: 127, Stderr: []byte("unexpected " + c.Name)}, nil
}

func (l *ctLaunchd) launchctl(args []string) proc.Result {
	if len(args) < 2 {
		return proc.Result{ExitCode: 64}
	}
	if r, ok := l.fail[args[0]]; ok {
		return r
	}
	var b strings.Builder
	switch args[0] {
	case "print-disabled":
		b.WriteString("disabled services = {\n")
		for _, label := range ctSortedKeys(l.disabled[args[1]]) {
			state := "enabled"
			if l.disabled[args[1]][label] {
				state = "disabled"
			}
			fmt.Fprintf(&b, "\t\t%q => %s\n", label, state)
		}
		b.WriteString("}\n")
		return proc.Result{Stdout: []byte(b.String())}
	case "print":
		fmt.Fprintf(&b, "%s = {\n\ttype = login\n\tservices = {\n", args[1])
		for _, label := range ctSortedKeys(l.loaded[args[1]]) {
			st := l.loaded[args[1]][label]
			fmt.Fprintf(&b, "\t\t%8s %6s \t%s\n", st[0], st[1], label)
		}
		b.WriteString("\t}\n\n\tdisabled services = {\n\t}\n}\n")
		return proc.Result{Stdout: []byte(b.String())}
	case "disable", "enable":
		if !l.stuck {
			i := strings.LastIndex(args[1], "/")
			l.disabled[args[1][:i]][args[1][i+1:]] = args[0] == "disable"
		}
	case "bootout":
		if !l.stuck && !l.keep {
			i := strings.LastIndex(args[1], "/")
			delete(l.loaded[args[1][:i]], args[1][i+1:])
		}
	case "bootstrap":
		label, ok := l.plists[args[2]]
		if !ok {
			label = strings.TrimSuffix(filepath.Base(args[2]), ".plist")
		}
		l.loaded[args[1]][label] = [2]string{"4242", "-"}
	}
	return l.result[args[0]]
}

// ctJob is a launchd plist defining label with the given dict entries.
func ctJob(label, entries string) string {
	return ctPlist(`<key>Label</key><string>` + label + `</string>` + entries)
}

func ctStartupApp(tree *ctTree, dir, name, bundleID string) string {
	app := dir + "/" + name + ".app"
	tree.text(app+"/Contents/Info.plist", ctPlist(`<key>CFBundleIdentifier</key><string>`+bundleID+`</string>
<key>CFBundleExecutable</key><string>`+name+`</string>`))
	tree.text(app+"/Contents/MacOS/"+name, "not a real binary")
	return app
}

// contractStartupTree is the plists, apps and BTM store every case reads.
func contractStartupTree(t *testing.T, store []byte) *ctTree {
	t.Helper()
	tree := newCtTree("/")
	ua := contractMacHome + "/Library/LaunchAgents/"
	widget := ctStartupApp(tree, "/Applications", "Widget", "com.example.widget")
	ctStartupApp(tree, "/Applications", "WidgetPro", "com.example.widget.pro")
	ctStartupApp(tree, "/Applications/Vendor", "Other", "com.other.app")
	tree.text("/Applications/Notes.txt", "not an app")
	tree.text(ua+"com.example.agent.plist", ctJob("com.example.agent", `<key>Program</key><string>`+widget+`/Contents/MacOS/Widget</string><key>RunAtLoad</key><true/>`))
	tree.text(ua+"com.example.args.plist", ctJob("com.example.args", `<key>ProgramArguments</key><array><string>/opt/bin/tool</string><string>--serve</string></array><key>RunAtLoad</key><true/>`))
	tree.text(ua+"com.example.keep.plist", ctJob("com.example.keep", `<key>Program</key><string>/opt/bin/keep</string><key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict><key>RunAtLoad</key><true/>`))
	tree.text(ua+"com.example.interval.plist", ctJob("com.example.interval", `<key>Program</key><string>/opt/bin/i</string><key>StartInterval</key><integer>3600</integer>`))
	tree.text(ua+"com.example.cal.plist", ctJob("com.example.cal", `<key>Program</key><string>/opt/bin/c</string><key>StartCalendarInterval</key><dict><key>Hour</key><integer>3</integer></dict>`))
	tree.text(ua+"com.example.demand.plist", ctJob("com.example.demand", `<key>Program</key><string>/opt/bin/d</string><key>Disabled</key><true/>`))
	tree.text(ua+"com.example.ondemand.plist", ctJob("com.example.ondemand", `<key>Program</key><string>/opt/o</string>`))
	tree.text(ua+"com.apple.user.thing.plist", ctJob("com.apple.user.thing", `<key>Program</key><string>/opt/x</string>`))
	tree.text(ua+"com.example.widget.pro.helper.plist", ctJob("com.example.widget.pro.helper", `<key>Program</key><string>/opt/helper</string>`))
	tree.text(ua+"net.assoc.job.plist", ctJob("net.assoc.job", `<key>Program</key><string>/opt/a</string><key>AssociatedBundleIdentifiers</key><array><string>com.other.app</string></array>`))
	tree.text(ua+"com.example.dup.plist", ctJob("com.example.dup", `<key>Program</key><string>/opt/mine</string>`))
	tree.text(ua+"com.example.toolbox.plist", ctJob("com.example.toolbox", `<key>Program</key><string>/Applications/Example Toolbox.app/Contents/MacOS/example-toolbox</string><key>RunAtLoad</key><true/>`))
	tree.text(ua+"nolabel.plist", ctPlist(`<key>Program</key><string>/opt/x</string>`))
	tree.text(ua+"empty.plist", "")
	tree.text(ua+"README.txt", "ignored")
	tree.dir(ua + "folder.plist")
	tree.text("/Library/LaunchAgents/com.example.global.plist", ctJob("com.example.global", `<key>Program</key><string>/opt/g</string><key>RunAtLoad</key><true/>`))
	tree.text("/Library/LaunchAgents/com.example.dup.plist", ctJob("com.example.dup", `<key>Program</key><string>/opt/global</string>`))
	tree.text("/Library/LaunchAgents/com.example.meet.updater.plist", ctJob("com.example.meet.updater", `<key>Program</key><string>/opt/meet</string><key>StartInterval</key><integer>60</integer>`))
	tree.text("/Library/LaunchDaemons/com.example.daemon.plist", ctJob("com.example.daemon", `<key>Program</key><string>/opt/bin/daemon</string><key>RunAtLoad</key><true/>`))
	tree.text("/Library/LaunchDaemons/com.example.vpnd.plist", ctJob("com.example.vpnd", `<key>Program</key><string>/Library/PrivilegedHelperTools/com.example.vpnd</string><key>KeepAlive</key><true/>`))
	tree.text("/System/Library/LaunchAgents/com.apple.thing.plist", ctJob("com.apple.thing", `<key>RunAtLoad</key><true/>`))
	tree.text("/System/Library/LaunchAgents/com.example.sshagent.plist", ctJob("com.example.sshagent", `<key>Program</key><string>/usr/bin/agent</string>`))
	tree.text("/System/Library/LaunchDaemons/com.apple.backupd.plist", ctJob("com.apple.backupd", `<key>Program</key><string>/usr/libexec/backupd</string><key>KeepAlive</key><true/>`))
	if store != nil {
		tree.text(ctBTMDir+"/BackgroundItems-v16.btm", string(store))
		tree.text(ctBTMDir+"/BackgroundItems-v13.btm", "stale, older version")
	}
	return tree
}

// ctLaunchdState is the launchd state the listing cases start from.
func ctLaunchdState(btm string) *ctLaunchd {
	l := newCtLaunchd()
	l.btm = btm
	l.disabled["gui/501"]["com.example.interval"] = true
	l.disabled["gui/501"]["com.example.demand"] = false
	l.disabled["gui/501"]["com.example.notes.launcher"] = true
	l.loaded["gui/501"]["com.example.args"] = [2]string{"77", "-"}
	l.loaded["gui/501"]["com.example.keep"] = [2]string{"0", "1"}
	l.loaded["gui/501"]["com.example.agent"] = [2]string{"55", "-"}
	l.loaded["gui/501"]["com.example.notes.launcher"] = [2]string{"31", "-"}
	l.loaded["gui/501"]["com.example.toolbox"] = [2]string{"0", "0"}
	l.loaded["system"]["com.example.daemon"] = [2]string{"9", "-"}
	l.loaded["system"]["com.example.vpnd"] = [2]string{"120", "-"}
	return l
}

// ctIdentity is who runs a startup case.
type ctIdentity struct {
	euid      int
	uuidError string // non-empty: the GeneratedUID lookup fails with it
}

var (
	ctHomes = map[int]string{501: contractMacHome, 0: "/var/root"}
	ctUsers = map[int]string{501: "user", 0: "root"}
)

func (id ctIdentity) accounts() map[string]any {
	homes, users := map[string]string{}, map[string]string{}
	for k, v := range ctHomes {
		homes[strconv.Itoa(k)] = v
	}
	for k, v := range ctUsers {
		users[strconv.Itoa(k)] = v
	}
	uuids := map[string]string{}
	if id.uuidError == "" {
		uuids["501"] = ctUserUUID
	}
	return map[string]any{"euid": id.euid, "homes": homes, "users": users, "file_uid": 0, "uuids": uuids, "uuid_error": id.uuidError}
}

func (id ctIdentity) seams(rec proc.Runner, now time.Time, fsys ctFS) func() {
	orig := startupOptions
	startupOptions = func() startup.Options {
		return startup.Options{
			Runner: rec,
			FS:     ctStartupFS{fsys},
			EUID:   func() int { return id.euid },
			LookupHome: func(uid int) (string, error) {
				if h, ok := ctHomes[uid]; ok {
					return h, nil
				}
				return "", fmt.Errorf("lookup uid %d: user: unknown userid %d", uid, uid)
			},
			LookupUser: func(uid uint32) string {
				if n, ok := ctUsers[int(uid)]; ok {
					return n
				}
				return strconv.FormatUint(uint64(uid), 10)
			},
			Now: func() time.Time { return now },
			LookupUserUUID: func(uid int) (string, error) {
				if id.uuidError != "" || uid != 501 {
					return "", fmt.Errorf("%s", id.uuidError)
				}
				return ctUserUUID, nil
			},
		}
	}
	return func() { startupOptions = orig }
}

// TestContractStartupCases records `spectra startup` list, disable and
// enable: every source and its failure modes (BTM from the store, from
// sfltool as root, or unavailable), owner attribution, scopes, every
// refusal, the launchctl outcomes of a change, usage errors and the Linux
// refusal. Replayed by crates/cli/tests/contract.rs.
func TestContractStartupCases(t *testing.T) {
	btmText, err := os.ReadFile(filepath.Join("..", "..", "internal", "startup", "testdata", "dumpbtm.txt"))
	if err != nil {
		t.Fatal(err)
	}
	store := ctBTMStore(t, 16)
	user, root := ctIdentity{euid: 501}, ctIdentity{euid: 0}
	sudo := map[string]string{"SUDO_UID": "501"}
	type scenario struct {
		name  string
		id    ctIdentity
		env   map[string]string
		os    hostos.Kind
		args  []string
		store []byte
		tweak func(l *ctLaunchd, tree *ctTree)
	}
	ua := contractMacHome + "/Library/LaunchAgents/"
	failVerb := func(verb string, r proc.Result) func(*ctLaunchd, *ctTree) {
		return func(l *ctLaunchd, _ *ctTree) { l.fail[verb] = r }
	}
	ioErr := proc.Result{ExitCode: 5, Stderr: []byte("Input/output error")}
	scenarios := []scenario{
		{name: "json-store", id: user, args: []string{"startup", "--json"}, store: store},
		{name: "text-store", id: user, args: []string{"startup"}, store: store},
		{name: "text-list-verb", id: user, args: []string{"startup", "list"}, store: store},
		{name: "json-scope-user", id: user, args: []string{"startup", "list", "--json", "--scope", "user"}, store: store},
		{name: "json-scope-system", id: user, args: []string{"startup", "list", "--json", "-scope=system"}, store: store},
		{name: "json-include-apple", id: user, args: []string{"startup", "list", "--json", "--include-apple"}, store: store},
		{name: "json-root", id: root, env: sudo, args: []string{"startup", "list", "--json"}},
		{name: "text-root", id: root, env: sudo, args: []string{"startup", "list"}},
		{name: "json-root-no-sudo", id: root, args: []string{"startup", "list", "--json", "--scope", "user"}},
		{name: "json-sfltool-fails", id: root, env: sudo, args: []string{"startup", "--json"}, tweak: failVerb("dumpbtm", proc.Result{ExitCode: 1, Stderr: []byte("sfltool: not authorized")})},
		{name: "json-no-store", id: user, args: []string{"startup", "--json"}},
		{name: "text-no-store", id: user, args: []string{"startup"}},
		{name: "json-store-newer", id: user, args: []string{"startup", "--json"}, store: store, tweak: func(_ *ctLaunchd, tree *ctTree) {
			tree.text(ctBTMDir+"/BackgroundItems-v17.btm", string(store))
		}},
		{name: "json-store-garbage", id: user, args: []string{"startup", "--json"}, tweak: func(_ *ctLaunchd, tree *ctTree) {
			tree.text(ctBTMDir+"/BackgroundItems-v16.btm", "garbage")
		}},
		{name: "json-store-no-file", id: user, args: []string{"startup", "--json"}, tweak: func(_ *ctLaunchd, tree *ctTree) {
			tree.text(ctBTMDir+"/other.db", "x")
		}},
		{name: "json-uuid-fails", id: ctIdentity{euid: 501, uuidError: "no GeneratedUID in dscl output"}, args: []string{"startup", "--json"}, store: store},
		{name: "json-launchctl-fails", id: user, args: []string{"startup", "--json"}, store: store, tweak: failVerb("print", ioErr)},
		{name: "text-launchctl-fails", id: user, args: []string{"startup"}, store: store, tweak: failVerb("print-disabled", ioErr)},
		{name: "json-unreadable-dir", id: user, args: []string{"startup", "--json"}, store: store, tweak: func(_ *ctLaunchd, tree *ctTree) {
			tree.add(ctNode{Path: "/Library/LaunchDaemons", Type: "dir", Denied: true})
			tree.text(ua+"arrayroot.plist", `<?xml version="1.0"?><plist version="1.0"><array/></plist>`)
		}},
		{name: "help", id: user, args: []string{"startup", "help"}},
		{name: "flag-help", id: user, args: []string{"startup", "-h"}},
		{name: "flag-unknown", id: user, args: []string{"startup", "list", "--bogus"}},
		{name: "usage-verb", id: user, args: []string{"startup", "bogus"}},
		{name: "usage-scope", id: user, args: []string{"startup", "list", "--scope", "everyone"}},
		{name: "usage-extra-arg", id: user, args: []string{"startup", "list", "extra"}},
		{name: "usage-disable-no-label", id: user, args: []string{"startup", "disable"}},
		{name: "usage-enable-two-labels", id: user, args: []string{"startup", "enable", "a", "b"}},
		{name: "usage-change-bad-flag", id: user, args: []string{"startup", "disable", "--nope", "x"}},
		{name: "usage-empty-label", id: user, args: []string{"startup", "disable", ""}},

		{name: "disable-loaded-json", id: user, args: []string{"startup", "disable", "com.example.agent", "--json"}, store: store},
		{name: "disable-loaded-text", id: user, args: []string{"startup", "disable", "--scope", "user", "com.example.agent"}, store: store},
		{name: "disable-not-loaded", id: user, args: []string{"startup", "disable", "com.example.ondemand"}, store: store},
		{name: "enable-bootstrap-json", id: user, args: []string{"startup", "enable", "com.example.interval", "--json"}, store: store},
		{name: "enable-loaded-text", id: user, args: []string{"startup", "enable", "com.example.agent"}, store: store},
		{name: "disable-fails", id: user, args: []string{"startup", "disable", "com.example.agent", "--json"}, store: store, tweak: failVerb("disable", ioErr)},
		{name: "disable-bootout-fails", id: user, args: []string{"startup", "disable", "com.example.agent"}, store: store, tweak: failVerb("bootout", ioErr)},
		{name: "disable-bootout-gone", id: user, args: []string{"startup", "disable", "com.example.agent"}, store: store, tweak: func(l *ctLaunchd, _ *ctTree) {
			l.result["bootout"] = proc.Result{ExitCode: 3, Stderr: []byte("Boot-out failed: 3: No such process")}
		}},
		{name: "disable-bootout-pending", id: user, args: []string{"startup", "disable", "com.example.agent", "--json"}, store: store, tweak: func(l *ctLaunchd, _ *ctTree) {
			l.keep = true
			l.result["bootout"] = proc.Result{ExitCode: 36, Stderr: []byte("Boot-out failed: 36: Operation now in progress")}
		}},
		{name: "disable-stuck", id: user, args: []string{"startup", "disable", "com.example.agent"}, store: store, tweak: func(l *ctLaunchd, _ *ctTree) { l.stuck = true }},
		{name: "disable-launchd-unreadable", id: user, args: []string{"startup", "disable", "com.example.agent", "--json"}, store: store, tweak: failVerb("print-disabled", ioErr)},
		{name: "disable-sudo", id: root, env: sudo, args: []string{"startup", "disable", "com.example.agent", "--json"}},
		{name: "enable-sudo-text", id: root, env: sudo, args: []string{"startup", "enable", "com.example.ondemand"}},
		{name: "refuse-apple", id: user, args: []string{"startup", "disable", "com.apple.user.thing"}, store: store},
		{name: "refuse-apple-unknown-json", id: user, args: []string{"startup", "enable", "com.apple.nope", "--json"}, store: store},
		{name: "refuse-system-daemon", id: user, args: []string{"startup", "disable", "com.example.daemon", "--json"}, store: store},
		{name: "refuse-system-daemon-root", id: root, env: sudo, args: []string{"startup", "disable", "com.example.daemon"}},
		{name: "refuse-system-agent", id: user, args: []string{"startup", "enable", "com.example.global"}, store: store},
		{name: "refuse-unknown-no-store", id: user, args: []string{"startup", "disable", "com.example.missing"}},
		{name: "refuse-unknown-store-json", id: user, args: []string{"startup", "disable", "com.example.missing", "--json"}, store: store},
		{name: "refuse-scope-all", id: user, args: []string{"startup", "disable", "com.example.agent", "--scope", "all", "--json"}, store: store},
		{name: "refuse-btm-only", id: user, args: []string{"startup", "disable", "com.example.notes.launcher"}, store: store},
		{name: "refuse-duplicate", id: user, args: []string{"startup", "disable", "com.example.dup", "--json"}, store: store},
		{name: "refuse-apple-dir", id: user, args: []string{"startup", "disable", "com.example.sshagent"}, store: store},
		{name: "refuse-unreadable", id: user, args: []string{"startup", "disable", "com.example.agent", "--json"}, store: store, tweak: func(_ *ctLaunchd, tree *ctTree) {
			tree.text(ua+"arrayroot.plist", `<?xml version="1.0"?><plist version="1.0"><array/></plist>`)
		}},
		{name: "linux-json", id: user, os: hostos.Linux, args: []string{"startup", "--json"}},
		{name: "linux-text", id: user, os: hostos.Linux, args: []string{"startup", "disable", "x"}},
	}
	for _, s := range scenarios {
		tree := contractStartupTree(t, s.store)
		l := ctLaunchdState(string(btmText))
		l.plists[ua+"com.example.agent.plist"] = "com.example.agent"
		if s.tweak != nil {
			s.tweak(l, tree)
		}
		osKind := s.os
		if osKind == hostos.Unknown {
			osKind = hostos.Darwin
		}
		env := map[string]string{"SUDO_UID": ""}
		for k, v := range s.env {
			env[k] = v
		}
		sc := contractMacCase{name: s.name, os: osKind, args: s.args, env: env, input: map[string]any{"accounts": s.id.accounts()}}
		contractMacRun(t, "startup", sc, tree, l, s.id.seams)
	}
}

// ctArchive builds an NSKeyedArchiver binary plist the way Foundation lays
// one out (internal/startup's test builder).
type ctArchive struct {
	objects []any
	classes map[string]plist.UID
}

func (a *ctArchive) add(v any) plist.UID {
	a.objects = append(a.objects, v)
	return plist.UID(len(a.objects) - 1)
}

func (a *ctArchive) class(name string) plist.UID {
	if u, ok := a.classes[name]; ok {
		return u
	}
	u := a.add(map[string]any{"$classname": name, "$classes": []any{name, "NSObject"}})
	a.classes[name] = u
	return u
}

func (a *ctArchive) obj(class string, fields map[string]any) plist.UID {
	fields["$class"] = a.class(class)
	return a.add(fields)
}

func (a *ctArchive) str(s string) plist.UID {
	if s == "" {
		return 0
	}
	return a.add(s)
}

func (a *ctArchive) array(class string, refs []plist.UID) plist.UID {
	objs := make([]any, len(refs))
	for i, r := range refs {
		objs[i] = r
	}
	return a.obj(class, map[string]any{"NS.objects": objs})
}

func (a *ctArchive) url(rel, base string) plist.UID {
	if rel == "" {
		return 0
	}
	b := plist.UID(0)
	if base != "" {
		b = a.url(base, "")
	}
	return a.obj("NSURL", map[string]any{"NS.base": b, "NS.relative": a.str(rel)})
}

type ctRec struct {
	name, dev, team, id, url, base, exe, bundle, parent string
	typ, disp                                           int64
	assoc                                               []string
}

func (a *ctArchive) record(r ctRec) plist.UID {
	assoc := plist.UID(0)
	if r.assoc != nil {
		refs := make([]plist.UID, len(r.assoc))
		for i, s := range r.assoc {
			refs[i] = a.str(s)
		}
		assoc = a.array("NSArray", refs)
	}
	return a.obj("ItemRecord", map[string]any{
		"name": a.str(r.name), "developerName": a.str(r.dev), "teamIdentifier": a.str(r.team),
		"identifier": a.str(r.id), "url": a.url(r.url, r.base), "executablePath": a.str(r.exe),
		"bundleIdentifier": a.str(r.bundle), "container": a.str(r.parent),
		"type": r.typ, "disposition": r.disp, "flags": int64(0), "generation": int64(1),
		"associatedBundleIdentifiers": assoc, "items": a.array("NSArray", nil),
	})
}

// ctBTMStore is testdata/dumpbtm.txt's made-up apps as a store archive.
func ctBTMStore(t *testing.T, version int) []byte {
	t.Helper()
	const (
		meet  = "file:///Applications/Example%20Meet.app/"
		notes = "file:///Applications/Example%20Notes.app/"
		chat  = "file:///Applications/Example%20Chat%20Classic.app/"
	)
	users := []struct {
		key  string
		recs []ctRec
	}{
		{ctNobodyUUID, []ctRec{
			{name: "Example Network Ltd", dev: "Example Network Ltd", id: "Example Network Ltd", typ: 0x20, disp: 0x2},
			{name: "com.example.vpnd", dev: "Example Network Ltd", team: "BCDEF23456", typ: 0x10010, disp: 0xb, id: "16.com.example.vpnd",
				url: "file:///Library/LaunchDaemons/com.example.vpnd.plist", exe: "/Library/PrivilegedHelperTools/com.example.vpnd",
				assoc: []string{"com.example.vpn"}, parent: "Example Network Ltd"},
			{name: "Example Meet", team: "CDEFG34567", typ: 0x2, disp: 0x2, id: "2.com.example.meet", url: meet, bundle: "com.example.meet"},
		}},
		{ctUserUUID, []ctRec{
			{id: "Unknown Developer", typ: 0x20, disp: 0x2},
			{name: "Example Notes", dev: "Example Software Inc.", team: "ABCDE12345", typ: 0x2, disp: 0x2, id: "2.com.example.notes", url: notes, bundle: "com.example.notes"},
			{name: "Example Notes Launcher", dev: "Example Software Inc.", team: "ABCDE12345", typ: 0x4, disp: 0xb,
				id: "4.com.example.notes.launcher", url: "Contents/Library/LoginItems/Example%20Notes%20Launcher.app", base: notes,
				bundle: "com.example.notes.launcher", parent: "2.com.example.notes"},
			{name: "Example Clipboard 2", team: "DEFGH45678", typ: 0x2, disp: 0xb, id: "2.com.example.clipboard",
				url: "file:///Applications/Example%20Clipboard%202.app/", bundle: "com.example.clipboard"},
			{name: "Example Chat", dev: "Example Chat LLC", team: "EFGHI56789", typ: 0x2, disp: 0x2, id: "2.com.example.chat", url: chat, bundle: "com.example.chat"},
			{name: "ExampleChatHelper", team: "EFGHI56789", typ: 0x8, disp: 0xb, id: "8.com.example.chat.helper",
				url: "Contents/Library/LaunchAgents/com.example.chat.helper.plist", base: chat, exe: "Contents/Resources/ExampleChatHelper", parent: "2.com.example.chat"},
			{name: "Example Toolbox", dev: "Example Tools s.r.o.", team: "GHIJK78901", typ: 0x10008, disp: 0xa, id: "8.com.example.toolbox",
				url: "file:///Users/user/Library/LaunchAgents/com.example.toolbox.plist",
				exe: "/Applications/Example Toolbox.app/Contents/MacOS/example-toolbox"},
			{name: "Example Meet Updater", dev: "Example Meet Inc.", team: "CDEFG34567", typ: 0x10008, disp: 0xb, id: "8.com.example.meet.updater",
				url: "file:///Library/LaunchAgents/com.example.meet.updater.plist", exe: "/opt/meet",
				assoc: []string{"com.example.meet"}, parent: "2.com.example.meet"},
			{name: "Studio QuickLook", typ: 0x800, disp: 0x3, id: "2048.com.example.studio.QuickLook"},
			{name: "Odd", typ: 0x1000, disp: 0x1, id: "4096.com.example.odd"},
		}},
		{ctOtherUUID, []ctRec{
			{name: "other_user_agent", typ: 0x10008, disp: 0xb, id: "8.com.example.otheruser",
				url: "file:///Users/other/Library/LaunchAgents/com.example.otheruser.plist", exe: "/Users/other/bin/other_user_agent"},
		}},
	}
	a := &ctArchive{objects: []any{"$null"}, classes: map[string]plist.UID{}}
	var ks, vs []plist.UID
	for _, u := range users {
		var refs []plist.UID
		for _, r := range u.recs {
			refs = append(refs, a.record(r))
		}
		ks = append(ks, a.str(u.key))
		vs = append(vs, a.array("NSMutableArray", refs))
	}
	k, v := make([]any, len(ks)), make([]any, len(vs))
	for i := range ks {
		k[i], v[i] = ks[i], vs[i]
	}
	dict := a.obj("NSMutableDictionary", map[string]any{"NS.keys": k, "NS.objects": v})
	storeObj := a.obj("Storage", map[string]any{"itemsByUserIdentifier": dict})
	data, err := plist.Marshal(map[string]any{
		"$archiver": "NSKeyedArchiver", "$version": int64(100000),
		"$top":     map[string]any{"version": int64(version), "store": storeObj},
		"$objects": a.objects,
	}, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
