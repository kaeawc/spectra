package main

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/services"
)

// The macOS service cases (services, startup, updates, timemachine, logs)
// run a command through dispatch over a fixture tree (tree.json over root/)
// with every tool it runs scripted and recorded in calls.json. Replayed by
// crates/cli/tests/contract.rs through inspect_ctx, which reads the same
// case.json fields.

const contractMacHome = "/Users/user"

// contractMacCase is one recorded run.
type contractMacCase struct {
	name string
	os   hostos.Kind
	args []string
	// env is the environment the command sees; HOME is always set (to ""
	// when the case has no home directory).
	env map[string]string
	// input holds case.json fields beyond inspect's (the identity startup replays).
	input map[string]any
}

// contractMacSeams installs a command's test seams over the recorder, the
// fixed clock and the tree, and returns the function that restores them.
type contractMacSeams func(rec proc.Runner, now time.Time, fsys ctFS) func()

// contractMacRun records sc through dispatch.
func contractMacRun(t *testing.T, kind string, sc contractMacCase, tree *ctTree, fake proc.Runner, seams contractMacSeams) {
	t.Helper()
	c := contracttest.New(t, kind, sc.name)
	defer withContractLocal(t)()
	defer withContractHostOS(sc.os)()
	t.Setenv("SPECTRA_DEBUG", "")
	env := map[string]string{"HOME": contractMacHome}
	for k, v := range sc.env {
		env[k] = v
	}
	// Each run sets its own environment and restores it, so a variable one
	// scenario sets (SUDO_UID) never leaks into the next.
	for k, v := range env {
		prev, had := os.LookupEnv(k)
		t.Setenv(k, v)
		defer func() {
			if had {
				_ = os.Setenv(k, prev)
			} else {
				_ = os.Unsetenv(k)
			}
		}()
	}
	rec := &contracttest.Recorder{Inner: fake}
	now := contractProcTime(t)
	defer seams(rec, now, ctFS{tree})()
	in := map[string]any{
		"args": sc.args, "os": sc.os.String(), "now": contractProcNow, "tz_offset": contractProcTZ, "env": env,
	}
	for k, v := range sc.input {
		in[k] = v
	}
	c.Input(t, in)
	tree.write(t, c)
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(sc.args) })
	rec.SaveSorted(t, c)
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
}

// ctPlist is an XML property list whose top-level dict holds body.
func ctPlist(body string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
` + body + `
</dict>
</plist>
`
}

// ctOK is a command that exits 0 with stdout.
func ctOK(stdout string) proc.Response {
	return proc.Response{Result: proc.Result{Stdout: []byte(stdout)}}
}

// ctExit is a command that exits code with stderr.
func ctExit(code int, stdout, stderr string) proc.Response {
	return proc.Response{Result: proc.Result{Stdout: []byte(stdout), Stderr: []byte(stderr), ExitCode: code}}
}

const contractLaunchctlList = `PID	Status	Label
-	0	com.apple.backupd-auto
412	0	com.apple.metadata.mds
-	-9	com.example.helper
-	78	com.example.calendar
733	0	com.example.agent
-	0	com.apple.Finder
88	-	com.example.orphan
garbage line
`

// contractServicesTree holds the launchd plists of every domain, a nested
// directory, and plists launchd would skip.
func contractServicesTree() *ctTree {
	tree := newCtTree("/")
	tree.text("/System/Library/LaunchDaemons/com.apple.backupd-auto.plist", ctPlist(`<key>Label</key><string>com.apple.backupd-auto</string>
<key>Program</key><string>/System/Library/CoreServices/backupd.bundle/Contents/Resources/backupd-helper</string>
<key>StartInterval</key><integer>3600</integer>
<key>RunAtLoad</key><false/>`))
	tree.text("/System/Library/LaunchDaemons/com.apple.metadata.mds.plist", ctPlist(`<key>Label</key><string>com.apple.metadata.mds</string>
<key>ProgramArguments</key><array><string>/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Support/mds</string><integer>7</integer></array>
<key>KeepAlive</key><true/>
<key>Disabled</key><false/>`))
	tree.text("/Library/LaunchDaemons/com.example.helper.plist", ctPlist(`<key>Label</key><string>com.example.helper</string>
<key>ProgramArguments</key><array><string>/Applications/Example.app/Contents/Library/LaunchServices/helper</string><string>--daemon</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>WatchPaths</key><string>/etc/example.conf</string>
<key>AssociatedBundleIdentifiers</key><array><string>com.example.app</string></array>`))
	tree.text("/Library/LaunchDaemons/com.example.calendar.plist", ctPlist(`<key>Label</key><string>com.example.calendar</string>
<key>Program</key><string>/usr/local/bin/nightly &amp; more</string>
<key>StartCalendarInterval</key><array><dict><key>Hour</key><integer>3</integer><key>Minute</key><integer>15</integer></dict><dict><key>Weekday</key><integer>0</integer><key>Note</key><string>&lt;sun&gt;</string><key>Weight</key><real>1.5</real></dict></array>
<key>KeepAlive</key><dict/>
<key>Disabled</key><true/>`))
	tree.text("/Library/LaunchDaemons/com.example.dup.plist", ctPlist(`<key>Label</key><string>com.example.dup</string>
<key>Program</key><string>/usr/local/bin/dup-system</string>
<key>StartInterval</key><string>600</string>`))
	tree.text("/Library/LaunchDaemons/broken.plist", "not a property list\n")
	tree.text("/Library/LaunchDaemons/nolabel.plist", ctPlist(`<key>Program</key><string>/usr/bin/true</string>`))
	tree.text("/Library/LaunchDaemons/README.txt", "not a plist\n")
	tree.text("/Library/LaunchDaemons/vendor/com.example.nested.plist", ctPlist(`<key>Label</key><string>com.example.nested</string>
<key>Program</key><string>/opt/vendor/nested</string>
<key>StartCalendarInterval</key><dict><key>Minute</key><integer>30</integer></dict>`))
	tree.text(contractMacHome+"/Library/LaunchAgents/com.example.agent.plist", ctPlist(`<key>Label</key><string>com.example.agent</string>
<key>ProgramArguments</key><array><string>/Users/user/Applications/Agent.app/Contents/MacOS/agent</string></array>
<key>RunAtLoad</key><true/>
<key>StartInterval</key><real>300</real>`))
	tree.text(contractMacHome+"/Library/LaunchAgents/com.example.ondemand.plist", ctPlist(`<key>Label</key><string>com.example.ondemand</string>
<key>Program</key><string>/opt/ondemand</string>
<key>MachServices</key><dict><key>com.example.ondemand.xpc</key><true/></dict>`))
	tree.text(contractMacHome+"/Library/LaunchAgents/com.example.dup.plist", ctPlist(`<key>Label</key><string>com.example.dup</string>
<key>Program</key><string>/usr/local/bin/dup-user</string>
<key>StartInterval</key><integer>-5</integer>`))
	return tree
}

func contractServicesSeams(rec proc.Runner, now time.Time, fsys ctFS) func() {
	orig := servicesOptions
	servicesOptions = func() services.Options {
		return services.Options{
			Runner: services.RunnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, error) {
				return proc.Output(ctx, rec, name, args...)
			}),
			Now: func() time.Time { return now },
			FS:  fsys,
		}
	}
	return func() { servicesOptions = orig }
}

// TestContractServicesCases records `spectra services` over the launchd
// plist directories and a scripted `launchctl list`: every domain, the
// filters, JSON and text, a failing launchctl, no home directory, flag
// errors and the Linux refusal. Replayed by crates/cli/tests/contract.rs.
func TestContractServicesCases(t *testing.T) {
	list := func() *proc.Fake {
		return proc.NewFake().OnExact("/bin/launchctl", []string{"list"}, ctOK(contractLaunchctlList))
	}
	failing := func() *proc.Fake {
		return proc.NewFake().OnExact("/bin/launchctl", []string{"list"}, ctExit(1, "", "Could not list services"))
	}
	noHome := map[string]string{"HOME": ""}
	scenarios := []struct {
		sc   contractMacCase
		fake func() *proc.Fake
	}{
		{contractMacCase{name: "json-default", os: hostos.Darwin, args: []string{"services", "--json"}}, list},
		{contractMacCase{name: "text-default", os: hostos.Darwin, args: []string{"services"}}, list},
		{contractMacCase{name: "json-user", os: hostos.Darwin, args: []string{"services", "--json", "--domain", "user"}}, list},
		{contractMacCase{name: "json-all", os: hostos.Darwin, args: []string{"services", "--json", "--domain", "all"}}, list},
		{contractMacCase{name: "text-all", os: hostos.Darwin, args: []string{"services", "-domain=all"}}, list},
		{contractMacCase{name: "json-unknown-domain", os: hostos.Darwin, args: []string{"services", "--json", "--domain", "everyone"}}, list},
		{contractMacCase{name: "json-label", os: hostos.Darwin, args: []string{"services", "--json", "--domain", "all", "--label", "EXAMPLE"}}, list},
		{contractMacCase{name: "text-running", os: hostos.Darwin, args: []string{"services", "--domain", "all", "--running"}}, list},
		{contractMacCase{name: "json-on-demand", os: hostos.Darwin, args: []string{"services", "--json", "--domain", "all", "--on-demand"}}, list},
		{contractMacCase{name: "json-no-match", os: hostos.Darwin, args: []string{"services", "--json", "--label", "nothing-matches"}}, list},
		{contractMacCase{name: "json-launchctl-fails", os: hostos.Darwin, args: []string{"services", "--json", "--domain", "all"}}, failing},
		{contractMacCase{name: "json-no-home", os: hostos.Darwin, args: []string{"services", "--json", "--domain", "all"}, env: noHome}, list},
		{contractMacCase{name: "flag-help", os: hostos.Darwin, args: []string{"services", "-h"}}, list},
		{contractMacCase{name: "flag-unknown", os: hostos.Darwin, args: []string{"services", "--bogus"}}, list},
		{contractMacCase{name: "flag-bad-bool", os: hostos.Darwin, args: []string{"services", "--running=maybe"}}, list},
		{contractMacCase{name: "flag-missing-value", os: hostos.Darwin, args: []string{"services", "--domain"}}, list},
		{contractMacCase{name: "linux-json", os: hostos.Linux, args: []string{"services", "--json"}}, list},
		{contractMacCase{name: "linux-text", os: hostos.Linux, args: []string{"services"}}, list},
	}
	for _, s := range scenarios {
		contractMacRun(t, "services", s.sc, contractServicesTree(), s.fake(), contractServicesSeams)
	}
}
