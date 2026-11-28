package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/plistread"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/timemachine"
)

const contractTMPrefs = "/Library/Preferences/com.apple.TimeMachine.plist"

// ctXMLPlist is an XML property list holding value.
func ctXMLPlist(value string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
` + value + `
</plist>
`
}

var (
	ctTMLocal = ctXMLPlist(`<dict><key>Destinations</key><array>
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
	ctTMSingle  = ctXMLPlist(`<dict><key>ID</key><string>SOLO</string><key>MountPoint</key><string>/Volumes/Solo</string><key>Last Backup</key><date>2026-01-02T03:04:05Z</date></dict>`)
	ctTMNetwork = ctXMLPlist(`<array><dict><key>ID</key><string>NET-UUID</string><key>Name</key><string>NAS</string><key>Kind</key><string>Network</string><key>URL</key><string>smb://nas/TimeMachine</string></dict></array>`)
	ctTMIdle    = ctXMLPlist(`<dict><key>Running</key><false/><key>Percent</key><real>0</real></dict>`)
	ctTMRunning = ctXMLPlist(`<dict><key>Running</key><integer>1</integer><key>Percent</key><real>42.5</real><key>ClientID</key><string>com.apple.backupd</string>
<key>BackupPhase</key><string>Copying</string><key>DestinationID</key><string>LOCAL-UUID</string><key>DestinationMountPoint</key><string>/Volumes/Backup</string><key>FirstBackup</key><false/></dict>`)
	ctTMRunningInt = ctXMLPlist(`<dict><key>running</key><true/><key>percent</key><integer>7</integer><key>Backup Phase</key><integer>3</integer><key>First Backup</key><true/></dict>`)
	ctTMSnapshots  = ctXMLPlist(`<array>
<string>com.apple.TimeMachine.2026-11-22-133824.local</string>
<string>/Volumes/Data/com.apple.TimeMachine.2026-11-21-010203.local</string>
<string>no-date-here</string>
<dict><key>Name</key><string>com.apple.TimeMachine.2026-11-22-143824.local</string><key>Volume</key><string>/</string></dict>
<dict><key>Snapshot</key><string>snap-two</string><key>Date</key><date>2026-11-20T00:00:00Z</date></dict>
<dict><key>Volume</key><string>/nameless</string></dict>
<integer>9</integer>
</array>`)
	ctTMSnapshotsDict = ctXMLPlist(`<dict><key>Snapshots</key><string>com.apple.TimeMachine.2026-11-19-000000.local</string></dict>`)
)

// ctTMFake answers the four commands Time Machine collection runs.
type ctTMFake struct {
	dest, status, snaps, launchctl proc.Response
}

func (f ctTMFake) fake() *proc.Fake {
	return proc.NewFake().
		OnExact("/usr/bin/tmutil", []string{"destinationinfo", "-X"}, f.dest).
		OnExact("/usr/bin/tmutil", []string{"status", "-X"}, f.status).
		OnExact("/usr/bin/tmutil", []string{"listlocalsnapshots", "/", "-X"}, f.snaps).
		OnExact("/bin/launchctl", []string{"print", "system/com.apple.backupd-auto"}, f.launchctl)
}

func contractTimeMachineSeams(rec proc.Runner, now time.Time, fsys ctFS) func() {
	orig := timeMachineOptions
	timeMachineOptions = func() timemachine.Options {
		return timemachine.Options{
			// CombinedOutput: stdout then stderr, and exec's "exit status N".
			Runner: timemachine.CommandRunnerFunc(func(ctx context.Context, name string, args ...string) ([]byte, error) {
				res, err := rec.Run(ctx, proc.Cmd{Name: name, Args: args})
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
				data, err := fsys.ReadFile(contractTMPrefs)
				if err != nil {
					if errors.Is(err, fs.ErrPermission) {
						return plistread.TMPrefs{}, fmt.Errorf("%s: %w", contractTMPrefs, plistread.ErrNeedsFullDiskAccess)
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
	return func() { timeMachineOptions = orig }
}

// TestContractTimeMachineCases records `spectra timemachine` over scripted
// tmutil and launchctl answers and the preferences plist: destinations of
// every shape, idle and running status, local snapshots, every failure and
// Full Disk Access denial, flag errors and the Linux refusal. Replayed by
// crates/cli/tests/contract.rs.
func TestContractTimeMachineCases(t *testing.T) {
	okOut := func(s string) proc.Response { return ctOK(s) }
	base := ctTMFake{dest: okOut(ctTMLocal), status: okOut(ctTMIdle), snaps: okOut(ctTMSnapshots), launchctl: okOut("system/com.apple.backupd-auto = {\n}\n")}
	with := func(mut func(*ctTMFake)) ctTMFake {
		f := base
		mut(&f)
		return f
	}
	prefsOn := ctXMLPlist(`<dict><key>AutoBackup</key><true/></dict>`)
	type scenario struct {
		name  string
		os    hostos.Kind
		args  []string
		f     ctTMFake
		prefs string
		deny  bool
	}
	scenarios := []scenario{
		{name: "json-full", args: []string{"timemachine", "--json"}, f: base, prefs: prefsOn},
		{name: "text-full", args: []string{"timemachine"}, f: base, prefs: prefsOn},
		{name: "json-running", args: []string{"timemachine", "--json"}, f: with(func(f *ctTMFake) { f.status = okOut(ctTMRunning); f.dest = okOut(ctTMNetwork) })},
		{name: "text-running", args: []string{"timemachine"}, f: with(func(f *ctTMFake) { f.status = okOut(ctTMRunning) }), prefs: prefsOn},
		{name: "text-running-int", args: []string{"timemachine"}, f: with(func(f *ctTMFake) { f.status = okOut(ctTMRunningInt) })},
		{name: "json-running-int", args: []string{"timemachine", "-json"}, f: with(func(f *ctTMFake) { f.status = okOut(ctTMRunningInt); f.snaps = okOut(ctTMSnapshotsDict) })},
		{name: "json-single-destination", args: []string{"timemachine", "--json"}, f: with(func(f *ctTMFake) { f.dest = okOut(ctTMSingle) })},
		{name: "json-empty-dict", args: []string{"timemachine", "--json"}, f: with(func(f *ctTMFake) { f.dest = okOut(ctXMLPlist("<dict/>")); f.snaps = okOut(ctXMLPlist("<array/>")) })},
		{name: "json-no-destinations", args: []string{"timemachine", "--json"}, f: with(func(f *ctTMFake) {
			f.dest = ctExit(1, "No destinations configured.\n", "")
			f.snaps = ctExit(1, "", "")
		})},
		{name: "text-no-destinations", args: []string{"timemachine"}, f: with(func(f *ctTMFake) { f.dest = ctExit(1, "", "") })},
		{name: "destinations-fail", args: []string{"timemachine", "--json"}, f: with(func(f *ctTMFake) { f.dest = ctExit(2, "", "tmutil: unexpected failure\n") })},
		{name: "destinations-fda", args: []string{"timemachine"}, f: with(func(f *ctTMFake) { f.dest = ctExit(1, "", "Operation not permitted\n") })},
		{name: "status-fda", args: []string{"timemachine", "--json"}, f: with(func(f *ctTMFake) { f.status = ctExit(1, "Full Disk Access is required\n", "") })},
		{name: "status-fails-ignored", args: []string{"timemachine", "--json"}, f: with(func(f *ctTMFake) { f.status = ctExit(1, "busy\n", "") })},
		{name: "snapshots-fda", args: []string{"timemachine"}, f: with(func(f *ctTMFake) { f.snaps = ctExit(1, "", "Permission denied\n") })},
		{name: "snapshots-fail-ignored", args: []string{"timemachine", "--json"}, f: with(func(f *ctTMFake) { f.snaps = ctExit(1, "weird\n", "") })},
		{name: "scheduler-not-loaded", args: []string{"timemachine"}, f: with(func(f *ctTMFake) {
			f.launchctl = ctExit(113, "", "Bad request.\nCould not find service \"com.apple.backupd-auto\" in domain for system\n")
		})},
		{name: "scheduler-fda", args: []string{"timemachine", "--json"}, f: with(func(f *ctTMFake) { f.launchctl = ctExit(1, "", "Operation not permitted\n") })},
		{name: "prefs-fda", args: []string{"timemachine", "--json"}, f: base, prefs: prefsOn, deny: true},
		{name: "prefs-broken-ignored", args: []string{"timemachine", "--json"}, f: base, prefs: "<plist><dict><key>AutoBackup"},
		{name: "flag-help", args: []string{"timemachine", "-h"}, f: base},
		{name: "flag-unknown", args: []string{"timemachine", "--bogus"}, f: base},
		{name: "linux-json", os: hostos.Linux, args: []string{"timemachine", "--json"}, f: base},
		{name: "linux-text", os: hostos.Linux, args: []string{"timemachine"}, f: base},
	}
	for _, s := range scenarios {
		tree := newCtTree("/")
		tree.dir("/Library/Preferences")
		if s.prefs != "" {
			tree.text(contractTMPrefs, s.prefs)
			tree.nodes[contractTMPrefs].Denied = s.deny
		}
		osKind := s.os
		if osKind == hostos.Unknown {
			osKind = hostos.Darwin
		}
		contractMacRun(t, "timemachine", contractMacCase{name: s.name, os: osKind, args: s.args}, tree, s.f.fake(), contractTimeMachineSeams)
	}
}
