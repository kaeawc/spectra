package main

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/detect"
	"github.com/kaeawc/spectra/internal/snapshot"
	"github.com/kaeawc/spectra/internal/store"
	"github.com/kaeawc/spectra/internal/toolchain"
)

const (
	ctFleetMacUUID   = "00000000-0000-4000-8000-0000000000AA"
	ctFleetLinuxUUID = "0123456789abcdef0123456789abcdef"
	ctFleetDevAUUID  = "AAAAAAAA-1111-4000-8000-000000000001"
	ctFleetDevBUUID  = "BBBBBBBB-2222-4000-8000-000000000002"
)

// ctFleetBlob is a stored snapshot with just the apps and toolchains the
// fleet reducers read; nothing in it reaches the rules that read the disk,
// the home directory or the clock.
func ctFleetBlob(t *testing.T, id, takenAt, hostname, uuid string, apps []detect.Result, tc toolchain.Toolchains) string {
	t.Helper()
	s := snapshot.Snapshot{
		ID: id, TakenAt: ctSnapshotTime(t, takenAt), Kind: snapshot.KindLive,
		Host:       snapshot.HostInfo{Hostname: hostname, MachineUUID: uuid, OSName: "macOS", OSVersion: "15.6.1"},
		Apps:       apps,
		Toolchains: tc,
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func ctFleetRow(id, uuid, takenAt, hostname, blob string) ctSnapshotSeedRow {
	return ctSnapshotSeedRow{ID: id, MachineUUID: uuid, TakenAt: takenAt, Kind: "live", SpectraVer: "0.9.0",
		Hostname: hostname, OSName: "macOS", OSVersion: "15.6.1", SnapshotJSON: blob}
}

func ctFleetSlack(version string) detect.Result {
	return detect.Result{Path: "/Applications/Slack.app", BundleID: "com.tinyspeck.slackmacgap", AppVersion: version,
		TeamID: "BQR82RBBHL", HardenedRuntime: true}
}

func ctFleetHelper() detect.Result {
	return detect.Result{Path: "/Applications/Notes Helper.app", BundleID: "com.example.notes", AppVersion: "1.0", TeamID: "TEAM123456"}
}

func ctFleetLegacy() detect.Result {
	return detect.Result{Path: "/Applications/Legacy Tool.app", BundleID: "com.example.legacy", HardenedRuntime: true}
}

// ctFleetStore is a fleet of six hosts: a macOS host with an older snapshot
// behind its latest, a Linux runner, two machines sharing a hostname, one
// whose latest snapshot has no JSON and one whose JSON is not an object.
func ctFleetStore(t *testing.T) *ctSnapshotSeed {
	t.Helper()
	macTC := toolchain.Toolchains{
		JDKs: []toolchain.JDKInstall{
			{InstallID: "jdk-17", Path: "/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home", Source: "system", VersionMajor: 17, VersionMinor: 0, VersionPatch: 10, Vendor: "Zulu", ReleaseString: "17.0.10"},
			{InstallID: "jdk-11", Path: "/Library/Java/JavaVirtualMachines/jdk-11.jdk/Contents/Home", Source: "manual", VersionMajor: 11, VersionMinor: 0, VersionPatch: 2},
		},
		Brew: toolchain.BrewInventory{Formulae: []toolchain.BrewFormula{{Name: "git", Version: "2.46.0"}, {Name: "jq", Version: "1.7.1"}}},
		Node: []toolchain.RuntimeInstall{{Version: "18.19.0", Source: "nvm", Path: "/Users/user/.nvm/v18", Active: true}},
		Go:   []toolchain.RuntimeInstall{{Version: "1.26.6", Source: "brew", Path: "/opt/homebrew/bin/go"}},
		Env:  toolchain.EnvSnapshot{JavaHome: "/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home"},
	}
	linuxTC := toolchain.Toolchains{
		JDKs: []toolchain.JDKInstall{
			{InstallID: "jdk-21", Path: "/usr/lib/jvm/temurin-21", Source: "system", VersionMajor: 21, VersionMinor: 0, VersionPatch: 6, Vendor: "Temurin", ReleaseString: "21.0.6"},
			{InstallID: "jdk-17", Path: "/usr/lib/jvm/zulu-17", Source: "system", VersionMajor: 17, VersionMinor: 0, VersionPatch: 12, Vendor: "Zulu", ReleaseString: "17.0.12"},
		},
		Brew:             toolchain.BrewInventory{Formulae: []toolchain.BrewFormula{{Name: "git", Version: "2.47.0"}, {Name: "ripgrep", Version: "14.1.1"}, {Name: "jq", Version: "1.7.1"}, {Name: "unversioned"}}},
		Node:             []toolchain.RuntimeInstall{{Version: "20.11.0", Source: "nvm", Path: "/home/user/.nvm/v20"}, {Version: "22.1.0", Source: "nvm", Path: "/home/user/.nvm/v22", Active: true}},
		Python:           []toolchain.RuntimeInstall{{Version: "3.12.1", Source: "pyenv", Path: "/home/user/.pyenv/versions/3.12.1"}},
		Go:               []toolchain.RuntimeInstall{{Version: "1.26.6", Source: "system", Path: "/usr/local/go/bin/go"}},
		ActiveJVMManager: "sdkman",
		Env:              toolchain.EnvSnapshot{JavaHome: "/usr/lib/jvm/temurin-21"},
	}
	devA := toolchain.Toolchains{
		JDKs: []toolchain.JDKInstall{{InstallID: "jdk", Path: "/opt/jdk-21", Source: "sdkman", VersionMajor: 21, ReleaseString: "21"}},
		Env:  toolchain.EnvSnapshot{JavaHome: "/opt/missing-jdk"},
	}
	devB := toolchain.Toolchains{JDKs: []toolchain.JDKInstall{
		{InstallID: "jdk-a", Path: "/opt/jdk-17-a", Source: "sdkman", VersionMajor: 17},
		{InstallID: "jdk-b", Path: "/opt/jdk-17-b", Source: "asdf", VersionMajor: 17},
	}}
	return &ctSnapshotSeed{Snapshots: []ctSnapshotSeedRow{
		ctFleetRow("snap-mac-old", ctFleetMacUUID, "2026-11-20T09:00:00Z", "build-mac",
			ctFleetBlob(t, "snap-mac-old", "2026-11-20T09:00:00Z", "build-mac", ctFleetMacUUID, []detect.Result{ctFleetSlack("4.40.0")}, toolchain.Toolchains{})),
		ctFleetRow("snap-mac-new", ctFleetMacUUID, "2026-11-22T09:00:00Z", "build-mac",
			ctFleetBlob(t, "snap-mac-new", "2026-11-22T09:00:00Z", "build-mac", ctFleetMacUUID, []detect.Result{ctFleetSlack("4.41.105"), ctFleetLegacy(), ctFleetHelper()}, macTC)),
		ctFleetRow("snap-linux", ctFleetLinuxUUID, "2026-11-22T10:00:00Z", "ci-runner",
			ctFleetBlob(t, "snap-linux", "2026-11-22T10:00:00Z", "ci-runner", ctFleetLinuxUUID, nil, linuxTC)),
		ctFleetRow("snap-dev-a", ctFleetDevAUUID, "2026-11-22T11:00:00Z", "dev-mac",
			ctFleetBlob(t, "snap-dev-a", "2026-11-22T11:00:00Z", "dev-mac", ctFleetDevAUUID, []detect.Result{ctFleetLegacy(), {Path: "/Applications/Bare.app", BundleID: "com.tinyspeck.slackmacgap", TeamID: "BQR82RBBHL", HardenedRuntime: true}}, devA)),
		ctFleetRow("snap-dev-b", ctFleetDevBUUID, "2026-11-22T12:00:00Z", "dev-mac",
			ctFleetBlob(t, "snap-dev-b", "2026-11-22T12:00:00Z", "dev-mac", ctFleetDevBUUID, []detect.Result{ctFleetSlack("4.41.105"), ctFleetHelper(), {Path: "/Applications/Solo.app"}}, devB)),
		ctFleetRow("snap-offline", "11111111-0000-4000-8000-000000000003", "2026-11-22T13:00:00Z", "offline-mac", ""),
		ctFleetRow("snap-bad", "22222222-0000-4000-8000-000000000004", "2026-11-22T14:00:00Z", "bad-blob", "[1,2]"),
	}}
}

// ctFleetClean is one host on which no rule fires.
func ctFleetClean(t *testing.T) *ctSnapshotSeed {
	t.Helper()
	blob := ctFleetBlob(t, "snap-clean", "2026-11-22T09:00:00Z", "clean-mac", ctFleetMacUUID, []detect.Result{ctFleetSlack("4.41.105")}, toolchain.Toolchains{})
	return &ctSnapshotSeed{Snapshots: []ctSnapshotSeedRow{ctFleetRow("snap-clean", ctFleetMacUUID, "2026-11-22T09:00:00Z", "clean-mac", blob)}}
}

// ctFleetRun records `spectra args...` as case kind/name with the database
// at $HOME/.spectra/spectra.db under a scratch directory, seeded with seed
// (nil: no database yet), and hostname as this machine's name ("" when
// os.Hostname fails).
func ctFleetRun(t *testing.T, kind, name, home, hostname string, seed *ctSnapshotSeed, args []string) {
	t.Helper()
	c := contracttest.New(t, kind, name)
	defer withContractLocal(t)()
	t.Setenv("SPECTRA_DEBUG", "")
	t.Setenv("HOME", home)
	scratch := t.TempDir()
	origPath, origHost := snapshotDBPath, reconcileHostname
	defer func() { snapshotDBPath, reconcileHostname = origPath, origHost }()
	snapshotDBPath = func() (string, error) {
		p, err := store.DefaultPath()
		if err != nil {
			return "", err
		}
		return filepath.Join(scratch, p), nil
	}
	reconcileHostname = func() (string, error) {
		if hostname == "" {
			return "", errors.New("hostname unavailable")
		}
		return hostname, nil
	}
	if seed != nil {
		ctSnapshotWriteSeed(t, filepath.Join(scratch, home, ".spectra", "spectra.db"), seed)
	}
	env := map[string]string{}
	if home != "" {
		env["HOME"] = home
	}
	c.Input(t, map[string]any{"args": args, "env": env, "hostname": hostname, "seed": seed})
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
}

type ctFleetCase struct {
	name string
	home string
	seed *ctSnapshotSeed
	args []string
}

// TestContractFleetCases records `spectra fleet symptom|drift|issues`, JSON
// and text, over a seeded fleet (shared hostnames, an older snapshot behind
// the latest, hosts without a usable snapshot), a fleet with no findings, an
// empty store and a host without HOME, with the usage and flag errors.
// Replayed by crates/cli/tests/contract.rs.
func TestContractFleetCases(t *testing.T) {
	const home = "/Users/user"
	full, clean := ctFleetStore(t), ctFleetClean(t)
	runs := []ctFleetCase{
		{"symptom-json", home, full, []string{"fleet", "symptom", "--json", "app-unsigned"}},
		{"symptom-text", home, full, []string{"fleet", "symptom", "app-unsigned"}},
		{"symptom-jdk-drift-text", home, full, []string{"fleet", "symptom", "jdk-major-version-drift"}},
		{"symptom-none-firing-json", home, clean, []string{"fleet", "symptom", "--json", "jvm-deadlock"}},
		{"symptom-none-firing-text", home, clean, []string{"fleet", "symptom", "jvm-deadlock"}},
		{"symptom-unknown-rule", home, full, []string{"fleet", "symptom", "no-such-rule"}},
		{"symptom-usage", home, full, []string{"fleet", "symptom"}},
		{"symptom-usage-two", home, full, []string{"fleet", "symptom", "a", "b"}},
		{"symptom-flag-help", home, nil, []string{"fleet", "symptom", "-h"}},
		{"symptom-flag-unknown", home, nil, []string{"fleet", "symptom", "--nope"}},
		{"symptom-empty-store", home, nil, []string{"fleet", "symptom", "app-unsigned"}},
		{"drift-jdk-json", home, full, []string{"fleet", "drift", "--jdk", "--json"}},
		{"drift-jdk-text", home, full, []string{"fleet", "drift", "--jdk"}},
		{"drift-app-json", home, full, []string{"fleet", "drift", "--json", "--app", "com.tinyspeck.slackmacgap"}},
		{"drift-app-text", home, full, []string{"fleet", "drift", "--app=com.tinyspeck.slackmacgap"}},
		{"drift-app-absent-text", home, full, []string{"fleet", "drift", "--app", "com.example.nowhere"}},
		{"drift-both", home, full, []string{"fleet", "drift", "--jdk", "--app", "x"}},
		{"drift-neither", home, full, []string{"fleet", "drift", "--json"}},
		{"drift-extra-args", home, full, []string{"fleet", "drift", "--jdk", "extra"}},
		{"drift-flag-help", home, nil, []string{"fleet", "drift", "-h"}},
		{"drift-flag-unknown", home, nil, []string{"fleet", "drift", "--nope"}},
		{"drift-flag-app-missing", home, nil, []string{"fleet", "drift", "--app"}},
		{"issues-json", home, full, []string{"fleet", "issues", "--json"}},
		{"issues-text", home, full, []string{"fleet", "issues"}},
		{"issues-none-json", home, clean, []string{"fleet", "issues", "--json"}},
		{"issues-none-text", home, clean, []string{"fleet", "issues"}},
		{"issues-usage", home, full, []string{"fleet", "issues", "extra"}},
		{"issues-flag-help", home, nil, []string{"fleet", "issues", "-h"}},
		{"issues-flag-bad-bool", home, nil, []string{"fleet", "issues", "--json=maybe"}},
		{"issues-empty-store", home, nil, []string{"fleet", "issues"}},
		{"issues-no-home", "", nil, []string{"fleet", "issues"}},
		{"usage", home, nil, []string{"fleet"}},
		{"usage-help", home, nil, []string{"fleet", "-h"}},
		{"usage-long-help", home, nil, []string{"fleet", "--help"}},
		{"usage-unknown", home, nil, []string{"fleet", "bogus"}},
	}
	for _, r := range runs {
		ctFleetRun(t, "fleet", r.name, r.home, "build-mac", r.seed, r.args)
	}
}

// TestContractReconcileCases records `spectra reconcile`, JSON and text, over
// the seeded fleet: a plan with every kind of step, identical toolchains,
// this machine as the default source (named, unnamed and unknown), unknown
// and ambiguous hosts, snapshots without usable JSON, an empty store, a host
// without HOME, and the usage and flag errors. Replayed by
// crates/cli/tests/contract.rs.
func TestContractReconcileCases(t *testing.T) {
	const home = "/Users/user"
	full := ctFleetStore(t)
	type run struct {
		ctFleetCase
		hostname string
	}
	runs := []run{
		{ctFleetCase{"plan-json", home, full, []string{"reconcile", "--json", "--from", "build-mac", "ci-runner"}}, "build-mac"},
		{ctFleetCase{"plan-text", home, full, []string{"reconcile", "--from", "build-mac", "ci-runner"}}, "build-mac"},
		{ctFleetCase{"plan-reverse-text", home, full, []string{"reconcile", "--from=ci-runner", "build-mac"}}, "build-mac"},
		{ctFleetCase{"plan-default-from-text", home, full, []string{"reconcile", "ci-runner"}}, "build-mac"},
		{ctFleetCase{"plan-shared-hostname-text", home, full, []string{"reconcile", "--from", "dev-mac", "ci-runner"}}, "build-mac"},
		{ctFleetCase{"identical-json", home, full, []string{"reconcile", "--json", "--from", "ci-runner", "ci-runner"}}, "build-mac"},
		{ctFleetCase{"identical-text", home, full, []string{"reconcile", "--from", "ci-runner", "ci-runner"}}, "build-mac"},
		{ctFleetCase{"default-from-unknown", home, full, []string{"reconcile", "ci-runner"}}, "laptop"},
		{ctFleetCase{"default-from-no-hostname", home, full, []string{"reconcile", "ci-runner"}}, ""},
		{ctFleetCase{"default-from-single-host", home, ctFleetClean(t), []string{"reconcile", "--json", "clean-mac"}}, ""},
		{ctFleetCase{"target-unknown", home, full, []string{"reconcile", "--from", "build-mac", "nowhere"}}, "build-mac"},
		{ctFleetCase{"target-no-blob", home, full, []string{"reconcile", "--from", "build-mac", "offline-mac"}}, "build-mac"},
		{ctFleetCase{"source-bad-blob", home, full, []string{"reconcile", "--from", "bad-blob", "ci-runner"}}, "build-mac"},
		{ctFleetCase{"empty-store", home, nil, []string{"reconcile", "--from", "build-mac", "ci-runner"}}, "build-mac"},
		{ctFleetCase{"no-home", "", nil, []string{"reconcile", "ci-runner"}}, "build-mac"},
		{ctFleetCase{"usage-none", home, nil, []string{"reconcile"}}, "build-mac"},
		{ctFleetCase{"usage-two", home, nil, []string{"reconcile", "a", "b"}}, "build-mac"},
		{ctFleetCase{"flag-help", home, nil, []string{"reconcile", "-h"}}, "build-mac"},
		{ctFleetCase{"flag-unknown", home, nil, []string{"reconcile", "--nope"}}, "build-mac"},
		{ctFleetCase{"flag-from-missing", home, nil, []string{"reconcile", "--from"}}, "build-mac"},
	}
	for _, r := range runs {
		ctFleetRun(t, "reconcile", r.name, r.home, r.hostname, r.seed, r.args)
	}
}
