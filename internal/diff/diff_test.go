package diff

import (
	"slices"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/detect"
	"github.com/kaeawc/spectra/internal/memstate"
	"github.com/kaeawc/spectra/internal/netstate"
	"github.com/kaeawc/spectra/internal/snapshot"
	"github.com/kaeawc/spectra/internal/syslimits"
	"github.com/kaeawc/spectra/internal/timemachine"
	"github.com/kaeawc/spectra/internal/toolchain"
	"github.com/kaeawc/spectra/internal/updates"
)

// base returns a minimal snapshot for tests.
func base() snapshot.Snapshot {
	return snapshot.Snapshot{
		ID:   "snap-a",
		Kind: snapshot.KindLive,
		Host: snapshot.HostInfo{
			Hostname:     "mac-a",
			OSVersion:    "14.4",
			OSBuild:      "23E214",
			CPUBrand:     "Apple M3",
			CPUCores:     10,
			RAMBytes:     17179869184,
			Architecture: "arm64",
		},
	}
}

func TestCompareIdentical(t *testing.T) {
	a := base()
	r := Compare(a, a)
	if r.HasChanges() {
		for _, s := range r.Sections {
			for _, c := range s.Changes {
				t.Errorf("[%s] unexpected change: %+v", s.Name, c)
			}
		}
	}
}

func TestDiffHostChanged(t *testing.T) {
	a := base()
	b := base()
	b.Host.OSVersion = "15.0"
	b.Host.OSBuild = "24A336"

	r := Compare(a, b)
	sec := findSection(r, "host")
	if sec == nil {
		t.Fatal("host section missing")
	}
	if !hasChange(sec.Changes, Changed, "os_version") {
		t.Error("expected os_version changed")
	}
	if !hasChange(sec.Changes, Changed, "os_build") {
		t.Error("expected os_build changed")
	}
	if hasChange(sec.Changes, Changed, "hostname") {
		t.Error("unexpected hostname change")
	}
}

func TestDiffHostMemoryChanged(t *testing.T) {
	a := base()
	b := base()
	a.Host.Memory = memstate.MemoryState{
		CompressorOccupied: 1024,
		CompressorStored:   2048,
		PressureLevel:      memstate.PressureNormal,
		Swap:               memstate.SwapUsage{UsedBytes: 0},
	}
	b.Host.Memory = memstate.MemoryState{
		CompressorOccupied: 4096,
		CompressorStored:   8192,
		PressureLevel:      memstate.PressureWarning,
		Swap:               memstate.SwapUsage{UsedBytes: 1024},
	}

	r := Compare(a, b)
	sec := findSection(r, "host")
	for _, key := range []string{
		"memory.compressor_occupied",
		"memory.compressor_stored",
		"memory.swap_used",
		"memory.pressure_level",
	} {
		if !hasChange(sec.Changes, Changed, key) {
			t.Fatalf("expected %s change, got %+v", key, sec.Changes)
		}
	}
}

func TestDiffHostTimeMachineChanged(t *testing.T) {
	a := base()
	b := base()
	a.Host.TimeMachine = timemachine.TimeMachineState{
		Destinations:   []timemachine.TMDestination{{ID: "old"}},
		LocalSnapshots: []timemachine.TMLocalSnapshot{{Name: "snap-a"}},
	}
	b.Host.TimeMachine = timemachine.TimeMachineState{
		Destinations:   []timemachine.TMDestination{{ID: "new"}},
		LocalSnapshots: []timemachine.TMLocalSnapshot{{Name: "snap-b"}},
	}

	r := Compare(a, b)
	sec := findSection(r, "host")
	for _, key := range []string{"time_machine.destinations", "time_machine.local_snapshots"} {
		if !hasChange(sec.Changes, Changed, key) {
			t.Fatalf("expected %s change, got %+v", key, sec.Changes)
		}
	}
}

func TestDiffAppsAddedRemoved(t *testing.T) {
	a := base()
	b := base()
	a.Apps = []detect.Result{
		{BundleID: "com.example.old", AppVersion: "1.0", Path: "/Applications/Old.app"},
	}
	b.Apps = []detect.Result{
		{BundleID: "com.example.new", AppVersion: "2.0", Path: "/Applications/New.app"},
	}

	r := Compare(a, b)
	sec := findSection(r, "apps")
	if sec == nil {
		t.Fatal("apps section missing")
	}
	if !hasChange(sec.Changes, Removed, "com.example.old") {
		t.Error("expected old app removed")
	}
	if !hasChange(sec.Changes, Added, "com.example.new") {
		t.Error("expected new app added")
	}
}

func TestDiffAppsVersionChanged(t *testing.T) {
	a := base()
	b := base()
	a.Apps = []detect.Result{{BundleID: "com.example.app", AppVersion: "1.0"}}
	b.Apps = []detect.Result{{BundleID: "com.example.app", AppVersion: "2.0"}}

	r := Compare(a, b)
	sec := findSection(r, "apps")
	if !hasChange(sec.Changes, Changed, "com.example.app") {
		t.Error("expected version change")
	}
}

func TestDiffAppsHardenedRuntimeChanged(t *testing.T) {
	a := base()
	b := base()
	a.Apps = []detect.Result{{BundleID: "com.example.app", TeamID: "TEAM1", HardenedRuntime: true}}
	b.Apps = []detect.Result{{BundleID: "com.example.app", TeamID: "TEAM1", HardenedRuntime: false}}

	r := Compare(a, b)
	sec := findSection(r, "apps")
	if !hasChange(sec.Changes, Changed, "com.example.app:hardened-runtime") {
		t.Errorf("expected hardened-runtime change, got %+v", sec.Changes)
	}
}

func TestDiffAppsGatekeeperChanged(t *testing.T) {
	a := base()
	b := base()
	a.Apps = []detect.Result{{BundleID: "com.example.app", GatekeeperStatus: "accepted"}}
	b.Apps = []detect.Result{{BundleID: "com.example.app", GatekeeperStatus: "rejected"}}

	r := Compare(a, b)
	sec := findSection(r, "apps")
	if !hasChange(sec.Changes, Changed, "com.example.app:gatekeeper") {
		t.Errorf("expected gatekeeper change, got %+v", sec.Changes)
	}
}

func TestDiffAppsTeamIDChanged(t *testing.T) {
	a := base()
	b := base()
	a.Apps = []detect.Result{{BundleID: "com.example.app", TeamID: ""}}
	b.Apps = []detect.Result{{BundleID: "com.example.app", TeamID: "NEWTEAM"}}

	r := Compare(a, b)
	sec := findSection(r, "apps")
	if !hasChange(sec.Changes, Changed, "com.example.app:team-id") {
		t.Errorf("expected team-id change, got %+v", sec.Changes)
	}
}

func TestDiffAppsGatekeeperUnknownNotReported(t *testing.T) {
	// Empty string means spctl was unavailable — don't report as a change.
	a := base()
	b := base()
	a.Apps = []detect.Result{{BundleID: "com.example.app", GatekeeperStatus: ""}}
	b.Apps = []detect.Result{{BundleID: "com.example.app", GatekeeperStatus: "accepted"}}

	r := Compare(a, b)
	sec := findSection(r, "apps")
	if hasChange(sec.Changes, Changed, "com.example.app:gatekeeper") {
		t.Errorf("should not report gatekeeper change when one side is empty: %+v", sec.Changes)
	}
}

func TestDiffJDKsAddedRemoved(t *testing.T) {
	a := base()
	b := base()
	a.Toolchains.JDKs = []toolchain.JDKInstall{
		{VersionMajor: 17, VersionMinor: 0, VersionPatch: 5, Vendor: "Temurin", Source: "brew"},
	}
	b.Toolchains.JDKs = []toolchain.JDKInstall{
		{VersionMajor: 21, VersionMinor: 0, VersionPatch: 1, Vendor: "Temurin", Source: "brew"},
	}

	r := Compare(a, b)
	sec := findSection(r, "jdks")
	if sec == nil {
		t.Fatal("jdks section missing")
	}
	if len(sec.Changes) != 2 {
		t.Errorf("expected 2 jdk changes (removed+added), got %d", len(sec.Changes))
	}
}

func TestDiffBrewFormulae(t *testing.T) {
	a := base()
	b := base()
	a.Toolchains.Brew.Formulae = []toolchain.BrewFormula{
		{Name: "wget", Version: "1.21"},
		{Name: "curl", Version: "8.1"},
	}
	b.Toolchains.Brew.Formulae = []toolchain.BrewFormula{
		{Name: "wget", Version: "1.22"},
		{Name: "jq", Version: "1.7"},
	}

	r := Compare(a, b)
	sec := findSection(r, "brew_formulae")
	if !hasChange(sec.Changes, Changed, "wget") {
		t.Error("expected wget version changed")
	}
	if !hasChange(sec.Changes, Removed, "curl") {
		t.Error("expected curl removed")
	}
	if !hasChange(sec.Changes, Added, "jq") {
		t.Error("expected jq added")
	}
}

func TestDiffInstallHistoryAdded(t *testing.T) {
	a := base()
	b := base()
	oldEntry := updates.InstallEntry{
		Name:        "XProtectPlistConfigData",
		Version:     "5278",
		Source:      "Apple",
		InstallDate: time.Date(2026, 5, 18, 14, 12, 1, 0, time.UTC),
	}
	newEntry := updates.InstallEntry{
		Name:        "ExampleTool",
		Version:     "1.2.3",
		Source:      "3rd Party",
		InstallDate: time.Date(2026, 5, 20, 10, 0, 0, 0, time.UTC),
		PackageIDs:  []string{"com.example.tool.pkg"},
	}
	a.Updates.History.Entries = []updates.InstallEntry{oldEntry}
	b.Updates.History.Entries = []updates.InstallEntry{oldEntry, newEntry}

	r := Compare(a, b)
	sec := findSection(r, "install_history")
	if sec == nil {
		t.Fatal("install_history section missing")
	}
	if !hasChange(sec.Changes, Added, "ExampleTool") {
		t.Fatalf("expected ExampleTool install added, got %+v", sec.Changes)
	}
	if hasChange(sec.Changes, Added, "XProtectPlistConfigData") {
		t.Fatalf("old entry should not be added: %+v", sec.Changes)
	}
}

func TestDiffListeningPorts(t *testing.T) {
	a := base()
	b := base()
	a.Network.ListeningPorts = []netstate.ListeningPort{{Port: 8080, Proto: "tcp"}}
	b.Network.ListeningPorts = []netstate.ListeningPort{{Port: 9090, Proto: "tcp"}}

	r := Compare(a, b)
	sec := findSection(r, "listening_ports")
	if !hasChange(sec.Changes, Removed, "tcp:8080") {
		t.Error("expected tcp:8080 removed")
	}
	if !hasChange(sec.Changes, Added, "tcp:9090") {
		t.Error("expected tcp:9090 added")
	}
}

func TestDiffPathDirs(t *testing.T) {
	a := base()
	b := base()
	a.Toolchains.Env.PathDirs = []string{"/usr/local/bin", "/usr/bin", "/bin"}
	b.Toolchains.Env.PathDirs = []string{"/opt/homebrew/bin", "/usr/bin", "/bin"}

	r := Compare(a, b)
	sec := findSection(r, "path_dirs")
	if !hasChange(sec.Changes, Removed, "/usr/local/bin") {
		t.Error("expected /usr/local/bin removed")
	}
	if !hasChange(sec.Changes, Added, "/opt/homebrew/bin") {
		t.Error("expected /opt/homebrew/bin added")
	}
}

func TestDiffPathDirsReordered(t *testing.T) {
	a := base()
	b := base()
	a.Toolchains.Env.PathDirs = []string{"/usr/bin", "/usr/local/bin"}
	b.Toolchains.Env.PathDirs = []string{"/usr/local/bin", "/usr/bin"}

	r := Compare(a, b)
	sec := findSection(r, "path_dirs")
	// Both dirs present but at different positions → Changed.
	if !hasChange(sec.Changes, Changed, "/usr/bin") && !hasChange(sec.Changes, Changed, "/usr/local/bin") {
		t.Error("expected reorder to show as Changed")
	}
}

func TestDiffSysctls(t *testing.T) {
	a := base()
	b := base()
	a.Sysctls = map[string]string{
		"hw.ncpu":    "10",
		"hw.memsize": "17179869184",
	}
	b.Sysctls = map[string]string{
		"hw.ncpu":       "10",
		"kern.maxfiles": "12288",
	}

	r := Compare(a, b)
	sec := findSection(r, "sysctls")
	if !hasChange(sec.Changes, Removed, "hw.memsize") {
		t.Error("expected hw.memsize removed")
	}
	if !hasChange(sec.Changes, Added, "kern.maxfiles") {
		t.Error("expected kern.maxfiles added")
	}
	if hasChange(sec.Changes, Changed, "hw.ncpu") {
		t.Error("hw.ncpu unchanged, should not appear")
	}
}

func TestDiffSystemLimits(t *testing.T) {
	a := base()
	b := base()
	a.SystemLimits.PTY = syslimits.ResourceUsage{Pct: 40}
	b.SystemLimits.PTY = syslimits.ResourceUsage{Pct: 98}
	a.SystemLimits.Files = syslimits.ResourceUsage{Pct: 30}
	b.SystemLimits.Files = syslimits.ResourceUsage{Pct: 30}

	r := Compare(a, b)
	sec := findSection(r, "system_limits")
	if sec == nil {
		t.Fatal("system_limits section missing")
	}
	if !hasChange(sec.Changes, Changed, "pty:pct") {
		t.Fatalf("expected pty pct change, got %+v", sec.Changes)
	}
	if hasChange(sec.Changes, Changed, "files:pct") {
		t.Fatalf("unexpected files pct change: %+v", sec.Changes)
	}
}

// --- helpers ---

func findSection(r Result, name string) *Section {
	for i := range r.Sections {
		if r.Sections[i].Name == name {
			return &r.Sections[i]
		}
	}
	return nil
}

func hasChange(changes []Change, kind ChangeKind, key string) bool {
	for _, c := range changes {
		if c.Kind == kind && c.Key == key {
			return true
		}
	}
	return false
}

func TestDiffVPN(t *testing.T) {
	a := base()
	b := base()
	b.Network = netstate.State{VPNActive: true, VPNInterfaces: []string{"utun3"}}

	r := Compare(a, b)
	sec := findSection(r, "vpn")
	if sec == nil {
		t.Fatal("vpn section missing")
	}
	if !hasChange(sec.Changes, Changed, "vpn_active") {
		t.Errorf("expected vpn_active Changed, got %+v", sec.Changes)
	}
}

func TestDiffVPNNoChange(t *testing.T) {
	a := base()
	a.Network = netstate.State{VPNActive: true}
	b := base()
	b.Network = netstate.State{VPNActive: true}

	r := Compare(a, b)
	sec := findSection(r, "vpn")
	if sec == nil {
		t.Fatal("vpn section missing")
	}
	if len(sec.Changes) != 0 {
		t.Errorf("expected no vpn changes, got %+v", sec.Changes)
	}
}

func TestDiffActiveRuntimesVersionChanged(t *testing.T) {
	a := base()
	b := base()
	a.ID = "snap-a"
	b.ID = "snap-b"
	a.Toolchains.Node = []toolchain.RuntimeInstall{
		{Version: "v18.20.4", Source: "nvm", Active: true},
		{Version: "v22.1.0", Source: "nvm", Active: false},
	}
	b.Toolchains.Node = []toolchain.RuntimeInstall{
		{Version: "v18.20.4", Source: "nvm", Active: false},
		{Version: "v22.1.0", Source: "nvm", Active: true},
	}
	result := Compare(a, b)
	var section *Section
	for i := range result.Sections {
		if result.Sections[i].Name == "active_runtimes" {
			section = &result.Sections[i]
			break
		}
	}
	if section == nil {
		t.Fatal("missing active_runtimes section")
	}
	if len(section.Changes) != 1 {
		t.Fatalf("expected 1 change, got %d: %+v", len(section.Changes), section.Changes)
	}
	c := section.Changes[0]
	if c.Key != "node" {
		t.Errorf("key = %q, want node", c.Key)
	}
	if c.Before != "v18.20.4" || c.After != "v22.1.0" {
		t.Errorf("before/after = %q/%q", c.Before, c.After)
	}
}

func TestDiffActiveRuntimesNoChange(t *testing.T) {
	a := base()
	b := base()
	a.Toolchains.Node = []toolchain.RuntimeInstall{{Version: "v18.20.4", Active: true}}
	b.Toolchains.Node = []toolchain.RuntimeInstall{{Version: "v18.20.4", Active: true}}
	result := Compare(a, b)
	for _, s := range result.Sections {
		if s.Name == "active_runtimes" && len(s.Changes) != 0 {
			t.Errorf("expected 0 changes, got %d: %+v", len(s.Changes), s.Changes)
		}
	}
}

func TestDiffActiveRuntimesAdded(t *testing.T) {
	a := base()
	b := base()
	// a has no Go, b has Go active
	b.Toolchains.Go = []toolchain.RuntimeInstall{{Version: "1.22.3", Source: "goenv", Active: true}}
	result := Compare(a, b)
	for _, s := range result.Sections {
		if s.Name == "active_runtimes" {
			found := false
			for _, c := range s.Changes {
				if c.Key == "go" && c.Kind == Added {
					found = true
				}
			}
			if !found {
				t.Errorf("expected go Added change, got %+v", s.Changes)
			}
		}
	}
}

// TestCompareOrdersKeyedChangesByKey pins the order of the changes that come
// from comparing two keyed sets: by key, removed and changed before added. Map
// iteration order must not reach the output.
func TestCompareOrdersKeyedChangesByKey(t *testing.T) {
	a := base()
	b := base()
	a.Apps = []detect.Result{{BundleID: "com.b", AppVersion: "1"}, {BundleID: "com.a", AppVersion: "1"}, {BundleID: "com.c", AppVersion: "1"}}
	b.Apps = []detect.Result{{BundleID: "com.z", AppVersion: "1"}, {BundleID: "com.a", AppVersion: "2"}, {BundleID: "com.y", AppVersion: "1"}}
	a.Toolchains.JDKs = []toolchain.JDKInstall{{VersionMajor: 21, Vendor: "B"}, {VersionMajor: 17, Vendor: "Z"}, {VersionMajor: 17, Vendor: "A"}}
	a.Toolchains.Brew.Formulae = []toolchain.BrewFormula{{Name: "wget", Version: "1"}, {Name: "curl", Version: "1"}, {Name: "bash", Version: "1"}}
	b.Toolchains.Brew.Formulae = []toolchain.BrewFormula{{Name: "zsh", Version: "1"}, {Name: "curl", Version: "2"}, {Name: "git", Version: "1"}}
	a.Network.ListeningPorts = []netstate.ListeningPort{{Port: 9000, Proto: "tcp"}, {Port: 53, Proto: "udp"}, {Port: 80, Proto: "tcp"}}
	a.Sysctls = map[string]string{"z": "1", "a": "1", "m": "1"}
	b.Sysctls = map[string]string{"y": "1", "a": "2", "b": "1"}

	got := map[string][]string{}
	for _, s := range Compare(a, b).Sections {
		for _, c := range s.Changes {
			got[s.Name] = append(got[s.Name], string(c.Kind)+" "+c.Key)
		}
	}
	want := map[string][]string{
		"apps":            {"changed com.a", "removed com.b", "removed com.c", "added com.y", "added com.z"},
		"jdks":            {"removed 17.0.0/A@", "removed 17.0.0/Z@", "removed 21.0.0/B@"},
		"brew_formulae":   {"removed bash", "changed curl", "removed wget", "added git", "added zsh"},
		"listening_ports": {"removed tcp:80", "removed tcp:9000", "removed udp:53"},
		"sysctls":         {"changed a", "removed m", "removed z", "added b", "added y"},
	}
	for name, w := range want {
		if !slices.Equal(got[name], w) {
			t.Errorf("%s changes = %q, want %q", name, got[name], w)
		}
	}
}

// TestSystemLimitsRoundHalfToEven pins the %.1f text the pct rows compare and
// print: the exact binary value, half to even.
func TestSystemLimitsRoundHalfToEven(t *testing.T) {
	a := base()
	b := base()
	a.SystemLimits.Procs = syslimits.ResourceUsage{Pct: 0.25}
	b.SystemLimits.Procs = syslimits.ResourceUsage{Pct: 0.35}
	sec := findSection(Compare(a, b), "system_limits")
	if len(sec.Changes) != 1 || sec.Changes[0].Before != "0.2" || sec.Changes[0].After != "0.3" {
		t.Fatalf("changes = %+v, want procs:pct 0.2 -> 0.3", sec.Changes)
	}
}
