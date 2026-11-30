package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kaeawc/spectra/internal/contracttest"
	"github.com/kaeawc/spectra/internal/hostos"
	"github.com/kaeawc/spectra/internal/proc"
	"github.com/kaeawc/spectra/internal/storagestate"
)

const (
	storageDarwinDF = "Filesystem                      1024-blocks      Used Available Capacity  Mounted on\n" +
		"/dev/disk3s1s1                    971350180  12000000 410000000     3%    /\n" +
		"devfs                                   205       205         0   100%    /dev\n" +
		"/dev/disk3s6                      971350180   2097152 410000000     1%    /System/Volumes/VM\n" +
		"/dev/disk3s2                      971350180    700000 410000000     1%    /System/Volumes/Preboot\n" +
		"/dev/disk3s5                      971350180 521349168 410000000    56%    /System/Volumes/Data\n" +
		"map auto_home                             0         0         0   100%    /System/Volumes/Data/home\n" +
		"/dev/disk4s1                       488386560 100000000 388386560    21%    /Volumes/Backup Drive\n"
	storageDarwinMount = "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)\n" +
		"devfs on /dev (devfs, local, nobrowse)\n" +
		"/dev/disk3s6 on /System/Volumes/VM (apfs, local, noexec, journaled, noatime, nobrowse)\n" +
		"/dev/disk3s2 on /System/Volumes/Preboot (apfs, local, journaled, nobrowse)\n" +
		"/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse, protect)\n" +
		"map auto_home on /System/Volumes/Data/home (autofs, automounted, nobrowse)\n" +
		"/dev/disk4s1 on /Volumes/Backup Drive (msdos, local, nodev, nosuid, read-only)\n"
	storageLinuxDF = "Filesystem     1024-blocks      Used Available Capacity Mounted on\n" +
		"/dev/nvme0n1p2   488384032 200000000 263000000      44% /\n" +
		"tmpfs             16384000         0  16384000       0% /dev/shm\n" +
		"/dev/loop3           56320     56320         0     100% /snap/core\n" +
		"/dev/nvme0n1p1      523248     12000    511248       3% /boot/efi\n" +
		"/dev/sdb1          1000000    250000    750000      25% /mnt/my\n"
	storageLinuxProcMounts = "/dev/nvme0n1p2 / ext4 rw,relatime 0 0\n" +
		"tmpfs /dev/shm tmpfs rw,nosuid 0 0\n" +
		"/dev/nvme0n1p1 /boot/efi vfat rw 0 0\n" +
		"/dev/sdb1 /mnt/my\\040disk xfs rw 0 0\n"
	storageSnapshotsRoot = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Snapshots</key><array>
<dict><key>SnapshotName</key><string>com.apple.os.update-9E3B7EFBB732B00D98BF266D7444FDC8348CC3B2CCEF551FF262CA73E4E23BAE</string><key>SnapshotUUID</key><string>00000000-0000-4000-8000-000000000001</string><key>SnapshotXID</key><integer>3068290</integer><key>Purgeable</key><false/></dict>
<dict><key>SnapshotName</key><string>com.apple.os.update-MSUPrepareUpdate</string><key>SnapshotXID</key><integer>68099980</integer><key>LimitingContainerShrink</key><true/></dict>
</array></dict></plist>`
	storageSnapshotsData = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Snapshots</key><array>
<dict><key>SnapshotName</key><string>com.apple.TimeMachine.2026-11-22-120000.local</string><key>SnapshotXID</key><integer>77</integer><key>Purgeable</key><true/></dict>
<dict><key>SnapshotName</key><string>manual</string><key>SnapshotCreationDate</key><date>2026-11-20T08:30:00Z</date></dict>
</array></dict></plist>`
	// Go's RFC 3339 layout wants an upper-case T, and its space layouts want
	// a numeric zone and a name, or none, so these three dates stay unset.
	storageSnapshotsDateStrings = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Snapshots</key><array>
<dict><key>SnapshotName</key><string>lower-t</string><key>SnapshotCreationDate</key><string>2026-11-20t08:30:00Z</string></dict>
<dict><key>SnapshotName</key><string>space</string><key>SnapshotCreationDate</key><string>2026-11-20 08:30:00Z</string></dict>
<dict><key>SnapshotName</key><string>lower-t-no-zone</string><key>SnapshotCreationDate</key><string>2026-11-20t08:30:00</string></dict>
<dict><key>SnapshotName</key><string>upper-t</string><key>SnapshotCreationDate</key><string>2026-11-20T08:30:00Z</string></dict>
</array></dict></plist>`
	storageDiskutilSystem = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>VolumeRole</key><string>System</string><key>Sealed</key><string>Yes</string><key>TotalSize</key><integer>994662584320</integer><key>CapacityInUse</key><integer>12288000000</integer><key>APFSContainerFree</key><integer>419840000000</integer></dict></plist>`
	storageDiskutilData = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>VolumeRole</key><string>Data</string><key>Sealed</key><string>No</string></dict></plist>`
	storageMdutilAll = "/:\n\tIndexing enabled.\n/System/Volumes/Data:\n\tIndexing enabled.\n/System/Volumes/Preboot:\n\tIndexing disabled.\n/System/Volumes/VM:\n\tError: unknown indexing state.\n"
)

// storageDarwinMounts is the getfsstat table behind storageDarwinDF.
func storageDarwinMounts() []storagestate.DarwinMount {
	const mntLocal, mntJournaled, mntRDOnly, mntRootFS, mntSnapshot, mntDontBrowse, mntNoExec = 0x1000, 0x800000, 0x1, 0x4000, 0x40000000, 0x100000, 0x4
	return []storagestate.DarwinMount{
		{Device: "/dev/disk3s1s1", MountPoint: "/", FSType: "apfs", BlockSize: 4096, Blocks: 242837545, Bfree: 102500000, Bavail: 102500000, Files: 1000, Ffree: 900, Flags: mntRootFS | mntRDOnly | mntLocal | mntJournaled | mntSnapshot},
		{Device: "devfs", MountPoint: "/dev", FSType: "devfs", BlockSize: 512, Blocks: 410, Bfree: 0, Bavail: 0, Flags: mntLocal | mntDontBrowse},
		{Device: "/dev/disk3s6", MountPoint: "/System/Volumes/VM", FSType: "apfs", BlockSize: 4096, Blocks: 242837545, Bfree: 242313000, Bavail: 102500000, Flags: mntLocal | mntJournaled | mntNoExec | mntDontBrowse},
		{Device: "/dev/disk3s2", MountPoint: "/System/Volumes/Preboot", FSType: "apfs", BlockSize: 4096, Blocks: 242837545, Bfree: 242662545, Bavail: 102500000, Flags: mntLocal | mntJournaled | mntDontBrowse},
		{Device: "/dev/disk3s5", MountPoint: "/System/Volumes/Data", FSType: "apfs", BlockSize: 4096, Blocks: 242837545, Bfree: 112500000, Bavail: 102500000, Files: 5000000, Ffree: 4000000, Flags: mntLocal | mntJournaled | mntDontBrowse, FlagsExt: 1},
		{Device: "map auto_home", MountPoint: "/System/Volumes/Data/home", FSType: "autofs", BlockSize: 1024, Flags: mntDontBrowse},
		{Device: "/dev/disk4s1", MountPoint: "/Volumes/Backup Drive", FSType: "msdos", BlockSize: 32768, Blocks: 14903, Bfree: 11000, Bavail: 11000, Flags: mntLocal | mntRDOnly},
		{Device: "/dev/disk5s1", MountPoint: "/Library/Developer/CoreSimulator/Volumes/iOS_22A", FSType: "apfs", BlockSize: 4096, Blocks: 1000000, Bfree: 400000, Bavail: 400000, Flags: mntLocal | mntRDOnly | mntDontBrowse},
		{Device: "/dev/disk3s4", MountPoint: "/System/Volumes/Update", FSType: "apfs", BlockSize: 4096, Blocks: 242837545, Bfree: 242800000, Bavail: 102500000, Flags: mntLocal | mntDontBrowse},
	}
}

// storageDarwinTree is a home directory with a Library worth measuring and the
// log directories the collector scans.
func storageDarwinTree() *ctTree {
	t := newCtTree("/Users/user")
	lib := "/Users/user/Library"
	t.dir(lib)
	t.file(lib+"/Caches/com.app.one/blob", 20_000)
	t.file(lib+"/Caches/go-build/x.o", 5_000)
	t.file(lib+"/Developer/Xcode/DerivedData/App-abc/x.o", 90_000)
	t.sparse(lib+"/Developer/CoreSimulator/Devices/d.img", 1<<30, 400)
	t.file(lib+"/Developer/Xcode/Archives/2026/a.xcarchive", 30_000)
	t.file(lib+"/Mail/V10/m.emlx", 10_000)
	t.file(lib+"/Preferences/p.plist", 12_000)
	t.file(lib+"/.localized", 100)
	t.hardlink(lib+"/Preferences/p-link.plist", lib+"/Preferences/p.plist")
	t.add(ctNode{Path: lib + "/Containers", Type: "dir", Blocks: 8, Denied: true})
	t.file(lib+"/Logs/DiagnosticReports/a.ips", 8_000).MTime = ctMTime + 60
	t.file(lib+"/Logs/app.log", 3_000).MTimeNsec = 123_456_789
	t.file(lib+"/Application Support/Slack/Logs/main.log", 40_000).MTime = ctMTime + 120
	t.file(lib+"/Application Support/Slack/Cache/x.bin", 4_000)
	t.link(lib+"/Logs/latest", lib+"/Logs/app.log")
	t.file("/Library/Logs/install.log", 9_000).MTime = ctMTime - 3600
	t.file("/var/log/system.log", 90_000).MTime = ctMTime + 5
	t.file("/var/log/readme.txt", 1_000)
	return t
}

func storageLinuxTree() *ctTree {
	t := newCtTree("/home/user")
	t.dir("/home/user")
	t.file("/home/user/.cache/pip/http/a", 12_000)
	t.file("/home/user/.cache/mozilla/b.bin", 30_000)
	t.add(ctNode{Path: "/home/user/.cache/private", Type: "dir", Blocks: 8, Denied: true})
	t.file("/var/log/syslog", 70_000).MTime = ctMTime + 9
	t.file("/var/log/apt/history.log", 6_000)
	t.file("/home/user/.local/state/app/run.log", 2_000)
	t.file("/xdg/state/other/x.log", 1_000)
	t.file("/xdg/cache/c/blob", 8_000)
	t.text("/proc/mounts", storageLinuxProcMounts)
	return t
}

// storageCall is one subprocess answer.
type storageCall struct {
	name string
	args []string
	out  string
	err  string
}

func storageDarwinCalls() []storageCall {
	return []storageCall{
		{name: "df", args: []string{"-Pk"}, out: storageDarwinDF},
		{name: "mount", args: []string{}, out: storageDarwinMount},
		{name: "diskutil", args: []string{"info", "-plist", "/dev/disk3s1s1"}, out: storageDiskutilSystem},
		{name: "diskutil", args: []string{"info", "-plist", "/dev/disk3s5"}, out: storageDiskutilData},
		{name: "diskutil", args: []string{"info", "-plist", "/dev/disk3s6"}, err: "exit status 1"},
		{name: "diskutil", args: []string{"info", "-plist", "/dev/disk3s2"}, err: "exit status 1"},
		{name: "diskutil", args: []string{"info", "-plist", "/dev/disk3s4"}, err: "exit status 1"},
		{name: "diskutil", args: []string{"info", "-plist", "/dev/disk5s1"}, out: storageDiskutilData},
		{name: "diskutil", args: []string{"apfs", "listSnapshots", "/", "-plist"}, out: storageSnapshotsRoot},
		{name: "diskutil", args: []string{"apfs", "listSnapshots", "/System/Volumes/Data", "-plist"}, out: storageSnapshotsData},
		{name: "/usr/bin/mdutil", args: []string{"-sa"}, out: storageMdutilAll},
		{name: "/usr/bin/mdutil", args: []string{"-s", "/System/Volumes/Update"}, out: "/System/Volumes/Update:\n\tNo index.\n"},
	}
}

func storageLinuxCalls() []storageCall {
	return []storageCall{{name: "df", args: []string{"-Pk"}, out: storageLinuxDF}}
}

type storageHostFixture struct {
	os        hostos.Kind
	tree      *ctTree
	env       map[string]string
	mounts    []storagestate.DarwinMount
	mountsErr string
	calls     []storageCall
}

// contractStorageRun records `spectra storage args...` on host as case storage/name.
func contractStorageRun(t *testing.T, name string, host storageHostFixture, args []string) {
	t.Helper()
	c := contracttest.New(t, "storage", name)
	defer withContractLocal(t)()
	defer withContractHostOS(host.os)()
	t.Setenv("SPECTRA_DEBUG", "")
	t.Setenv("HOME", host.env["HOME"])
	storagestate.ResetMountRoleCacheForTest()

	fake := proc.NewFake()
	for _, call := range host.calls {
		resp := proc.Response{Result: proc.Result{Stdout: []byte(call.out)}}
		if call.err != "" {
			resp.Err = errors.New(call.err)
		}
		fake.OnExact(call.name, call.args, resp)
	}
	rec := &contracttest.Recorder{Inner: fake}
	now := contractProcTime(t)
	orig := storageHost
	defer func() { storageHost = orig }()
	storageHost = func(o *storagestate.CollectOptions) {
		o.OS = host.os
		o.FS = ctFS{host.tree}
		o.Getenv = func(k string) string { return host.env[k] }
		o.Now = func() time.Time { return now }
		o.CmdRunner = func(name string, args ...string) ([]byte, error) {
			return proc.Output(context.Background(), rec, name, args...)
		}
		o.Mounts = func() ([]storagestate.DarwinMount, error) {
			if host.mountsErr != "" {
				return nil, errors.New(host.mountsErr)
			}
			return host.mounts, nil
		}
	}
	input := map[string]any{
		"args": args, "os": host.os.String(), "now": contractProcNow, "tz_offset": contractProcTZ, "env": host.env,
		"mounts": map[string]any{"mounts": host.mounts, "error": host.mountsErr},
	}
	c.Input(t, input)
	host.tree.write(t, c)
	var code int
	stdout, stderr := captureStdio(t, func() { code = dispatch(args) })
	c.Expect(t, stdout, code)
	expectStderr(t, c, stderr)
	rec.SaveSorted(t, c)
}

// TestContractStorageCases records `spectra storage`, JSON and text, on a
// macOS host (the getfsstat table, df and mount, diskutil roles and snapshots,
// mdutil, a ~/Library and log files) and on a Linux one (df, /proc/mounts, the
// XDG directories), with failing tools and its flag errors. Replayed by
// crates/cli/tests/contract.rs.
func TestContractStorageCases(t *testing.T) {
	darwin := func() storageHostFixture {
		return storageHostFixture{
			os: hostos.Darwin, tree: storageDarwinTree(), env: map[string]string{"HOME": "/Users/user"},
			mounts: storageDarwinMounts(), calls: storageDarwinCalls(),
		}
	}
	linux := func() storageHostFixture {
		return storageHostFixture{os: hostos.Linux, tree: storageLinuxTree(), env: map[string]string{"HOME": "/home/user"}, calls: storageLinuxCalls()}
	}
	for _, mode := range []string{"json", "text"} {
		args := func(extra ...string) []string {
			a := []string{"storage"}
			if mode == "json" {
				a = append(a, "--json")
			}
			return append(a, extra...)
		}
		contractStorageRun(t, mode+"-darwin", darwin(), args())
		contractStorageRun(t, mode+"-darwin-snapshots", darwin(), args("--snapshots"))
		contractStorageRun(t, mode+"-darwin-spotlight", darwin(), args("--spotlight"))
		contractStorageRun(t, mode+"-darwin-all", darwin(), args("--snapshots", "--spotlight", "--fresh"))

		dateStrings := darwin()
		for i, call := range dateStrings.calls {
			if call.out == storageSnapshotsData {
				dateStrings.calls[i].out = storageSnapshotsDateStrings
			}
		}
		contractStorageRun(t, mode+"-darwin-snapshots-date-strings", dateStrings, args("--snapshots"))

		noDF := darwin()
		noDF.calls = []storageCall{{name: "df", args: []string{"-Pk"}, err: "exit status 1"}}
		contractStorageRun(t, mode+"-darwin-no-df", noDF, args("--spotlight"))

		noMounts := darwin()
		noMounts.mountsErr = "getfsstat: operation not permitted"
		contractStorageRun(t, mode+"-darwin-no-mounts", noMounts, args("--spotlight"))

		bare := darwin()
		bare.tree = newCtTree("/Users/user")
		contractStorageRun(t, mode+"-darwin-empty-home", bare, args())

		contractStorageRun(t, mode+"-linux", linux(), args())
		contractStorageRun(t, mode+"-linux-snapshots-ignored", linux(), args("--snapshots", "--spotlight"))
		xdg := linux()
		xdg.env = map[string]string{"HOME": "/home/user", "XDG_CACHE_HOME": "/xdg/cache", "XDG_STATE_HOME": "/xdg/state"}
		contractStorageRun(t, mode+"-linux-xdg", xdg, args())
	}
	for name, args := range map[string][]string{
		"flag-help":          {"storage", "-h"},
		"flag-unknown":       {"storage", "--bogus"},
		"flag-json-bad-bool": {"storage", "--json=maybe"},
	} {
		contractStorageRun(t, name, darwin(), args)
	}

}
