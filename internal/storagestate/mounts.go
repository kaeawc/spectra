package storagestate

import (
	"strings"
	"sync"

	"howett.net/plist"
)

// macOS mount flags (<sys/mount.h>), spelled out so the conversion below runs,
// and is tested, on any host.
const (
	mntRDONLY     = 0x1
	mntNOEXEC     = 0x4
	mntNOSUID     = 0x8
	mntNODEV      = 0x10
	mntLOCAL      = 0x1000
	mntROOTFS     = 0x4000
	mntDONTBROWSE = 0x100000
	mntJOURNALED  = 0x800000
	mntSNAPSHOT   = 0x40000000

	mntExtRootDataVol = 0x1
)

// DarwinMount is one getfsstat entry: the raw statfs fields a Mount is built
// from. The macOS collector fills it from the kernel; contract tests supply
// their own through CollectOptions.Mounts.
type DarwinMount struct {
	Device     string `json:"device"`
	MountPoint string `json:"mount_point"`
	FSType     string `json:"fs_type"`
	BlockSize  uint32 `json:"block_size"`
	Blocks     uint64 `json:"blocks"`
	Bfree      uint64 `json:"bfree"`
	Bavail     uint64 `json:"bavail"`
	Files      uint64 `json:"files"`
	Ffree      uint64 `json:"ffree"`
	Flags      uint32 `json:"flags"`
	FlagsExt   uint32 `json:"flags_ext"`
}

type apfsRoleInfo struct {
	role        string
	sealed      bool
	capacity    Capacity
	hasCapacity bool
}

var mountRoleCache sync.Map

// ResetMountRoleCacheForTest forgets the diskutil answers kept per device, so
// a test that replays different diskutil output for the same device sees it.
func ResetMountRoleCacheForTest() { mountRoleCache = sync.Map{} }

// maxDiskutilWorkers bounds concurrent `diskutil info` calls. Each call
// costs ~100 ms and a Mac with simulators mounts dozens of APFS volumes,
// so a serial loop dominated `spectra storage`; past ~8 workers
// diskarbitrationd serializes and more buys nothing.
const maxDiskutilWorkers = 8

// convertMounts converts every entry, running the per-mount diskutil
// lookups concurrently while preserving getfsstat order.
func convertMounts(raw []DarwinMount, run CmdRunner) []Mount {
	out := make([]Mount, len(raw))
	sem := make(chan struct{}, maxDiskutilWorkers)
	var wg sync.WaitGroup
	for i := range raw {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = convertMount(&raw[i], run)
		}()
	}
	wg.Wait()
	return out
}

func convertMount(raw *DarwinMount, run CmdRunner) Mount {
	m := Mount{
		Device:     raw.Device,
		MountPoint: raw.MountPoint,
		FSType:     raw.FSType,
		BlockSize:  raw.BlockSize,
		Capacity:   capacityFromStatfs(raw),
	}
	m.ReadOnly = raw.Flags&mntRDONLY != 0
	info := roleInfoForMount(m, raw, run)
	m.APFSRole = info.role
	m.Sealed = info.sealed
	if info.hasCapacity {
		m.Capacity = info.capacity
	}
	m.Flags = mountFlagNames(raw.Flags, m.Sealed)
	return m
}

func capacityFromStatfs(raw *DarwinMount) Capacity {
	blockSize := uint64(raw.BlockSize)
	total := raw.Blocks * blockSize
	available := raw.Bavail * blockSize
	used := uint64(0)
	if raw.Blocks > raw.Bfree {
		used = (raw.Blocks - raw.Bfree) * blockSize
	}
	return Capacity{
		Total:       total,
		Used:        used,
		Available:   available,
		UsedPercent: usedPercent(used, total),
		Inodes:      raw.Files,
		InodesFree:  raw.Ffree,
	}
}

func usedPercent(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return float64(used) / float64(total) * 100
}

func mountFlagNames(flags uint32, sealed bool) []string {
	var out []string
	if sealed {
		out = append(out, "sealed")
	}
	for _, item := range []struct {
		bit  uint32
		name string
	}{
		{mntRDONLY, "ro"},
		{mntNOEXEC, "noexec"},
		{mntDONTBROWSE, "nobrowse"},
		{mntJOURNALED, "journaled"},
		{mntLOCAL, "local"},
		{mntNOSUID, "nosuid"},
		{mntNODEV, "nodev"},
	} {
		if flags&item.bit != 0 {
			out = append(out, item.name)
		}
	}
	return out
}

func roleInfoForMount(m Mount, raw *DarwinMount, run CmdRunner) apfsRoleInfo {
	if m.FSType != "apfs" {
		return apfsRoleInfo{}
	}
	if strings.HasPrefix(m.MountPoint, "/Library/Developer/CoreSimulator/") {
		info := apfsInfoFromDiskutil(m.Device, m.MountPoint, run)
		info.role = "simulator"
		return info
	}
	info := apfsInfoFromDiskutil(m.Device, m.MountPoint, run)
	if info.role == "" {
		info.role = inferAPFSRole(m.MountPoint, raw.Flags, raw.FlagsExt)
	}
	if raw.Flags&mntSNAPSHOT != 0 {
		info.sealed = true
	}
	return info
}

func inferAPFSRole(mountPoint string, flags, flagsExt uint32) string {
	switch {
	case flags&mntROOTFS != 0 || mountPoint == "/":
		return "system"
	case flagsExt&mntExtRootDataVol != 0 || mountPoint == "/System/Volumes/Data":
		return "data"
	case mountPoint == "/System/Volumes/Preboot":
		return "preboot"
	case mountPoint == "/System/Volumes/VM":
		return "vm"
	case strings.HasPrefix(mountPoint, "/System/Volumes/Update"):
		return "update"
	default:
		return ""
	}
}

func apfsInfoFromDiskutil(device, mountPoint string, run CmdRunner) apfsRoleInfo {
	key := device
	if key == "" {
		key = mountPoint
	}
	if key == "" {
		return apfsRoleInfo{}
	}
	if v, ok := mountRoleCache.Load(key); ok {
		return v.(apfsRoleInfo)
	}
	info := readAPFSInfo(key, run)
	mountRoleCache.Store(key, info)
	return info
}

func readAPFSInfo(target string, run CmdRunner) apfsRoleInfo {
	if run == nil {
		return apfsRoleInfo{}
	}
	out, err := run("diskutil", "info", "-plist", target)
	if err != nil {
		return apfsRoleInfo{}
	}
	info := parseDiskutilInfo(out)
	return info
}

func parseDiskutilInfo(data []byte) apfsRoleInfo {
	var root any
	if _, err := plist.Unmarshal(data, &root); err != nil {
		return apfsRoleInfo{}
	}
	m, ok := root.(map[string]any)
	if !ok {
		return apfsRoleInfo{}
	}
	info := apfsRoleInfo{
		role:   normalizeAPFSRole(stringValue(m, "VolumeRole", "APFSVolumeRole", "Role")),
		sealed: sealedValue(stringValue(m, "Sealed", "APFSSealed")),
	}
	if capacity, ok := capacityFromDiskutilInfo(m); ok {
		info.capacity = capacity
		info.hasCapacity = true
	}
	return info
}

func normalizeAPFSRole(role string) string {
	role = strings.ToLower(strings.TrimSpace(role))
	role = strings.TrimPrefix(role, "apfs ")
	role = strings.TrimPrefix(role, "role ")
	switch role {
	case "system", "data", "preboot", "vm", "update":
		return role
	default:
		return ""
	}
}

func sealedValue(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	return value != "" && value != "no" && value != "false" && value != "0"
}

func capacityFromDiskutilInfo(m map[string]any) (Capacity, bool) {
	used := uintValue(m, "CapacityInUse")
	total := uintValue(m, "TotalSize", "Size")
	available := uintValue(m, "APFSContainerFree", "FreeSpace")
	if used == 0 || total == 0 {
		return Capacity{}, false
	}
	percentBase := total
	if used+available > 0 {
		percentBase = used + available
	}
	return Capacity{
		Total:       total,
		Used:        used,
		Available:   available,
		UsedPercent: usedPercent(used, percentBase),
	}, true
}
