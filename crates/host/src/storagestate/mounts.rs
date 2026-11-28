//! The macOS mount table from `getfsstat`, with each APFS volume's role from `diskutil info`
//! (Go's `storagestate/mounts_darwin.go`, with the statfs fields behind [`MountSource`] so the
//! conversion runs, and is tested, on any host).

use std::collections::HashMap;
use std::io;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::Deserialize;
use spectra_base::plist::{self, Value};

use super::snapshots::{string_value, uint_value};
use super::{Capacity, Mount, RunFn};

// macOS mount flags (<sys/mount.h>).
const MNT_RDONLY: u32 = 0x1;
const MNT_NOEXEC: u32 = 0x4;
const MNT_NOSUID: u32 = 0x8;
const MNT_NODEV: u32 = 0x10;
const MNT_LOCAL: u32 = 0x1000;
const MNT_ROOTFS: u32 = 0x4000;
const MNT_DONTBROWSE: u32 = 0x10_0000;
const MNT_JOURNALED: u32 = 0x80_0000;
const MNT_SNAPSHOT: u32 = 0x4000_0000;
const MNT_EXT_ROOT_DATA_VOL: u32 = 0x1;

/// How many `diskutil info` calls run at once. Each costs about 100 ms and a Mac with simulators
/// mounts dozens of APFS volumes; past about 8 workers diskarbitrationd serializes anyway.
pub const MAX_DISKUTIL_WORKERS: usize = 8;

/// One `getfsstat` entry: the raw statfs fields a [`Mount`] is built from (Go's `DarwinMount`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct DarwinMount {
    pub device: String,
    pub mount_point: String,
    pub fs_type: String,
    pub block_size: u32,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub flags: u32,
    pub flags_ext: u32,
}

/// Where the mount table comes from. The live macOS host asks the kernel; recorded cases replay a
/// [`FixedMounts`].
pub trait MountSource: Send + Sync {
    fn mounts(&self) -> io::Result<Vec<DarwinMount>>;
}

/// The live host: `getfsstat` on macOS, no mounts elsewhere.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostMounts;

impl MountSource for HostMounts {
    #[cfg(target_os = "macos")]
    fn mounts(&self) -> io::Result<Vec<DarwinMount>> {
        Ok(spectra_sys::darwin::getfsstat()?
            .into_iter()
            .map(|m| DarwinMount {
                device: m.device,
                mount_point: m.mount_point,
                fs_type: m.fs_type,
                block_size: m.block_size,
                blocks: m.blocks,
                bfree: m.bfree,
                bavail: m.bavail,
                files: m.files,
                ffree: m.ffree,
                flags: m.flags,
                flags_ext: m.flags_ext,
            })
            .collect())
    }

    #[cfg(not(target_os = "macos"))]
    fn mounts(&self) -> io::Result<Vec<DarwinMount>> {
        Ok(Vec::new())
    }
}

/// A recorded mount table; `error` set makes the read fail.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct FixedMounts {
    /// Go's nil slice is `null`.
    #[serde(deserialize_with = "null_as_empty")]
    pub mounts: Vec<DarwinMount>,
    pub error: String,
}

fn null_as_empty<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<DarwinMount>, D::Error> {
    Ok(Option::<Vec<DarwinMount>>::deserialize(d)?.unwrap_or_default())
}

impl MountSource for FixedMounts {
    fn mounts(&self) -> io::Result<Vec<DarwinMount>> {
        if self.error.is_empty() { Ok(self.mounts.clone()) } else { Err(io::Error::other(self.error.clone())) }
    }
}

#[derive(Clone, Debug, Default)]
struct RoleInfo {
    role: String,
    sealed: bool,
    capacity: Capacity,
    has_capacity: bool,
}

/// What `diskutil info` told us per device or mount point, so a device is asked about once.
type RoleCache = Mutex<HashMap<String, RoleInfo>>;

/// Go's `convertStatfsAll`: converts every entry, running the per-mount `diskutil` lookups on a
/// few threads while preserving `getfsstat` order.
pub fn convert_mounts(raw: &[DarwinMount], run: &RunFn<'_>) -> Vec<Mount> {
    let cache = RoleCache::default();
    let next = AtomicUsize::new(0);
    let workers = MAX_DISKUTIL_WORKERS.min(raw.len()).max(1);
    let mut done: Vec<(usize, Mount)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::SeqCst);
                        let Some(m) = raw.get(i) else { break };
                        mine.push((i, convert_mount(m, run, &cache)));
                    }
                    mine
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    });
    done.sort_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, m)| m).collect()
}

fn convert_mount(raw: &DarwinMount, run: &RunFn<'_>, cache: &RoleCache) -> Mount {
    let capacity = capacity_from_statfs(raw);
    let mut m = Mount {
        device: raw.device.clone(),
        mount_point: raw.mount_point.clone(),
        fs_type: raw.fs_type.clone(),
        flags: Vec::new(),
        sealed: false,
        read_only: raw.flags & MNT_RDONLY != 0,
        apfs_role: String::new(),
        block_size: raw.block_size,
        capacity,
    };
    let info = role_info_for_mount(&m, raw, run, cache);
    m.apfs_role = info.role;
    m.sealed = info.sealed;
    if info.has_capacity {
        m.capacity = info.capacity;
    }
    m.flags = mount_flag_names(raw.flags, m.sealed);
    m
}

fn capacity_from_statfs(raw: &DarwinMount) -> Capacity {
    let block_size = u64::from(raw.block_size);
    let total = raw.blocks.wrapping_mul(block_size);
    let available = raw.bavail.wrapping_mul(block_size);
    let used = if raw.blocks > raw.bfree { (raw.blocks - raw.bfree).wrapping_mul(block_size) } else { 0 };
    Capacity { total, used, available, used_percent: used_percent(used, total), inodes: raw.files, inodes_free: raw.ffree }
}

fn used_percent(used: u64, total: u64) -> f64 {
    if total == 0 { 0.0 } else { used as f64 / total as f64 * 100.0 }
}

fn mount_flag_names(flags: u32, sealed: bool) -> Vec<String> {
    let mut out = Vec::new();
    if sealed {
        out.push("sealed".to_string());
    }
    let names = [
        (MNT_RDONLY, "ro"),
        (MNT_NOEXEC, "noexec"),
        (MNT_DONTBROWSE, "nobrowse"),
        (MNT_JOURNALED, "journaled"),
        (MNT_LOCAL, "local"),
        (MNT_NOSUID, "nosuid"),
        (MNT_NODEV, "nodev"),
    ];
    out.extend(names.iter().filter(|(bit, _)| flags & bit != 0).map(|(_, n)| (*n).to_string()));
    out
}

fn role_info_for_mount(m: &Mount, raw: &DarwinMount, run: &RunFn<'_>, cache: &RoleCache) -> RoleInfo {
    if m.fs_type != "apfs" {
        return RoleInfo::default();
    }
    let mut info = apfs_info_from_diskutil(&m.device, &m.mount_point, run, cache);
    if m.mount_point.starts_with("/Library/Developer/CoreSimulator/") {
        info.role = "simulator".to_string();
        return info;
    }
    if info.role.is_empty() {
        info.role = infer_apfs_role(&m.mount_point, raw.flags, raw.flags_ext).to_string();
    }
    if raw.flags & MNT_SNAPSHOT != 0 {
        info.sealed = true;
    }
    info
}

/// Go's `inferAPFSRole`.
fn infer_apfs_role(mount_point: &str, flags: u32, flags_ext: u32) -> &'static str {
    if flags & MNT_ROOTFS != 0 || mount_point == "/" {
        "system"
    } else if flags_ext & MNT_EXT_ROOT_DATA_VOL != 0 || mount_point == "/System/Volumes/Data" {
        "data"
    } else if mount_point == "/System/Volumes/Preboot" {
        "preboot"
    } else if mount_point == "/System/Volumes/VM" {
        "vm"
    } else if mount_point.starts_with("/System/Volumes/Update") {
        "update"
    } else {
        ""
    }
}

fn apfs_info_from_diskutil(device: &str, mount_point: &str, run: &RunFn<'_>, cache: &RoleCache) -> RoleInfo {
    let key = if device.is_empty() { mount_point } else { device };
    if key.is_empty() {
        return RoleInfo::default();
    }
    if let Some(info) = cache.lock().ok().and_then(|c| c.get(key).cloned()) {
        return info;
    }
    let info = match run("diskutil", &["info", "-plist", key]) {
        Ok(out) => parse_diskutil_info(&out),
        Err(_) => RoleInfo::default(),
    };
    if let Ok(mut c) = cache.lock() {
        c.insert(key.to_string(), info.clone());
    }
    info
}

fn parse_diskutil_info(data: &[u8]) -> RoleInfo {
    let Ok(Value::Dict(m)) = plist::decode(data) else { return RoleInfo::default() };
    let mut info = RoleInfo {
        role: normalize_apfs_role(&string_value(&m, &["VolumeRole", "APFSVolumeRole", "Role"])),
        sealed: sealed_value(&string_value(&m, &["Sealed", "APFSSealed"])),
        ..RoleInfo::default()
    };
    if let Some(capacity) = capacity_from_diskutil_info(&m) {
        info.capacity = capacity;
        info.has_capacity = true;
    }
    info
}

fn normalize_apfs_role(role: &str) -> String {
    let role = role.trim().to_lowercase();
    let role = role.strip_prefix("apfs ").unwrap_or(&role);
    let role = role.strip_prefix("role ").unwrap_or(role);
    match role {
        "system" | "data" | "preboot" | "vm" | "update" => role.to_string(),
        _ => String::new(),
    }
}

fn sealed_value(value: &str) -> bool {
    let v = value.trim().to_lowercase();
    !v.is_empty() && v != "no" && v != "false" && v != "0"
}

fn capacity_from_diskutil_info(m: &std::collections::BTreeMap<String, Value>) -> Option<Capacity> {
    let used = uint_value(m, &["CapacityInUse"]);
    let total = uint_value(m, &["TotalSize", "Size"]);
    let available = uint_value(m, &["APFSContainerFree", "FreeSpace"]);
    if used == 0 || total == 0 {
        return None;
    }
    let percent_base = if used + available > 0 { used + available } else { total };
    Some(Capacity { total, used, available, used_percent: used_percent(used, percent_base), ..Capacity::default() })
}
