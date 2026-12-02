//! Volumes from `df -Pk`, annotated with each filesystem's type (Go's `collectVolumes`,
//! `parseDF`, `parseMountInfos` and `parseProcMounts` in `storagestate.go`). On Linux the list
//! comes from `/proc/mounts` and `statvfs` instead ([`statvfs_volumes`]); `df` runs only when the
//! [`Kernel`] cannot answer.

use std::collections::HashMap;
use std::path::Path;

use spectra_base::fs::Fs;
use spectra_base::hostos::Kind;
use spectra_sys::kernel::Kernel;

use super::{RunFn, Volume};

/// Go's `collectVolumes`: `df` annotated with fstype and read-only from `mount` on macOS, or from
/// `/proc/mounts` on Linux. On Linux, `/proc/mounts` sized by `statvfs` replaces `df` when the
/// kernel seam answers.
pub fn collect_volumes(fs: &dyn Fs, kernel: &dyn Kernel, run: &RunFn<'_>, os: Kind) -> Vec<Volume> {
    if os == Kind::Linux
        && let Some(volumes) = statvfs_volumes(fs, kernel)
    {
        return volumes;
    }
    let Ok(out) = run("df", &["-Pk"]) else { return Vec::new() };
    let mut volumes = parse_df(&String::from_utf8_lossy(&out), os);
    if volumes.is_empty() {
        return volumes;
    }
    if os == Kind::Linux {
        // Linux mount(8) output differs; /proc/mounts needs no subprocess and is the reliable
        // fstype source.
        if let Ok(data) = fs.read(Path::new("/proc/mounts")) {
            apply_mount_info(&mut volumes, &parse_proc_mounts(&String::from_utf8_lossy(&data)));
        }
    } else if let Ok(out) = run("mount", &[]) {
        apply_mount_info(&mut volumes, &parse_mount_infos(&String::from_utf8_lossy(&out)));
    }
    volumes
}

/// Go's `parseProcMounts`: `/proc/mounts` lines (spec mountpoint fstype options dump pass) as a
/// mount-point to type and read-only map. The kernel octal-escapes space, tab, newline and
/// backslash in the mount point (`\040`, `\011`, `\012`, `\134`).
pub fn parse_proc_mounts(out: &str) -> HashMap<String, MountInfo> {
    let mut infos = HashMap::new();
    for line in out.split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let read_only = fields.get(3).is_some_and(|o| o.split(',').any(|f| f == "ro"));
        infos.insert(unescape_octal(fields[1]), MountInfo { fs_type: fields[2].to_string(), read_only });
    }
    infos
}

/// Decodes `\NNN` octal escapes as `/proc/mounts` writes them.
fn unescape_octal(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            let v = u32::from(b[i + 1] - b'0') * 64 + u32::from(b[i + 2] - b'0') * 8 + u32::from(b[i + 3] - b'0');
            if let Ok(byte) = u8::try_from(v) {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Filesystem types GNU `df` hides without `-a` (gnulib's `ME_DUMMY`: pseudo filesystems, and
/// read-only `squashfs` images such as snaps); `statvfs` on an `autofs` point would also trigger
/// the automount.
const DUMMY_FS_TYPES: &[&str] = &[
    "autofs",
    "binfmt_misc",
    "bpf",
    "cgroup",
    "cgroup2",
    "configfs",
    "debugfs",
    "devpts",
    "efivarfs",
    "fusectl",
    "hugetlbfs",
    "mqueue",
    "nsfs",
    "proc",
    "pstore",
    "rpc_pipefs",
    "securityfs",
    "squashfs",
    "sysfs",
    "tracefs",
];

/// What `df -Pk` lists on Linux, from `/proc/mounts` and one `statvfs` per real filesystem: the
/// same pseudo-filesystem filter, zero-block filesystems hidden, a device mounted twice listed
/// once at its shortest mount point, and an over-mounted point listed once. Sizes are exact
/// bytes where `df` rounds each up to a KiB. `None` when `/proc/mounts` is unreadable or the
/// kernel seam has no `statvfs`, so the caller runs `df`.
pub fn statvfs_volumes(fs: &dyn Fs, kernel: &dyn Kernel) -> Option<Vec<Volume>> {
    let data = fs.read(Path::new("/proc/mounts")).ok()?;
    let mut volumes: Vec<Volume> = Vec::new();
    for line in String::from_utf8_lossy(&data).split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 || DUMMY_FS_TYPES.contains(&fields[2]) {
            continue;
        }
        let (device, mount, fs_type) = (unescape_mount(fields[0]), unescape_mount(fields[1]), fields[2]);
        if skip_df_volume(Kind::Linux, &device, &mount) {
            continue;
        }
        let st = match kernel.statvfs(&mount) {
            Ok(st) => st,
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => return None,
            Err(_) => continue, // df skips (and reports) a mount it cannot stat
        };
        if st.blocks == 0 {
            continue;
        }
        let bytes = |blocks: u64| i64::try_from(blocks.saturating_mul(st.frsize)).unwrap_or(i64::MAX);
        let v = Volume {
            device,
            mount_point: mount,
            fs_type: fs_type.to_string(),
            read_only: false,
            total_bytes: bytes(st.blocks),
            used_bytes: bytes(st.blocks.saturating_sub(st.bfree)),
            avail_bytes: bytes(st.bavail),
            snapshots: Vec::new(),
        };
        keep_once(&mut volumes, v);
    }
    Some(volumes)
}

/// `df`'s duplicate filter: a later mount on the same point hides the earlier one; a block device
/// mounted at several points (bind mounts) keeps the shortest point.
fn keep_once(volumes: &mut Vec<Volume>, v: Volume) {
    volumes.retain(|o| o.mount_point != v.mount_point);
    if v.device.starts_with('/')
        && let Some(i) = volumes.iter().position(|o| o.device == v.device)
    {
        if v.mount_point.len() < volumes[i].mount_point.len() {
            volumes[i] = v;
        }
        return;
    }
    volumes.push(v);
}

/// The kernel's octal escapes in `/proc/mounts` fields (`\040` space, `\011` tab, `\012`
/// newline, `\134` backslash).
fn unescape_mount(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && (b'0'..=b'3').contains(&b[i + 1])
            && b[i + 2..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Go's `parseDF`: POSIX `df` output (Filesystem 1024-blocks Used Available Capacity Mounted-on).
pub fn parse_df(out: &str, os: Kind) -> Vec<Volume> {
    let mut volumes = Vec::new();
    for line in out.split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 || fields[0] == "Filesystem" {
            continue;
        }
        let mount_joined = fields[5..].join(" ");
        let mount = mount_joined.as_str();
        if skip_df_volume(os, fields[0], mount) {
            continue;
        }
        volumes.push(Volume {
            device: fields[0].to_string(),
            mount_point: mount.to_string(),
            fs_type: String::new(),
            read_only: false,
            total_bytes: parse_int64(fields[1]).wrapping_mul(1024),
            used_bytes: parse_int64(fields[2]).wrapping_mul(1024),
            avail_bytes: parse_int64(fields[3]).wrapping_mul(1024),
            snapshots: Vec::new(),
        });
    }
    volumes
}

/// Whether a df row is a pseudo or irrelevant filesystem to leave out, per host OS.
fn skip_df_volume(os: Kind, source: &str, mount: &str) -> bool {
    if os == Kind::Linux {
        if matches!(source, "tmpfs" | "devtmpfs" | "efivarfs" | "devfs") || source.starts_with("/dev/loop") {
            return true;
        }
        return ["/proc", "/sys", "/dev", "/run"].iter().any(|p| mount == *p || mount.strip_prefix(p).is_some_and(|r| r.starts_with('/')));
    }
    // macOS (and other): APFS system volumes and devfs/autofs maps.
    source.starts_with("devfs")
        || source == "map"
        || ["/dev", "/System/Volumes/Preboot", "/System/Volumes/Recovery", "/System/Volumes/VM", "/System/Volumes/xarts"]
            .iter()
            .any(|p| mount.starts_with(p))
}

/// The type and read-only flag `mount` reports for one mount point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountInfo {
    pub fs_type: String,
    pub read_only: bool,
}

fn apply_mount_info(volumes: &mut [Volume], infos: &HashMap<String, MountInfo>) {
    for v in volumes {
        if let Some(info) = infos.get(&v.mount_point) {
            v.fs_type.clone_from(&info.fs_type);
            v.read_only = info.read_only;
        }
    }
}

/// Go's `parseMountInfos`: `<device> on <mount> (<fstype>, <option>, ...)` lines.
pub fn parse_mount_infos(out: &str) -> HashMap<String, MountInfo> {
    out.split('\n').filter_map(parse_mount_line).collect()
}

/// Go's `parseMountLine`.
pub fn parse_mount_line(line: &str) -> Option<(String, MountInfo)> {
    let (_, rest) = line.split_once(" on ")?;
    let (mount_point, options) = rest.split_once(" (")?;
    let mut fields = options.split(',');
    let fs_type = trim_paren(fields.next()?).to_string();
    let read_only = fields.any(|f| trim_paren(f) == "read-only");
    let mount_point = mount_point.trim().to_string();
    if mount_point.is_empty() || fs_type.is_empty() {
        return None;
    }
    Some((mount_point, MountInfo { fs_type, read_only }))
}

/// `strings.TrimSpace(strings.TrimSuffix(s, ")"))`.
fn trim_paren(s: &str) -> &str {
    s.strip_suffix(')').unwrap_or(s).trim()
}

/// Go's `parseInt64`: the leading digits of `s`, wrapping on overflow as Go's arithmetic does.
fn parse_int64(s: &str) -> i64 {
    s.chars().map_while(|c| c.to_digit(10)).fold(0i64, |n, d| n.wrapping_mul(10).wrapping_add(i64::from(d)))
}

#[cfg(test)]
mod tests;
