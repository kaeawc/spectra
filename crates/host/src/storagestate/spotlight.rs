//! Spotlight indexing status (Go's `storagestate/spotlight.go`): `mdutil -sa` and, per mount,
//! `mdutil -s`. It never runs `mdutil -p`, which flushes network caches, so the command stays a
//! read and the never-populated `progress` field is not carried.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use spectra_base::gojson;

use super::{Mount, RunFn};

/// What `mdutil -s` says about a volume (Go's `SpotlightStatus`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SpotlightStatus {
    #[default]
    Unknown,
    Enabled,
    Disabled,
    Error,
    NoIndex,
}

impl SpotlightStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SpotlightStatus::Unknown => "unknown",
            SpotlightStatus::Enabled => "enabled",
            SpotlightStatus::Disabled => "disabled",
            SpotlightStatus::Error => "error",
            SpotlightStatus::NoIndex => "no_index",
        }
    }
}

impl Serialize for SpotlightStatus {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

/// The status [`SpotlightStatus::as_str`] names, or the integer older blobs hold; one this build
/// doesn't know is [`SpotlightStatus::Unknown`].
impl<'de> Deserialize<'de> for SpotlightStatus {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = SpotlightStatus;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a name or the older integer form")
            }

            fn visit_str<E>(self, name: &str) -> Result<SpotlightStatus, E> {
                let all = [SpotlightStatus::Enabled, SpotlightStatus::Disabled, SpotlightStatus::Error, SpotlightStatus::NoIndex];
                Ok(all.into_iter().find(|k| k.as_str() == name).unwrap_or_default())
            }

            /// Go's integer form (the order of the constants); one it does not know is unknown.
            fn visit_u64<E>(self, n: u64) -> Result<SpotlightStatus, E> {
                let all = [
                    SpotlightStatus::Unknown,
                    SpotlightStatus::Enabled,
                    SpotlightStatus::Disabled,
                    SpotlightStatus::Error,
                    SpotlightStatus::NoIndex,
                ];
                Ok(usize::try_from(n).ok().and_then(|n| all.get(n).copied()).unwrap_or_default())
            }

            fn visit_i64<E: serde::de::Error>(self, n: i64) -> Result<SpotlightStatus, E> {
                Ok(u64::try_from(n).map_or_else(|_| SpotlightStatus::default(), |n| self.visit_u64::<E>(n).unwrap_or_default()))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// One volume's Spotlight state (Go's `SpotlightVolume`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SpotlightVolume {
    pub mount_point: String,
    pub status: SpotlightStatus,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub detail: String,
}

/// Go's `collectSpotlight`: `mdutil -sa`, then for each writable APFS mount its own status when
/// `-sa` did not list it.
pub fn collect_spotlight(run: &RunFn<'_>, mounts: &[Mount]) -> Vec<SpotlightVolume> {
    let Ok(out) = run("/usr/bin/mdutil", &["-sa"]) else { return Vec::new() };
    let volumes = parse_mdutil_status(&String::from_utf8_lossy(&out));
    let candidates = writable_apfs_mounts(mounts);
    if candidates.is_empty() {
        return dedupe(volumes);
    }
    let mut by_mount: std::collections::HashMap<&str, &SpotlightVolume> = std::collections::HashMap::new();
    for v in &volumes {
        by_mount.entry(v.mount_point.as_str()).or_insert(v);
    }
    let mut filtered = Vec::with_capacity(candidates.len());
    for mount in candidates {
        let volume = match by_mount.get(mount) {
            Some(v) => (*v).clone(),
            None => spotlight_mount(run, mount).unwrap_or_default(),
        };
        if !volume.mount_point.is_empty() {
            filtered.push(volume);
        }
    }
    filtered
}

/// `mdutil -s <mount>`: the first volume it reports.
pub fn spotlight_mount(run: &RunFn<'_>, mount: &str) -> Option<SpotlightVolume> {
    let out = run("/usr/bin/mdutil", &["-s", mount]).ok()?;
    parse_mdutil_status(&String::from_utf8_lossy(&out)).into_iter().next()
}

/// Go's `parseMdutilStatus`: `<mount>:` lines each followed by a status line.
pub fn parse_mdutil_status(data: &str) -> Vec<SpotlightVolume> {
    let mut out = Vec::new();
    let mut current = String::new();
    for raw in data.split('\n') {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(mount) = line.strip_suffix(':') {
            current = mount.to_string();
            continue;
        }
        if current.is_empty() {
            continue;
        }
        out.push(SpotlightVolume { mount_point: std::mem::take(&mut current), status: classify_status(line), detail: line.to_string() });
    }
    out
}

fn classify_status(detail: &str) -> SpotlightStatus {
    let lower = detail.to_lowercase();
    if lower.contains("error") {
        SpotlightStatus::Error
    } else if lower.contains("no index") || lower.contains("not indexed") {
        SpotlightStatus::NoIndex
    } else if lower.contains("disabled") {
        SpotlightStatus::Disabled
    } else if lower.contains("enabled") {
        SpotlightStatus::Enabled
    } else {
        SpotlightStatus::Unknown
    }
}

fn writable_apfs_mounts(mounts: &[Mount]) -> Vec<&str> {
    mounts.iter().filter(|m| m.fs_type == "apfs" && !m.read_only && m.apfs_role != "simulator").map(|m| m.mount_point.as_str()).collect()
}

fn dedupe(volumes: Vec<SpotlightVolume>) -> Vec<SpotlightVolume> {
    let mut seen = HashSet::new();
    volumes.into_iter().filter(|v| seen.insert(v.mount_point.clone())).collect()
}

/// Go's `SpotlightForPath`: `df` names the mount point, then `mdutil -s` reads that volume.
pub fn spotlight_for_path(run: &RunFn<'_>, path: &str) -> Result<SpotlightVolume, String> {
    let mount = mount_point_for_path(run, path)?;
    let Some(mut volume) = spotlight_mount(run, &mount).filter(|v| !v.mount_point.is_empty()) else {
        return Err(format!("mdutil -s {mount}: no status"));
    };
    volume.mount_point = mount;
    Ok(volume)
}

/// Go's `MountPointForPath`: the mount point holding `path`, from `df`.
pub fn mount_point_for_path(run: &RunFn<'_>, path: &str) -> Result<String, String> {
    let out = run("df", &["-Pk", path]).map_err(|e| format!("df {path}: {e}"))?;
    let mount = df_mount_point(&String::from_utf8_lossy(&out));
    if mount.is_empty() {
        return Err(format!("df {path}: no mount point in output"));
    }
    Ok(mount)
}

/// The mount column of the first data row of `df -P` output, joining the remaining fields so a
/// mount point with spaces survives.
pub fn df_mount_point(out: &str) -> String {
    for line in out.split('\n') {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 || f[0] == "Filesystem" {
            continue;
        }
        return f[5..].join(" ");
    }
    String::new()
}
