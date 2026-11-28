//! The Spotlight state of each `--root` when indexing leads the CPU table (Go's `spotlight.go`
//! and the `storagestate` calls it makes): whether the root is excluded (a
//! `.metadata_never_index` marker, a `.noindex` directory, or the volume's privacy list), the
//! volume's indexing status, and the root's size.

use std::collections::HashMap;
use std::time::Duration;

use serde::Serialize;
use spectra_base::clock::Clock;
use spectra_base::gojson;
use spectra_base::hostos::Kind;
use spectra_base::plist::{self, Value};
use spectra_base::proc::{self, Cmd, Runner};

use super::analyze::{Root, under_root};
use super::source::RootSize;
use crate::pressure::gopath;

/// The file whose presence in a directory (or an ancestor) asks Spotlight not to index it.
pub const NEVER_INDEX_MARKER: &str = ".metadata_never_index";

pub const PRIVACY_LISTED: &str = "listed";
pub const PRIVACY_NOT_LISTED: &str = "not_listed";
pub const PRIVACY_UNREADABLE: &str = "unreadable";

/// Where macOS mounts the user data volume; Spotlight exclusions may name a path with or without
/// this prefix.
const DATA_VOLUME: &str = "/System/Volumes/Data";

/// The overall deadline for inspecting all roots.
pub const DEFAULT_SPOTLIGHT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one `df` or `mdutil` may run.
const VOLUME_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

/// What `mdutil -s` says about a volume (Go's `storagestate.SpotlightStatus`).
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

/// One volume's Spotlight state (Go's `storagestate.SpotlightVolume`; its never-populated
/// `progress` is not carried).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SpotlightVolume {
    pub mount_point: String,
    pub status: SpotlightStatus,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub detail: String,
}

/// The Spotlight state of one `--root`, reported when indexing leads the CPU table.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct RootSpotlight {
    pub root: String,
    /// Set off macOS, and then nothing else is.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub unsupported: String,
    /// Null when it cannot be told: no marker and a privacy list that cannot be read without
    /// root.
    pub excluded: Option<bool>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub marker: String,
    /// The root or ancestor directory whose name ends in `.noindex`, which Spotlight skips.
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub noindex_dir: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub privacy_list: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub privacy_entry: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume: Option<SpotlightVolume>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub volume_error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<RootSize>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub size_error: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub hint: String,
}

type ExistsFn<'a> = Box<dyn Fn(&str) -> bool + 'a>;
type ReadFileFn<'a> = Box<dyn Fn(&str) -> Option<Vec<u8>> + 'a>;
type VolumeFn<'a> = Box<dyn Fn(&str) -> Result<SpotlightVolume, String> + 'a>;
type KeyFn<'a> = Box<dyn Fn(&str) -> Result<String, String> + 'a>;
type SizeFn<'a> = Box<dyn Fn(&str) -> Result<RootSize, String> + 'a>;

/// Reads the per-root Spotlight state. Every function is a seam; a `None` `exists`, `read_file`,
/// `volume` or `size` skips that part of the report.
pub struct SpotlightProbe<'a> {
    /// [`Kind::Unknown`] means the host.
    pub os: Kind,
    pub clock: &'a dyn Clock,
    pub exists: Option<ExistsFn<'a>>,
    pub read_file: Option<ReadFileFn<'a>>,
    pub volume: Option<VolumeFn<'a>>,
    /// Names the mount holding a path cheaply (`df`). When set, `volume` runs once per mount
    /// within one [`SpotlightProbe::inspect`] call rather than once per root.
    pub volume_key: Option<KeyFn<'a>>,
    pub size: Option<SizeFn<'a>>,
    /// Bounds the whole inspect call; `None` means [`DEFAULT_SPOTLIGHT_TIMEOUT`]. Once it
    /// passes, remaining roots report marker state only.
    pub timeout: Option<Duration>,
}

const SPOTLIGHT_DEADLINE: &str = "spotlight inspection deadline exceeded";

impl<'a> SpotlightProbe<'a> {
    /// Go's `SpotlightProbeFor`: volumes through `runner` (`df`, `mdutil -s`), the rest through
    /// `exists`, `read_file` and `size`.
    pub fn for_host(
        os: Kind,
        runner: &'a dyn Runner,
        clock: &'a dyn Clock,
        exists: ExistsFn<'a>,
        read_file: ReadFileFn<'a>,
        size: SizeFn<'a>,
    ) -> SpotlightProbe<'a> {
        let run = move |name: &str, args: &[&str]| -> Result<Vec<u8>, String> {
            proc::output(runner, &Cmd::new(name, args.iter().copied()).timeout(VOLUME_COMMAND_TIMEOUT)).map_err(|e| e.to_string())
        };
        SpotlightProbe {
            os,
            clock,
            exists: Some(exists),
            read_file: Some(read_file),
            volume: Some(Box::new(move |p| spotlight_for_path(&run, p))),
            volume_key: Some(Box::new(move |p| mount_point_for_path(&run, p))),
            size: Some(size),
            timeout: None,
        }
    }

    /// Reports each root. It only reads: no marker is written and no setting is changed.
    pub fn inspect(&self, roots: &[Root]) -> Vec<RootSpotlight> {
        self.inspect_for(roots, Kind::Unknown)
    }

    /// [`SpotlightProbe::inspect`] where an unknown `os` falls back to `host_os`.
    pub fn inspect_for(&self, roots: &[Root], host_os: Kind) -> Vec<RootSpotlight> {
        let deadline = self.clock.now().as_nanosecond() + i128::from(self.timeout.unwrap_or(DEFAULT_SPOTLIGHT_TIMEOUT).as_nanos() as u64);
        let expired = || self.clock.now().as_nanosecond() >= deadline;
        let mut cache: HashMap<String, Result<SpotlightVolume, String>> = HashMap::new();
        let os = if self.os == Kind::Unknown { host_os } else { self.os }.resolve();
        roots
            .iter()
            .map(|r| {
                if os != Kind::Darwin {
                    // The running host's name is wrong here; name the selected OS.
                    let err = format!("spotlight root state: unsupported on host OS ({os})");
                    return RootSpotlight { root: r.path.clone(), unsupported: err, ..RootSpotlight::default() };
                }
                self.inspect_root(r, &mut cache, &expired)
            })
            .collect()
    }

    fn inspect_root(
        &self,
        r: &Root,
        cache: &mut HashMap<String, Result<SpotlightVolume, String>>,
        expired: &dyn Fn() -> bool,
    ) -> RootSpotlight {
        let dir = root_dir(r);
        let mut rs =
            RootSpotlight { root: r.path.clone(), marker: self.marker(&dir), noindex_dir: no_index_dir(&dir), ..RootSpotlight::default() };
        if self.volume.is_some() {
            match self.volume_of(&dir, cache, expired) {
                Ok(v) => rs.volume = Some(v),
                Err(e) => rs.volume_error = e,
            }
        }
        (rs.privacy_list, rs.privacy_entry) = self.privacy(&dir, rs.volume.as_ref());
        rs.excluded = excluded(&rs);
        if let Some(size) = &self.size {
            if expired() {
                rs.size_error = SPOTLIGHT_DEADLINE.to_string();
            } else {
                match size(&dir) {
                    Ok(s) => rs.size = Some(s),
                    Err(e) => rs.size_error = e,
                }
            }
        }
        rs.hint = spotlight_hint(&rs);
        rs
    }

    /// The volume state, once per mount when `volume_key` is set.
    fn volume_of(
        &self,
        dir: &str,
        cache: &mut HashMap<String, Result<SpotlightVolume, String>>,
        expired: &dyn Fn() -> bool,
    ) -> Result<SpotlightVolume, String> {
        if expired() {
            return Err(SPOTLIGHT_DEADLINE.to_string());
        }
        let mut key = String::new();
        if let Some(Ok(k)) = self.volume_key.as_ref().map(|f| f(dir)) {
            if let Some(res) = cache.get(&k) {
                return res.clone();
            }
            key = k;
        }
        let res = self.volume.as_ref().map_or_else(|| Err(String::new()), |f| f(dir));
        if !key.is_empty() {
            cache.insert(key, res.clone());
        }
        res
    }

    /// The nearest [`NEVER_INDEX_MARKER`] at `dir` or above, or `""`.
    fn marker(&self, dir: &str) -> String {
        let Some(exists) = &self.exists else { return String::new() };
        let mut d = dir.to_string();
        loop {
            let m = gopath::join(&[&d, NEVER_INDEX_MARKER]);
            if exists(&m) {
                return m;
            }
            let parent = gopath::dir(&d);
            if d == "/" || d == "." || d == parent {
                return String::new();
            }
            d = parent;
        }
    }

    /// Reads the volume's Spotlight exclusion list. It is root-only on current macOS, so
    /// unreadable is the usual answer for a normal user.
    fn privacy(&self, dir: &str, v: Option<&SpotlightVolume>) -> (String, String) {
        let unreadable = || (PRIVACY_UNREADABLE.to_string(), String::new());
        let Some(read_file) = &self.read_file else { return unreadable() };
        let mount = v.map(|v| v.mount_point.as_str()).filter(|m| !m.is_empty()).unwrap_or(DATA_VOLUME);
        let Some(data) = read_file(&gopath::join(&[mount, ".Spotlight-V100", "VolumeConfiguration.plist"])) else { return unreadable() };
        let Ok(entries) = spotlight_exclusions(&data) else { return unreadable() };
        match match_exclusion(dir, &entries) {
            Some(e) => (PRIVACY_LISTED.to_string(), e),
            None => (PRIVACY_NOT_LISTED.to_string(), String::new()),
        }
    }
}

fn root_dir(r: &Root) -> String {
    gopath::clean(if r.resolved.is_empty() { &r.path } else { &r.resolved })
}

/// The nearest directory at or above `dir` whose name ends in `.noindex`, or `""`.
fn no_index_dir(dir: &str) -> String {
    let mut d = dir.to_string();
    loop {
        if gopath::base(&d).to_lowercase().ends_with(".noindex") {
            return d;
        }
        let parent = gopath::dir(&d);
        if d == "/" || d == "." || d == parent {
            return String::new();
        }
        d = parent;
    }
}

/// Go's `SpotlightExclusions`: the `Exclusions` array of a `VolumeConfiguration.plist`.
pub fn spotlight_exclusions(data: &[u8]) -> Result<Vec<String>, String> {
    let v = plist::decode(data).map_err(|e| format!("decode spotlight volume configuration: {e}"))?;
    let Value::Dict(d) = v else { return Ok(Vec::new()) };
    let Some(Value::Array(items)) = d.get("Exclusions") else { return Ok(Vec::new()) };
    Ok(items
        .iter()
        .filter_map(|e| match e {
            Value::String(s) if !s.is_empty() => Some(s.clone()),
            _ => None,
        })
        .collect())
}

/// Go's `MatchExclusion`: the entry that covers `dir` (`dir` itself or an ancestor), comparing
/// with the data-volume prefix stripped from both.
pub fn match_exclusion(dir: &str, entries: &[String]) -> Option<String> {
    let d = strip_data_volume(dir);
    entries.iter().find(|e| under_root(&d, &strip_data_volume(&gopath::clean(e)))).cloned()
}

fn strip_data_volume(p: &str) -> String {
    match p.strip_prefix(DATA_VOLUME) {
        Some("") => "/".to_string(),
        Some(rest) if rest.starts_with('/') => rest.to_string(),
        _ => p.to_string(),
    }
}

fn excluded(rs: &RootSpotlight) -> Option<bool> {
    if !rs.marker.is_empty() || rs.privacy_list == PRIVACY_LISTED || !rs.noindex_dir.is_empty() {
        Some(true)
    } else if rs.privacy_list == PRIVACY_NOT_LISTED {
        Some(false)
    } else {
        None
    }
}

fn volume_indexing(rs: &RootSpotlight) -> bool {
    rs.volume.as_ref().is_none_or(|v| matches!(v.status, SpotlightStatus::Enabled | SpotlightStatus::Unknown))
}

const GIB: f64 = (1u64 << 30) as f64;

/// Names the action for one root: exclude it, or shrink it.
fn spotlight_hint(rs: &RootSpotlight) -> String {
    let size = rs.size.map_or_else(String::new, |s| {
        let more = if s.partial { " so far" } else { "" };
        format!(" ({} files, {:.1} GiB{more})", s.files, s.bytes as f64 / GIB)
    });
    let marker = NEVER_INDEX_MARKER;
    if !volume_indexing(rs) {
        let v = rs.volume.as_ref();
        return format!(
            "indexing is {} on {}, so this root is not what the indexer is working on",
            v.map_or("", |v| v.status.as_str()),
            v.map_or("", |v| v.mount_point.as_str())
        );
    }
    match rs.excluded {
        Some(true) => format!("{} is already excluded from Spotlight; shrink it{size}: remove finished worktrees", rs.root),
        None => format!(
            "{r} has no {marker} marker and the Spotlight privacy list is not readable without root; exclude it (System Settings > Spotlight > Search Privacy, or a {marker} file in it) or shrink it{size}",
            r = rs.root
        ),
        Some(false) => format!(
            "{r} is not excluded from Spotlight; exclude it (System Settings > Spotlight > Search Privacy, or a {marker} file in it) or shrink it{size}",
            r = rs.root
        ),
    }
}

type RunFn<'a> = dyn Fn(&str, &[&str]) -> Result<Vec<u8>, String> + 'a;

/// Go's `storagestate.SpotlightForPath`: `df` names the mount point, then `mdutil -s` reads that
/// volume. It never runs `mdutil -p`, which flushes caches and so is not a read.
fn spotlight_for_path(run: &RunFn<'_>, path: &str) -> Result<SpotlightVolume, String> {
    let mount = mount_point_for_path(run, path)?;
    let Some(mut volume) = spotlight_mount(run, &mount) else { return Err(format!("mdutil -s {mount}: no status")) };
    volume.mount_point = mount;
    Ok(volume)
}

fn spotlight_mount(run: &RunFn<'_>, mount: &str) -> Option<SpotlightVolume> {
    let out = run("/usr/bin/mdutil", &["-s", mount]).ok()?;
    parse_mdutil_status(&String::from_utf8_lossy(&out)).into_iter().next()
}

/// Go's `storagestate.MountPointForPath`: the mount point holding `path`, from `df`.
fn mount_point_for_path(run: &RunFn<'_>, path: &str) -> Result<String, String> {
    let out = run("df", &["-Pk", path]).map_err(|e| format!("df {path}: {e}"))?;
    let mount = df_mount_point(&String::from_utf8_lossy(&out));
    if mount.is_empty() {
        return Err(format!("df {path}: no mount point in output"));
    }
    Ok(mount)
}

/// The mount column of the first data row of `df -P` output, joining the remaining fields so a
/// mount point with spaces survives.
fn df_mount_point(out: &str) -> String {
    for line in out.split('\n') {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 || f[0] == "Filesystem" {
            continue;
        }
        return f[5..].join(" ");
    }
    String::new()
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
