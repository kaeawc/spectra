//! The user's `~/Library` and cache footprint (Go's `storagestate/footprint.go`).

use serde::{Deserialize, Serialize};
use spectra_base::env::Env;
use spectra_base::fs::Fs;
use spectra_base::gojson::GoTime;
use spectra_base::hostos::Kind;

use super::walk::walk_tree;
use crate::pressure::gopath;

/// How many top-level `~/Library` folders the breakdown names before rolling the rest into
/// `other`.
const LIBRARY_TOP_N: usize = 12;

/// Labels the rolled-up tail of `user_library_top`.
pub const OTHER_DIR_NAME: &str = "other";

/// Reclaimable `~/Library` areas, relative to `~/Library`. Each is regenerable developer data that
/// Xcode or the simulator rebuilds or re-downloads.
pub const AREA_DERIVED_DATA: &str = "Developer/Xcode/DerivedData";
pub const AREA_CORE_SIMULATOR: &str = "Developer/CoreSimulator";
pub const AREA_IOS_DEVICE_SUPPORT: &str = "Developer/Xcode/iOS DeviceSupport";
pub const AREA_XCODE_ARCHIVES: &str = "Developer/Xcode/Archives";

const RECLAIMABLE_AREAS: [&str; 4] = [AREA_DERIVED_DATA, AREA_CORE_SIMULATOR, AREA_IOS_DEVICE_SUPPORT, AREA_XCODE_ARCHIVES];

/// One named directory's on-disk usage.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DirSize {
    pub name: String,
    pub bytes: i64,
}

/// The user's library and cache on-disk usage at one moment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Footprint {
    pub library_bytes: i64,
    pub caches_bytes: i64,
    pub skipped_dirs: i64,
    pub as_of: GoTime,
    /// macOS only; see `State::user_library_top`.
    pub top: Vec<DirSize>,
    /// macOS only; see `State::user_library_reclaimable`.
    pub reclaimable: Vec<DirSize>,
}

/// The directory the footprint walk starts from: `~/Library` on macOS, the XDG cache dir
/// (`$XDG_CACHE_HOME` or `~/.cache`) on Linux.
pub fn footprint_root(os: Kind, home: &str, env: &dyn Env) -> String {
    if os.resolve() == Kind::Linux {
        if let Some(xdg) = env.var("XDG_CACHE_HOME").filter(|x| !x.is_empty()) {
            return xdg;
        }
        return gopath::join(&[home, ".cache"]);
    }
    gopath::join(&[home, "Library"])
}

/// Go's `CollectFootprint`: walks the footprint root once. On macOS that one pass yields the
/// `~/Library` total, the Caches subtotal, the per-folder breakdown and the reclaimable areas;
/// Linux has no `~/Library`, so only the cache dir is walked and `library_bytes` stays zero.
/// `now` stamps the result.
pub fn collect_footprint(fs: &dyn Fs, env: &dyn Env, os: Kind, home: &str, now: GoTime) -> Footprint {
    let os = os.resolve();
    let root = footprint_root(os, home, env);
    if os == Kind::Linux {
        let u = walk_tree(fs, &root, std::slice::from_ref(&root));
        return Footprint { caches_bytes: u.tracked[0], skipped_dirs: u.skipped_dirs, as_of: now, ..Footprint::default() };
    }
    let mut tracked = vec![gopath::join(&[&root, "Caches"])];
    tracked.extend(RECLAIMABLE_AREAS.iter().map(|a| gopath::join(&[&root, a])));
    let u = walk_tree(fs, &root, &tracked);
    let mut fp = Footprint {
        library_bytes: u.total,
        caches_bytes: u.tracked[0],
        skipped_dirs: u.skipped_dirs,
        as_of: now,
        top: top_dirs(&u.top, LIBRARY_TOP_N),
        reclaimable: Vec::new(),
    };
    for (i, area) in RECLAIMABLE_AREAS.iter().enumerate() {
        let b = u.tracked[i + 1];
        if b > 0 {
            fp.reclaimable.push(DirSize { name: (*area).to_string(), bytes: b });
        }
    }
    sort_dir_sizes(&mut fp.reclaimable);
    fp
}

/// Ranks per-folder usage and rolls everything past `n` (plus files directly in the root, keyed
/// `""`) into [`OTHER_DIR_NAME`].
pub fn top_dirs(by_name: &std::collections::BTreeMap<String, i64>, n: usize) -> Vec<DirSize> {
    let mut dirs = Vec::new();
    let mut other = 0i64;
    for (name, &b) in by_name {
        if name.is_empty() {
            other += b;
        } else if b > 0 {
            dirs.push(DirSize { name: name.clone(), bytes: b });
        }
    }
    sort_dir_sizes(&mut dirs);
    if dirs.len() > n {
        other += dirs[n..].iter().map(|d| d.bytes).sum::<i64>();
        dirs.truncate(n);
    }
    if other > 0 {
        dirs.push(DirSize { name: OTHER_DIR_NAME.to_string(), bytes: other });
    }
    dirs
}

fn sort_dir_sizes(dirs: &mut [DirSize]) {
    dirs.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
}
