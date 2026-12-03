//! - `cache/`: `spectra cache` over scratch directories seeded from the case.

use std::sync::Arc;

use serde::Deserialize;
use spectra_base::fs::{Fs, OsFs};
use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{assert_case, kind_of, run};

#[derive(Deserialize)]
struct CacheFile {
    path: String,
    size: u64,
    mtime: String,
}

#[derive(Deserialize)]
struct CacheInput {
    args: Vec<String>,
    os: String,
    tz_offset: i32,
    env: std::collections::BTreeMap<String, String>,
    files: Vec<CacheFile>,
}

/// The case's cache files, written (sparse, with their mtimes) under a fresh scratch directory.
#[allow(clippy::disallowed_methods)] // reason: test fixture files in a temp dir
fn cache_scratch(case: &Case, files: &[CacheFile]) -> std::path::PathBuf {
    let scratch = std::env::temp_dir().join(format!("spectra-contract-cache-{}-{}", std::process::id(), case.name));
    let _ = std::fs::remove_dir_all(&scratch);
    for f in files {
        let p = scratch.join(f.path.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        let file = std::fs::File::create(&p).expect("create");
        file.set_len(f.size).expect("size");
        let at: jiff::Timestamp = f.mtime.parse().expect("mtime");
        let secs = u64::try_from(at.as_second()).expect("after 1970");
        file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)).expect("mtime");
    }
    std::fs::create_dir_all(&scratch).expect("scratch");
    scratch
}

/// The regular files left under `dir`.
fn cache_files_left(dir: &std::path::Path) -> Vec<String> {
    let Ok(entries) = OsFs.read_dir(dir) else { return Vec::new() };
    entries
        .into_iter()
        .flat_map(|e| {
            let p = dir.join(&e.name);
            if e.file_type == spectra_base::fs::FileType::Dir { cache_files_left(&p) } else { vec![p.to_string_lossy().into_owned()] }
        })
        .collect()
}

/// `spectra cache stats` (JSON and text) and `spectra cache clear` over a seeded cache on macOS
/// and Linux (`XDG_CACHE_HOME` included), an empty cache, a host without `HOME`, and the usage
/// and flag errors, replayed from a scratch copy through `ctx.local`; a clear also leaves the
/// files Go's leaves.
#[test]
fn cache_matches_go_through_dispatch() {
    let cases = spectra_contract::cases("cache");
    assert_eq!(cases.len(), 27, "cache cases");
    for case in &cases {
        let input: CacheInput = case.input();
        let scratch = cache_scratch(case, &input.files);
        let offset = jiff::tz::Offset::from_seconds(input.tz_offset).expect("tz_offset");
        let ctx = Ctx {
            os: kind_of(&input.os),
            env: Arc::new(spectra_base::env::MapEnv(input.env.clone())),
            tz: jiff::tz::TimeZone::fixed(offset),
            local: Arc::new(spectra_store::RootedDisk(scratch.clone())),
            ..Ctx::system("test")
        };
        let (code, out, err) = run(&ctx, &input.args);
        assert_case(case, code, &out, &err);
        let left = cache_files_left(&scratch);
        let cleared = |kind: &str| left.iter().all(|p| !p.contains(&format!("/spectra/v1/{kind}/")));
        match case.name.as_str() {
            "clear-all-darwin" | "clear-all-linux" => assert!(left.is_empty(), "{}: left {left:?}", case.name),
            "clear-kind-darwin" => {
                assert!(cleared("detect"), "{}: left {left:?}", case.name);
                assert_eq!(left.len(), input.files.len() - 3, "{}: only detect is cleared", case.name);
            }
            _ => assert_eq!(left.len(), input.files.len(), "{}: files untouched", case.name),
        }
        let _ = std::fs::remove_dir_all(&scratch);
    }
}
