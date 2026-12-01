//! Sample data for the Storage page's headless scenes and tests, from fixtures captured on a Mac
//! (tests/fixtures/storage) with the home folder written as `/Users/me`: the disks, ~/Library
//! measured, a folder looked inside, a measurement on its way, and reads that failed.

use crate::app::App;
use crate::groups::Nav;
use crate::sample::sample_scene;
use spectra_host::diskusage::{DirEntry, FileEntry, Unreadable};

use crate::storage::{Du, Measured, Measuring, TimeMachine};
use crate::system::parse_storage;
use spectra_base::gojson::GoTime;
use spectra_macos::timemachine::{TmDestination, TmLocalSnapshot, TmStatus};

pub const STORAGE: &str = include_str!("../tests/fixtures/storage/storage.json");

/// Time Machine with nothing to say: no backup running, no disk, no snapshots.
pub fn tm_idle() -> TimeMachine {
    TimeMachine {
        status: TmStatus {
            percent: -1.0,
            client_id: "com.apple.backupd".into(),
            ..TmStatus::default()
        },
        ..TimeMachine::default()
    }
}

/// Time Machine writing a backup, 42% along, with three local snapshots (one without a date).
pub fn tm_snapshots() -> TimeMachine {
    let snap = |name: &str, date: Option<&str>, volume: &str| TmLocalSnapshot {
        name: name.into(),
        date: date.map_or_else(GoTime::zero, |d| {
            GoTime::parse_rfc3339(d).expect("the date reads")
        }),
        volume: volume.into(),
    };
    TimeMachine {
        status: TmStatus {
            running: true,
            percent: 0.42,
            client_id: "com.apple.backupd".into(),
            backup_phase: "Copying".into(),
            ..TmStatus::default()
        },
        destinations: vec![TmDestination {
            id: "6A1B2C3D-0000-0000-0000-000000000000".into(),
            name: "Backup".into(),
            kind: "Local".into(),
            mount_point: "/Volumes/Backup".into(),
            bytes_available: 2_748_779_069_440,
            bytes_used: 1_209_462_790_553,
            encrypted: true,
            ..TmDestination::default()
        }],
        local_snapshots: vec![
            snap(
                "com.apple.TimeMachine.2026-11-21-093012.local",
                Some("2026-11-21T09:30:12Z"),
                "/",
            ),
            snap(
                "com.apple.TimeMachine.2026-11-21-103540.local",
                None,
                "/System/Volumes/Data",
            ),
            snap("com.apple.TimeMachine.2026-11-21-113702.local", None, ""),
        ],
        auto_backup_enabled: true,
        scheduler_loaded: true,
        collected_at: GoTime::parse_rfc3339("2026-11-21T12:00:00Z").expect("the time reads"),
    }
}

pub const HOME: &str = "/Users/me";

/// Paths under a walk's root and the bytes each takes.
type Sizes<'a> = &'a [(&'a str, u64)];

/// A walk of `root` as the command layer's `du` answers it: its folders and files `top`.
fn walk(root: &str, total: u64, files: i64, dirs: i64, top: (Sizes<'_>, Sizes<'_>)) -> Du {
    Du {
        root: root.into(),
        resolved_root: String::new(),
        skipped: Vec::new(),
        total_bytes: total,
        file_count: files,
        dir_count: dirs,
        dirs: top
            .0
            .iter()
            .map(|&(p, b)| DirEntry {
                path: format!("{root}/{p}"),
                allocated_bytes: b,
            })
            .collect(),
        files: top
            .1
            .iter()
            .map(|&(p, b)| FileEntry {
                path: format!("{root}/{p}"),
                allocated_bytes: b,
                apparent_bytes: 0,
            })
            .collect(),
        unreadable: Vec::new(),
        partial: false,
        elapsed_ms: 3923,
    }
}

/// ~/Library on a busy Mac: seven folders, the two biggest files, and Mail's data that macOS
/// privacy protection kept closed.
pub fn du_library() -> Du {
    let dirs = [
        ("Developer", 168_577_433_600),
        ("Containers", 83_751_862_272),
        ("Application Support", 64_424_509_440),
        ("Caches", 47_244_640_256),
        ("Group Containers", 21_474_836_480),
        ("Logs", 686_686_208),
        ("Mail", 524_288_000),
    ];
    let files = [
        (
            "Containers/com.docker.docker/Data/vms/0/data/Docker.raw",
            42_949_672_960,
        ),
        ("Logs/CoreSimulator/CoreSimulator.prev.log", 94_838_784),
    ];
    Du {
        unreadable: vec![Unreadable {
            path: "/Users/me/Library/Mail/V10/MailData".into(),
            error: "open /Users/me/Library/Mail/V10/MailData: operation not permitted".into(),
        }],
        elapsed_ms: 391_204,
        ..walk(
            "/Users/me/Library",
            412_316_860_416,
            2_841_977,
            611_204,
            (&dirs, &files),
        )
    }
}

/// ~/Library/Logs: two folders and two files.
pub fn du_logs() -> Du {
    walk(
        "/Users/me/Library/Logs",
        686_686_208,
        22_851,
        24_145,
        (
            &[
                ("CoreSimulator", 510_726_144),
                ("DiagnosticReports", 33_873_920),
            ],
            &[
                ("CoreSimulator/CoreSimulator.prev.log", 94_838_784),
                ("CoreSimulator/CoreSimulator.log", 39_849_984),
            ],
        ),
    )
}

/// The page as the sidebar opens it, without running Spectra: the disks as the Machine page's
/// reading has them, and nothing measured yet.
fn storage_page(s: &mut App) {
    sample_scene(s);
    s.storage.home = HOME.into();
    let now = s.now;
    s.system.storage.land(parse_storage(STORAGE), now);
    s.select(None);
    s.nav = Nav::Storage;
}

fn measured(s: &mut App, path: &str, du: Du, ago: f64) {
    let at = s.now - ago;
    s.storage.results.insert(path.into(), Measured { du, at });
}

/// ~/Library measured ten minutes ago, and three Time Machine snapshots with a backup running.
pub fn storage_scene(s: &mut App) {
    storage_page(s);
    measured(s, "/Users/me/Library", du_library(), 600.0);
    s.storage.tm = Some(tm_snapshots());
}

/// ~/Library being measured for the first time, a minute and a quarter in; no snapshots.
pub fn storage_measuring_scene(s: &mut App) {
    storage_page(s);
    let started = s.now - 75.0;
    s.storage.measuring = Some(Measuring::shown("/Users/me/Library", started));
    s.storage.tm = Some(tm_idle());
}

/// Looking inside ~/Library/Logs, reached from ~/Library's rows.
pub fn storage_inside_scene(s: &mut App) {
    storage_scene(s);
    measured(s, "/Users/me/Library/Logs", du_logs(), 5.0);
    s.storage.trail = vec!["/Users/me/Library/Logs".into()];
}

/// Measuring ~/Library ran out of time and Time Machine couldn't be read.
pub fn storage_failed_scene(s: &mut App) {
    storage_page(s);
    s.storage.errors.insert(
        "/Users/me/Library".into(),
        "spectra took longer than 900 s and was stopped".into(),
    );
    s.storage.tm_error = Some(spectra_macos::timemachine::FULL_DISK_ACCESS_REMEDIATION.into());
}
