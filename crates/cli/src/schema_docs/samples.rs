//! A fully filled sample of each command result type: every `Option` is `Some`, every list holds
//! one element, every map one entry, and every scalar is non-zero, so fields that are omitted
//! when empty still show up in the shape.
//!
//! Rust has no reflection, so each struct lists its fields in [`filled!`]: an exhaustive struct
//! literal, so a field added to a result type does not compile here until it is listed. Structs
//! with private fields cannot be built that way and are filled field by field; the shape check
//! catches anything those leave empty.

use serde_json::Value;
use spectra_base::gojson::GoTime;
use spectra_host::helperclient::{EsEvent, EsSample};
use spectra_host::{devices, hostload, idle, lineage, orphans, owner, spawntrace};
use spectra_macos::{startup, uninstall};

use super::shape::{MAP_KEY, to_value};

/// One JSON record kind a command emits, with samples whose shapes are merged.
pub(super) struct Record {
    /// Prepended to each field line, for commands that emit more than one kind of record.
    pub(super) prefix: &'static str,
    pub(super) samples: Vec<Value>,
    /// Paths a recursive type leaves empty below its first level.
    pub(super) recursive: &'static [&'static str],
    /// Each `#[serde(flatten)]` struct inside the samples, serialized on its own: serde's flatten
    /// path never calls `skip_field`, so an omitempty field left empty there would vanish from
    /// the shape unnoticed. Their own skipped fields are checked; their lines come from `samples`.
    pub(super) flattened: Vec<Value>,
}

fn single(sample: Value) -> Vec<Record> {
    vec![Record { prefix: "", samples: vec![sample], recursive: &[], flattened: Vec::new() }]
}

/// The records `schema`'s command emits, or `None` for a schema with no sample here.
pub(super) fn records(schema: &str) -> Option<Vec<Record>> {
    Some(match schema {
        "spectra.load" => single(to_value(&f::<hostload::Report>())),
        "spectra.orphans" => single(to_value(&f::<orphans::Report>())),
        "spectra.owner" => single(to_value(&crate::owner::Answer::Target(f()))),
        "spectra.owner.under" => single(to_value(&crate::owner::Answer::Under(f()))),
        "spectra.lineage" => {
            vec![Record {
                prefix: "",
                samples: vec![to_value(&f::<lineage::Lineage>())],
                recursive: &["tree.children[].children"],
                flattened: Vec::new(),
            }]
        }
        "spectra.spawns" => vec![
            Record {
                prefix: "event: ",
                samples: vec![to_value(&event(spawntrace::KIND_START)), to_value(&event(spawntrace::KIND_EXIT))],
                recursive: &[],
                flattened: Vec::new(),
            },
            Record { prefix: "summary: ", samples: vec![to_value(&summary())], recursive: &[], flattened: Vec::new() },
            // `--eslogger --json`: the helper's events, then its own summary.
            Record { prefix: "eslogger event: ", samples: vec![to_value(&f::<EsEvent>())], recursive: &[], flattened: Vec::new() },
            Record {
                prefix: "eslogger summary: ",
                samples: vec![to_value(&crate::spawns::es_summary(&f::<EsSample>()))],
                recursive: &[],
                flattened: Vec::new(),
            },
        ],
        "spectra.devices" => single(to_value(&f::<devices::Report>())),
        "spectra.idle" => single(to_value(&f::<idle::Report>())),
        "spectra.startup" => single(to_value(&f::<startup::Report>())),
        "spectra.startup.change" => single(to_value(&f::<startup::ChangeResult>())),
        "spectra.uninstall.plan" => single(to_value(&f::<uninstall::Plan>())),
        "spectra.uninstall.apply" => {
            let result: uninstall::ApplyResult = f();
            vec![Record {
                prefix: "",
                samples: vec![to_value(&crate::uninstall::ApplyJson { result: &result, error: f() })],
                recursive: &[],
                flattened: vec![to_value(&result)],
            }]
        }
        _ => return None,
    })
}

/// A value with every field set.
pub(super) trait Filled {
    fn filled() -> Self;
}

pub(super) fn f<T: Filled>() -> T {
    T::filled()
}

impl Filled for String {
    fn filled() -> Self {
        "x".to_string()
    }
}

impl Filled for bool {
    fn filled() -> Self {
        true
    }
}

macro_rules! filled_numbers {
    ($($t:ty = $v:expr),* $(,)?) => {
        $(impl Filled for $t {
            fn filled() -> Self {
                $v
            }
        })*
    };
}

filled_numbers!(i32 = 1, i64 = 1, u32 = 1, u64 = 1, usize = 1, f64 = 1.5);

impl Filled for GoTime {
    fn filled() -> Self {
        // 2026-01-02T03:04:05Z: not Go's zero time, which `omitzero` fields drop.
        GoTime::utc(jiff::Timestamp::from_second(1_767_323_045).unwrap_or(jiff::Timestamp::UNIX_EPOCH))
    }
}

impl<T: Filled> Filled for Option<T> {
    fn filled() -> Self {
        Some(f())
    }
}

impl<T: Filled> Filled for Vec<T> {
    fn filled() -> Self {
        vec![f()]
    }
}

impl<T: Filled> Filled for std::collections::BTreeMap<String, T> {
    fn filled() -> Self {
        std::collections::BTreeMap::from([(MAP_KEY.to_string(), f())])
    }
}

/// `Filled` for structs whose fields are all public, by listing every field, and for enums
/// that serialize as one string, by their default variant.
macro_rules! filled {
    ($($ty:path { $($field:ident),* $(,)? })*) => {
        $(impl Filled for $ty {
            fn filled() -> Self {
                Self { $($field: f()),* }
            }
        })*
    };
}

macro_rules! filled_default {
    ($($ty:path),* $(,)?) => {
        $(impl Filled for $ty {
            fn filled() -> Self {
                <$ty>::default()
            }
        })*
    };
}

filled_default!(hostload::SpotlightStatus, owner::TargetKind, startup::Scope);

// spectra.load
filled! {
    hostload::Report {
        verdict, reason, exit_code, load1, load_limit, cpus, available_gb, min_free_gb, backoff_free_gb, min_free_disk_gb,
        backoff_free_disk_gb, disk_path, disk_free_bytes, cause, top_cpu, top_rss, families, dirs, unknown, devices,
        spotlight, notes, cpu_window_ms, cpu_basis, host_cpu_pct, host_cpu_window_ms, elapsed_ms, process_count, cgroup,
        effective_cpus, effective_available_bytes, cgroup_cpu,
    }
    hostload::Cause { kind, detail, cpu_pct, root, worktree, runner, repo }
    hostload::ProcRow { pid, command, cpu_pct, rss_kib, cwd, dir }
    hostload::FamilyRow { name, kind, members, cpu_pct, rss_kib }
    hostload::DirUsage { dir, procs, cpu_pct, rss_kib }
    hostload::Devices { simulators, emulators, booted, booted_recently, boot_window_seconds, by_root, list }
    hostload::RootDevices { root, booted, booted_recently }
    hostload::Device { kind, id, udid, avd, pid, members, cpu_pct, rss_kib, started_at, age_seconds, recent, root }
    hostload::RootSpotlight {
        root, unsupported, excluded, marker, noindex_dir, privacy_list, privacy_entry, volume, volume_error, size,
        size_error, hint,
    }
    hostload::SpotlightVolume { mount_point, status, detail }
    hostload::RootSize { files, bytes, partial }
    hostload::Cgroup {
        version, path, cpu_quota_cpus, memory_limit_bytes, memory_high_bytes, memory_used_bytes, memory_available_bytes,
        cpu_pressure, memory_pressure,
    }
    hostload::CgroupCpu { pressure_some_avg10, throttled_ratio, usage_ratio, quota_cpus, verdict }
}

// spectra.orphans
filled! {
    orphans::Report { roots, groups, total, daemon_total, skipped, limitations }
    orphans::Group { root, worktree, worktree_removed, processes, rss_kib }
    orphans::Process {
        pid, user, age_seconds, rss_kib, cpu_pct, cwd, cwd_missing, cwd_unreadable, command, command_line, descendants,
        subtree_rss_kib, daemon_by_design, origin,
    }
    orphans::Origin { known, reason, recording_since, first_seen, parent, session, agent }
    orphans::Ancestor { pid, start_time, command, command_line, cwd, role, alive, exited_at, depth }
}

// spectra.owner, spectra.owner.under
filled! {
    owner::Report { target, holders, incomplete, hint }
    owner::Target { kind, raw, proto, port, path, pid }
    owner::Holder { pid, user, command, executable, started, hold, mode, detail, cwd, chain }
    owner::Link { pid, command }
    owner::UnderResult { dirs, holders, incomplete, hint }
}

// spectra.lineage
filled! {
    lineage::Lineage { pid, flags, ancestors, tree }
    lineage::Ancestor { pid, ppid, user, start_time, command }
}

impl Filled for lineage::Node {
    /// One level of children, whose own `children` stay empty: the list shows a recursive
    /// field's first level only.
    fn filled() -> Self {
        let leaf = |children| lineage::Node {
            pid: f(),
            ppid: f(),
            user: f(),
            start_time: f(),
            command: f(),
            rss_kib: f(),
            cpu_pct: f(),
            flags: f(),
            count: f(),
            subtree_rss_kib: f(),
            subtree_cpu_pct: f(),
            children,
        };
        leaf(vec![leaf(Vec::new())])
    }
}

// spectra.spawns
fn event(kind: &'static str) -> spawntrace::Event {
    spawntrace::Event { kind, time: f(), pid: f(), ppid: f(), command: f(), chain: f(), lifetime: 1_000_000, lifetime_err: 1_000_000 }
}

fn summary() -> spawntrace::Summary {
    // Summary keeps private tallies, so it cannot be built from a struct literal.
    let mut s = spawntrace::Summary::default();
    s.starts = f();
    s.exits = f();
    s.polls = f();
    s.skipped_ticks = f();
    s.duration = f();
    s.interval = f();
    s.effective_interval = f();
    s.note = f();
    s.by_parent = f();
    s.by_command = f();
    s.by_parent_total = f();
    s.by_command_total = f();
    s.root_exited = f();
    s.root_not_found = f();
    s.shortest = f();
    s.loops = f();
    s
}

filled! {
    EsEvent { kind, time, seq, pid, ppid, uid, path, args, cwd, signing_id, team_id, cdhash, platform_binary, child_pid, status }
    EsSample { duration_ms, max_events, stop_reason, events, unparsed, oversize, schema_versions, eslogger_error }
    spawntrace::Count { name, count }
    spawntrace::Lived { pid, command, lifetime }
    spawntrace::Loop { parent, command, count }
}

// spectra.devices
filled! {
    devices::Report { schema, os, android, ios_simulators, processes, limitations }
    devices::Schema { name, version }
    devices::AndroidReport { status, adb, message, devices }
    devices::AndroidDevice { serial, state, emulator, remote, model, product, device, transport_id, avd }
    devices::SimulatorReport { status, message, booted, all }
    devices::Simulator { udid, name, runtime, state }
}

// spectra.idle
filled! {
    idle::Report {
        roots, pids, min_age_seconds, max_cpu_pct, window_ms, cpu_basis, incomplete, hint, result, limitations,
    }
    idle::FindResult { holders, checked, young, busy, unmeasured, nested, missing_pids }
    idle::Holder {
        pid, ppid, user, command, command_line, cwd, matched, started, age_seconds, cpu_pct, tree_cpu_pct,
        descendants, descendants_total, chain, wait,
    }
    idle::Member { pid, ppid, command, cpu_pct, started, wait }
    idle::Wait { wchan, lock_files }
    idle::Link { pid, command }
}

// spectra.startup, spectra.startup.change
filled! {
    startup::Report { uid, items, sources, errors, collected_at }
    startup::Owner { app, bundle_path, bundle_id, team_id, developer, via }
    startup::Btm {
        identifier, kind, disposition, url, executable_path, bundle_id, team_id, developer_name, parent_identifier,
        assoc_bundle_ids, uid,
    }
    startup::SourceStatus { name, status, detail }
    startup::ChangeResult {
        action, label, domain, refused, reason, message, suggested, commands, pending, before, after, unreadable,
        mismatch,
    }
    startup::Command { argv, exit_code, stderr }
}

impl Filled for startup::Item {
    fn filled() -> Self {
        // Item keeps crate-private fields, so it cannot be built from a struct literal.
        let mut i = startup::Item::default();
        i.label = f();
        i.name = f();
        i.kind = f();
        i.scope = f();
        i.domain = f();
        i.plist_path = f();
        i.plist_owner = f();
        i.program = f();
        i.program_arguments = f();
        i.trigger = f();
        i.triggers = f();
        i.run_at_load = f();
        i.disabled = f();
        i.disabled_by = f();
        i.loaded = f();
        i.running = f();
        i.pid = f();
        i.last_exit = f();
        i.apple = f();
        i.owner = f();
        i.btm = f();
        i.sources = f();
        i.duplicate_of = f();
        i
    }
}

impl Filled for startup::PlistError {
    fn filled() -> Self {
        // PlistError keeps crate-private fields, so it cannot be built from a struct literal.
        let mut e = startup::PlistError::default();
        e.path = f();
        e.error = f();
        e.label = f();
        e
    }
}

// spectra.uninstall.plan, spectra.uninstall.apply
filled! {
    uninstall::Plan { schema, created_at, home, uid, app, items, processes, launchd_labels, limitations, warnings }
    uninstall::App {
        path, bundle_id, name, version, team_id, apple_signed, helper_ids, declared_jobs, app_groups, receipts,
        display_names, bundle_present,
    }
    uninstall::Item {
        path, kind, size_bytes, owner_uid, removable_by_user, reason, shared, confidence, action, symlink, detail,
        command, note,
    }
    uninstall::Process { pid, name, start_time }
    uninstall::ApplyResult {
        dry_run, leftovers, app, bundle_id, trash_dir, moved, skipped, needs_root, running, terminated, bootouts,
        relaunched,
    }
    uninstall::Moved { path, kind, to }
    uninstall::Skipped { path, kind, reason }
    uninstall::NeedsRoot { path, kind, command }
    uninstall::Bootout { target, error, failed }
}
