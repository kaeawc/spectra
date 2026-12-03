//! `spectra storage` and its subcommands (`cmd/spectra/storage.go`, `storage_growth.go`):
//!
//! - `storage`: disk volumes, mounts, Spotlight status and the `~/Library` footprint
//!   ([`spectra_host::storagestate`]);
//! - `storage growth`: what grew between two snapshot files ([`spectra_host::storagegrowth`]);
//! - `storage cache-triage`: a cache root's subdirectories classified by how safe they are to
//!   delete ([`spectra_host::cachetriage`]);
//! - `storage db-check`: SQLite integrity, WAL and fragmentation ([`spectra_store::dbcheck`]).
//!
//! The Go build serves the footprint from an on-disk blob cache that lands with the store
//! (wave 7); this build always measures it, which is what `--fresh` asks for.

pub mod dbcheck;
pub mod growth;
pub mod triage;

use std::io::Write;

use jiff::tz::TimeZone;
use spectra_base::gojson::{Encoder, GoTime};
use spectra_host::storagestate::{self, Mount, SpotlightVolume, State, Volume, footprint};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;
use crate::process::truncate;
use crate::units::iec as human_size;

/// What [`crate::api::storage`] reads (the flags of `spectra storage`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Include APFS snapshots.
    pub include_snapshots: bool,
    /// Include Spotlight indexing status.
    pub include_spotlight: bool,
}

/// The storage state of `ctx.os`.
pub fn collect(ctx: &Ctx, opts: &Options) -> State {
    let seams = storagestate::Seams {
        os: ctx.os,
        runner: ctx.runner.as_ref(),
        fs: ctx.fs.as_ref(),
        env: ctx.env.as_ref(),
        clock: ctx.clock.as_ref(),
        tz: &ctx.tz,
        mounts: ctx.mounts.as_ref(),
        kernel: ctx.kernel.as_ref(),
    };
    let opts = storagestate::Options {
        include_snapshots: opts.include_snapshots,
        include_spotlight: opts.include_spotlight,
        ..storagestate::Options::default()
    };
    storagestate::collect(&seams, &opts)
}

/// Go's `encoding/json` encoder with `SetIndent("", "  ")`; the error is ignored, as Go does.
pub(crate) fn encode<T: serde::Serialize + ?Sized>(out: &mut dyn Write, v: &T) {
    let _ = Encoder { indent: true, escape_html: true }.encode(out, v);
}

/// The `storage` command.
pub const COMMAND: Command = Command::new("storage", 130, "Show disk volumes and ~/Library footprint", run);

/// Go's `runStorage`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("db-check") => return dbcheck::run(cli, &args[1..]),
        Some("growth") => return growth::run(cli, &args[1..]),
        Some("cache-triage") => return triage::run(cli, &args[1..]),
        _ => {}
    }
    let mut fs = FlagSet::new("spectra storage");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    let snapshots = fs.bool("snapshots", false, "Include APFS snapshots");
    let spotlight = fs.bool("spotlight", false, "Include Spotlight indexing status");
    let _fresh = fs.bool("fresh", false, "Re-walk ~/Library instead of using a footprint cached within the last 10 minutes");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let opts = Options { include_snapshots: snapshots.get(), include_spotlight: spotlight.get() };
    let state = crate::api::storage(cli.ctx, opts);
    if as_json.get() {
        encode(cli.stdout, &state);
        return 0;
    }
    let _ = write_state(cli.stdout, &state, &cli.ctx.tz, opts);
    0
}

/// Go's `printStorageState`.
pub fn write_state(out: &mut dyn Write, s: &State, tz: &TimeZone, opts: Options) -> std::io::Result<()> {
    writeln!(out, "=== Storage state ===")?;
    if !s.volumes.is_empty() {
        write_volumes(out, &s.volumes, opts.include_snapshots)?;
    }
    if !s.mounts.is_empty() {
        write_mounts(out, &s.mounts)?;
    }
    if opts.include_spotlight {
        write_spotlight(out, &s.spotlight)?;
    }
    if s.user_library_bytes > 0 {
        writeln!(out, "\n~/Library:       {} total", human_size(s.user_library_bytes))?;
        if s.app_caches_bytes > 0 {
            writeln!(out, "  ~/Library/Caches: {}", human_size(s.app_caches_bytes))?;
        }
        write_footprint_age(out, s, tz)?;
        write_library_breakdown(out, s)?;
    }
    if !s.largest_apps.is_empty() {
        writeln!(out, "\nlargest apps ({}):", s.largest_apps.len())?;
        for a in &s.largest_apps {
            writeln!(out, "  {:>10}  {}", human_size(a.on_disk_bytes), a.path)?;
        }
    }
    Ok(())
}

fn write_volumes(out: &mut dyn Write, volumes: &[Volume], include_snapshots: bool) -> std::io::Result<()> {
    writeln!(out, "volumes ({}):", volumes.len())?;
    writeln!(out, "  {:<28}  {:>10}  {:>10}  {:>10}  PCT", "MOUNT", "TOTAL", "USED", "AVAIL")?;
    writeln!(out, "  {}", "-".repeat(68))?;
    for v in volumes {
        let pct = df_use_pct(v.used_bytes, v.avail_bytes);
        writeln!(
            out,
            "  {:<28}  {:>10}  {:>10}  {:>10}  {}%",
            truncate(&v.mount_point, 28),
            human_size(v.total_bytes),
            human_size(v.used_bytes),
            human_size(v.avail_bytes),
            pct
        )?;
        if include_snapshots {
            write_volume_snapshots(out, v)?;
        }
    }
    Ok(())
}

/// `df`'s `Use%`: used over used plus available, rounded up. Blocks reserved for root count in
/// neither, so this is higher than used over total on ext4.
fn df_use_pct(used: i64, avail: i64) -> i64 {
    let (Ok(used), Ok(avail)) = (u64::try_from(used), u64::try_from(avail)) else { return 0 };
    let denom = u128::from(used) + u128::from(avail);
    if used == 0 || denom == 0 {
        return 0;
    }
    i64::try_from((u128::from(used) * 100).div_ceil(denom)).unwrap_or(100)
}

/// Go's `printFootprintAge`.
fn write_footprint_age(out: &mut dyn Write, s: &State, tz: &TimeZone) -> std::io::Result<()> {
    if s.user_footprint_as_of.is_zero() {
        return Ok(());
    }
    let mut note = String::new();
    if s.user_footprint_stale {
        note.push_str(" (stale)");
    }
    if s.user_footprint_skipped_dirs > 0 {
        note.push_str(&format!(", {} unreadable dirs skipped", s.user_footprint_skipped_dirs));
    }
    writeln!(out, "  measured at {}{note}", rfc3339_local(&s.user_footprint_as_of, tz))
}

/// Go's `t.Local().Format(time.RFC3339)`.
fn rfc3339_local(t: &GoTime, tz: &TimeZone) -> String {
    let offset = tz.to_offset(t.instant);
    let dt = offset.to_datetime(t.instant);
    let secs = offset.seconds();
    let zone = if secs == 0 {
        "Z".to_string()
    } else {
        let mins = secs.unsigned_abs() / 60;
        format!("{}{:02}:{:02}", if secs < 0 { '-' } else { '+' }, mins / 60, mins % 60)
    };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{zone}", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second())
}

fn write_library_breakdown(out: &mut dyn Write, s: &State) -> std::io::Result<()> {
    if !s.user_library_top.is_empty() {
        writeln!(out, "  by folder:")?;
        for d in &s.user_library_top {
            writeln!(out, "    {:>10}  {}", human_size(d.bytes), d.name)?;
        }
    }
    if !s.user_library_reclaimable.is_empty() {
        writeln!(out, "  developer data:")?;
        for d in &s.user_library_reclaimable {
            let note = if d.name == footprint::AREA_XCODE_ARCHIVES {
                "  (keep: release builds and dSYMs for crash symbolication)"
            } else {
                "  (regenerated on demand)"
            };
            writeln!(out, "    {:>10}  ~/Library/{}{note}", human_size(d.bytes), d.name)?;
        }
    }
    Ok(())
}

fn write_spotlight(out: &mut dyn Write, volumes: &[SpotlightVolume]) -> std::io::Result<()> {
    writeln!(out, "\nspotlight ({}):", volumes.len())?;
    for v in volumes {
        writeln!(out, "  {:<28}  {:<10}  {}", truncate(&v.mount_point, 28), v.status.as_str(), v.detail)?;
    }
    Ok(())
}

fn write_mounts(out: &mut dyn Write, mounts: &[Mount]) -> std::io::Result<()> {
    writeln!(out, "\nmounts ({}):", mounts.len())?;
    writeln!(out, "  {:<28}  {:<6}  {:<9}  {:>10}  {:>6}  FLAGS", "MOUNT", "FS", "ROLE", "USED", "PCT")?;
    writeln!(out, "  {}", "-".repeat(82))?;
    for m in mounts {
        writeln!(
            out,
            "  {:<28}  {:<6}  {:<9}  {:>10}  {:>5}%  {}",
            truncate(&m.mount_point, 28),
            m.fs_type,
            m.apfs_role,
            crate::units::iec_u64(m.capacity.used),
            df_use_pct(i64::try_from(m.capacity.used).unwrap_or(i64::MAX), i64::try_from(m.capacity.available).unwrap_or(i64::MAX)),
            m.flags.join(",")
        )?;
    }
    Ok(())
}

fn write_volume_snapshots(out: &mut dyn Write, v: &Volume) -> std::io::Result<()> {
    if v.snapshots.is_empty() {
        if v.fs_type.eq_ignore_ascii_case("apfs") {
            writeln!(out, "    snapshots: none")?;
        }
        return Ok(());
    }
    writeln!(out, "    snapshots ({}):", v.snapshots.len())?;
    for snap in &v.snapshots {
        let created = if snap.created_at.is_zero() { String::new() } else { format!(" {}", date_time(&snap.created_at)) };
        writeln!(out, "      {:<12}  {}{created}", snap.kind.as_str(), snap.name)?;
    }
    Ok(())
}

/// Go's `t.Format("2006-01-02 15:04:05")` in the time's own zone.
fn date_time(t: &GoTime) -> String {
    let dt = t.offset.to_datetime(t.instant);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second())
}

#[cfg(test)]
mod tests;
