//! `spectra cache stats|clear` (Go's `cmd/spectra/cache.go`): the local blob cache under
//! `os.UserCacheDir()/spectra/v1`, found through `ctx.env` and `ctx.os` and opened through
//! `ctx.local`.
//!
//! [`open`] is the hook for commands that read or write one kind directly (`sample` captures,
//! JVM thread dumps and JFR recordings, the detect, classify and seal caches): Go's
//! `cacheStores`, set up once in `main`.

use std::io::{self, Write};
use std::sync::Arc;

use spectra_base::fs::{Fs, OsFs};
use spectra_base::gojson::{Encoder, GoTime};
use spectra_store::cache::{self, Registry, SealStore, StoreStats, Stores, TtlStore};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;

/// What [`crate::cache::collect`] does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Options {
    /// Every kind's entries, bytes and newest write (`spectra cache stats`).
    Stats,
    /// Removes one kind's entries, or every kind's when `kind` is empty (`spectra cache clear`).
    Clear { kind: String },
}

/// What [`crate::cache::collect`] reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Report {
    /// The kinds by name; `last_write` is in `ctx.tz` (Go's `ModTime`, in `time.Local`).
    Stats(Vec<StoreStats>),
    /// The kind cleared, empty for all of them.
    Cleared { kind: String },
    /// The cache root could not be resolved, so no kind is registered (Go's empty registry).
    NoKinds,
}

/// A failure, as the text Go prints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// Go's `initCacheStores`: every kind under the versioned root, registered for stats and clear.
/// `Err` is why the root could not be resolved (Go then leaves the registry empty).
pub fn open(ctx: &Ctx) -> Result<(Stores, Registry), String> {
    let root = cache::default_root(ctx.os.resolve(), ctx.env.as_ref())?;
    let root = ctx.local.path(&root);
    let fs: Arc<dyn Fs> = Arc::new(OsFs);
    let reg = Registry::new();
    let stores = Stores::new(&root, &fs, &reg);
    Ok((stores, reg))
}

/// Go's `sealCache()`: the on-disk store detection remembers seal checks and spctl verdicts in,
/// shared by `inspect`, `snapshot`, `issues check`, `rules` and the daemon's Gatekeeper
/// refresher, on `ctx.clock`; `None` when the cache root cannot be resolved.
pub fn seal_cache(ctx: &Ctx) -> Option<Arc<dyn spectra_macos::detect::SealCache>> {
    open(ctx).ok().map(|(stores, _)| seal_store(ctx, &stores))
}

/// [`seal_cache`] over stores already open.
pub fn seal_store(ctx: &Ctx, stores: &Stores) -> Arc<dyn spectra_macos::detect::SealCache> {
    let ttl = TtlStore::new(Arc::clone(&stores.seal), None);
    ttl.set_clock(Arc::clone(&ctx.clock));
    Arc::new(SealStore(ttl))
}

/// Runs `opts` against the cache.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Report, Error> {
    let reg = open(ctx).map(|(_, reg)| reg).unwrap_or_default();
    match opts {
        Options::Stats => {
            let stats = reg.stats().map_err(Error)?;
            if stats.is_empty() {
                return Ok(Report::NoKinds);
            }
            Ok(Report::Stats(stats.into_iter().map(|s| in_zone(ctx, s)).collect()))
        }
        Options::Clear { kind } => {
            reg.clear(kind).map_err(Error)?;
            Ok(Report::Cleared { kind: kind.clone() })
        }
    }
}

/// The mtime in `ctx.tz`, as Go's `FileInfo.ModTime` is in `time.Local`; the zero time stays
/// UTC.
fn in_zone(ctx: &Ctx, mut s: StoreStats) -> StoreStats {
    if !s.last_write.is_zero() {
        let t = s.last_write.instant;
        s.last_write = GoTime { instant: t, offset: ctx.tz.to_offset(t) };
    }
    s
}

/// The `cache` command.
pub const COMMAND: Command = Command::new("cache", 630, "Manage the local blob cache (stats, clear)", run);

/// Go's `runCache`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(sub) = args.first() else {
        let _ = writeln!(cli.stderr, "usage: spectra cache <stats|clear> [--kind <name>]");
        return 2;
    };
    match sub.as_str() {
        "stats" => run_stats(cli, &args[1..]),
        "clear" => run_clear(cli, &args[1..]),
        other => {
            let _ = writeln!(cli.stderr, "unknown cache subcommand {}", spectra_host::goerr::quote(other));
            2
        }
    }
}

fn run_stats(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra cache stats");
    let as_json = fs.bool("json", false, "Emit JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    match collect(cli.ctx, &Options::Stats) {
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            1
        }
        Ok(Report::Stats(stats)) if as_json.get() => {
            let _ = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, &stats);
            0
        }
        Ok(Report::Stats(stats)) => {
            let _ = write_stats(cli.stdout, &stats);
            0
        }
        Ok(_) => {
            let _ = writeln!(cli.stderr, "no cache kinds registered");
            0
        }
    }
}

/// Go's stats table.
pub fn write_stats(w: &mut dyn Write, stats: &[StoreStats]) -> io::Result<()> {
    writeln!(w, "{:<12}  {:>8}  {:>12}  LAST WRITE", "KIND", "ENTRIES", "BYTES")?;
    writeln!(w, "{}", "-".repeat(56))?;
    for s in stats {
        let last = if s.last_write.is_zero() {
            "-".to_string()
        } else {
            let dt = s.last_write.offset.to_datetime(s.last_write.instant);
            format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second())
        };
        writeln!(w, "{:<12}  {:>8}  {:>12}  {last}", s.kind, s.entries, crate::inspect::human_size(s.bytes_on_disk))?;
    }
    Ok(())
}

fn run_clear(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra cache clear");
    let kind = fs.string("kind", "", "Clear only this kind (default: all)");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    match collect(cli.ctx, &Options::Clear { kind: kind.get() }) {
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            1
        }
        Ok(Report::Cleared { kind }) if !kind.is_empty() => {
            let _ = writeln!(cli.stdout, "cache kind {} cleared", spectra_host::goerr::quote(&kind));
            0
        }
        Ok(_) => {
            let _ = writeln!(cli.stdout, "cache cleared");
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_table_matches_go() {
        let t = GoTime::parse_rfc3339("2026-11-23T04:05:06-06:00").expect("time");
        let stats = vec![
            StoreStats { kind: "classify".into(), entries: 0, bytes_on_disk: 0, last_write: GoTime::zero() },
            StoreStats { kind: "detect".into(), entries: 12, bytes_on_disk: 5_000_000, last_write: t },
        ];
        let mut out = Vec::new();
        write_stats(&mut out, &stats).expect("write");
        let want = "KIND           ENTRIES         BYTES  LAST WRITE\n".to_string()
            + &"-".repeat(56)
            + "\nclassify             0           0 B  -\ndetect              12          5 MB  2026-11-23 04:05:06Z\n";
        assert_eq!(String::from_utf8(out).expect("utf8"), want);
    }
}
