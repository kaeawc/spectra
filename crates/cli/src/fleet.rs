//! `spectra fleet` (`cmd/spectra/fleet.go`): cross-host rollups over each stored host's latest
//! snapshot in `~/.spectra/spectra.db` (through `ctx.local`): which hosts trip a rule, the
//! findings the fleet shares, and JDK or app version drift.

use std::io::{self, Write};

use spectra_rules::fleet::{self, DriftCell, FleetFinding, HostSnapshot, SymptomRollup};
use spectra_rules::rules::{self as rules, Rule};
use spectra_store::snapshot::Snapshot;
use spectra_store::snapshotquery;
use spectra_store::store::{self, Db, HostRow};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::FlagSet;

/// One `spectra fleet` subcommand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Options {
    /// `fleet symptom <rule-id>`.
    Symptom { rule_id: String },
    /// `fleet drift --jdk`.
    DriftJdk,
    /// `fleet drift --app <bundleID>`.
    DriftApp { bundle_id: String },
    /// `fleet issues`.
    Issues,
}

/// What `spectra fleet` reports; `hosts` is how many hosts the store has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Report {
    Symptom {
        hosts: usize,
        rollup: SymptomRollup,
    },
    /// `dimension` is "jdk" or the bundle ID.
    Drift {
        dimension: String,
        cells: Vec<DriftCell>,
    },
    Issues {
        hosts: usize,
        findings: Vec<FleetFinding>,
    },
}

/// Why `spectra fleet` stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A rule ID outside the built-in catalog (exit 2).
    UnknownRule(String),
    /// The store could not be read, or it has no hosts (exit 1).
    Message(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::UnknownRule(id) => {
                write!(f, "unknown rule id {} \u{2014} run `spectra rules` to see available rules", spectra_host::goerr::quote(id))
            }
            Error::Message(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

/// The built-in rules' seams: the context's filesystem, home and clock.
pub(crate) fn seams(ctx: &Ctx) -> rules::Seams {
    rules::Seams { fs: ctx.fs.clone(), home: ctx.env.var("HOME").unwrap_or_default(), clock: ctx.clock.clone() }
}

/// Go's `rules.V1Catalog()`, reading through the context's filesystem, home and clock.
pub fn catalog(ctx: &Ctx) -> Vec<Rule> {
    rules::builtins(&seams(ctx))
}

/// Go's `store.DefaultPath` and `store.Open` with the loaders' error texts.
pub(crate) fn open_store(ctx: &Ctx) -> Result<Db, String> {
    let path = store::default_path(ctx.env.as_ref()).map_err(|e| format!("resolve store path: {e}"))?;
    Db::open(&ctx.local.path(&path)).map_err(|e| format!("open store {}: {e}", path.display()))
}

/// The latest stored snapshot JSON for `machine_uuid`: `Ok(None)` when none is stored.
pub(crate) fn latest_snapshot_json(db: &Db, machine_uuid: &str) -> Result<Option<Vec<u8>>, store::Error> {
    let snaps = db.list_snapshots(machine_uuid)?;
    let Some(first) = snaps.first() else { return Ok(None) };
    Ok(Some(db.get_snapshot_json(&first.id)?.unwrap_or_default()))
}

/// Go's `json.Unmarshal` of a stored blob into a `snapshot.Snapshot`.
pub(crate) fn decode_snapshot(raw: &[u8]) -> Result<Snapshot, String> {
    snapshotquery::decodes_as_snapshot(raw)?;
    snapshotquery::decode::<Snapshot>(raw)
}

/// Go's `defaultFleetLoader`: each stored host with its latest snapshot.
pub fn load_hosts(ctx: &Ctx) -> Result<Vec<HostSnapshot>, String> {
    let db = open_store(ctx)?;
    let rows = db.list_hosts().map_err(|e| format!("list hosts: {e}"))?;
    Ok(rows.iter().map(|hr| load_host(&db, hr)).collect())
}

fn load_host(db: &Db, hr: &HostRow) -> HostSnapshot {
    let mut hs = HostSnapshot { hostname: hr.hostname.clone(), machine_uuid: hr.machine_uuid.clone(), ..HostSnapshot::default() };
    match latest_snapshot_json(db, &hr.machine_uuid).ok().flatten().map(|raw| decode_snapshot(&raw)) {
        Some(Ok(snap)) => hs.snap = snap,
        _ => hs.empty = true,
    }
    hs
}

/// Go's `loadFleet`: the hosts, refusing an empty store.
fn load_fleet(ctx: &Ctx) -> Result<Vec<HostSnapshot>, Error> {
    let hosts = load_hosts(ctx).map_err(|e| Error::Message(format!("load fleet: {e}")))?;
    if hosts.is_empty() {
        return Err(Error::Message("no hosts in the store \u{2014} run `spectra snapshot` (and fan-out to peers) first".into()));
    }
    Ok(hosts)
}

/// Runs `opts` (Go's `runFleet*` without the printing).
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Report, Error> {
    match opts {
        Options::Symptom { rule_id } => {
            let catalog = catalog(ctx);
            if !catalog.iter().any(|r| &r.id == rule_id) {
                return Err(Error::UnknownRule(rule_id.clone()));
            }
            let hosts = load_fleet(ctx)?;
            Ok(Report::Symptom { hosts: hosts.len(), rollup: fleet::rollup_symptom(&hosts, rule_id, &catalog) })
        }
        Options::DriftJdk => Ok(Report::Drift { dimension: "jdk".into(), cells: fleet::drift_jdk(&load_fleet(ctx)?) }),
        Options::DriftApp { bundle_id } => {
            Ok(Report::Drift { dimension: bundle_id.clone(), cells: fleet::drift_app(&load_fleet(ctx)?, bundle_id) })
        }
        Options::Issues => {
            let hosts = load_fleet(ctx)?;
            Ok(Report::Issues { hosts: hosts.len(), findings: fleet::rollup_findings(&hosts, &catalog(ctx)) })
        }
    }
}

/// The `fleet` command.
pub const COMMAND: Command = Command::new("fleet", 310, "Cross-host rollups: which hosts trip a rule, and version-drift matrices", run);

/// Go's `runFleetWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(first) = args.first().filter(|a| !matches!(a.as_str(), "-h" | "--help")) else {
        let _ = writeln!(
            cli.stderr,
            "usage:\n  spectra fleet symptom [--json] <rule-id>\n  spectra fleet drift (--jdk | --app <bundleID>) [--json]\n  spectra fleet issues [--json]"
        );
        return 2;
    };
    let rest = &args[1..];
    match first.as_str() {
        "symptom" => run_symptom(cli, rest),
        "drift" => run_drift(cli, rest),
        "issues" => run_issues(cli, rest),
        other => {
            let _ = writeln!(cli.stderr, "unknown fleet subcommand {} (want: symptom, drift, issues)", spectra_host::goerr::quote(other));
            2
        }
    }
}

/// Runs `opts`, printing an error on stderr: the report or the exit code.
fn call(cli: &mut Cli<'_>, opts: Options) -> Result<Report, i32> {
    crate::api::fleet(cli.ctx, opts).map_err(|e| {
        let _ = writeln!(cli.stderr, "{e}");
        match e {
            Error::UnknownRule(_) => 2,
            Error::Message(_) => 1,
        }
    })
}

/// Go's `encodeJSON`.
pub(crate) fn encode_json<T: serde::Serialize>(cli: &mut Cli<'_>, v: &T) -> i32 {
    match (spectra_base::gojson::Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, v) {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            1
        }
    }
}

fn run_symptom(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("fleet symptom");
    let as_json = fs.bool("json", false, "output JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra fleet symptom [--json] <rule-id>");
        return 2;
    }
    let Report::Symptom { hosts, rollup } = (match call(cli, Options::Symptom { rule_id: fs.arg(0).to_string() }) {
        Ok(r) => r,
        Err(code) => return code,
    }) else {
        return 1;
    };
    if as_json.get() {
        return encode_json(cli, &rollup);
    }
    let _ = write_symptom(cli.stdout, hosts, &rollup);
    0
}

fn write_symptom(w: &mut dyn Write, hosts: usize, r: &SymptomRollup) -> io::Result<()> {
    let list = |v: &Option<Vec<String>>| v.as_deref().unwrap_or_default().to_vec();
    let (firing, clear, unknown) = (list(&r.firing), list(&r.clear), list(&r.unknown));
    writeln!(w, "symptom {} across {hosts} host(s):", r.rule_id)?;
    writeln!(w, "  firing ({}): {}", firing.len(), join_or_dash(&firing))?;
    writeln!(w, "  clear  ({}): {}", clear.len(), join_or_dash(&clear))?;
    if !unknown.is_empty() {
        writeln!(w, "  unknown ({}): {}", unknown.len(), join_or_dash(&unknown))?;
    }
    Ok(())
}

fn run_drift(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("fleet drift");
    let as_json = fs.bool("json", false, "output JSON");
    let jdk = fs.bool("jdk", false, "JDK version drift");
    let app = fs.string("app", "", "app bundle ID version drift");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let (jdk, app) = (jdk.get(), app.get());
    if jdk && !app.is_empty() {
        let _ = writeln!(cli.stderr, "specify only one of --jdk or --app <bundleID>");
        return 2;
    }
    if !jdk && app.is_empty() {
        let _ = writeln!(cli.stderr, "usage: spectra fleet drift (--jdk | --app <bundleID>) [--json]");
        return 2;
    }
    if fs.narg() != 0 {
        let _ = writeln!(cli.stderr, "unexpected arguments; drift takes only --jdk or --app <bundleID>");
        return 2;
    }
    let opts = if jdk { Options::DriftJdk } else { Options::DriftApp { bundle_id: app } };
    let Report::Drift { dimension, cells } = (match call(cli, opts) {
        Ok(r) => r,
        Err(code) => return code,
    }) else {
        return 1;
    };
    if as_json.get() {
        return encode_json(cli, &cells);
    }
    let _ = write_drift(cli.stdout, &dimension, &cells);
    0
}

fn write_drift(w: &mut dyn Write, dimension: &str, cells: &[DriftCell]) -> io::Result<()> {
    writeln!(w, "{dimension} drift across {} host(s):", cells.len())?;
    for c in cells {
        writeln!(w, "  {:<24} {}", c.host, c.value)?;
    }
    Ok(())
}

fn run_issues(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("fleet issues");
    let as_json = fs.bool("json", false, "output JSON");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 0 {
        let _ = writeln!(cli.stderr, "usage: spectra fleet issues [--json]");
        return 2;
    }
    let Report::Issues { hosts, findings } = (match call(cli, Options::Issues) {
        Ok(r) => r,
        Err(code) => return code,
    }) else {
        return 1;
    };
    if as_json.get() {
        return encode_json(cli, &findings);
    }
    let _ = write_issues(cli.stdout, hosts, &findings);
    0
}

fn write_issues(w: &mut dyn Write, hosts: usize, findings: &[FleetFinding]) -> io::Result<()> {
    if findings.is_empty() {
        return writeln!(w, "No findings across {hosts} host(s).");
    }
    writeln!(w, "Fleet findings across {hosts} host(s):")?;
    for f in findings {
        let subject = if f.subject.is_empty() { String::new() } else { format!(" ({})", f.subject) };
        writeln!(w, "  [{}] {}{subject} \u{2014} {} host(s): {}", f.severity, f.rule_id, f.hosts.len(), join_or_dash(&f.hosts))?;
    }
    Ok(())
}

/// Go's `joinOrDash`.
fn join_or_dash(xs: &[String]) -> String {
    if xs.is_empty() { "-".to_string() } else { xs.join(", ") }
}
