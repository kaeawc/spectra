//! `spectra owner` (`cmd/spectra/owner.go`): who has this? The processes behind a port, an open
//! file, a pid, or working under a directory (`--under`).

use std::io::Write;
use std::time::Duration;

use spectra_base::gojson::{Encoder, GoDuration, GoTime};
use spectra_host::hostload::resolve;
use spectra_host::owner::{self, Deadline, Finder, Holder, Report, UnderResult};
use spectra_host::process::CollectOptions;

use crate::api::{Cli, Ctx};
use crate::command::{Command, Interface};
use crate::flags::FlagSet;

/// What [`crate::owner::collect`] reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The target (`:8080`, a path, a pid), or with `under` the directories, as typed.
    pub args: Vec<String>,
    /// List processes whose working directory is under the directories in `args`.
    pub under: bool,
    pub timeout: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Options { args: Vec::new(), under: false, timeout: owner::DEFAULT_TIMEOUT }
    }
}

/// What [`crate::owner::collect`] returns.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
#[serde(untagged)]
pub enum Answer {
    Target(Report),
    Under(UnderResult),
}

impl Answer {
    /// Go's `ownerExitFor` and `underExitFor`: 0 when someone holds it, 4 when `--under` saw
    /// nobody but could not read every process (never "none"), else 3.
    pub fn exit_code(&self) -> i32 {
        match self {
            Answer::Target(r) if r.holders.is_empty() => EXIT_NO_OWNER,
            Answer::Under(r) if r.holders.is_empty() && r.incomplete => EXIT_UNDER_INCOMPLETE,
            Answer::Under(r) if r.holders.is_empty() => EXIT_NO_OWNER,
            _ => EXIT_FOUND,
        }
    }
}

const EXIT_FOUND: i32 = 0;
const EXIT_ERROR: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_NO_OWNER: i32 = 3;
/// `--under` saw nobody, but some processes could not be read, so the tree may still be in use.
const EXIT_UNDER_INCOMPLETE: i32 = 4;

const USAGE: &str = "usage: spectra owner [--json] [--timeout 30s] <target>
       spectra owner --under [--json] [--timeout 30s] DIR [DIR...]

Who has this? Target forms:
  :8080  tcp:8080  udp:53   processes listening on or connected from a local port
  /path/to/file             processes holding it open (fd and mode), as cwd, or as executable
  1234                      that pid's user, executable and start time

Each answer lists pid, user, command, how the target is held, and the parent chain.
Without root only your own processes are visible and the answer says so.

--under lists every visible process whose working directory is DIR or below
it (both compared as given and symlink-resolved), with pid, command, cwd, start
time and parent chain. Spectra itself and its own children are left out.

--timeout bounds the whole run; reaching it is an error (exit 1), never
\"none found\". Flags may come before or after the target or directories; use
-- to end flags before a name that starts with \"-\".

Exit codes: 0 owner found, 1 error, 2 usage, 3 no owner found.
With --under: 3 only when every process was read; 4 when none is visible but
some processes could not be read (re-run with sudo before removing the tree).
";

/// What a lookup answers (Go's `FindFunc` and `UnderFunc`).
#[derive(Clone, Debug, PartialEq)]
pub enum Query {
    /// Who has this port, path or pid.
    Target(owner::Target),
    /// Who works under these absolute, cleaned directories.
    Under(Vec<String>),
}

/// Resolves `opts` against `ctx`'s host (Go's `Finder.Find` and `Finder.Under` behind
/// `BuildReport` and `BuildUnderReport`). `Err` is what Go prints after `owner: `.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Answer, String> {
    let cwd = ctx.load.cwd().unwrap_or_default();
    let query = if opts.under {
        Query::Under(owner::abs_dirs(&opts.args, &cwd))
    } else {
        let [target] = opts.args.as_slice() else { return Err("expected exactly one target".into()) };
        Query::Target(owner::parse_target(target, &cwd).map_err(|e| e.0)?)
    };
    resolve(ctx, opts.timeout, &query)
}

fn resolve(ctx: &Ctx, timeout: Duration, query: &Query) -> Result<Answer, String> {
    resolve_for(ctx, timeout, query, 0)
}

/// [`resolve`] for a daemon call: `exclude_pid` (the caller) and its children are left out of a
/// `--under` listing as the CLI leaves out itself.
pub fn resolve_for(ctx: &Ctx, timeout: Duration, query: &Query, exclude_pid: i64) -> Result<Answer, String> {
    let os = ctx.os.resolve();
    let seams = ctx.process_seams(os);
    let procs = || spectra_host::process::collect_all(&seams, &CollectOptions::default());
    let eval = |p: &str| resolve::eval_symlinks(ctx.fs.as_ref(), p);
    let deadline = Deadline { clock: ctx.clock.as_ref(), end: ctx.clock.now() + timeout };
    let euid = ctx.system.euid();
    let finder = Finder {
        os,
        runner: ctx.runner.as_ref(),
        fs: ctx.fs.as_ref(),
        proc_fs: "",
        is_root: euid == 0,
        uid: euid,
        self_pid: ctx.system.pid(),
        exclude_pid,
        eval_symlinks: &eval,
        procs: &procs,
        deadline: Some(deadline),
    };
    match query {
        Query::Under(dirs) => owner::build_under_report(&finder, dirs).map(Answer::Under).map_err(|e| e.0),
        Query::Target(t) => owner::build_report(&finder, t).map(Answer::Target).map_err(|e| e.0),
    }
}

/// The `owner` command.
pub const COMMAND: Command =
    Command::new("owner", 460, "Who has this? Processes behind a port, an open file, a pid, or working under a directory (--under)", run)
        .interfaces(&[
            Interface::json(120, "owner", "spectra.owner", 1, &["owner", "--json", "[--timeout <duration>]", "<target>"]),
            Interface::json(
                121,
                "owner.under",
                "spectra.owner.under",
                1,
                &["owner", "--under", "--json", "[--timeout <duration>]", "<dir>..."],
            ),
        ]);

/// Go's `runOwner`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let ctx = cli.ctx;
    let cwd = ctx.load.cwd().unwrap_or_default();
    run_with(cli, args, &cwd, &|timeout, q| resolve(ctx, timeout, q))
}

/// Go's `runOwnerWithIO`: `lookup` answers a query within the `--timeout` it is given.
pub fn run_with(cli: &mut Cli<'_>, args: &[String], cwd: &str, lookup: &dyn Fn(Duration, &Query) -> Result<Answer, String>) -> i32 {
    let mut fs = FlagSet::new("spectra owner");
    fs.set_usage(Box::new(|_, out| {
        let _ = out.write_all(USAGE.as_bytes());
    }));
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    let under = fs.bool("under", false, "Treat the arguments as directories and list processes whose cwd is inside them");
    let timeout = fs.duration("timeout", GoDuration(30_000_000_000), "Give up (exit 1) after this long");
    let Ok(pos) = fs.parse_interspersed(args, cli.stderr) else { return EXIT_USAGE };
    if timeout.get().0 <= 0 {
        let _ = writeln!(cli.stderr, "owner: --timeout must be positive");
        return EXIT_USAGE;
    }
    let timeout = Duration::from_nanos(u64::try_from(timeout.get().0).unwrap_or(0));
    let query = if under.get() {
        if pos.is_empty() {
            let _ = cli.stderr.write_all(USAGE.as_bytes());
            return EXIT_USAGE;
        }
        Query::Under(owner::abs_dirs(&pos, cwd))
    } else {
        if pos.len() != 1 {
            let _ = cli.stderr.write_all(USAGE.as_bytes());
            return EXIT_USAGE;
        }
        match owner::parse_target(&pos[0], cwd) {
            Ok(t) => Query::Target(t),
            Err(e) => {
                let _ = writeln!(cli.stderr, "owner: {e}");
                return EXIT_USAGE;
            }
        }
    };
    let res = match lookup(timeout, &query) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "owner: {e}");
            return EXIT_ERROR;
        }
    };
    // BuildReport and BuildUnderReport: the holder list is never null, and the directories fall
    // back to the ones asked about.
    let res = match (res, &query) {
        (Answer::Under(mut r), Query::Under(dirs)) => {
            if r.dirs.is_empty() {
                r.dirs.clone_from(dirs);
            }
            Answer::Under(r)
        }
        (res, _) => res,
    };
    if as_json.get() {
        if let Err(e) = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, &res) {
            let _ = writeln!(cli.stderr, "{e}");
            return EXIT_ERROR;
        }
    } else {
        let _ = match &res {
            Answer::Target(r) => print_owner(cli.stdout, r),
            Answer::Under(r) => print_under(cli.stdout, r),
        };
    }
    res.exit_code()
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

/// Go's `t.Format(time.RFC3339)`: the time in its own zone, without a fraction.
pub(crate) fn rfc3339(t: &GoTime) -> String {
    let full = t.to_string();
    match (full.find('.'), full.rfind(['Z', '+', '-'])) {
        (Some(dot), Some(zone)) if dot < zone => format!("{}{}", &full[..dot], &full[zone..]),
        _ => full,
    }
}

fn print_holder_details(w: &mut dyn Write, h: &Holder) -> std::io::Result<()> {
    if !h.executable.is_empty() {
        writeln!(w, "      exe: {}", h.executable)?;
    }
    if !h.started.is_zero() {
        writeln!(w, "      started: {}", rfc3339(&h.started))?;
    }
    if !h.chain.is_empty() {
        let parts: Vec<String> = h.chain.iter().map(|l| format!("{} ({})", l.command, l.pid)).collect();
        writeln!(w, "      parents: {}", parts.join(" <- "))?;
    }
    Ok(())
}

fn print_under(w: &mut dyn Write, r: &UnderResult) -> std::io::Result<()> {
    let wher = r.dirs.join(", ");
    if r.holders.is_empty() && r.incomplete {
        return writeln!(w, "No visible process is working under {wher}, but some processes could not be read: {}.", r.hint);
    }
    if r.holders.is_empty() {
        writeln!(w, "No process is working under {wher}.")?;
    } else {
        writeln!(w, "Processes working under {wher}:")?;
    }
    for h in &r.holders {
        writeln!(w, "  {}  {}  {}", h.pid, or_dash(&h.user), or_dash(&h.command))?;
        writeln!(w, "      cwd: {}", h.cwd)?;
        print_holder_details(w, h)?;
    }
    if r.incomplete {
        writeln!(w, "Note: result may be incomplete: {}.", r.hint)?;
    }
    Ok(())
}

fn print_owner(w: &mut dyn Write, r: &Report) -> std::io::Result<()> {
    if r.holders.is_empty() {
        if r.incomplete {
            return writeln!(w, "No visible owner of {}, but the result may be incomplete: {}.", r.target.raw, r.hint);
        }
        return writeln!(w, "No owner found for {}.", r.target.raw);
    }
    writeln!(w, "Owners of {}:", r.target.raw)?;
    for h in &r.holders {
        let mut hold = h.hold.clone();
        if !h.mode.is_empty() {
            hold += &format!(" ({})", h.mode);
        }
        if !h.detail.is_empty() {
            hold += &format!(" {}", h.detail);
        }
        writeln!(w, "  {}  {}  {}  {hold}", h.pid, or_dash(&h.user), or_dash(&h.command))?;
        print_holder_details(w, h)?;
    }
    if r.incomplete {
        writeln!(w, "Note: result may be incomplete: {}.", r.hint)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
