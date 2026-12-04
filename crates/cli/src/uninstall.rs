//! `spectra uninstall` (`cmd/spectra/uninstall.go`): `plan` lists, read-only, the bundle and
//! every file tied to it; `apply --plan` acts only on a plan file's items and moves the user's own
//! files into one new Trash folder, printing a command for everything it will not touch. The
//! filesystem, groups and process table come from `ctx.uninstall`, tools from `ctx.runner`.

use std::io::Write;

use serde::Serialize;
use spectra_base::gojson::Encoder;
use spectra_macos::uninstall::{self, ApplyOptions, ApplyResult, Item, Options, PLAN_SCHEMA, Plan, action, plan_json};

use crate::api::{Cli, Ctx};
use crate::command::{Command, Interface};
use crate::flags::FlagSet;

const USAGE: &str = "Usage:
  spectra uninstall plan <path/to/App.app | bundle id> [-json]
  spectra uninstall apply --plan <plan.json> [-json] [--dry-run] [--quit]
                          [--include-low-confidence] [--data-only] [--leftovers]

plan is read-only: it lists the bundle and every file tied to it by bundle id,
declared helper ids, app-group entitlements, launchd jobs or pkgutil receipts,
with size, owner and whether you can move it. Save it with -json.

apply acts only on the items in a plan file. It re-checks each item, skips any
that drifted or are gone, refuses while the app runs (--quit sends SIGTERM and
waits up to 10s), moves the bundle into a new folder in the Trash, then boots
out your own launch agents, then moves your own items into the same folder.
If the bundle will not move, nothing is booted out. It never deletes and never
touches root-owned, shared or receipt-installed items: those are printed with
a command you can run yourself.

  --data-only  move the app's data even though the bundle cannot be moved
               (root-owned, or a move that fails); without it apply stops
  --leftovers  the bundle is gone: move only exact <location>/<bundle id>
               folders; refused for com.apple.* ids, ids of fewer than three
               segments, an installed app's id, or when Spotlight is down

Exit codes: 0 ok, 1 error or refused, 2 usage, 3 apply left items needing root
or failed to move some.
";

/// Runs `f` with the uninstall options for `ctx` (Go's `DefaultOptions`, from the seams).
fn with_options<T>(ctx: &Ctx, f: impl FnOnce(&Options<'_>) -> T) -> T {
    let source = ctx.uninstall.as_ref();
    let procs = || source.processes();
    let cwd = || ctx.load.cwd();
    let opts = Options {
        // Go's os.UserHomeDir, whose error DefaultOptions ignores.
        home: ctx.env.var("HOME").unwrap_or_default(),
        trash: String::new(),
        app_roots: None,
        user_library: String::new(),
        system_library: String::new(),
        receipts: String::new(),
        system_roots: None,
        system_app_roots: None,
        uid: ctx.system.uid(),
        gids: source.gids(),
        runner: ctx.runner.as_ref(),
        fs: source.fs(),
        procs: &procs,
        clock: ctx.clock.as_ref(),
        sleeper: ctx.sleeper.as_ref(),
        cwd: &cwd,
        self_pid: ctx.system.pid(),
        os: ctx.os,
    };
    f(&opts)
}

/// [`crate::uninstall::plan`].
pub fn plan(ctx: &Ctx, target: &str) -> Result<Plan, uninstall::Error> {
    with_options(ctx, |o| uninstall::build_plan(o, target))
}

/// [`crate::uninstall::apply`].
pub fn apply(ctx: &Ctx, plan: &Plan, ao: ApplyOptions) -> (ApplyResult, Option<uninstall::Error>) {
    with_options(ctx, |o| uninstall::apply(o, plan, ao))
}

/// The `uninstall` command.
pub const COMMAND: Command = Command::new(
    "uninstall",
    230,
    "Plan (read-only) and apply a conservative app uninstall that moves only your own files to the Trash",
    run,
)
.macos_only("app uninstall", "")
.interfaces(&[
    Interface::json(180, "uninstall.plan", "spectra.uninstall.plan", 1, &["uninstall", "plan", "--json", "<app_path|bundle_id>"]),
    Interface::json(
        181,
        "uninstall.apply",
        "spectra.uninstall.apply",
        1,
        &[
            "uninstall",
            "apply",
            "--plan",
            "<plan_file>",
            "--json",
            "[--dry-run]",
            "[--quit]",
            "[--include-low-confidence]",
            "[--data-only]",
            "[--leftovers]",
        ],
    ),
]);

/// Go's `runUninstallWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(first) = args.first() else {
        let _ = cli.stderr.write_all(USAGE.as_bytes());
        return 2;
    };
    match first.as_str() {
        "plan" => run_plan(cli, &args[1..]),
        "apply" => run_apply(cli, &args[1..]),
        "-h" | "--help" | "help" => {
            let _ = cli.stdout.write_all(USAGE.as_bytes());
            0
        }
        other => {
            let _ = write!(cli.stderr, "spectra uninstall: unknown subcommand {}\n{USAGE}", crate::flags::goconv::quote(other));
            2
        }
    }
}

fn flag_set(name: &str) -> FlagSet {
    let mut fs = FlagSet::new(name);
    fs.set_usage(Box::new(|_, out| {
        let _ = out.write_all(USAGE.as_bytes());
    }));
    fs
}

/// Go's `writeJSON`: indented, HTML escaped, one trailing newline.
fn write_json<T: Serialize>(out: &mut dyn Write, v: &T) -> Result<(), String> {
    Encoder { indent: true, escape_html: true }.encode(out, v).map_err(|e| e.to_string())
}

fn write_text(out: &mut dyn Write, text: &str) -> Result<(), String> {
    out.write_all(text.as_bytes()).map_err(|e| e.to_string())
}

fn run_plan(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = flag_set("spectra uninstall plan");
    let as_json = fs.bool("json", false, "Emit the plan as JSON (the input for apply)");
    let Ok(pos) = fs.parse_interspersed(args, cli.stderr) else { return 2 };
    if pos.len() != 1 {
        let _ = writeln!(cli.stderr, "spectra uninstall plan: expected one app path or bundle id");
        return 2;
    }
    let plan = match plan(cli.ctx, &pos[0]) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(cli.stderr, "spectra uninstall plan: {e}");
            return 1;
        }
    };
    let written = if as_json.get() { write_json(cli.stdout, &plan) } else { write_text(cli.stdout, &plan_text(&plan)) };
    if let Err(e) = written {
        let _ = writeln!(cli.stderr, "spectra uninstall plan: write output: {e}");
        return 1;
    }
    0
}

/// Go's `applyJSON`: the result with the apply error beside it.
#[derive(Serialize)]
pub(crate) struct ApplyJson<'a> {
    #[serde(flatten)]
    pub(crate) result: &'a ApplyResult,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) error: String,
}

fn run_apply(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = flag_set("spectra uninstall apply");
    let plan_path = fs.string("plan", "", "Plan file written by `spectra uninstall plan -json`");
    let as_json = fs.bool("json", false, "Emit the result as JSON");
    let dry = fs.bool("dry-run", false, "Print what would happen and change nothing");
    let quit = fs.bool("quit", false, "Send SIGTERM to the app's processes and wait up to 10s");
    let low = fs.bool("include-low-confidence", false, "Also move name-only (low confidence) matches");
    let data_only = fs.bool("data-only", false, "Move the app's data even when the bundle cannot be moved");
    let leftovers = fs.bool("leftovers", false, "The bundle is gone: move only exact <location>/<bundle id> folders");
    let Ok(pos) = fs.parse_interspersed(args, cli.stderr) else { return 2 };
    if !pos.is_empty() || plan_path.get().is_empty() {
        let _ = writeln!(cli.stderr, "spectra uninstall apply: --plan <file> is required and takes no positional arguments");
        return 2;
    }
    let plan = match read_plan(cli.ctx, &plan_path.get()) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(cli.stderr, "spectra uninstall apply: {e}");
            return 1;
        }
    };
    let ao = ApplyOptions {
        dry_run: dry.get(),
        quit: quit.get(),
        include_low_confidence: low.get(),
        data_only: data_only.get(),
        leftovers: leftovers.get(),
    };
    let (res, apply_err) = apply(cli.ctx, &plan, ao);
    let written = if as_json.get() {
        let error = apply_err.as_ref().map(ToString::to_string).unwrap_or_default();
        write_json(cli.stdout, &ApplyJson { result: &res, error })
    } else {
        write_text(cli.stdout, &result_text(&res))
    };
    if let Err(e) = written {
        let _ = writeln!(cli.stderr, "spectra uninstall apply: write output: {e}");
        return 1;
    }
    if let Some(e) = apply_err {
        let _ = writeln!(cli.stderr, "spectra uninstall apply: {e}");
        return 1;
    }
    let move_failures = res.skipped.iter().filter(|s| s.reason.starts_with("move failed:")).count();
    let bootout_failures = res.bootouts.iter().filter(|b| b.failed).count();
    if !res.needs_root.is_empty() || move_failures > 0 || bootout_failures > 0 {
        return 3;
    }
    0
}

/// Go's `readUninstallPlan`: the file through `ctx.fs`, decoded as Go's `json.Unmarshal` does.
fn read_plan(ctx: &Ctx, path: &str) -> Result<Plan, String> {
    let clean = spectra_host::pressure::gopath::clean(path);
    let data = ctx.fs.read(std::path::Path::new(&clean)).map_err(|e| {
        let op = if e.raw_os_error() == Some(21) { "read" } else { "open" };
        format!("read plan: {}", spectra_host::goerr::path_error(op, &clean, &e))
    })?;
    let plan = plan_json::decode_plan(&data).map_err(|e| format!("parse plan {path}: {e}"))?;
    if plan.schema != PLAN_SCHEMA {
        return Err(format!("not an uninstall plan file (schema {})", plan.schema));
    }
    Ok(plan)
}

/// Go's `humanSizeUint`.
fn human_size_uint(n: u64) -> String {
    const K: u64 = 1024;
    if n >= K * K * K {
        format!("{:.1} GB", n as f64 / (K * K * K) as f64)
    } else if n >= K * K {
        format!("{:.0} MB", n as f64 / (K * K) as f64)
    } else if n >= K {
        format!("{:.0} KB", n as f64 / K as f64)
    } else {
        format!("{n} B")
    }
}

/// Go's `writeUninstallPlan`.
pub fn plan_text(p: &Plan) -> String {
    let mut w = format!("{} ({}) {}\n{}\n", p.app.name, p.app.bundle_id, p.app.version, p.app.path);
    if !p.app.team_id.is_empty() {
        w.push_str(&format!("team id {}\n", p.app.team_id));
    }
    for pr in &p.processes {
        w.push_str(&format!("running  pid {}  {}\n", pr.pid, pr.name));
    }
    for l in &p.launchd_labels {
        w.push_str(&format!("launchd  {l}\n"));
    }
    for warning in &p.warnings {
        w.push_str(&format!("warning: {warning}\n"));
    }
    for (act, title) in [
        (action::TRASH, "Moved to the Trash by apply"),
        (action::NEEDS_ROOT, "Needs root (apply prints the command, never runs it)"),
        (action::REPORT_ONLY, "Reported only (shared, receipt-installed or low confidence)"),
    ] {
        plan_section(&mut w, &p.items, act, title);
    }
    w.push_str(&format!(
        "\nSave with: spectra uninstall plan -json {} > plan.json\nThen:      spectra uninstall apply --plan plan.json --dry-run\n",
        shell_arg(&p.app.path)
    ));
    w
}

/// Go's `writePlanSection`.
fn plan_section(w: &mut String, items: &[Item], act: &str, title: &str) {
    let section: Vec<&Item> = items.iter().filter(|it| it.action == act).collect();
    if section.is_empty() {
        return;
    }
    let total = section.iter().fold(0u64, |t, it| t.wrapping_add(it.size_bytes));
    w.push_str(&format!("\n{title}: {} items, {}\n", section.len(), human_size_uint(total)));
    for it in section {
        w.push_str(&format!("  {:<17} {:>9}  {}  [{}]\n", it.kind, human_size_uint(it.size_bytes), it.path, it.reason));
        if !it.note.is_empty() {
            w.push_str(&format!("      {}\n", it.note));
        }
        if !it.command.is_empty() {
            w.push_str(&format!("      {}\n", it.command));
        }
    }
}

/// Go's `writeUninstallResult`.
pub fn result_text(r: &ApplyResult) -> String {
    let mut w = String::new();
    let mut verb = "moved";
    if r.dry_run {
        verb = "would move";
        w.push_str("dry run: nothing was changed\n");
    }
    for p in &r.running {
        w.push_str(&format!("running   pid {}  {}\n", p.pid, p.name));
    }
    for p in &r.terminated {
        w.push_str(&format!("SIGTERM   pid {}  {}\n", p.pid, p.name));
    }
    if r.leftovers {
        w.push_str("leftovers: the bundle is gone; only exact bundle-id folders are acted on\n");
    }
    for b in &r.bootouts {
        w.push_str(&format!("bootout   {} {}\n", b.target, b.error));
    }
    for p in &r.relaunched {
        w.push_str(&format!("relaunched pid {}  {}\n", p.pid, p.name));
    }
    if !r.trash_dir.is_empty() {
        w.push_str(&format!("trash folder {}\n", r.trash_dir));
    }
    for m in &r.moved {
        w.push_str(&format!("{verb} {} -> {}\n", m.path, m.to));
    }
    for s in &r.skipped {
        w.push_str(&format!("skipped   {} ({})\n", s.path, s.reason));
    }
    for n in &r.needs_root {
        let cmd = if n.command.is_empty() { "(covered by the command above)" } else { n.command.as_str() };
        w.push_str(&format!("needs root {}\n    {cmd}\n", n.path));
    }
    w
}

/// Go's `shellArg`.
fn shell_arg(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests;
