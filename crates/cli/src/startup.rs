//! `spectra startup` (`cmd/spectra/startup.go`): what launches at login or boot, and disabling
//! or enabling user launch agents with launchctl. Plists, bundles and the BTM store are read
//! through `ctx.fs`; `launchctl`, `sfltool`, `dscl` and `codesign` run through `ctx.runner`; who
//! runs it comes from `ctx.accounts`. `--scope system` changes go through the privileged helper
//! in Go and are not ported yet. macOS only; the dispatch gate answers elsewhere.

use std::io::{self, Write};

use serde::Serialize;
use spectra_base::gojson::Encoder;
use spectra_base::hostos::Unsupported;
use spectra_macos::startup::{self, ChangeResult, Deps, Item, Report};

use crate::api::{Cli, Ctx};
use crate::flags::FlagSet;
use crate::process::truncate;

const EXIT_OK: i32 = 0;
const EXIT_ERROR: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_REFUSED: i32 = 3;

/// Go's `startupUsage`.
pub const USAGE: &str = "usage: spectra startup [list] [--json] [--scope user|system|all] [--include-apple]
       spectra startup disable <label> [--scope user|system] [--yes] [--json]
       spectra startup enable <label> [--scope user|system] [--yes] [--json]

What launches at login or boot, one row per item, merged from:
  launchd plists   ~/Library/LaunchAgents (user), /Library/LaunchAgents and
                   /Library/LaunchDaemons (system); /System/Library with --include-apple
  launchctl        print-disabled overrides and loaded/running state (read-only)
  BTM              Login Items from sfltool dumpbtm, only when run as root
                   (otherwise it asks for administrator authorization)

disable and enable change user-scope launchd items with launchctl
disable/bootout and enable/bootstrap. Apple (com.apple.*) items, and labels
defined by more than one plist or under /System, are refused with the command
to run yourself; BTM-only login items are changed in System Settings >
General > Login Items.

With --scope system they change a third-party launch daemon in
/Library/LaunchDaemons through the privileged helper (sudo spectra
install-helper), for administrators only. The helper verifies the daemon,
spectra prints the target and the exact commands, and asks for confirmation
on a terminal; --yes confirms without asking and is required without a
terminal. Without the helper, the sudo launchctl commands are printed.

Exit codes: 0 ok, 1 error (or the re-read state does not match the change),
2 usage, 3 refused.
";

/// What [`crate::api::startup`] lists (the flags of `spectra startup list`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// `user`, `system` or `all`.
    pub scope: String,
    /// Also read `/System/Library/LaunchAgents` and `LaunchDaemons`.
    pub include_apple: bool,
}

fn deps(ctx: &Ctx) -> Deps<'_> {
    Deps {
        os: ctx.os,
        fs: std::sync::Arc::clone(&ctx.fs),
        runner: std::sync::Arc::clone(&ctx.runner),
        env: ctx.env.as_ref(),
        clock: ctx.clock.as_ref(),
        accounts: ctx.accounts.as_ref(),
    }
}

/// Lists the startup items (Go's `startup.List`).
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Report, Unsupported> {
    startup::list(
        &deps(ctx),
        &startup::Options { scope: opts.scope.clone(), include_apple: opts.include_apple, ..startup::Options::default() },
    )
}

/// Disables (`enable` false) or enables a user-scope launchd item (Go's `startup.Disable` and
/// `startup.Enable`); `Err` beside the result is the text Go prints after `startup <verb>: `.
pub fn change(ctx: &Ctx, enable: bool, label: &str, scope: &str) -> (ChangeResult, Option<String>) {
    let d = deps(ctx);
    let opts = startup::Options::default();
    if enable { startup::enable(&d, &opts, label, scope) } else { startup::disable(&d, &opts, label, scope) }
}

/// Go's `runStartupWith`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let (verb, rest) = match args.first() {
        Some(a) if !a.starts_with('-') => (a.as_str(), &args[1..]),
        _ => ("list", args),
    };
    match verb {
        "list" => run_list(cli, rest),
        "disable" | "enable" => run_change(cli, verb, rest),
        "help" => {
            let _ = write!(cli.stdout, "{USAGE}");
            EXIT_OK
        }
        _ => {
            let _ = writeln!(cli.stderr, "startup: unknown subcommand {}", crate::flags::goconv::quote(verb));
            let _ = write!(cli.stderr, "{USAGE}");
            EXIT_USAGE
        }
    }
}

fn flags(name: &str) -> FlagSet {
    let mut fs = FlagSet::new(format!("spectra startup {name}"));
    fs.set_usage(Box::new(|_, w: &mut dyn Write| {
        let _ = write!(w, "{USAGE}");
    }));
    fs
}

fn run_list(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = flags("list");
    let as_json = fs.bool("json", false, "Emit JSON");
    let scope = fs.string("scope", "all", "Scope: user, system, or all");
    let apple = fs.bool("include-apple", false, "Also read /System/Library/LaunchAgents and LaunchDaemons");
    if fs.parse(args, cli.stderr).is_err() {
        return EXIT_USAGE;
    }
    if fs.narg() != 0 || !matches!(scope.get().as_str(), "user" | "system" | "all") {
        fs.usage(cli.stderr);
        return EXIT_USAGE;
    }
    let rep = match crate::api::startup(cli.ctx, Options { scope: scope.get(), include_apple: apple.get() }) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "startup: {e}");
            return EXIT_ERROR;
        }
    };
    if as_json.get() {
        return write_json(cli, &rep);
    }
    let _ = write_report(cli.stdout, &rep);
    EXIT_OK
}

fn run_change(cli: &mut Cli<'_>, verb: &str, args: &[String]) -> i32 {
    let mut fs = flags(verb);
    let as_json = fs.bool("json", false, "Emit JSON");
    let scope = fs.string("scope", "user", "Scope: user, or system through the privileged helper");
    let _yes = fs.bool("yes", false, "With --scope system: confirm without asking");
    if fs.parse(args, cli.stderr).is_err() {
        return EXIT_USAGE;
    }
    // Flags may follow the label: spectra startup disable <label> --json.
    if fs.narg() < 1 {
        fs.usage(cli.stderr);
        return EXIT_USAGE;
    }
    let label = fs.arg(0).to_string();
    let rest = fs.args()[1..].to_vec();
    if fs.parse(&rest, cli.stderr).is_err() || fs.narg() != 0 || label.is_empty() {
        fs.usage(cli.stderr);
        return EXIT_USAGE;
    }
    if scope.get() == "system" {
        // Go hands system-scope changes to the privileged helper (wave 8).
        return crate::dispatch::not_yet_ported(cli, &format!("startup {verb} --scope system"));
    }
    let (res, err) = crate::api::startup_change(cli.ctx, verb == "enable", &label, &scope.get());
    if as_json.get() {
        let code = write_json(cli, &res);
        if code != EXIT_OK {
            return code;
        }
    } else {
        let _ = write_change(cli.stdout, &res);
    }
    if let Some(e) = err {
        let _ = writeln!(cli.stderr, "startup {verb}: {e}");
        return EXIT_ERROR;
    }
    if res.refused {
        return EXIT_REFUSED;
    }
    if !res.mismatch.is_empty() {
        let _ = writeln!(cli.stderr, "startup {verb}: {label} did not take effect: {}", res.mismatch);
        return EXIT_ERROR;
    }
    EXIT_OK
}

fn write_json<T: Serialize>(cli: &mut Cli<'_>, v: &T) -> i32 {
    if let Err(e) = (Encoder { indent: true, escape_html: true }).encode(&mut *cli.stdout, v) {
        let _ = writeln!(cli.stderr, "{e}");
        return EXIT_ERROR;
    }
    EXIT_OK
}

/// Go's `printStartup`.
pub fn write_report(w: &mut dyn Write, rep: &Report) -> io::Result<()> {
    writeln!(w, "=== Startup items ({}) ===", rep.items.len())?;
    writeln!(w, "  {:<6}  {:<13}  {:<44}  {:<10}  {:<16}  {:>7}  OWNER", "SCOPE", "KIND", "LABEL", "TRIGGER", "STATE", "PID")?;
    for it in &rep.items {
        let pid = if it.running { it.pid.to_string() } else { "-".to_string() };
        writeln!(
            w,
            "  {:<6}  {:<13}  {:<44}  {:<10}  {:<16}  {pid:>7}  {}",
            it.scope.as_str(),
            it.kind,
            truncate(&it.label, 44),
            it.trigger,
            state(it),
            owner(it)
        )?;
        if !it.duplicate_of.is_empty() {
            writeln!(w, "          duplicate label: {}, also in {}", it.plist_path, it.duplicate_of.join(", "))?;
        }
    }
    writeln!(w, "Sources:")?;
    for s in &rep.sources {
        let mut line = format!("  {:<26} {}", s.name, s.status);
        if !s.detail.is_empty() {
            line.push_str(": ");
            line.push_str(&s.detail);
        }
        writeln!(w, "{line}")?;
    }
    for e in &rep.errors {
        writeln!(w, "Skipped {}: {}", e.path, e.error)?;
    }
    Ok(())
}

/// Go's `startupState`.
fn state(it: &Item) -> String {
    let mut state = if it.disabled { "disabled" } else { "enabled" }.to_string();
    if it.running {
        state.push_str(",running");
    } else if it.loaded {
        state.push_str(",loaded");
    }
    state
}

/// Go's `startupOwner`.
fn owner(it: &Item) -> String {
    let Some(o) = &it.owner else { return "-".into() };
    let mut name = if o.app.is_empty() { o.developer.clone() } else { o.app.clone() };
    if !o.team_id.is_empty() {
        name.push_str(&format!(" ({})", o.team_id));
    }
    name.trim().to_string()
}

/// Go's `printStartupChange`.
pub fn write_change(w: &mut dyn Write, res: &ChangeResult) -> io::Result<()> {
    if res.refused {
        writeln!(w, "Not changed: {}", res.message)?;
        for c in &res.suggested {
            writeln!(w, "  {c}")?;
        }
        return Ok(());
    }
    for c in &res.commands {
        writeln!(w, "ran: {} (exit {})", c.argv.join(" "), c.exit_code)?;
        if !c.stderr.is_empty() {
            writeln!(w, "     {}", c.stderr)?;
        }
    }
    if !res.message.is_empty() {
        writeln!(w, "note: {}", res.message)?;
    }
    if let Some(a) = &res.after {
        writeln!(w, "{} is now {}", res.label, state(a))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use spectra_base::hostos::Kind;

    use crate::api::Ctx;
    use crate::dispatch::EXIT_NOT_PORTED;

    fn run(args: &[&str]) -> (i32, String, String) {
        let ctx = Ctx { os: Kind::Darwin, ..Ctx::system("test") };
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = crate::run(&args, &ctx, &mut out, &mut err);
        (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
    }

    // System-scope changes go through Go's privileged helper (wave 8): not ported, and nothing
    // runs or prints on stdout, after the flags parse as Go's do.
    #[test]
    fn system_scope_changes_are_not_ported() {
        for verb in ["disable", "enable"] {
            let (code, out, err) = run(&["startup", verb, "com.example.d", "--scope", "system", "--yes"]);
            assert_eq!((code, out.as_str()), (EXIT_NOT_PORTED, ""));
            assert_eq!(
                err,
                format!(
                    "spectra startup {verb} --scope system: not yet ported to the Rust build; use the Go build of spectra for this command\n"
                )
            );
        }
        assert_eq!(run(&["startup", "disable", "--scope", "system"]).0, 2, "usage errors come first, as in Go");
    }
}
