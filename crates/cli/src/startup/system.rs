//! `spectra startup disable|enable --scope system` (`cmd/spectra/startup_system.go`): the
//! privileged helper (`ctx.helper`) verifies a third-party launch daemon and returns the plan and
//! a single-use token; spectra prints the plan, confirms on a terminal (`ctx.stdin`) or with
//! `--yes`, then runs the change with the token. Without a helper, or with one too old to have
//! the launchd methods, it prints the `sudo launchctl` commands to run instead.
//!
//! On Linux the same flow changes a system systemd unit through the helper's
//! `helper.systemd.system.*` methods, and the fallback is the `sudo systemctl` command.

use std::io::{BufRead, BufReader, Write};

use spectra_host::helperclient::{HelperError, LaunchdChangeResult, LaunchdPrepareResult, LaunchdState, OUTCOME_ERROR, OUTCOME_MISMATCH};

use super::{EXIT_ERROR, EXIT_OK, EXIT_REFUSED};
use crate::api::Cli;

/// Go's `helperInstallHint`.
const INSTALL_HINT: &str = "The privileged helper can make this change after verifying the daemon: sudo spectra install-helper";
/// Go's `helperUpdateHint`.
const UPDATE_HINT: &str = "The installed privileged helper is too old to make this change; update the helper (spectra install-helper): sudo spectra install-helper";
/// The Linux install hint.
const INSTALL_HINT_LINUX: &str = "The privileged helper can make this change after verifying the unit: sudo spectra install-helper";

/// Go's `startupSystemRequest`.
pub(super) struct Request<'a> {
    pub verb: &'a str,
    pub label: &'a str,
    pub as_json: bool,
    pub yes: bool,
    /// A systemd unit (Linux) rather than a launch daemon.
    pub systemd: bool,
}

/// Go's `runStartupSystemChange`: running as root still goes through the helper, so every change
/// is audited in one place.
pub(super) fn run(cli: &mut Cli<'_>, req: &Request<'_>) -> i32 {
    let helper = std::sync::Arc::clone(&cli.ctx.helper);
    let prepared =
        if req.systemd { helper.systemd_system_prepare(req.label, req.verb) } else { helper.launchd_system_prepare(req.label, req.verb) };
    let prep = match prepared {
        Ok(p) => p,
        Err(e) if e.is_unavailable() && req.systemd => return fallback_linux(cli, req, INSTALL_HINT_LINUX),
        Err(e) if e.is_method_not_found() && req.systemd => return fallback_linux(cli, req, UPDATE_HINT),
        Err(e) if e.is_unavailable() => return fallback(cli, req, INSTALL_HINT),
        Err(e) if e.is_method_not_found() => return fallback(cli, req, UPDATE_HINT),
        Err(e) => return change_failed(cli, req, &e),
    };
    if prep.refused {
        if req.as_json {
            let _ = super::write_json(cli, &prep);
        } else {
            let _ = write_refusal(cli.stdout, &prep.message, &prep.suggested);
        }
        return EXIT_REFUSED;
    }
    // With --json the plan and prompt go to stderr so stdout stays one object.
    let plan = if req.systemd { write_unit_plan } else { write_plan };
    let ok = if req.as_json {
        let _ = plan(cli.stderr, &prep);
        confirm(cli, req, true)
    } else {
        let _ = plan(cli.stdout, &prep);
        confirm(cli, req, false)
    };
    if !ok {
        return EXIT_REFUSED;
    }
    let changed =
        if req.systemd { helper.systemd_system_change(req.verb, &prep.token) } else { helper.launchd_system_change(req.verb, &prep.token) };
    let res = match changed {
        Ok(r) => r,
        Err(e) => return change_failed(cli, req, &e),
    };
    if req.as_json {
        let code = super::write_json(cli, &res);
        if code != EXIT_OK {
            return code;
        }
    } else {
        let state = if req.systemd { unit_state_text } else { state_text };
        let _ = write_change_with(cli.stdout, &res, state);
    }
    exit(cli, req, &res)
}

fn change_failed(cli: &mut Cli<'_>, req: &Request<'_>, e: &HelperError) -> i32 {
    if e.is_rate_limited() {
        let _ = writeln!(cli.stderr, "startup {}: too many changes; try again later ({e})", req.verb);
    } else {
        let _ = writeln!(cli.stderr, "startup {}: {e}", req.verb);
    }
    EXIT_ERROR
}

/// Go's `systemChangeExit`.
fn exit(cli: &mut Cli<'_>, req: &Request<'_>, res: &LaunchdChangeResult) -> i32 {
    if res.refused {
        return EXIT_REFUSED;
    }
    if res.outcome == OUTCOME_ERROR {
        let _ = writeln!(cli.stderr, "startup {}: {}", req.verb, res.message);
        return EXIT_ERROR;
    }
    if !res.mismatch.is_empty() || res.outcome == OUTCOME_MISMATCH {
        let _ = writeln!(cli.stderr, "startup {}: {} did not take effect: {}", req.verb, req.label, res.mismatch);
        return EXIT_ERROR;
    }
    EXIT_OK
}

/// Go's `confirmSystemChange`: y/N on a terminal; without one, `--yes` is required. A declined
/// or unconfirmed change leaves the token unused. The prompt goes to stderr with `--json`.
fn confirm(cli: &mut Cli<'_>, req: &Request<'_>, prompt_on_stderr: bool) -> bool {
    if req.yes {
        return true;
    }
    if !cli.ctx.stdin.is_terminal() {
        let _ = writeln!(cli.stderr, "startup {}: not changed: confirmation needs a terminal; pass --yes to confirm without one", req.verb);
        return false;
    }
    let mut verb = req.verb.to_string();
    if let Some(first) = verb.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    let w: &mut dyn Write = if prompt_on_stderr { &mut *cli.stderr } else { &mut *cli.stdout };
    let _ = write!(w, "{verb} {} for all users? [y/N] ", req.label);
    let _ = w.flush();
    // Go's bufio.Reader.ReadString('\n'): the line, or what was there before the input ended.
    let mut line = Vec::new();
    let _ = BufReader::new(cli.ctx.stdin.reader()).read_until(b'\n', &mut line);
    if matches!(String::from_utf8_lossy(&line).trim().to_lowercase().as_str(), "y" | "yes") {
        return true;
    }
    let _ = writeln!(w, "Not changed.");
    false
}

/// Go's `startupSystemFallback`: the system-scope refusal with the `sudo launchctl` commands, and
/// `hint`.
fn fallback(cli: &mut Cli<'_>, req: &Request<'_>, hint: &str) -> i32 {
    let (res, err) = spectra_macos::startup::system_scope_refusal(
        &super::deps(cli.ctx),
        &spectra_macos::startup::Options::default(),
        req.verb,
        req.label,
    );
    if let Some(e) = err {
        let _ = writeln!(cli.stderr, "startup {}: {e}", req.verb);
        return EXIT_ERROR;
    }
    if req.as_json {
        let _ = super::write_json(cli, &res);
        let _ = writeln!(cli.stderr, "{hint}");
        return EXIT_REFUSED;
    }
    let _ = super::write_change(cli.stdout, &res);
    let _ = writeln!(cli.stdout, "{hint}");
    EXIT_REFUSED
}

/// The Linux fallback: the system-unit refusal with the `sudo systemctl` command, and `hint`.
fn fallback_linux(cli: &mut Cli<'_>, req: &Request<'_>, hint: &str) -> i32 {
    let (res, err) = spectra_macos::startup::systemd::change(&super::deps(cli.ctx), req.verb, req.label, "system");
    if let Some(e) = err {
        let _ = writeln!(cli.stderr, "startup {}: {e}", req.verb);
        return EXIT_ERROR;
    }
    let refused = res.refused;
    if req.as_json {
        let _ = super::write_json(cli, &res);
        if refused {
            let _ = writeln!(cli.stderr, "{hint}");
        }
    } else {
        let _ = super::write_change(cli.stdout, &res);
        if refused && res.reason == spectra_macos::startup::REFUSE_SYSTEM {
            let _ = writeln!(cli.stdout, "{hint}");
        }
    }
    if refused { EXIT_REFUSED } else { EXIT_ERROR }
}

/// Go's `printRefusal`.
fn write_refusal(w: &mut dyn Write, msg: &str, suggested: &[String]) -> std::io::Result<()> {
    writeln!(w, "Not changed: {msg}")?;
    for c in suggested {
        writeln!(w, "  {c}")?;
    }
    Ok(())
}

/// Go's `printSystemPlan`.
pub fn write_plan(w: &mut dyn Write, p: &LaunchdPrepareResult) -> std::io::Result<()> {
    writeln!(w, "System launch daemon {}", p.label)?;
    if let Some(t) = &p.target {
        writeln!(w, "  plist:   {} (sha256 {})", t.plist_path, t.plist_sha256)?;
        writeln!(w, "  program: {}", t.program)?;
        writeln!(w, "  bundle:  {} ({})", t.bundle_path, t.bundle_id)?;
        writeln!(w, "  team id: {}", t.team_id)?;
    }
    if let Some(b) = &p.before {
        writeln!(w, "  now:     {}", state_text(b))?;
    }
    writeln!(w, "Will run:")?;
    for argv in &p.planned {
        writeln!(w, "  {}", argv.join(" "))?;
    }
    Ok(())
}

/// The plan for a system systemd unit.
pub fn write_unit_plan(w: &mut dyn Write, p: &LaunchdPrepareResult) -> std::io::Result<()> {
    writeln!(w, "System unit {}", p.label)?;
    if let Some(t) = &p.target {
        writeln!(w, "  unit file: {} (sha256 {})", t.plist_path, t.plist_sha256)?;
        if !t.program.is_empty() {
            writeln!(w, "  program:   {}", t.program)?;
        }
    }
    if let Some(b) = &p.before {
        writeln!(w, "  now:       {}", unit_state_text(b))?;
    }
    writeln!(w, "Will run:")?;
    for argv in &p.planned {
        writeln!(w, "  {}", argv.join(" "))?;
    }
    Ok(())
}

/// A systemd unit's state: its unit file state, then whether it is active and its pid.
pub fn unit_state_text(s: &LaunchdState) -> String {
    let mut state = if s.disabled { "disabled" } else { "enabled" }.to_string();
    if s.running && s.pid > 0 {
        state.push_str(&format!(",active (pid {})", s.pid));
    } else if s.loaded {
        state.push_str(",active");
    } else {
        state.push_str(",inactive");
    }
    state
}

/// Go's `printSystemChange`.
pub fn write_change(w: &mut dyn Write, res: &LaunchdChangeResult) -> std::io::Result<()> {
    write_change_with(w, res, state_text)
}

/// [`write_change`] with the state wording of a launch daemon or a systemd unit.
fn write_change_with(w: &mut dyn Write, res: &LaunchdChangeResult, state_text: fn(&LaunchdState) -> String) -> std::io::Result<()> {
    if res.refused {
        return write_refusal(w, &res.message, &res.suggested);
    }
    for c in res.commands.iter().flatten() {
        writeln!(w, "ran: {} (exit {}) via {}", c.argv.join(" "), c.exit_code, res.via)?;
        if !c.stderr.is_empty() {
            writeln!(w, "     {}", c.stderr)?;
        }
    }
    for argv in &res.skipped {
        writeln!(w, "skipped: {}", argv.join(" "))?;
    }
    if !res.message.is_empty() {
        writeln!(w, "note: {}", res.message)?;
    }
    for c in &res.suggested {
        writeln!(w, "  {c}")?;
    }
    if let Some(a) = &res.after {
        writeln!(w, "{} is now {}", res.label, state_text(a))?;
    }
    Ok(())
}

/// Go's `launchdStateText`: loaded and running are said separately, since enable loads a job and
/// an on-demand job does not run until something triggers it.
pub fn state_text(s: &LaunchdState) -> String {
    let mut state = if s.disabled { "disabled" } else { "enabled" }.to_string();
    if s.running && s.pid > 0 {
        state.push_str(&format!(",loaded,running (pid {})", s.pid));
    } else if s.running {
        state.push_str(",loaded,running");
    } else if s.loaded {
        state.push_str(",loaded,not running");
    } else {
        state.push_str(",not loaded");
    }
    state
}
