//! Periodic snapshots on Linux: a systemd user timer and the oneshot service it starts, in
//! `$XDG_CONFIG_HOME/systemd/user` (`~/.config/systemd/user` when unset). Installing writes both
//! units, then `systemctl --user daemon-reload`, `enable` and `restart` the timer; removing
//! disables and stops it, deletes both units and reloads; status reads `systemctl --user show`.
//!
//! The units go through the same [`Source`] as the launchd plist and `systemctl` through the
//! [`Runner`], so recorded cases and tests touch neither the disk nor systemd. Output and errors
//! follow the launchd path's shape: an inherited `systemctl`'s output passes through, and an
//! error is `systemctl <verb>: <exit error>`.

use std::io;

use spectra_base::proc::Cmd;
use spectra_host::pressure::gopath;

use super::{Seams, exit_text};

/// The timer unit's name.
pub const TIMER_UNIT: &str = "spectra-snapshot.timer";
/// The service unit's name; the timer starts it (same stem, so no `Unit=` is needed).
pub const SERVICE_UNIT: &str = "spectra-snapshot.service";

/// The properties `status` asks for (`systemctl show` prints them in its own order).
const STATUS_PROPERTIES: &str = "LoadState,ActiveState,UnitFileState,NextElapseUSecRealtime,LastTriggerUSec";

/// Where the units live.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub unit_dir: String,
    pub service_path: String,
    pub timer_path: String,
}

/// The user unit directory under `config_home` (`$XDG_CONFIG_HOME`, when set to an absolute
/// path, as systemd requires) or else `$HOME/.config`.
pub fn paths(home: &str, config_home: Option<&str>) -> Paths {
    let config = match config_home {
        Some(c) if c.starts_with('/') => c.to_string(),
        _ => gopath::join(&[home, ".config"]),
    };
    let dir = gopath::join(&[&config, "systemd", "user"]);
    Paths { service_path: gopath::join(&[&dir, SERVICE_UNIT]), timer_path: gopath::join(&[&dir, TIMER_UNIT]), unit_dir: dir }
}

/// `s` as one double-quoted word of an `ExecStart=` line: `\` and `"` escaped, `%` (a
/// specifier) doubled, `$` (variable expansion) doubled, and control characters as `\xNN`, so
/// any executable path reads back as exactly itself.
pub fn quote_exec_word(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            c if c.is_control() && (c as u32) < 0x80 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The oneshot service: runs `<executable> snapshot`; its output goes to the journal.
pub fn service_unit(executable: &str) -> String {
    format!(
        "[Unit]\nDescription=Spectra periodic snapshot\n\n[Service]\nType=oneshot\nExecStart={} snapshot\n",
        quote_exec_word(executable)
    )
}

/// The timer: fires once when started (launchd's `RunAtLoad`), then every `interval_sec`
/// seconds after the service last started (launchd's `StartInterval`).
pub fn timer_unit(interval_sec: i64) -> String {
    format!(
        "[Unit]\nDescription=Spectra periodic snapshot timer\n\n[Timer]\nOnActiveSec=1s\nOnUnitActiveSec={interval_sec}s\n\n[Install]\nWantedBy=timers.target\n"
    )
}

/// Both units as `print-plist` shows them on Linux: each preceded by a `# <path>` line.
pub fn print_units(p: &Paths, executable: &str, interval_sec: i64) -> String {
    format!("# {}\n{}\n# {}\n{}", p.service_path, service_unit(executable), p.timer_path, timer_unit(interval_sec))
}

impl Seams<'_> {
    /// `systemctl --user <args>` with this process's stdout and stderr.
    fn systemctl(&mut self, args: &[&str]) -> Result<(), String> {
        let cmd = Cmd::new("systemctl", std::iter::once("--user").chain(args.iter().copied()));
        let out = self.runner.run(&cmd).map_err(|e| e.to_string())?;
        let _ = self.stdout.write_all(&out.stdout);
        let _ = self.stderr.write_all(&out.stderr);
        if out.exit_code != 0 {
            return Err(exit_text(out.exit_code));
        }
        Ok(())
    }

    fn unit_paths(&self) -> Result<Paths, String> {
        Ok(paths(&self.home()?, self.config_home.as_deref()))
    }
}

/// Writes both units and, unless `no_load`, reloads systemd and enables and (re)starts the
/// timer; returns the timer's path.
pub fn install(s: &mut Seams<'_>, interval_sec: i64, no_load: bool) -> Result<String, String> {
    let exe = s.source.executable().map_err(|e| format!("resolve executable: {e}"))?;
    let p = s.unit_paths()?;
    s.source.mkdir_all(&p.unit_dir, 0o700).map_err(|e| format!("create systemd user unit directory: {e}"))?;
    s.source.write_file(&p.service_path, service_unit(&exe).as_bytes(), 0o644).map_err(|e| format!("write systemd service unit: {e}"))?;
    s.source.write_file(&p.timer_path, timer_unit(interval_sec).as_bytes(), 0o644).map_err(|e| format!("write systemd timer unit: {e}"))?;
    if no_load {
        return Ok(p.timer_path);
    }
    s.systemctl(&["daemon-reload"]).map_err(|e| format!("systemctl daemon-reload: {e}"))?;
    s.systemctl(&["enable", TIMER_UNIT]).map_err(|e| format!("systemctl enable: {e}"))?;
    // `restart` starts a stopped timer and re-arms a running one with the new interval.
    s.systemctl(&["restart", TIMER_UNIT]).map_err(|e| format!("systemctl restart: {e}"))?;
    Ok(p.timer_path)
}

/// Disables and stops the timer, removes both units and reloads; returns the timer's path.
/// A timer systemd does not know, or units already gone, are not errors.
pub fn uninstall(s: &mut Seams<'_>) -> Result<String, String> {
    let p = s.unit_paths()?;
    let _ = s.systemctl(&["disable", "--now", TIMER_UNIT]);
    for (path, what) in [(&p.timer_path, "timer"), (&p.service_path, "service")] {
        match s.source.remove(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(format!("remove systemd {what} unit: {e}")),
            _ => {}
        }
    }
    let _ = s.systemctl(&["daemon-reload"]);
    Ok(p.timer_path)
}

/// `systemctl --user show` of the timer, or `None` when systemd does not know it; a failing
/// `systemctl` (no user manager, say) is an error.
pub fn status(s: &Seams<'_>) -> Result<Option<Vec<u8>>, String> {
    let cmd = Cmd::new("systemctl", ["--user", "show", &format!("--property={STATUS_PROPERTIES}"), "--", TIMER_UNIT]);
    let out = s.runner.run(&cmd).map_err(|e| format!("systemctl show: {e}"))?;
    if out.exit_code != 0 {
        return Err(format!("systemctl show: {}", exit_text(out.exit_code)));
    }
    let not_found = String::from_utf8_lossy(&out.stdout).lines().any(|l| l.trim_end() == "LoadState=not-found");
    Ok((!not_found).then_some(out.stdout))
}

#[cfg(test)]
mod tests;
