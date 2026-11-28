//! `launchctl print-disabled <domain>` and `launchctl print <domain>` (Go's
//! `startup/launchctl.go`).

use std::collections::HashMap;

/// One row of the services table of `launchctl print <domain>`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceState {
    pub pid: i64,
    pub last_exit: String,
}

/// Label to disabled from `launchctl print-disabled <domain>`: `"label" => state` lines, where
/// current macOS prints disabled/enabled and older releases true/false (true is disabled).
pub fn parse_print_disabled(out: &[u8]) -> HashMap<String, bool> {
    let mut got = HashMap::new();
    for line in String::from_utf8_lossy(out).split('\n') {
        let Some((label, state)) = line.trim().split_once("=>") else { continue };
        let label = label.trim();
        if label.len() < 2 || !label.starts_with('"') || !label.ends_with('"') {
            continue;
        }
        let label = &label[1..label.len() - 1];
        match state.trim() {
            "disabled" | "true" => got.insert(label.to_string(), true),
            "enabled" | "false" => got.insert(label.to_string(), false),
            _ => None,
        };
    }
    got
}

/// The `services = { ... }` table of `launchctl print gui/<uid>` or `launchctl print system`:
/// every loaded job as `pid last-exit label`, pid 0 when not running.
pub fn parse_domain_services(out: &[u8]) -> HashMap<String, ServiceState> {
    let mut got = HashMap::new();
    let mut inside = false;
    for line in String::from_utf8_lossy(out).split('\n') {
        let trimmed = line.trim();
        if !inside {
            inside = trimmed == "services = {";
            continue;
        }
        if trimmed == "}" {
            break;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let Some(pid) = go_atoi(fields[0]) else { continue };
        let last_exit = if fields[1] == "-" { String::new() } else { fields[1].to_string() };
        got.insert(fields[2..].join(" "), ServiceState { pid, last_exit });
    }
    got
}

/// Go's `strconv.Atoi`: an optional sign and ASCII digits within 64 bits.
pub(super) fn go_atoi(s: &str) -> Option<i64> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}
