//! The human and JSON renderings of a snapshot (Go's `printSnapshot`, `HostInfo.String` and the
//! `json.Encoder` the show path re-encodes a stored snapshot with).
//!
//! Text is printed from a decoded [`View`] of the snapshot's JSON, so a snapshot just captured
//! and one read back from the store go through one printer, as in Go (which decodes a stored
//! blob into `snapshot.Snapshot` first).

use std::io::{self, Write};

use serde::Deserialize;
use serde::de::IgnoredAny;
use spectra_base::gojson::{self, GoTime};
use spectra_host::memstate::MemoryState;
use spectra_store::snapshot::Snapshot;

/// The fields of a snapshot's JSON that the text summary reads; everything else is ignored, as
/// Go's decoder ignores fields a struct lacks.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct View {
    id: String,
    taken_at: GoTime,
    kind: String,
    tag: String,
    host: HostView,
    host_facts: FactsView,
    apps: Option<Vec<AppView>>,
    toolchains: ToolchainsView,
    network: NetworkView,
    power: PowerView,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HostView {
    hostname: String,
    machine_uuid: String,
    os_name: String,
    os_version: String,
    os_build: String,
    cpu_brand: String,
    cpu_cores: i64,
    ram_bytes: u64,
    architecture: String,
    uptime_seconds: i64,
    spectra_version: String,
    memory: MemoryState,
    time_machine: TimeMachineView,
}

type Items = Option<Vec<IgnoredAny>>;

fn count(items: &Items) -> usize {
    items.as_ref().map_or(0, Vec::len)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct TimeMachineView {
    status: TmStatusView,
    destinations: Items,
    local_snapshots: Items,
    auto_backup_enabled: bool,
    scheduler_loaded: bool,
    collected_at: GoTime,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct TmStatusView {
    running: bool,
}

impl TimeMachineView {
    /// Go's `TimeMachineState.IsZero`.
    fn is_zero(&self) -> bool {
        self.collected_at.is_zero()
            && count(&self.destinations) == 0
            && count(&self.local_snapshots) == 0
            && !self.auto_backup_enabled
            && !self.scheduler_loaded
            && !self.status.running
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct FactsView {
    hostname: String,
    kernel_version: String,
    boot_time: GoTime,
    boot_uuid: String,
    load_averages: LoadView,
    recent_reboots: Items,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct LoadView {
    one_minute: f64,
    five_minute: f64,
    fifteen_minute: f64,
    at: GoTime,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AppView {
    #[serde(rename = "UI")]
    ui: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ToolchainsView {
    brew: BrewView,
    jdks: Items,
    node: Option<Vec<RuntimeView>>,
    python: Option<Vec<RuntimeView>>,
    go: Option<Vec<RuntimeView>>,
    ruby: Option<Vec<RuntimeView>>,
    build_tools: Items,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct BrewView {
    formulae: Items,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RuntimeView {
    version: String,
    active: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct NetworkView {
    listening_ports: Items,
    established_connections_count: i64,
    vpn_active: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct PowerView {
    on_battery: bool,
    battery_pct: i64,
    thermal_pressure: String,
}

/// Decodes the summary's fields from a snapshot's JSON (`null` is Go's zero snapshot).
pub fn view(raw: &[u8]) -> Result<View, String> {
    spectra_store::snapshotquery::decode(raw)
}

/// Go's `printSnapshot` for a snapshot just captured.
pub fn write_built(w: &mut dyn Write, s: &Snapshot) -> io::Result<()> {
    let raw = gojson::to_vec(s).map_err(io::Error::other)?;
    let v = view(&raw).map_err(io::Error::other)?;
    write_snapshot(w, &v)
}

/// Go's `json.Encoder` (`SetIndent("", "  ")`) output for a snapshot stored as `raw`: Go decodes
/// the blob and encodes it again, which for JSON it marshalled from the same struct only adds
/// the indentation, and writes each time in its canonical form. `null` decodes to Go's zero
/// snapshot.
pub fn write_snapshot_json(w: &mut dyn Write, raw: &[u8]) -> io::Result<()> {
    if raw.trim_ascii() == b"null" {
        let zero = super::encoder().encode_to_vec(&Snapshot::default()).map_err(io::Error::other)?;
        return w.write_all(&zero);
    }
    let mut out = reindent(&spectra_store::snapshot::gotypes::canonical_times(raw));
    out.push(b'\n');
    w.write_all(&out)
}

/// Go's `json.Indent(dst, src, "", "  ")`: compact JSON laid out the way `json.Encoder` with
/// `SetIndent("", "  ")` prints it. Strings, numbers and literals are copied as they are.
pub fn reindent(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len() * 2);
    let mut depth = 0usize;
    let mut need_indent = false;
    let mut in_string = false;
    let mut escaped = false;
    let newline = |out: &mut Vec<u8>, depth: usize| {
        out.push(b'\n');
        out.extend(std::iter::repeat_n(b' ', depth * 2));
    };
    for &c in src {
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
            continue;
        }
        if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
            continue;
        }
        if need_indent && c != b']' && c != b'}' {
            need_indent = false;
            depth += 1;
            newline(&mut out, depth);
        }
        match c {
            b'"' => {
                in_string = true;
                out.push(c);
            }
            b'{' | b'[' => {
                out.push(c);
                need_indent = true;
            }
            b',' => {
                out.push(c);
                newline(&mut out, depth);
            }
            b':' => out.extend_from_slice(b": "),
            b'}' | b']' => {
                if need_indent {
                    need_indent = false;
                } else {
                    depth = depth.saturating_sub(1);
                    newline(&mut out, depth);
                }
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Go's `Format` of `t` with `2006-01-02T15:04:05Z07:00` (RFC 3339 without fractions) in its own
/// offset.
pub fn rfc3339(t: GoTime) -> String {
    let dt = t.offset.to_datetime(t.instant);
    let base = format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second());
    let secs = t.offset.seconds();
    if secs == 0 {
        return base + "Z";
    }
    let sign = if secs < 0 { '-' } else { '+' };
    let mins = secs.unsigned_abs() / 60;
    format!("{base}{sign}{:02}:{:02}", mins / 60, mins % 60)
}

/// Go's `Format` of `t` with a literal-`Z` layout: `2006-01-02T15:04:05Z` (`sep` `T`) or
/// `2006-01-02 15:04:05Z` (`sep` space), in its own offset.
pub fn literal_z(t: GoTime, sep: char) -> String {
    let dt = t.offset.to_datetime(t.instant);
    format!("{:04}-{:02}-{:02}{sep}{:02}:{:02}:{:02}Z", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second())
}

/// Go's `printSnapshot`.
pub fn write_snapshot(w: &mut dyn Write, s: &View) -> io::Result<()> {
    writeln!(w, "=== Spectra snapshot ===")?;
    writeln!(w, "id:             {}", s.id)?;
    writeln!(w, "kind:           {}", s.kind)?;
    if !s.tag.is_empty() {
        writeln!(w, "tag:            {}", s.tag)?;
    }
    writeln!(w, "taken-at:       {}", rfc3339(s.taken_at))?;
    writeln!(w)?;
    write!(w, "{}", host_string(&s.host))?;
    write_host_facts(w, &s.host_facts)?;
    if !s.host.memory.collected_at.is_zero() {
        write!(w, "memory:         ")?;
        crate::memory::write_state(w, &s.host.memory, &MemoryState::default());
    }
    let tm = &s.host.time_machine;
    if !tm.is_zero() {
        writeln!(
            w,
            "time-machine:   destinations={} local-snapshots={} scheduler={}",
            count(&tm.destinations),
            count(&tm.local_snapshots),
            if tm.scheduler_loaded { "loaded" } else { "not loaded" }
        )?;
    }
    write_apps(w, s.apps.as_deref().unwrap_or_default())?;
    write_toolchains(w, &s.toolchains)?;
    write_network(w, &s.network)?;
    write_power(w, &s.power)
}

fn write_apps(w: &mut dyn Write, apps: &[AppView]) -> io::Result<()> {
    if apps.is_empty() {
        return Ok(());
    }
    writeln!(w)?;
    writeln!(w, "apps:           {} inspected", apps.len())?;
    let mut by_ui = std::collections::BTreeMap::<&str, usize>::new();
    for a in apps {
        *by_ui.entry(a.ui.as_str()).or_default() += 1;
    }
    writeln!(w, "by-ui:")?;
    for (ui, n) in by_ui {
        writeln!(w, "  {ui:<26} {n}")?;
    }
    Ok(())
}

/// Go's `HostInfo.String`.
fn host_string(h: &HostView) -> String {
    let mut b = format!("host:           {}\n", h.hostname);
    if !h.machine_uuid.is_empty() {
        b += &format!("machine-uuid:   {}\n", h.machine_uuid);
    }
    b += &format!("os:             {} {}", h.os_name, h.os_version);
    if !h.os_build.is_empty() {
        b += &format!(" ({})", h.os_build);
    }
    b.push('\n');
    if !h.cpu_brand.is_empty() {
        b += &format!("cpu:            {} ({} cores, {})\n", h.cpu_brand, h.cpu_cores, h.architecture);
    }
    if h.ram_bytes > 0 {
        b += &format!("ram:            {}\n", human_bytes(h.ram_bytes));
    }
    if h.uptime_seconds > 0 {
        b += &format!("uptime:         {}\n", human_duration(h.uptime_seconds));
    }
    if !h.spectra_version.is_empty() {
        b += &format!("spectra:        {}\n", h.spectra_version);
    }
    b
}

/// Go's `humanBytes` (snapshot package).
#[allow(clippy::cast_precision_loss)]
fn human_bytes(n: u64) -> String {
    const K: u64 = 1024;
    let f = n as f64;
    match n {
        n if n >= K * K * K * K => format!("{:.1} TB", f / (K * K * K * K) as f64),
        n if n >= K * K * K => format!("{:.1} GB", f / (K * K * K) as f64),
        n if n >= K * K => format!("{:.0} MB", f / (K * K) as f64),
        n if n >= K => format!("{:.0} KB", f / K as f64),
        n => format!("{n} B"),
    }
}

/// Go's `humanDuration`.
fn human_duration(seconds: i64) -> String {
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3_600;
    let mins = (seconds % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

/// Go's `printSnapshotHostFacts`.
fn write_host_facts(w: &mut dyn Write, f: &FactsView) -> io::Result<()> {
    if f.hostname.is_empty() && f.kernel_version.is_empty() && f.boot_uuid.is_empty() && f.load_averages.at.is_zero() {
        return Ok(());
    }
    if !f.kernel_version.is_empty() {
        writeln!(w, "kernel:         {}", f.kernel_version)?;
    }
    if !f.boot_time.is_zero() {
        writeln!(w, "boot-time:      {}", rfc3339(f.boot_time))?;
    }
    if !f.boot_uuid.is_empty() {
        writeln!(w, "boot-uuid:      {}", f.boot_uuid)?;
    }
    let l = &f.load_averages;
    if !l.at.is_zero() {
        writeln!(w, "load-average:   {:.2} {:.2} {:.2}", l.one_minute, l.five_minute, l.fifteen_minute)?;
    }
    if count(&f.recent_reboots) > 0 {
        writeln!(w, "recent-reboots: {}", count(&f.recent_reboots))?;
    }
    Ok(())
}

/// Go's `printSnapshotToolchains`.
fn write_toolchains(w: &mut dyn Write, tc: &ToolchainsView) -> io::Result<()> {
    let runtimes = [("node", &tc.node), ("python", &tc.python), ("go", &tc.go), ("ruby", &tc.ruby)];
    let none = |l: &Option<Vec<RuntimeView>>| l.as_ref().is_none_or(Vec::is_empty);
    if count(&tc.jdks) == 0 && runtimes.iter().all(|(_, l)| none(l)) && count(&tc.brew.formulae) == 0 && count(&tc.build_tools) == 0 {
        return Ok(());
    }
    writeln!(w)?;
    writeln!(w, "toolchains:")?;
    if count(&tc.jdks) > 0 {
        writeln!(w, "  jdks:          {} installed", count(&tc.jdks))?;
    }
    if count(&tc.brew.formulae) > 0 {
        writeln!(w, "  brew formulae: {} installed", count(&tc.brew.formulae))?;
    }
    for (name, list) in runtimes {
        let Some(list) = list.as_ref().filter(|l| !l.is_empty()) else { continue };
        let active = list.iter().find(|r| r.active).map(|r| format!(" (active: {})", r.version)).unwrap_or_default();
        writeln!(w, "  {:<14} {} version(s){active}", format!("{name}:"), list.len())?;
    }
    if count(&tc.build_tools) > 0 {
        writeln!(w, "  build tools:   {} installed", count(&tc.build_tools))?;
    }
    Ok(())
}

/// Go's `printSnapshotNetwork`.
fn write_network(w: &mut dyn Write, n: &NetworkView) -> io::Result<()> {
    if !n.vpn_active && count(&n.listening_ports) == 0 && n.established_connections_count == 0 {
        return Ok(());
    }
    writeln!(w)?;
    writeln!(w, "network:")?;
    if n.vpn_active {
        writeln!(w, "  vpn:           active")?;
    }
    if n.established_connections_count > 0 {
        writeln!(w, "  connections:   {} established", n.established_connections_count)?;
    }
    if count(&n.listening_ports) > 0 {
        writeln!(w, "  listening:     {} ports", count(&n.listening_ports))?;
    }
    Ok(())
}

/// Go's `printSnapshotPower`.
fn write_power(w: &mut dyn Write, p: &PowerView) -> io::Result<()> {
    if p.thermal_pressure.is_empty() && !p.on_battery && p.battery_pct == 0 {
        return Ok(());
    }
    writeln!(w)?;
    writeln!(w, "power:")?;
    if p.on_battery {
        writeln!(w, "  source:        battery ({}%)", p.battery_pct)?;
    } else if p.battery_pct > 0 {
        writeln!(w, "  battery:       {}% (AC)", p.battery_pct)?;
    }
    if !p.thermal_pressure.is_empty() && p.thermal_pressure != "nominal" {
        writeln!(w, "  thermal:       {}", p.thermal_pressure)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reindent_matches_gos_encoder() {
        let src = br#"{"a":[],"b":{},"c":[1,{"d":"x,\"y\":[]"}],"e":null}"#;
        let want =
            "{\n  \"a\": [],\n  \"b\": {},\n  \"c\": [\n    1,\n    {\n      \"d\": \"x,\\\"y\\\":[]\"\n    }\n  ],\n  \"e\": null\n}";
        assert_eq!(String::from_utf8(reindent(src)).expect("utf8"), want);
    }

    #[test]
    fn reindent_equals_the_go_encoder_on_a_built_snapshot() {
        let s = Snapshot { id: "snap-1".into(), warnings: vec!["a<b".into()], ..Snapshot::default() };
        let compact = gojson::to_vec(&s).expect("compact");
        let mut want = super::super::encoder().encode_to_vec(&s).expect("indent");
        want.pop();
        assert_eq!(String::from_utf8(reindent(&compact)).expect("utf8"), String::from_utf8(want).expect("utf8"));
    }

    #[test]
    fn human_units_match_go() {
        assert_eq!(human_bytes(17_179_869_184), "16.0 GB");
        assert_eq!(human_bytes(1536), "2 KB");
        assert_eq!(human_bytes(12), "12 B");
        assert_eq!(human_duration(90_061), "1d 1h 1m");
        assert_eq!(human_duration(3_700), "1h 1m");
        assert_eq!(human_duration(59), "0m");
    }

    #[test]
    fn times_format_like_go_layouts() {
        let t = GoTime::parse_rfc3339("2026-11-23T04:05:06.5-06:00").expect("t");
        assert_eq!(rfc3339(t), "2026-11-23T04:05:06-06:00");
        assert_eq!(literal_z(t, ' '), "2026-11-23 04:05:06Z");
        assert_eq!(rfc3339(GoTime::parse_rfc3339("2026-11-23T10:00:00Z").expect("t")), "2026-11-23T10:00:00Z");
    }
}
