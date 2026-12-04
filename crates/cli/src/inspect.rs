//! `spectra inspect` and `spectra list` (`cmd/spectra/inspect.go`): the framework, runtime,
//! packaging and metadata of `.app` bundles, through `spectra_macos::detect`. Bundles are read
//! through `ctx.fs`; `plutil`, `otool`, `file`, `codesign`, `spctl`, `ps` and `sqlite3` run
//! through `ctx.runner`. `list` is `inspect --all`. macOS only.

use std::io::Write;
use std::path::Path;

use spectra_base::gojson::{Encoder, GoDuration};
use spectra_base::hostos::{Kind, Unsupported};
use spectra_macos::detect::{self, Deps, GATEKEEPER_REASON_SEAL_UNCHECKED, LoginItem, NativeModule, Result as Inspection, RustInspection};
use spectra_protocol::{INTERFACE_INSPECT, SCHEMA_INSPECT};

use crate::api::{Cli, Ctx};
use crate::command::{Command, Interface};
use crate::flags::FlagSet;
use crate::process::{format_duration, truncate};

const APP_INSPECTION_HINT: &str =
    "app inspection reads macOS .app bundles, Mach-O binaries, code signatures, and the TCC database; it has no equivalent on this OS";

/// What [`crate::inspect::collect`] reads (the flags and arguments of `spectra inspect`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// The bundles to inspect.
    pub paths: Vec<String>,
    /// Also every `.app` under `/Applications` and `/Applications/Utilities`.
    pub all: bool,
    /// Extract embedded URL hosts (slower; scans `app.asar`).
    pub scan_network: bool,
    /// Run the real spctl assessment instead of only the signature-based prediction.
    pub assess_gatekeeper: bool,
}

/// One bundle that could not be inspected, with the text Go prints after `<path>: `.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub path: String,
    pub error: String,
}

/// What `spectra inspect` reports: the results in path order, and the bundles that failed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Report {
    pub results: Vec<Inspection>,
    pub failures: Vec<Failure>,
}

/// Inspects every bundle `opts` names, sorted, several at a time. Off macOS, the unsupported
/// error.
pub fn collect(ctx: &Ctx, opts: &Options) -> std::result::Result<Report, Unsupported> {
    let os = ctx.os.resolve();
    if os != Kind::Darwin {
        return Err(Unsupported::new("app-bundle inspection", os));
    }
    Ok(scan(ctx, &paths(ctx, opts), opts))
}

/// `opts.paths`, plus the `/Applications` bundles for `--all`, sorted (Go's `sort.Strings`).
pub fn paths(ctx: &Ctx, opts: &Options) -> Vec<String> {
    let mut paths = Vec::new();
    if opts.all {
        paths.extend(scan_app_dir(ctx, "/Applications"));
        paths.extend(scan_app_dir(ctx, "/Applications/Utilities"));
    }
    paths.extend(opts.paths.iter().cloned());
    paths.sort();
    paths
}

pub(crate) fn scan_app_dir(ctx: &Ctx, dir: &str) -> Vec<String> {
    let Ok(entries) = ctx.fs.read_dir(Path::new(dir)) else { return Vec::new() };
    entries.into_iter().filter(|e| e.name.ends_with(".app")).map(|e| format!("{dir}/{}", e.name)).collect()
}

/// Go's `scanInspect`: one worker per CPU, results and failures kept in path order.
fn scan(ctx: &Ctx, paths: &[String], opts: &Options) -> Report {
    let now = ctx.clock.now();
    let deps = Deps { fs: ctx.fs.as_ref(), runner: ctx.runner.as_ref(), env: ctx.env.as_ref(), tz: &ctx.tz, now };
    let dopts = detect::Options {
        scan_network: opts.scan_network,
        assess_gatekeeper: opts.assess_gatekeeper,
        os: Kind::Darwin,
        seal_cache: crate::cache::seal_cache(ctx),
    };
    let workers = std::thread::available_parallelism().map_or(1, usize::from).clamp(1, paths.len().max(1));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut done: Vec<(usize, std::result::Result<Inspection, detect::Error>)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(|| {
                    let mut out = Vec::new();
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let Some(p) = paths.get(i) else { break };
                        out.push((i, detect::detect_with(p, &dopts, &deps)));
                    }
                    out
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    });
    done.sort_by_key(|(i, _)| *i);
    let mut report = Report::default();
    for (i, res) in done {
        match res {
            Ok(r) => report.results.push(r),
            Err(e) => report.failures.push(Failure { path: paths[i].clone(), error: e.to_string() }),
        }
    }
    report
}

/// The `inspect` command.
pub const COMMAND: Command = Command::new("inspect", 10, "Inspect .app bundles (default; runs when no subcommand given)", run)
    .macos_only("app-bundle inspection", APP_INSPECTION_HINT)
    .interfaces(&[Interface::json(20, INTERFACE_INSPECT, SCHEMA_INSPECT, 1, &["--json", "<app_path>..."])]);

/// Go's `runInspect`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra inspect");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human table");
    let all = fs.bool("all", false, "Scan every .app under /Applications (and /Applications/Utilities)");
    let verbose = fs.bool("v", false, "Show detection signals");
    let network = fs.bool("network", false, "Extract embedded URL hosts (slower; scans app.asar)");
    let assess = fs.bool(
        "assess-gatekeeper",
        false,
        "Run the real spctl Gatekeeper assessment (slow; serialized, 15s timeout per app). Default infers it from the code signature",
    );
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if cli.os != Kind::Darwin {
        let _ = writeln!(cli.stderr, "spectra inspect: {}", Unsupported::new("app-bundle inspection", cli.os));
        let _ = writeln!(
            cli.stderr,
            "App inspection reads macOS .app bundles, Mach-O binaries, code signatures, and the TCC database; it has no equivalent on this OS."
        );
        return 1;
    }
    let opts = Options { paths: fs.args().to_vec(), all: all.get(), scan_network: network.get(), assess_gatekeeper: assess.get() };
    if paths(cli.ctx, &opts).is_empty() {
        let _ = writeln!(cli.stderr, "usage: spectra [inspect] [--json] [--all] [-v] <App.app> [...]");
        return 2;
    }
    let report = match collect(cli.ctx, &opts) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "spectra inspect: {e}");
            return 1;
        }
    };
    for f in &report.failures {
        let _ = writeln!(cli.stderr, "{}: {}", f.path, f.error);
    }
    if as_json.get() {
        let _ = Encoder { indent: true, escape_html: true }.encode(&mut *cli.stdout, &report.results);
    } else {
        let _ = print_table(cli.stdout, &report.results, verbose.get());
    }
    if report.failures.is_empty() { 0 } else { 1 }
}

/// The `list` command.
pub const LIST: Command =
    Command::new("list", 20, "Inspect every .app under /Applications", run_list).macos_only("app-bundle inspection", APP_INSPECTION_HINT);

/// Go's `runList`: `inspect --all` with the same arguments.
pub fn run_list(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    run(cli, &crate::dispatch::list_inspect_args(args))
}

/// Go's `printTable`.
pub fn print_table(w: &mut dyn Write, rs: &[Inspection], verbose: bool) -> std::io::Result<()> {
    const NAME_W: usize = 28;
    const UI_W: usize = 24;
    const RT_W: usize = 14;
    const PKG_W: usize = 10;
    writeln!(w, "{:<NAME_W$}  {:<UI_W$}  {:<RT_W$}  {:<PKG_W$}  CONFIDENCE", "APP", "UI", "RUNTIME", "PACKAGING")?;
    writeln!(w, "{}", "-".repeat(NAME_W + UI_W + RT_W + PKG_W + 12 + 8))?;
    for r in rs {
        let base = spectra_macos::detect::gopath::base(&r.path);
        let name = base.strip_suffix(".app").unwrap_or(&base);
        writeln!(
            w,
            "{:<NAME_W$}  {:<UI_W$}  {:<RT_W$}  {:<PKG_W$}  {}",
            truncate(name, NAME_W),
            truncate(&r.ui, UI_W),
            truncate(&r.runtime, RT_W),
            truncate(&r.packaging, PKG_W),
            r.confidence
        )?;
        if verbose {
            print_meta(w, r)?;
            for s in &r.signals {
                writeln!(w, "    · {s}")?;
            }
        }
        print_native_modules(w, &r.native_modules, verbose)?;
        if verbose && let Some(rust) = &r.rust {
            print_rust_inspection(w, rust)?;
        }
    }
    Ok(())
}

fn print_native_modules(w: &mut dyn Write, mods: &[NativeModule], verbose: bool) -> std::io::Result<()> {
    if mods.is_empty() {
        return Ok(());
    }
    writeln!(w, "    native modules:")?;
    for m in mods {
        writeln!(w, "      [{}] {}", m.language, native_module_label(m))?;
        if verbose {
            for h in &m.hints {
                writeln!(w, "           {h}")?;
            }
            for h in &m.risk_hints {
                writeln!(w, "           risk: {h}")?;
            }
        }
    }
    Ok(())
}

/// Go's `nativeModuleLabel`.
pub fn native_module_label(m: &NativeModule) -> String {
    match (m.package_name.is_empty(), m.package_version.is_empty()) {
        (true, _) => m.name.clone(),
        (false, true) => format!("{} ({})", m.name, m.package_name),
        (false, false) => format!("{} ({}@{})", m.name, m.package_name, m.package_version),
    }
}

fn print_meta(w: &mut dyn Write, r: &Inspection) -> std::io::Result<()> {
    print_identity_meta(w, r)?;
    print_security_meta(w, r)?;
    print_privacy_meta(w, r)?;
    print_swift_meta(w, r)?;
    print_dependency_meta(w, r)?;
    print_objc_meta(w, r)?;
    print_structure_meta(w, r)?;
    print_runtime_meta(w, r)?;
    print_storage_meta(w, r)
}

fn print_rust_inspection(w: &mut dyn Write, r: &RustInspection) -> std::io::Result<()> {
    write!(w, "    rust: {}", r.kind)?;
    if !r.primary_binary.is_empty() {
        write!(w, "  binary={}", r.primary_binary)?;
    }
    if r.panic_string_hits > 0 {
        write!(w, "  panic_strings={}", r.panic_string_hits)?;
    }
    writeln!(w)?;
    if !r.linked_frameworks.is_empty() {
        writeln!(w, "    rust frameworks: {}", r.linked_frameworks.join(", "))?;
    }
    for (label, items, n) in [("modules", &r.native_modules, 4), ("sidecars", &r.sidecars, 4), ("follow-ups", &r.follow_ups, 5)] {
        if !items.is_empty() {
            writeln!(w, "    rust {label}: {}", truncate_list(items, n))?;
        }
    }
    Ok(())
}

fn print_identity_meta(w: &mut dyn Write, r: &Inspection) -> std::io::Result<()> {
    if !r.bundle_id.is_empty() {
        let ver = if !r.build_number.is_empty() && r.build_number != r.app_version {
            format!("{} (build {})", r.app_version, r.build_number)
        } else {
            r.app_version.clone()
        };
        writeln!(w, "    id: {}  version: {ver}", r.bundle_id)?;
    }
    if !r.architectures.is_empty() || r.bundle_size_bytes > 0 {
        writeln!(w, "    arch: {}  size: {}", r.architectures.join(","), human_size(r.bundle_size_bytes))?;
    }
    if !r.electron_version.is_empty() {
        writeln!(w, "    electron: {}", r.electron_version)?;
    }
    if !r.team_id.is_empty() || r.mas_receipt {
        let extras = if r.mas_receipt { " [Mac App Store]" } else { "" };
        writeln!(w, "    team: {}{extras}", r.team_id)?;
    }
    Ok(())
}

fn print_security_meta(w: &mut dyn Write, r: &Inspection) -> std::io::Result<()> {
    let mut security = Vec::new();
    if r.hardened_runtime {
        security.push("hardened-runtime");
    }
    if r.sandboxed {
        security.push("sandboxed");
    }
    if !security.is_empty() {
        writeln!(w, "    security: {}", security.join(", "))?;
    }
    let line = gatekeeper_line(r);
    if !line.is_empty() {
        writeln!(w, "    gatekeeper: {line}")?;
    }
    if !r.entitlements.is_empty() {
        writeln!(w, "    entitlements: {}", r.entitlements.join(", "))?;
    }
    if !r.sparkle_feed_url.is_empty() {
        writeln!(w, "    sparkle feed: {}", r.sparkle_feed_url)?;
    }
    Ok(())
}

/// Go's `gatekeeperLine`: a signature inference kept visibly apart from a real spctl verdict.
pub fn gatekeeper_line(r: &Inspection) -> String {
    if !r.gatekeeper_status.is_empty() {
        if !r.gatekeeper_source.is_empty() {
            return format!("{} ({})", r.gatekeeper_status, r.gatekeeper_source);
        }
        return r.gatekeeper_status.clone();
    }
    let mut line = if !r.gatekeeper_likely.is_empty() {
        let source = if r.gatekeeper_likely_source.is_empty() { String::new() } else { format!("{}, ", r.gatekeeper_likely_source) };
        format!("likely {} ({source}from signature; not assessed)", r.gatekeeper_likely)
    } else if r.gatekeeper_likely_reason.starts_with(GATEKEEPER_REASON_SEAL_UNCHECKED) {
        format!("unknown: {} (from signature; not assessed)", r.gatekeeper_likely_reason)
    } else if !r.gatekeeper_likely_reason.is_empty() {
        format!("likely not accepted: {} (from signature; not assessed)", r.gatekeeper_likely_reason)
    } else {
        String::new()
    };
    if !r.gatekeeper_error.is_empty() {
        if !line.is_empty() {
            line.push_str("; ");
        }
        line.push_str("spctl: ");
        line.push_str(&r.gatekeeper_error);
    }
    line
}

fn print_privacy_meta(w: &mut dyn Write, r: &Inspection) -> std::io::Result<()> {
    if !r.granted_permissions.is_empty() {
        writeln!(w, "    privacy granted: {}", r.granted_permissions.join(", "))?;
    }
    if !r.privacy_descriptions.is_empty() {
        let mut keys: Vec<&str> = r
            .privacy_descriptions
            .keys()
            .map(|k| {
                let k = k.strip_suffix("UsageDescription").unwrap_or(k);
                k.strip_prefix("NS").unwrap_or(k)
            })
            .collect();
        keys.sort();
        writeln!(w, "    privacy declared: {}", keys.join(", "))?;
    }
    Ok(())
}

fn print_swift_meta(w: &mut dyn Write, r: &Inspection) -> std::io::Result<()> {
    let Some(s) = &r.swift else { return Ok(()) };
    if !s.runtime_libraries.is_empty() {
        writeln!(w, "    swift runtime: {}", truncate_list(&s.runtime_libraries, 5))?;
    }
    let caps: Vec<&str> = [(s.uses_swift_ui, "SwiftUI"), (s.uses_app_intents, "AppIntents"), (s.uses_screen_capture, "ScreenCaptureKit")]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, n)| *n)
        .collect();
    if !caps.is_empty() {
        writeln!(w, "    swift capabilities: {}", caps.join(", "))?;
    }
    if !s.app_groups.is_empty() {
        writeln!(w, "    app groups: {}", truncate_list(&s.app_groups, 4))?;
    }
    if !s.apple_frameworks.is_empty() {
        writeln!(w, "    apple frameworks ({}): {}", s.apple_frameworks.len(), truncate_list(&s.apple_frameworks, 6))?;
    }
    Ok(())
}

fn print_dependency_meta(w: &mut dyn Write, r: &Inspection) -> std::io::Result<()> {
    if let Some(d) = &r.dependencies {
        if !d.third_party_frameworks.is_empty() {
            writeln!(w, "    frameworks ({}): {}", d.third_party_frameworks.len(), truncate_list(&d.third_party_frameworks, 6))?;
        }
        if !d.npm_packages.is_empty() {
            writeln!(w, "    npm pkgs ({}): {}", d.npm_packages.len(), truncate_list(&d.npm_packages, 6))?;
        }
        if d.java_jars > 0 {
            writeln!(w, "    java jars: {}", d.java_jars)?;
        }
    }
    if let Some(hosts) = r.network_endpoints.as_ref().filter(|h| !h.is_empty()) {
        writeln!(w, "    hosts ({}): {}", hosts.len(), truncate_list(hosts, 8))?;
    }
    Ok(())
}

fn print_objc_meta(w: &mut dyn Write, r: &Inspection) -> std::io::Result<()> {
    let Some(o) = &r.objc else { return Ok(()) };
    let parts: Vec<String> = [("principal", &o.principal_class), ("nib", &o.main_nib_file), ("storyboard", &o.main_storyboard_file)]
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{k} {v}"))
        .collect();
    if !parts.is_empty() {
        writeln!(w, "    objc: {}", parts.join(", "))?;
    }
    if let Some(fws) = o.linked_frameworks.as_ref().filter(|v| !v.is_empty()) {
        writeln!(w, "    objc frameworks ({}): {}", fws.len(), truncate_list(fws, 8))?;
    }
    if let Some(schemes) = o.url_schemes.as_ref().filter(|v| !v.is_empty()) {
        writeln!(w, "    url schemes: {}", truncate_list(schemes, 6))?;
    }
    let names: Vec<String> = o.document_types.iter().flatten().filter(|d| !d.name.is_empty()).map(|d| d.name.clone()).collect();
    if !names.is_empty() {
        writeln!(w, "    document types: {}", truncate_list(&names, 6))?;
    }
    Ok(())
}

fn print_structure_meta(w: &mut dyn Write, r: &Inspection) -> std::io::Result<()> {
    if let Some(h) = &r.helpers {
        for (label, items) in [("helpers", &h.helper_apps), ("xpc services", &h.xpc_services), ("plugins", &h.plugins)] {
            if !items.is_empty() {
                writeln!(w, "    {label} ({}): {}", items.len(), truncate_list(items, 6))?;
            }
        }
    }
    if !r.login_items.is_empty() {
        let labels: Vec<String> = r.login_items.iter().map(login_item_label).collect();
        writeln!(w, "    login items ({}): {}", labels.len(), labels.join(", "))?;
    }
    Ok(())
}

/// Go's `loginItemLabel`.
pub fn login_item_label(li: &LoginItem) -> String {
    let mut flags = Vec::new();
    if li.daemon {
        flags.push("daemon");
    } else if li.scope == "system" {
        flags.push("system");
    }
    if li.run_at_load {
        flags.push("run-at-load");
    }
    if li.keep_alive {
        flags.push("keep-alive");
    }
    if flags.is_empty() { li.label.clone() } else { format!("{} ({})", li.label, flags.join(", ")) }
}

fn print_runtime_meta(w: &mut dyn Write, r: &Inspection) -> std::io::Result<()> {
    if r.running_processes.is_empty() {
        return Ok(());
    }
    let total_rss: i64 = r.running_processes.iter().map(|p| p.rss_kib).sum();
    let uptime = if r.app_started_at.is_some() {
        format!(", uptime {}", format_duration(GoDuration(r.app_uptime_seconds.saturating_mul(1_000_000_000))))
    } else {
        String::new()
    };
    writeln!(w, "    running: {} processes, {} RSS{uptime}", r.running_processes.len(), human_size(total_rss.saturating_mul(1024)))
}

fn print_storage_meta(w: &mut dyn Write, r: &Inspection) -> std::io::Result<()> {
    let Some(s) = &r.storage else { return Ok(()) };
    let parts: Vec<String> = [
        ("appsupport", s.application_support),
        ("caches", s.caches),
        ("containers", s.containers),
        ("groupcontainers", s.group_containers),
        ("http", s.http_storages),
        ("webkit", s.web_kit),
        ("logs", s.logs),
        ("prefs", s.preferences),
    ]
    .iter()
    .filter(|(_, n)| *n > 0)
    .map(|(label, n)| format!("{label} {}", human_size(*n)))
    .collect();
    writeln!(w, "    storage: {} total — {}", human_size(s.total), parts.join(", "))
}

/// Go's `truncateList`: the first `n` items, then how many more.
pub fn truncate_list(items: &[String], n: usize) -> String {
    if items.len() <= n {
        return items.join(", ");
    }
    format!("{}, … +{} more", items[..n].join(", "), items.len() - n)
}

/// Go's `humanSize`.
pub fn human_size(n: i64) -> String {
    const K: i64 = 1024;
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

/// What `spectra list` reports: [`collect`] over every `.app` under `/Applications` and
/// `/Applications/Utilities`, plus `opts.paths` (Go's `runList`, which is `inspect --all`).
pub fn list(ctx: &Ctx, opts: Options) -> Result<Report, Unsupported> {
    collect(ctx, &Options { all: true, ..opts })
}

#[cfg(test)]
mod tests;
