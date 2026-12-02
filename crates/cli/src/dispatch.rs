//! Subcommand dispatch (Go's `dispatch`, `subcommandList` and `stripVerboseFlags` in
//! `cmd/spectra/main.go` and `verbose.go`).
//!
//! Every subcommand Go has is listed, in Go's order, so `help` and the fallback to `inspect`
//! behave the same. A subcommand whose handler is [`Handler::NotYetPorted`] has no Rust
//! implementation yet: it goes through [`not_yet_ported`], the one place such commands end up,
//! which says so on stderr and exits [`EXIT_NOT_PORTED`]. That answer is the Rust build's own;
//! it is never output parity with Go. The macOS-only gate still runs first, so off macOS those
//! commands give Go's unsupported report.

use spectra_base::env::Env;

use crate::api::Cli;
use crate::{help, unsupported};

/// Exit code of a subcommand the Rust build does not implement yet (sysexits' `EX_UNAVAILABLE`).
/// Go never exits with it, so a caller can tell "not ported" from any Go result.
pub const EXIT_NOT_PORTED: i32 = 69;

/// What runs a subcommand.
#[derive(Clone, Copy)]
pub enum Handler {
    /// Ported: the handler gets the arguments after the subcommand name.
    Run(fn(&mut Cli<'_>, &[String]) -> i32),
    /// Not ported yet; see [`not_yet_ported`].
    NotYetPorted,
}

/// One entry in the dispatch table (Go's `subcommand`).
#[derive(Clone, Copy)]
pub struct Subcommand {
    pub name: &'static str,
    pub desc: &'static str,
    pub handler: Handler,
}

const fn ported(name: &'static str, desc: &'static str, f: fn(&mut Cli<'_>, &[String]) -> i32) -> Subcommand {
    Subcommand { name, desc, handler: Handler::Run(f) }
}

/// Go's `subcommandList()`, in its order (help prints it in this order).
pub const SUBCOMMANDS: &[Subcommand] = &[
    ported("inspect", "Inspect .app bundles (default; runs when no subcommand given)", crate::inspect::run),
    ported("list", "Inspect every .app under /Applications", crate::inspect::run_list),
    ported("snapshot", "Capture a structured snapshot of host + installed apps", crate::snapshot::run),
    ported("jvm", "List or inspect running JVM processes", crate::jvm::run),
    ported("db", "Discover and inspect databases apps connect to (read-only; postgres, mysql, sqlite, mongodb, redis)", crate::db::run),
    ported("toolchain", "Show installed language runtimes and package managers", crate::toolchain::run),
    ported("network", "Show current network state (routes, DNS, VPN, proxy, listening ports)", crate::network::run),
    ported("power", "Show current battery and thermal state", crate::power::run),
    ported("thermal", "Detect thermal throttling and CPU speed limits (exit 0 nominal, 3 warm, 4 throttled)", crate::thermal::run),
    ported("impact", "Compute the documented per-pid energy impact score from delta records", crate::impact::run),
    ported(
        "devices",
        "List Android devices/emulators (adb), booted iOS simulators, and emulator processes by worktree",
        crate::devices::run,
    ),
    ported("memory", "Show memory pressure and swap (VM compressor on macOS; MemAvailable, PSI and zswap on Linux)", crate::memory::run),
    ported("storage", "Show disk volumes and ~/Library footprint", crate::storage::run),
    ported("du", "Show the largest directories and files under a path by allocated size", crate::du::run),
    ported("fswatch", "Watch a directory tree by polling and report which files and directories keep changing", crate::fswatch::run),
    ported("timemachine", "Show Time Machine status, destinations, and local snapshots", crate::timemachine::run),
    ported("services", "Show launchd jobs and plist schedules", crate::services::run),
    ported("startup", "List what launches at login or boot; disable or enable user launch agents", crate::startup::run),
    ported("logs", "Run bounded unified log queries", crate::logs::run),
    ported("updates", "Show macOS install/update log entries", crate::updates::run),
    ported("system", "Show system resource limits and saturation", crate::system::run),
    ported("load", "Admit, hold or back off a new job from load and memory, with per-worktree attribution", crate::load::run),
    ported(
        "uninstall",
        "Plan (read-only) and apply a conservative app uninstall that moves only your own files to the Trash",
        crate::uninstall::run,
    ),
    ported("orphans", "Find leftover processes (parent pid 1) whose working directory is under a worktree root", crate::orphans::run),
    ported("process", "List running processes sorted by memory (RSS)", crate::process::run),
    ported("playbook", "Show diagnostic playbooks and command plans", crate::playbook::run),
    ported("diff", "Diff two stored snapshots (alias for snapshot diff)", crate::diff::run),
    ported("rules", "Evaluate recommendations rules against a snapshot", crate::rules::run),
    ported("issues", "List, check, or update persisted issues from the recommendations engine", crate::issues::run),
    ported("baseline", "Manage baseline snapshots (list, drop)", crate::baseline::run),
    ported("fleet", "Cross-host rollups: which hosts trip a rule, and version-drift matrices", crate::fleet::run),
    ported("bisect", "Find the snapshot where a rule started firing, and what changed alongside it", crate::bisect::run),
    ported("reconcile", "Print an advisory plan to make one host's toolchain match another's", crate::reconcile::run),
    ported("anomalies", "Flag processes deviating from their rolling RSS baseline", crate::anomalies::run),
    ported("install-helper", "Install the privileged helper daemon (requires sudo)", crate::install_helper::run),
    ported("schedule", "Schedule periodic snapshot capture via a launchd agent", crate::schedule::run),
    ported("daemon", "Manage the local per-user diagnostic daemon", crate::daemon::run),
    ported("alerts", "List, acknowledge, watch, and summarize daemon alerts", crate::alerts::run),
    ported("sample", "Collect a user-space CPU sample of a running process", crate::native::run_sample),
    ported("symbolicate", "Resolve raw stack addresses to symbol + file:line via atos", crate::symbolicate::run),
    ported("spindump", "Capture and summarize a per-thread stack report (heaviest stacks)", crate::native::run_spindump),
    ported("vmmap", "Summarize a process's memory composition by region (dirty/resident/swapped)", crate::vmmap::run),
    ported("vmregions", "Composition by sharing/protection/backing, with RWX (W^X) flagging", crate::vmregions::run),
    ported("lsmp", "Summarize a process's Mach port table (right counts, leak detection)", crate::lsmp::run),
    ported("whois", "Attribute a busy XPC/Mach service to the client processes driving it", crate::whois::run),
    ported(
        "owner",
        "Who has this? Processes behind a port, an open file, a pid, or working under a directory (--under)",
        crate::owner::run,
    ),
    ported("idle", "Find long-idle holders under a root: alive, near 0% CPU, no busy descendants (exit 3 when found)", crate::idle::run),
    ported("lineage", "Show a process's ancestor chain and descendant subtree with RSS/CPU totals", crate::lineage::run),
    ported("malloc-history", "Attribute allocations to call stacks (requires MallocStackLogging)", crate::malloc_history::run),
    ported("flamegraph", "Render a native CPU flamegraph (SVG) from a process sample", crate::native::run_flamegraph),
    ported("hang", "Classify why a process's main thread is hung (lock/I-O/spin/idle)", crate::native::run_hang),
    ported(
        "procdiag",
        "Linux: diagnose a stuck or slow process from /proc (D-state, lock wait, fd leak, CPU spin, cgroup limits)",
        crate::procdiag::run,
    ),
    ported("pressure", "Linux: show pressure-stall (PSI) and cgroup v2 memory/CPU/pids accounting", crate::pressure::run),
    ported("timeline", "Chronological incident timeline: process starts, unified-log errors, and installs", crate::timeline::run),
    ported(
        "spawns",
        "Trace process starts and exits live to catch short-lived children (polling; misses processes shorter than --interval)",
        crate::spawns::run,
    ),
    ported(
        "memtrace",
        "Sample a process's RSS over time (optionally its whole subtree) and say whether it is growing",
        crate::memtrace::run,
    ),
    ported("runtime", "Identify a live PID's language runtime and the diagnostics available for it", crate::runtime::run),
    ported("xattr-inspect", "Show quarantine, provenance, where-froms, and AppleDouble state of files", crate::xattr::run),
    ported("core", "Inspect crashed-process core files and suggest offline analyzers", crate::core::run),
    ported("crash", "Audit post-mortem readiness (can this machine produce a debuggable crash?)", crate::crash::run),
    ported("web", "Diff an Electron app's app.asar payload between two versions", crate::web::run),
    ported("whatswrong", "Ranked whole-system triage: why is this Mac slow right now?", crate::whatswrong::run),
    ported("cache", "Manage the local blob cache (stats, clear)", crate::cache::run),
    ported("version", "Print Spectra version and exit", run_version),
    ported("capabilities", "Describe the machine-readable interfaces this build supports", crate::capabilities::run),
    ported("help", "Show this help text", run_help),
];

/// The table entry named `name`.
pub fn find(name: &str) -> Option<&'static Subcommand> {
    SUBCOMMANDS.iter().find(|sc| sc.name == name)
}

/// Go's `stripVerboseFlags`: removes `--verbose`/`--debug` (one or two dashes, before or after
/// the subcommand) and reports whether verbose output was asked for, also when `SPECTRA_DEBUG`
/// is set and non-empty. `-v` is left alone: `spectra inspect -v` means "show detection
/// signals".
pub fn strip_verbose_flags(args: &[String], env: &dyn Env) -> (Vec<String>, bool) {
    let mut verbose = env.var("SPECTRA_DEBUG").is_some_and(|v| !v.is_empty());
    let mut rest = Vec::with_capacity(args.len());
    for a in args {
        match a.as_str() {
            "--verbose" | "-verbose" | "--debug" | "-debug" => verbose = true,
            _ => rest.push(a.clone()),
        }
    }
    (rest, verbose)
}

/// Strips the global `--no-daemon` (one or two dashes, before or after the subcommand) and
/// reports whether it was given. Only the bare flag, as with the verbose flags: a command that
/// defines its own `-no-daemon` still parses `--no-daemon=false`. The result reaches the
/// daemon-routing commands through [`Cli::no_daemon`].
pub fn strip_no_daemon_flag(args: &[String]) -> (Vec<String>, bool) {
    let mut no_daemon = false;
    let rest = args
        .iter()
        .filter(|a| {
            let hit = matches!(a.as_str(), "--no-daemon" | "-no-daemon");
            no_daemon |= hit;
            !hit
        })
        .cloned()
        .collect();
    (rest, no_daemon)
}

/// Go's `dispatch` after the global flags are stripped: the first argument picks a subcommand
/// when it names one and is not a flag. A flag first, or a path (one that exists, or contains
/// `/`, or ends in `.app`), sends every argument to `inspect`; any other bare word is an
/// unknown subcommand (#1014): its name and the subcommand list on stderr, exit 2. No
/// arguments print the help on stderr and exit 2. `--version` (also `-version` and `-V`) first
/// runs `version`; Go's build sends it to `inspect`, which rejects it (Rust-only, #1001).
pub fn dispatch(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(first) = args.first() else {
        help::write(cli.stderr);
        return 2;
    };
    if VERSION_FLAGS.contains(&first.as_str()) {
        return run_named(cli, "version", &args[1..]);
    }
    if !first.starts_with('-')
        && let Some(sc) = find(first)
    {
        return run_subcommand(cli, sc, &args[1..]);
    }
    if !first.starts_with('-') && !is_path_like(cli, first) {
        let _ = writeln!(cli.stderr, "spectra: unknown subcommand {first:?}");
        let _ = writeln!(cli.stderr);
        help::write_subcommands(cli.stderr);
        return 2;
    }
    // A flag or a path: default to inspect with the full argument list.
    run_named(cli, "inspect", args)
}

/// Whether a bare first argument is a path for `inspect` rather than a mistyped subcommand.
fn is_path_like(cli: &Cli<'_>, arg: &str) -> bool {
    arg.contains('/') || arg.ends_with(".app") || cli.ctx.fs.exists(std::path::Path::new(arg))
}

/// Runs `sc` behind the macOS-only gate.
fn run_subcommand(cli: &mut Cli<'_>, sc: &Subcommand, args: &[String]) -> i32 {
    if let Some(code) = unsupported::gate(cli, sc.name, args) {
        return code;
    }
    match sc.handler {
        Handler::Run(f) => {
            if unsupported::wants_json(args) {
                cli.json_command = Some(sc.name);
            }
            f(cli, args)
        }
        Handler::NotYetPorted => not_yet_ported(cli, sc.name),
    }
}

fn run_named(cli: &mut Cli<'_>, name: &str, args: &[String]) -> i32 {
    match find(name) {
        Some(sc) => run_subcommand(cli, sc, args),
        None => not_yet_ported(cli, name),
    }
}

/// THE NOT-YET-PORTED PATH. A subcommand the Go build implements and the Rust build does not
/// yet: one line on stderr, nothing on stdout (not even with `--json`, so no output can be
/// mistaken for Go's), and [`EXIT_NOT_PORTED`]. Not parity: Go would run the command.
pub fn not_yet_ported(cli: &mut Cli<'_>, name: &str) -> i32 {
    let _ = writeln!(cli.stderr, "spectra {name}: not yet ported to the Rust build; use the Go build of spectra for this command");
    EXIT_NOT_PORTED
}

/// The flags that, as the first argument, mean `spectra version`.
const VERSION_FLAGS: [&str; 3] = ["--version", "-version", "-V"];

fn run_version(cli: &mut Cli<'_>, _args: &[String]) -> i32 {
    let _ = writeln!(cli.stdout, "{}", crate::api::version(cli.ctx));
    0
}

fn run_help(cli: &mut Cli<'_>, _args: &[String]) -> i32 {
    help::write(cli.stdout);
    0
}

/// Go's `listInspectArgs`.
pub fn list_inspect_args(args: &[String]) -> Vec<String> {
    let mut next = Vec::with_capacity(args.len() + 1);
    next.push("--all".to_string());
    next.extend_from_slice(args);
    next
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Ctx;
    use spectra_base::env::MapEnv;
    use spectra_base::hostos::Kind;

    fn strs(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    // Go: TestStripVerboseFlags.
    #[test]
    fn strip_verbose_flags_table() {
        let env = MapEnv::new([("SPECTRA_DEBUG", "")]);
        let cases: &[(&str, &[&str], &[&str], bool)] = &[
            ("none", &["rules", "--json"], &["rules", "--json"], false),
            ("long verbose after subcommand", &["rules", "--verbose"], &["rules"], true),
            ("debug before subcommand", &["--debug", "rules"], &["rules"], true),
            ("single dash", &["-verbose", "rules", "-debug"], &["rules"], true),
            ("preserves inspect -v", &["inspect", "-v", "/App"], &["inspect", "-v", "/App"], false),
            ("not with a value", &["rules", "--verbose=true"], &["rules", "--verbose=true"], false),
        ];
        for &(name, input, want_rest, want_verbose) in cases {
            let (rest, verbose) = strip_verbose_flags(&strs(input), &env);
            assert_eq!((rest, verbose), (strs(want_rest), want_verbose), "{name}");
        }
    }

    // Go: TestStripVerboseFlagsHonoursEnv.
    #[test]
    fn strip_verbose_flags_honours_env() {
        assert!(strip_verbose_flags(&strs(&["rules"]), &MapEnv::new([("SPECTRA_DEBUG", "1")])).1);
        assert!(!strip_verbose_flags(&strs(&["rules"]), &MapEnv::default()).1);
    }

    // Go: TestSubcommandListIncludesList / IncludesBaseline.
    #[test]
    fn table_includes_aliases() {
        assert!(find("list").is_some());
        assert!(find("baseline").is_some());
        assert_eq!(SUBCOMMANDS.len(), 66, "Go's subcommandList has 66 entries");
    }

    // Go: TestListInspectArgsPrependsAll.
    #[test]
    fn list_inspect_args_prepends_all() {
        assert_eq!(list_inspect_args(&strs(&["-v", "--json"])), strs(&["--all", "-v", "--json"]));
    }

    fn run_on(os: Kind, args: &[&str]) -> (i32, String, String) {
        let ctx = Ctx { os, env: std::sync::Arc::new(MapEnv::default()), ..Ctx::system("v-test") };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = crate::run(&strs(args), &ctx, &mut out, &mut err);
        (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
    }

    // Go: TestDispatchGatesDefaultInspect.
    #[test]
    fn unknown_first_argument_falls_back_to_inspect() {
        let (code, out, err) = run_on(Kind::Linux, &["/Applications/Slack.app"]);
        assert_eq!((code, out.as_str()), (1, ""));
        assert!(err.starts_with("spectra inspect: app-bundle inspection: unsupported on host OS (linux)"), "{err}");
        let (code, out, _) = run_on(Kind::Linux, &["--json", "/Applications/Slack.app"]);
        assert_eq!(code, 1);
        assert!(out.contains("\"command\": \"inspect\""), "{out}");
        // A flag first never names a subcommand, even when it looks like one: inspect parses it.
        let (code, _, err) = run_on(Kind::Darwin, &["-rules"]);
        assert_eq!(code, 2);
        assert!(err.starts_with("flag provided but not defined: -rules\nUsage of spectra inspect:\n"), "{err}");
    }

    // #1014: a bare word that names no subcommand and is not a path is a typo, not an app.
    #[test]
    fn unknown_bare_word_is_an_unknown_subcommand() {
        let mut list = Vec::new();
        crate::help::write_subcommands(&mut list);
        let want = format!("spectra: unknown subcommand \"foo\"\n\n{}", String::from_utf8(list).expect("utf8"));
        for os in [Kind::Linux, Kind::Darwin] {
            assert_eq!(run_on(os, &["foo"]), (2, String::new(), want.clone()), "{os:?}");
            assert_eq!(run_on(os, &["foo", "--json"]).0, 2, "{os:?}");
            assert_eq!(run_on(os, &["--no-daemon", "foo"]).0, 2, "{os:?}");
        }
        assert!(want.contains("\n  snapshot "), "{want}");
    }

    // #1014: flag-first and path-like arguments still go to inspect.
    #[test]
    fn paths_and_flags_still_route_to_inspect() {
        let inspect_linux = "spectra inspect: app-bundle inspection: unsupported on host OS (linux)";
        for args in [&["Slack.app"][..], &["Applications/Slack.app"], &["./foo"], &["/nope"], &["--json", "foo"]] {
            let (code, _, err) = run_on(Kind::Linux, args);
            assert_eq!(code, 1, "{args:?}: {err}");
            assert!(err.starts_with(inspect_linux) || err.is_empty(), "{args:?}: {err}");
        }
        // An existing path without a slash or `.app` (here the working directory) is inspect's too.
        let (code, _, err) = run_on(Kind::Linux, &["."]);
        assert_eq!(code, 1, "{err}");
        assert!(err.starts_with(inspect_linux), "{err}");
        // Subcommands still win over the path test.
        assert_eq!(run_on(Kind::Linux, &["version"]), (0, "v-test\n".into(), String::new()));
        let (code, out, _) = run_on(Kind::Linux, &["help"]);
        assert_eq!(code, 0);
        assert!(out.starts_with("Spectra"), "{out}");
    }

    #[test]
    fn strip_no_daemon_flag_table() {
        let cases: &[(&[&str], &[&str], bool)] = &[
            (&["snapshot", "--json"], &["snapshot", "--json"], false),
            (&["--no-daemon", "snapshot"], &["snapshot"], true),
            (&["memory", "-no-daemon"], &["memory"], true),
            (&["load", "--no-daemon=false"], &["load", "--no-daemon=false"], false),
        ];
        for &(input, want_rest, want) in cases {
            assert_eq!(strip_no_daemon_flag(&strs(input)), (strs(want_rest), want), "{input:?}");
        }
    }

    // #1014: `--no-daemon` is global, before or after the subcommand, and the daemon-routing
    // commands see it.
    #[test]
    fn no_daemon_is_a_global_flag() {
        let plain = run_on(Kind::Linux, &["version"]);
        assert_eq!(run_on(Kind::Linux, &["--no-daemon", "version"]), plain);
        assert_eq!(run_on(Kind::Linux, &["version", "--no-daemon"]), plain);
        assert_eq!(run_on(Kind::Linux, &["--no-daemon", "--version"]), plain);
        // Before the fix this went to inspect (unsupported off macOS); now it is help's.
        let (code, out, _) = run_on(Kind::Linux, &["--no-daemon", "help"]);
        assert_eq!(code, 0);
        assert!(out.starts_with("Spectra"), "{out}");
        assert_eq!(run_on(Kind::Linux, &["--no-daemon"]).0, 2, "only global flags is no arguments");
        // A command without its own -no-daemon no longer rejects it.
        let (_, _, err) = run_on(Kind::Linux, &["capabilities", "--no-daemon"]);
        assert!(!err.contains("flag provided but not defined"), "{err}");
    }

    #[test]
    fn global_no_daemon_reaches_the_daemon_routing_commands() {
        use crate::reports::{Answer, FixedReports};
        let asked = |args: &[&str]| -> usize {
            let reports = std::sync::Arc::new(FixedReports::new(Answer { error: "asked".into(), ..Answer::default() }, None));
            let ctx =
                Ctx { os: Kind::Linux, env: std::sync::Arc::new(MapEnv::default()), reports: reports.clone(), ..Ctx::system("v-test") };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let _ = crate::run(&strs(args), &ctx, &mut out, &mut err);
            reports.calls().len()
        };
        for cmd in [&["load", "--json", "--sample", "0"][..], &["idle", "--json", "--window", "100ms", "--timeout", "1s", "--pids", "1"]] {
            assert_eq!(asked(cmd), 1, "{cmd:?}: without --no-daemon the daemon is asked");
            let before: Vec<&str> = [&["--no-daemon"][..], cmd].concat();
            let after: Vec<&str> = [cmd, &["--no-daemon"][..]].concat();
            assert_eq!((asked(&before), asked(&after)), (0, 0), "{cmd:?}");
        }
        // alerts requires the daemon: the global flag gives its "disabled" answer.
        let (code, _, err) = run_on(Kind::Linux, &["--no-daemon", "alerts"]);
        assert_eq!(code, 1, "{err}");
        assert!(err.contains("daemon access is disabled"), "{err}");
    }

    #[test]
    fn version_flags_print_what_the_version_subcommand_prints() {
        let want = run_on(Kind::Linux, &["version"]);
        assert_eq!(want, (0, "v-test\n".into(), String::new()));
        for os in [Kind::Linux, Kind::Darwin] {
            for flag in VERSION_FLAGS {
                assert_eq!(run_on(os, &[flag]), want, "{os:?} {flag}");
                assert_eq!(run_on(os, &["--verbose", flag]), want, "{os:?} --verbose {flag}");
            }
        }
        // Only as the first argument: later it is still inspect's.
        assert_ne!(run_on(Kind::Darwin, &["/App", "--version"]), want);
    }

    #[test]
    fn verbose_flags_are_stripped_before_dispatch() {
        assert_eq!(run_on(Kind::Linux, &["--verbose", "version", "--debug"]), (0, "v-test\n".into(), String::new()));
        assert_eq!(run_on(Kind::Linux, &["-debug"]).0, 2, "only verbose flags is no arguments");
    }

    #[test]
    fn not_yet_ported_commands_say_so_and_print_nothing_on_stdout() {
        // Every top-level command is ported now, so the pin is a synthesized table entry.
        let sc = Subcommand { name: "example", desc: "", handler: Handler::NotYetPorted };
        let ctx = Ctx { os: Kind::Linux, env: std::sync::Arc::new(MapEnv::default()), ..Ctx::system("v-test") };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_subcommand(&mut Cli::new(&ctx, false, &mut out, &mut err), &sc, &strs(&["--json"]));
        assert_eq!((code, out.as_slice()), (EXIT_NOT_PORTED, &b""[..]));
        assert_eq!(
            String::from_utf8(err).expect("utf8"),
            "spectra example: not yet ported to the Rust build; use the Go build of spectra for this command\n"
        );
        assert!(SUBCOMMANDS.iter().all(|sc| matches!(sc.handler, Handler::Run(_))), "a pending entry: pin it here");
        // On macOS list runs as inspect, as in Go.
        assert!(run_on(Kind::Darwin, &["list", "--nope"]).2.starts_with("flag provided but not defined: -nope\nUsage of spectra inspect:"));
        // inspect -h passes the gate off macOS (Go prints inspect's help there).
        let (code, out, err) = run_on(Kind::Linux, &["inspect", "-h"]);
        assert_eq!((code, out.as_str()), (2, ""));
        assert!(err.starts_with("Usage of spectra inspect:\n"), "{err}");
    }

    /// The table entry an advertised interface runs: its argv's first word, or `inspect` when the
    /// argv starts with a flag (Go's fallback). None when the interface has no argv or the table
    /// has no such entry.
    fn entry_for<'a>(table: &'a [Subcommand], iface: &spectra_protocol::SpectraInterface) -> Option<&'a Subcommand> {
        let first = iface.argv.as_deref()?.first()?.as_str();
        let name = if first.starts_with('-') { "inspect" } else { first };
        table.iter().find(|sc| sc.name == name)
    }

    /// The interfaces the manifest for `os` advertises that `table` does not run: missing, or
    /// answered by [`not_yet_ported`] (exit 69).
    fn advertised_but_not_ported(table: &[Subcommand], os: Kind) -> Vec<String> {
        let manifest = crate::capabilities::build("v", os, "arm64");
        manifest
            .interfaces
            .iter()
            .flatten()
            .filter(|iface| !entry_for(table, iface).is_some_and(|sc| matches!(sc.handler, Handler::Run(_))))
            .map(|iface| format!("{os}: {}", iface.name))
            .collect()
    }

    // #836: a consumer that gates on `capabilities` must never be sent to a command this build
    // answers with exit 69. The manifest stays byte-identical to Go's, so the dispatch table has
    // to keep up with it instead.
    #[test]
    fn every_advertised_interface_is_ported() {
        for os in [Kind::Darwin, Kind::Linux] {
            assert_eq!(advertised_but_not_ported(SUBCOMMANDS, os), Vec::<String>::new(), "advertised but not ported");
            let manifest = crate::capabilities::build("v", os, "arm64");
            for iface in manifest.interfaces.iter().flatten() {
                let sc = entry_for(SUBCOMMANDS, iface).expect("checked above");
                // An interface is named after the command it runs (`owner.under` is `owner --under`).
                let family = iface.name.split('.').next().unwrap_or_default();
                assert_eq!(sc.name, family, "{os}: {} runs {}", iface.name, sc.name);
            }
        }
        // The check itself: a pending entry behind an advertised interface fails it, on both OSes
        // for a cross-platform command and on macOS only for a macOS-only one.
        let pending = |name: &str| -> Vec<Subcommand> {
            SUBCOMMANDS.iter().map(|sc| if sc.name == name { Subcommand { handler: Handler::NotYetPorted, ..*sc } } else { *sc }).collect()
        };
        assert_eq!(advertised_but_not_ported(&pending("owner"), Kind::Linux), ["linux: owner", "linux: owner.under"]);
        assert_eq!(advertised_but_not_ported(&pending("inspect"), Kind::Darwin), ["darwin: inspect"]);
        assert_eq!(advertised_but_not_ported(&pending("inspect"), Kind::Linux), Vec::<String>::new());
        assert_eq!(advertised_but_not_ported(&pending("uninstall"), Kind::Darwin), ["darwin: uninstall.plan", "darwin: uninstall.apply"]);
        let without_version: Vec<Subcommand> = SUBCOMMANDS.iter().copied().filter(|sc| sc.name != "version").collect();
        assert_eq!(advertised_but_not_ported(&without_version, Kind::Linux), ["linux: version"]);
    }

    #[test]
    fn verbose_routes_the_logger() {
        let ctx = Ctx::system("v");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert!(!Cli::new(&ctx, false, &mut out, &mut err).logger.enabled(spectra_base::logger::Level::Debug));
        assert!(Cli::new(&ctx, true, &mut out, &mut err).logger.enabled(spectra_base::logger::Level::Debug));
    }

    #[test]
    fn verbose_records_reach_the_stderr_the_command_was_given() {
        let ctx = Ctx {
            clock: std::sync::Arc::new(spectra_base::clock::FakeClock::new("2026-11-29T12:00:00Z".parse().expect("ts"))),
            tz: jiff::tz::TimeZone::fixed(jiff::tz::Offset::from_seconds(-21_600).expect("offset")),
            ..Ctx::system("v")
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut cli = Cli::new(&ctx, true, &mut out, &mut err);
        cli.logger.debug("rules: history unavailable", &[("error", "a=b".into())]);
        assert!(cli.stderr.write_all(b"first\n").is_ok());
        cli.flush_logs();
        cli.flush_logs();
        assert!(out.is_empty());
        assert_eq!(
            String::from_utf8(err).expect("utf8"),
            "first\ntime=2026-11-29T06:00:00.000-06:00 level=DEBUG msg=\"rules: history unavailable\" error=\"a=b\"\n"
        );
    }

    #[test]
    fn without_verbose_nothing_is_logged() {
        let ctx = Ctx::system("v");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut cli = Cli::new(&ctx, false, &mut out, &mut err);
        cli.logger.error("dropped", &[]);
        cli.flush_logs();
        assert!(err.is_empty());
    }
}
