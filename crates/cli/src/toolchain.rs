//! `spectra toolchain`, `toolchain brew` and `toolchain jdks` (`cmd/spectra/toolchain.go`): the
//! installed language runtimes, JDKs, package managers and build tools.

use std::io::{self, Write};

use spectra_base::gojson::Encoder;
use spectra_host::toolchain::{self, BuildTool, RuntimeInstall, Seams, Toolchains};

use crate::api::{Cli, Ctx, host_arch};
use crate::command::Command;
use crate::flags::FlagSet;
use crate::process::truncate;

pub use spectra_host::toolchain::CollectOptions as Options;

/// Go's `toolchain.Collect` over `ctx`'s seams.
pub fn collect(ctx: &Ctx, opts: &Options) -> Toolchains {
    let arch = if ctx.arch.is_empty() { host_arch() } else { ctx.arch.as_str() };
    let seams = Seams { os: ctx.os, arch, runner: ctx.runner.as_ref(), env: ctx.env.as_ref(), fs: ctx.fs.as_ref() };
    toolchain::collect(&seams, opts)
}

const ENCODER: Encoder = Encoder { indent: true, escape_html: true };

/// The `toolchain` command.
pub const COMMAND: Command = Command::new("toolchain", 60, "Show installed language runtimes and package managers", run);

/// Go's `runToolchain`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("brew") => run_brew(cli, &args[1..]),
        Some("jdk" | "jdks") => run_jdks(cli, &args[1..]),
        _ => run_inventory(cli, args),
    }
}

/// Parses `-json` (the subcommands' only flag); `None` is a usage error, exit 2.
fn parse_json(cli: &mut Cli<'_>, name: &str, usage: &str, args: &[String]) -> Option<bool> {
    let mut fs = FlagSet::new(name);
    let as_json = fs.bool("json", false, usage);
    fs.parse(args, cli.stderr).ok()?;
    Some(as_json.get())
}

/// Go's `runToolchainWithIO`.
fn run_inventory(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(as_json) = parse_json(cli, "spectra toolchain", "Emit JSON instead of a human summary", args) else { return 2 };
    let tc = crate::api::toolchain(cli.ctx, Options::default());
    if as_json {
        let _ = ENCODER.encode(&mut *cli.stdout, &tc);
        return 0;
    }
    let _ = print_toolchains(cli.stdout, &tc);
    0
}

/// Go's `runToolchainBrew`.
fn run_brew(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(as_json) = parse_json(cli, "spectra toolchain brew", "Emit JSON", args) else { return 2 };
    let b = crate::api::toolchain(cli.ctx, Options::default()).brew;
    if as_json {
        let _ = ENCODER.encode(&mut *cli.stdout, &b);
        return 0;
    }
    let _ = (|| -> io::Result<()> {
        let w = &mut *cli.stdout;
        writeln!(w, "brew formulae: {}", b.formulae.len())?;
        writeln!(w, "brew casks:    {}", b.casks.len())?;
        writeln!(w, "brew taps:     {}", b.taps.len())?;
        let rule = "-".repeat(50);
        if !b.formulae.is_empty() {
            writeln!(w, "\n{:<30}  VERSION\n{rule}", "FORMULA")?;
            for f in &b.formulae {
                let pinned = if f.pinned { " [pinned]" } else { "" };
                let deprecated = if f.deprecated { " [deprecated]" } else { "" };
                writeln!(w, "{:<30}  {}{pinned}{deprecated}", f.name, f.version)?;
            }
        }
        if !b.casks.is_empty() {
            writeln!(w, "\n{:<30}  VERSION\n{rule}", "CASK")?;
            for c in &b.casks {
                writeln!(w, "{:<30}  {}", c.name, c.version)?;
            }
        }
        Ok(())
    })();
    0
}

/// Go's `runToolchainJDKs`.
fn run_jdks(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let Some(as_json) = parse_json(cli, "spectra toolchain jdks", "Emit JSON", args) else { return 2 };
    let jdks = crate::api::toolchain(cli.ctx, Options::default()).jdks;
    if as_json {
        // Go encodes the nil slice of no JDKs as null.
        let _ = if jdks.is_empty() {
            cli.stdout.write_all(b"null\n").map_err(|_| ())
        } else {
            ENCODER.encode(&mut *cli.stdout, &jdks).map_err(|_| ())
        };
        return 0;
    }
    if jdks.is_empty() {
        let _ = writeln!(cli.stderr, "no JDKs found");
        return 0;
    }
    let _ = (|| -> io::Result<()> {
        let w = &mut *cli.stdout;
        writeln!(w, "{:<8}  {:<12}  {:<10}  {:<8}  PATH", "MAJOR", "VERSION", "VENDOR", "SOURCE")?;
        writeln!(w, "{}", "-".repeat(80))?;
        for j in &jdks {
            let active = if j.is_active_java_home { " *" } else { "" };
            writeln!(
                w,
                "{:<8}  {:<12}  {:<10}  {:<8}  {}{active}",
                j.version_major,
                truncate(&j.release_string, 12),
                truncate(&j.vendor, 10),
                j.source,
                j.path
            )?;
        }
        Ok(())
    })();
    0
}

/// Go's `printToolchains`.
pub fn print_toolchains(w: &mut dyn Write, tc: &Toolchains) -> io::Result<()> {
    writeln!(w, "=== Toolchain inventory ===")?;
    if !tc.jdks.is_empty() {
        writeln!(w, "\nJDKs ({}):", tc.jdks.len())?;
        for j in &tc.jdks {
            let active = if j.is_active_java_home { " (JAVA_HOME)" } else { "" };
            writeln!(w, "  JDK {:<4}  {:<16}  {:<8}  {}{active}", j.version_major, truncate(&j.release_string, 16), j.source, j.path)?;
        }
    }
    print_runtimes(w, "Node", &tc.node)?;
    print_runtimes(w, "Python", &tc.python)?;
    print_runtimes(w, "Go", &tc.go)?;
    print_runtimes(w, "Ruby", &tc.ruby)?;
    if !tc.rust.is_empty() {
        writeln!(w, "\nRust ({} toolchains):", tc.rust.len())?;
        for r in &tc.rust {
            let def = if r.default { " (default)" } else { "" };
            writeln!(w, "  {:<30}  {}{def}", r.toolchain, r.channel)?;
        }
    }
    if !tc.build_tools.is_empty() {
        writeln!(w, "\nBuild tools ({}):", tc.build_tools.len())?;
        for bt in &tc.build_tools {
            writeln!(w, "  {:<8}  {:<12}  {}{}", bt.name, bt.version, bt.source, build_tool_details(bt))?;
        }
    }
    if !tc.jvm_managers.is_empty() {
        let active = if tc.active_jvm_manager.is_empty() { String::new() } else { format!(" (active: {})", tc.active_jvm_manager) };
        writeln!(w, "\nJVM managers: {}{active}", tc.jvm_managers.join(", "))?;
    }
    let b = &tc.brew;
    writeln!(w, "\nHomebrew: {} formulae, {} casks, {} taps", b.formulae.len(), b.casks.len(), b.taps.len())?;
    if !tc.env.java_home.is_empty() {
        writeln!(w, "\nJAVA_HOME: {}", tc.env.java_home)?;
    }
    if !tc.env.go_root.is_empty() {
        writeln!(w, "GOROOT:    {}", tc.env.go_root)?;
    }
    if !tc.env.go_path.is_empty() {
        writeln!(w, "GOPATH:    {}", tc.env.go_path)?;
    }
    Ok(())
}

/// Go's `buildToolDetails`.
fn build_tool_details(bt: &BuildTool) -> String {
    let mut details = Vec::new();
    if !bt.config_path.is_empty() {
        details.push(bt.config_path.clone());
    }
    if !bt.user_home.is_empty() {
        details.push(format!("user_home={}", bt.user_home));
    }
    if details.is_empty() { String::new() } else { format!("  {}", details.join("  ")) }
}

/// Go's `printRuntimes`.
fn print_runtimes(w: &mut dyn Write, name: &str, runtimes: &[RuntimeInstall]) -> io::Result<()> {
    if runtimes.is_empty() {
        return Ok(());
    }
    writeln!(w, "\n{name} ({}):", runtimes.len())?;
    for r in runtimes {
        let active = if r.active { " (active)" } else { "" };
        writeln!(w, "  {:<12}  {:<8}  {}{active}", r.version, r.source, r.path)?;
    }
    Ok(())
}
