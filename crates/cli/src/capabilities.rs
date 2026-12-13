//! `spectra capabilities` (`cmd/spectra/capabilities.go` and `internal/capabilities`): the
//! manifest of machine-readable interfaces this build supports, which outside consumers check
//! first. The interface list depends on the OS, chosen at run time from `ctx.os`.

use std::io::Write;

use spectra_base::gojson::Encoder;
use spectra_base::hostos::Kind;
use spectra_protocol::{
    CAPABILITIES_SCHEMA_VERSION, INTERFACE_CAPABILITIES, SCHEMA_CAPABILITIES, SchemaRef, SpectraCapabilities, SpectraInterface,
    supported_result_schema_version,
};

use crate::api::{Cli, Ctx, host_arch};
use crate::command::{self, COMMANDS, Command, Interface, Schema};
use crate::flags::{FlagError, FlagSet};

/// Go's `ResultSchemaVersion`: the current version of a protocol-owned result schema, or of one
/// a command's descriptor declares (Go's `localSchemaVersions`).
pub fn result_schema_version(name: &str) -> Option<i64> {
    supported_result_schema_version(name).or_else(|| local_schema(name).map(|s| s.version))
}

fn local_schema(name: &str) -> Option<Schema> {
    COMMANDS.iter().flat_map(|c| c.interfaces).filter_map(|i| i.schema).find(|s| s.name == name)
}

fn argv(parts: &[&str]) -> Option<Vec<String>> {
    Some(parts.iter().map(|s| s.to_string()).collect())
}

fn interface(i: &Interface) -> SpectraInterface {
    let result_schema = i.schema.map(|s| SchemaRef { name: s.name.to_string(), version: s.version });
    SpectraInterface { name: i.name.to_string(), argv: argv(i.argv), output: i.output.to_string(), result_schema }
}

/// Go's `capabilities.Build`. `os` is [`Kind::Darwin`] or [`Kind::Linux`]; macOS-only
/// interfaces are listed on Darwin only.
pub fn build(spectra_version: &str, os: Kind, arch: &str) -> SpectraCapabilities {
    let interfaces = command::manifest_interfaces(os == Kind::Darwin).into_iter().map(interface).collect();
    SpectraCapabilities {
        schema: SchemaRef { name: SCHEMA_CAPABILITIES.to_string(), version: CAPABILITIES_SCHEMA_VERSION },
        spectra_version: spectra_version.to_string(),
        os: os.as_str().to_string(),
        arch: arch.to_string(),
        interfaces: Some(interfaces),
    }
}

/// The `capabilities` command.
pub const COMMAND: Command = Command::new("capabilities", 650, "Describe the machine-readable interfaces this build supports", run)
    .interfaces(&[Interface::json(
        1000,
        INTERFACE_CAPABILITIES,
        SCHEMA_CAPABILITIES,
        CAPABILITIES_SCHEMA_VERSION,
        &["capabilities", "--json"],
    )]);

/// Go's `runCapabilities`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra capabilities");
    let as_json = fs.bool("json", false, "Emit JSON");
    match fs.parse(args, cli.stderr) {
        Ok(()) => {}
        Err(FlagError::Help | FlagError::Invalid(_)) => return 2,
    }
    if fs.narg() != 0 {
        let _ = writeln!(cli.stderr, "usage: spectra capabilities [--json]");
        return 2;
    }
    let manifest = collect(cli.ctx);
    if as_json.get() {
        // Go's json.NewEncoder(os.Stdout).Encode: compact, HTML escaped (so the angle brackets of an
        // argv placeholder are written as unicode escapes, not literally).
        if let Err(e) = (Encoder { indent: false, escape_html: true }).encode(&mut *cli.stdout, &manifest) {
            let _ = writeln!(cli.stderr, "encode capabilities: {e}");
            return 1;
        }
        return 0;
    }
    write_text(cli.stdout, &manifest);
    0
}

fn write_text(out: &mut dyn Write, m: &SpectraCapabilities) {
    let _ = writeln!(out, "Spectra {} ({}/{})", m.spectra_version, m.os, m.arch);
    let _ = writeln!(out, "Capabilities schema: {} v{}", m.schema.name, m.schema.version);
    let _ = writeln!(out, "{:<16} {:<7} {:<27} ARGV", "NAME", "OUTPUT", "RESULT SCHEMA");
    for iface in m.interfaces.iter().flatten() {
        let schema = iface.result_schema.as_ref().map_or_else(|| "-".to_string(), |s| format!("{} v{}", s.name, s.version));
        let argv = iface.argv.as_deref().unwrap_or_default().join(" ");
        let _ = writeln!(out, "{:<16} {:<7} {:<27} {}", iface.name, iface.output, schema, argv);
    }
}

/// What `spectra capabilities` reports: the manifest of the machine-readable interfaces this
/// build supports on `ctx.os` (Go's `capabilities.Build(version, GOOS, GOARCH)`).
pub fn collect(ctx: &Ctx) -> spectra_protocol::SpectraCapabilities {
    let arch = if ctx.arch.is_empty() { host_arch() } else { ctx.arch.as_str() };
    build(&ctx.version, ctx.os.resolve(), arch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_protocol::{SCHEMA_INSPECT, SCHEMA_SNAPSHOT, decode_spectra_capabilities};

    fn names(m: &SpectraCapabilities) -> Vec<&str> {
        m.interfaces.iter().flatten().map(|i| i.name.as_str()).collect()
    }

    // Go: TestBuild.
    #[test]
    fn build_darwin_shape() {
        let m = build("test-version", Kind::Darwin, "arm64");
        assert_eq!((m.spectra_version.as_str(), m.os.as_str(), m.arch.as_str()), ("test-version", "darwin", "arm64"));
        let interfaces = m.interfaces.as_deref().expect("interfaces");
        assert_eq!(interfaces.len(), 17);
        assert_eq!(interfaces[0].result_schema, None, "the text version interface has no result schema");
        assert_eq!(interfaces[1].argv.as_deref(), Some(&["--json".to_string(), "<app_path>...".to_string()][..]));
        assert_eq!(interfaces.last().map(|i| i.name.as_str()), Some("capabilities"));
        let json = spectra_base::gojson::to_vec(&m).expect("encode");
        decode_spectra_capabilities(&json).expect("protocol accepts the darwin manifest");
    }

    // Go: TestBuildDeclaresWaaaghCommands.
    #[test]
    fn build_declares_waaagh_commands() {
        let want = [
            ("load", "spectra.load"),
            ("orphans", "spectra.orphans"),
            ("owner", "spectra.owner"),
            ("owner.under", "spectra.owner.under"),
            ("lineage", "spectra.lineage"),
            ("spawns", "spectra.spawns"),
            ("idle", "spectra.idle"),
            ("devices", "spectra.devices"),
            ("startup", "spectra.startup"),
            ("startup.disable", "spectra.startup.change"),
            ("startup.enable", "spectra.startup.change"),
            ("uninstall.plan", "spectra.uninstall.plan"),
            ("uninstall.apply", "spectra.uninstall.apply"),
        ];
        let m = build("v", Kind::Darwin, "arm64");
        for (name, schema) in want {
            let iface = m.interface(name).unwrap_or_else(|| panic!("missing interface {name}"));
            assert_eq!(iface.output, "json", "{name}");
            assert_eq!(iface.result_schema, Some(SchemaRef { name: schema.into(), version: 1 }), "{name}");
            assert!(iface.argv.as_deref().is_some_and(|a| a.last().is_some_and(|s| !s.is_empty())), "{name}");
        }
        let under = m.interface("owner.under").expect("owner.under").argv.clone().expect("argv");
        assert_eq!(under[..3], ["owner", "--under", "--json"]);
    }

    // Go: TestBuildOmitsMacOSOnlyCommandsOffMacOS.
    #[test]
    fn build_omits_macos_only_commands_on_linux() {
        let m = build("test-version", Kind::Linux, "amd64");
        let json = spectra_base::gojson::to_vec(&m).expect("encode");
        decode_spectra_capabilities(&json).expect("protocol accepts the linux manifest");
        for name in ["inspect", "uninstall.plan", "uninstall.apply"] {
            assert!(m.interface(name).is_none(), "linux manifest advertises {name}");
        }
        let linux = [
            "load",
            "orphans",
            "owner",
            "owner.under",
            "lineage",
            "spawns",
            "idle",
            "devices",
            "startup",
            "startup.disable",
            "startup.enable",
        ];
        for name in linux {
            assert!(m.interface(name).is_some(), "linux manifest omits {name}");
        }
        assert_eq!(names(&m).len(), 14);
    }

    // Go: TestResultSchemaVersion.
    #[test]
    fn result_schema_versions() {
        for name in [SCHEMA_INSPECT, SCHEMA_SNAPSHOT, SCHEMA_CAPABILITIES, "spectra.load", "spectra.uninstall.apply"] {
            assert!(result_schema_version(name).is_some_and(|v| v >= 1), "{name}");
        }
        assert_eq!(result_schema_version("spectra.nope"), None);
        // A descriptor that names a protocol-owned schema must declare the protocol's version.
        for schema in COMMANDS.iter().flat_map(|c| c.interfaces).filter_map(|i| i.schema) {
            if let Some(v) = supported_result_schema_version(schema.name) {
                assert_eq!(schema.version, v, "{} declares another version than the protocol's", schema.name);
            }
        }
    }

    #[test]
    fn json_escapes_html_like_go() {
        let ctx = Ctx { os: Kind::Darwin, arch: "arm64".into(), ..Ctx::system("v") };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(crate::run(&["capabilities".into(), "--json".into()], &ctx, &mut out, &mut err), 0);
        let text = String::from_utf8(out).expect("utf8");
        let bs = char::from(92);
        assert!(
            text.contains(&format!("{bs}u003capp_path{bs}u003e...")) && !text.contains("<app_path>") && text.ends_with("}\n"),
            "{text}"
        );
    }

    #[test]
    fn rejects_positional_arguments_and_unknown_flags() {
        let ctx = Ctx { os: Kind::Linux, ..Ctx::system("v") };
        let run = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = crate::run(&args, &ctx, &mut out, &mut err);
            (code, out, String::from_utf8(err).expect("utf8"))
        };
        assert_eq!(run(&["capabilities", "extra"]), (2, vec![], "usage: spectra capabilities [--json]\n".to_string()));
        let (code, out, err) = run(&["capabilities", "--nope"]);
        assert_eq!((code, out.len()), (2, 0));
        assert!(
            err.starts_with("flag provided but not defined: -nope\nUsage of spectra capabilities:\n  -json\n    \tEmit JSON\n"),
            "{err}"
        );
    }
}
