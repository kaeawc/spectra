//! The macOS-only gate (`cmd/spectra/unsupported.go`): off macOS, a macOS-only subcommand is
//! answered with one uniform unsupported result instead of failing its own way.

use spectra_base::gojson::Encoder;
use spectra_base::hostos::{Kind, Unsupported};

use crate::api::Cli;
use crate::command::{self, Command, DarwinOnly};

/// The gate entry for `name`, when it is a macOS-only command.
pub fn darwin_only(name: &str) -> Option<DarwinOnly> {
    command::find(name)?.darwin_gate()
}

/// Go's `gateDarwinOnly`: answers a macOS-only subcommand off macOS and returns its exit code,
/// or `None` when the command should run. `inspect -h` still runs, so its help prints.
pub fn gate(cli: &mut Cli<'_>, cmd: &Command, args: &[String]) -> Option<i32> {
    let d = cmd.darwin_gate()?;
    let name = cmd.name;
    if cli.os == Kind::Darwin {
        return None;
    }
    if name == "inspect" && args.iter().any(|a| is_help_flag(a)) {
        return None;
    }
    Some(report(cli, name, &Unsupported::new(d.feature, cli.os), d.hint, wants_json(args)))
}

/// Go's `reportUnsupported`: the report as JSON on stdout when JSON was asked for, else one line
/// on stderr. Exits 1, like any failed command; the JSON's `"error": "unsupported_platform"` is
/// what tells the cases apart.
pub fn report(cli: &mut Cli<'_>, command: &str, err: &Unsupported, hint: &str, as_json: bool) -> i32 {
    let r = err.command_report(command, hint);
    if as_json {
        // Go's json.Encoder with SetIndent("", "  ") and SetEscapeHTML(false); its write error
        // is ignored there too.
        let _ = Encoder { indent: true, escape_html: false }.encode(&mut *cli.stdout, &r);
        return 1;
    }
    let mut msg = format!("spectra {command}: {}", r.report.message);
    if !hint.is_empty() {
        msg.push_str(&format!(" ({hint})"));
    }
    let _ = writeln!(cli.stderr, "{msg}");
    1
}

/// Whether `args` ask for JSON (Go's `wantsJSON`).
pub fn wants_json(args: &[String]) -> bool {
    args.iter().any(|a| matches!(a.as_str(), "--json" | "-json" | "--json=true" | "-json=true"))
}

/// Go's `isHelpFlag`.
pub fn is_help_flag(a: &str) -> bool {
    matches!(a, "-h" | "--help" | "-help")
}

/// Why `command` cannot run on `os`, when it is macOS-only and `os` is not macOS: the report
/// `spectra <command> --json` prints there, with its hint.
pub fn command_report(command: &str, os: Kind) -> Option<spectra_base::hostos::CommandReport> {
    let os = os.resolve();
    let d = darwin_only(command)?;
    (os != Kind::Darwin).then(|| Unsupported::new(d.feature, os).command_report(command, d.hint))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Ctx;

    fn linux() -> Ctx {
        Ctx { os: Kind::Linux, ..Ctx::system("test") }
    }

    fn gate_on(ctx: &Ctx, name: &str, args: &[&str]) -> (Option<i32>, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let cmd = command::find(name).expect("a command");
        let code = gate(&mut Cli::new(ctx, false, &mut out, &mut err), cmd, &args);
        (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
    }

    // Go: TestGateDarwinOnlyJSON.
    #[test]
    fn gate_json() {
        let (code, out, err) = gate_on(&linux(), "vmmap", &["--json", "123"]);
        assert_eq!(code, Some(1));
        let got: serde_json::Value = serde_json::from_str(&out).expect("stdout is JSON");
        assert_eq!(got["command"], "vmmap");
        assert_eq!(got["error"], "unsupported_platform");
        assert_eq!(got["feature"], "vmmap memory composition");
        assert_eq!(got["os"], "linux");
        assert_eq!(got["message"], "vmmap memory composition: unsupported on host OS (linux)");
        assert!(got["hint"].as_str().is_some_and(|h| !h.is_empty()), "vmmap should point at the Linux alternative");
        assert_eq!(err, "");
    }

    // Go: TestGateDarwinOnlyText.
    #[test]
    fn gate_text() {
        let (code, out, err) = gate_on(&linux(), "xattr-inspect", &["/tmp/x"]);
        assert_eq!((code, out.as_str()), (Some(1), ""));
        assert!(err.contains("unsupported on host OS (linux)") && err.contains("getfattr"), "{err}");
    }

    // Go: TestGateDarwinOnlyPassesThrough.
    #[test]
    fn gate_passes_through() {
        let darwin = Ctx { os: Kind::Darwin, ..Ctx::system("test") };
        assert_eq!(gate_on(&darwin, "vmmap", &[]), (None, String::new(), String::new()));
        for cmd in ["load", "process", "memory", "orphans", "jvm", "logs", "schedule"] {
            assert_eq!(gate_on(&linux(), cmd, &["--json"]).0, None, "{cmd} gated on Linux");
        }
        for h in ["-h", "--help", "-help"] {
            assert_eq!(gate_on(&linux(), "inspect", &[h]), (None, String::new(), String::new()), "inspect {h}");
        }
    }

    #[test]
    fn xattr_inspect_is_gated_off_macos() {
        let (code, out, _) = gate_on(&linux(), "xattr-inspect", &["--json", "/tmp/x"]);
        assert_eq!(code, Some(1));
        let got: serde_json::Value = serde_json::from_str(&out).expect("stdout is JSON");
        assert_eq!((got["error"].as_str(), got["os"].as_str()), (Some("unsupported_platform"), Some("linux")));
        let darwin = Ctx { os: Kind::Darwin, ..Ctx::system("test") };
        assert_eq!(gate_on(&darwin, "xattr-inspect", &["/tmp/x"]).0, None);
    }

    #[test]
    fn wants_json_spellings() {
        for a in ["--json", "-json", "--json=true", "-json=true"] {
            assert!(wants_json(&[a.to_string()]), "{a}");
        }
        for a in ["--json=false", "json", "-j"] {
            assert!(!wants_json(&[a.to_string()]), "{a}");
        }
    }
}
