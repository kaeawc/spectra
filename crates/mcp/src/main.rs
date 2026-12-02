//! The `spectra-mcp` binary: one MCP session over stdin and stdout (Go's `cmd/spectra-mcp`).

use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;

use spectra_base::logger::{self, Level};
use spectra_cli::api::Ctx;
use spectra_mcp::{Config, Server, tools};

/// Release builds stamp the version at compile time (`SPECTRA_VERSION=vX.Y.Z cargo build`), as
/// Go's release builds do with `-ldflags -X main.version`; source builds report "dev".
const VERSION: &str = match option_env!("SPECTRA_VERSION") {
    Some(v) => v,
    None => spectra_cli::api::DEV_VERSION,
};

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Action {
    /// One session over stdin and stdout; `-verbose` logs its lifecycle to stderr.
    Serve {
        verbose: bool,
    },
    Version,
    /// Usage on stderr, then this exit code (0 for `-h`, 2 for a bad flag).
    Usage(Option<String>, u8),
}

/// Go's `flag.Parse` over `-version`, `-verbose` and its alias `-v` (each also with `--`), plus
/// `-V` for `-version` (Rust-only, #1001; left out of the usage text to keep Go's).
fn parse(args: &[String]) -> Action {
    let (mut version, mut verbose) = (false, false);
    for arg in args {
        if arg == "--" || !arg.starts_with('-') || arg == "-" {
            break;
        }
        let body = arg.strip_prefix("--").unwrap_or(&arg[1..]);
        if body.is_empty() || body.starts_with('-') || body.starts_with('=') {
            return Action::Usage(Some(format!("bad flag syntax: {arg}")), 2);
        }
        let (name, value) = match body.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (body, None),
        };
        let on = match value.map(parse_bool) {
            None => true,
            Some(Some(b)) => b,
            Some(None) => {
                return Action::Usage(Some(format!("invalid boolean value {:?} for -{name}: parse error", value.unwrap_or_default())), 2);
            }
        };
        match name {
            "version" | "V" => version = on,
            "verbose" | "v" => verbose = on,
            "h" | "help" => return Action::Usage(None, 0),
            _ => return Action::Usage(Some(format!("flag provided but not defined: -{name}")), 2),
        }
    }
    if version { Action::Version } else { Action::Serve { verbose } }
}

/// Go's `strconv.ParseBool`.
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

fn usage(program: &str) -> String {
    format!(
        "Usage of {program}:\n  -v\tAlias for --verbose\n  -verbose\n    \tEnable lifecycle logging to stderr\n  -version\n    \tPrint version\n"
    )
}

fn main() -> ExitCode {
    let mut argv = std::env::args_os().map(|a| a.to_string_lossy().into_owned());
    let program = argv.next().unwrap_or_else(|| "spectra-mcp".to_string());
    let args: Vec<String> = argv.collect();
    match parse(&args) {
        Action::Version => {
            println!("spectra-mcp {VERSION}");
            ExitCode::SUCCESS
        }
        Action::Usage(err, code) => {
            let mut stderr = std::io::stderr().lock();
            if let Some(e) = err {
                let _ = writeln!(stderr, "{e}");
            }
            let _ = stderr.write_all(usage(&program).as_bytes());
            ExitCode::from(code)
        }
        Action::Serve { verbose } => serve(verbose),
    }
}

/// Go's `main` after flag parsing: serves until the input ends or SIGINT or SIGTERM arrives
/// (both end the session cleanly, exit 0); a session that fails exits 1 after logging why.
fn serve(verbose: bool) -> ExitCode {
    // Blocked before any thread starts, so a signal waits for the thread below instead of
    // ending the process (Go's `signal.NotifyContext`).
    let signals = spectra_sys::term::TerminationSignals::block();
    // The server reports the daemon's focused app (it samples `lsappinfo` each tick) and does
    // not read the front app itself.
    let ctx = Ctx {
        focus: Arc::new(spectra_cli::daemon::DaemonFocus {
            env: Arc::new(spectra_base::env::SystemEnv),
            os: spectra_base::hostos::Kind::current(),
            runner: Arc::new(spectra_base::proc::OsRunner),
            local: false,
        }),
        ..Ctx::system(VERSION)
    };
    let (clock, tz) = (Arc::clone(&ctx.clock), ctx.tz.clone());
    let mut cfg = Config::new(VERSION);
    if verbose {
        // slog's text handler on stderr at its default level, as the SDK server's logger.
        cfg.logger = logger::new(logger::Config { level: Some(Level::Info), ..logger::Config::default() });
    }
    let server = Server::new(tools::registry(ctx), cfg);
    if let Ok(signals) = signals {
        let stopper = server.stopper();
        std::thread::spawn(move || {
            if signals.wait().is_ok() {
                stopper.stop();
                std::process::exit(0);
            }
        });
    }
    match server.run(std::io::stdin().lock(), std::io::stdout()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // Go's `log.Printf` with the standard flags: local date and time, then the message.
            let now = clock.now();
            let at = tz.to_offset(now).to_datetime(now);
            let _ = writeln!(
                std::io::stderr(),
                "{:04}/{:02}/{:02} {:02}:{:02}:{:02} spectra-mcp: {e}",
                at.year(),
                at.month(),
                at.day(),
                at.hour(),
                at.minute(),
                at.second()
            );
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn flags_parse_as_go() {
        assert_eq!(parse(&args(&[])), Action::Serve { verbose: false });
        assert_eq!(parse(&args(&["--version"])), Action::Version);
        assert_eq!(parse(&args(&["-version=true", "-v"])), Action::Version);
        assert_eq!(parse(&args(&["-version=0"])), Action::Serve { verbose: false });
        assert_eq!(parse(&args(&["-v"])), Action::Serve { verbose: true });
        assert_eq!(parse(&args(&["--verbose=false", "-verbose"])), Action::Serve { verbose: true });
        assert_eq!(parse(&args(&["-verbose", "--", "-version"])), Action::Serve { verbose: true });
        assert_eq!(parse(&args(&["serve", "-version"])), Action::Serve { verbose: false });
        assert_eq!(parse(&args(&["-h"])), Action::Usage(None, 0));
        assert_eq!(parse(&args(&["-x"])), Action::Usage(Some("flag provided but not defined: -x".into()), 2));
        assert_eq!(parse(&args(&["---x"])), Action::Usage(Some("bad flag syntax: ---x".into()), 2));
        assert_eq!(parse(&args(&["-v=maybe"])), Action::Usage(Some("invalid boolean value \"maybe\" for -v: parse error".into()), 2));
    }

    #[test]
    fn capital_v_is_version() {
        assert_eq!(parse(&args(&["-V"])), Action::Version);
        assert_eq!(parse(&args(&["--V", "-v"])), Action::Version);
        assert_eq!(parse(&args(&["-V=false"])), Action::Serve { verbose: false });
    }
}
