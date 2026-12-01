//! The Rust side of the helper cross-wire test (`internal/helperclient/crosswire_test.go`):
//!
//! - `crosswire serve <socket>` serves the Rust helper's dispatcher on `<socket>` with the same
//!   scripted commands and empty launchd world the Go side uses, until killed.
//! - `crosswire call <socket>` runs the fixed call sequence with the Rust client against the
//!   helper at `<socket>` and prints one JSON line per call.
//!
//! Both run as the invoking user; nothing runs as root and no real tool is started.

#![allow(clippy::disallowed_methods)] // a test harness: real sockets, stdout and exit codes

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use spectra_base::hostos::Kind;
use spectra_helper::launchd::{FileMeta, FsError, LaunchdFs};
use spectra_helper::{Dispatcher, launchd, methods};
use spectra_host::helperclient::{Client, HelperError, NetCaptureStart};

/// The scripted commands, by command line (the Go side's `xwCommands`).
fn script(name: &str, args: &[String]) -> Result<Vec<u8>, String> {
    let line = std::iter::once(name.to_string()).chain(args.iter().cloned()).collect::<Vec<_>>().join(" ");
    let out = match line.as_str() {
        "powermetrics --samplers cpu_power,gpu_power,network,disk -n 1 -i 250 --format plist" => "<plist><dict/></plist>\n",
        "powermetrics --samplers tasks,cpu_power,gpu_power,ane_power -n 1 -i 500 --format plist" => {
            "<plist><dict><key>tasks</key><array/></dict></plist>\n"
        }
        "sqlite3 /Library/Application Support/com.apple.TCC/TCC.db SELECT service, auth_value FROM access WHERE client=\"com.example.App-1\"" => {
            "kTCCServiceCamera|2\n"
        }
        "ps -axwwo pid=,ppid=,rss=,vsz=,uid=,user=,command=" => "    1     0  1000  2000     0 root /sbin/launchd\n",
        "pfctl -s rules" => "block drop all\npass out all\n",
        _ => return Err(format!("unscripted command {line}")),
    };
    Ok(out.as_bytes().to_vec())
}

/// A launchd world with nothing in it: every path is missing.
struct EmptyFs;

fn missing(op: &str, p: &str) -> FsError {
    FsError { text: format!("{op} {p}: file does not exist"), not_exist: true }
}

impl LaunchdFs for EmptyFs {
    fn lstat(&self, path: &str) -> Result<FileMeta, FsError> {
        Err(missing("lstat", path))
    }

    fn read_dir(&self, dir: &str) -> Result<Vec<String>, FsError> {
        Err(missing("readdir", dir))
    }

    fn open_no_follow(&self, path: &str) -> Result<(Box<dyn Read + Send>, FileMeta), FsError> {
        Err(missing("open", path))
    }

    fn eval_symlinks(&self, path: &str) -> Result<String, FsError> {
        Err(missing("evalsymlinks", path))
    }
}

fn serve(sock: &str) -> i32 {
    let d = Arc::new(Dispatcher::new());
    let opts = methods::Options {
        run: Some(Arc::new(script)),
        launchd: launchd::Options {
            os: Kind::Darwin,
            host: Kind::Darwin,
            runner: Some(Arc::new(spectra_base::proc::FakeRunner::new())),
            fs: Some(Arc::new(EmptyFs)),
            is_admin: Some(Arc::new(|_| Ok(true))),
            ..launchd::Options::default()
        },
        ..methods::Options::default()
    };
    methods::register_all_with(&d, opts);
    let ln = match UnixListener::bind(sock) {
        Ok(ln) => ln,
        Err(e) => {
            eprintln!("crosswire: listen {sock}: {e}");
            return 1;
        }
    };
    println!("ready");
    let _ = std::io::stdout().flush();
    let stop = AtomicBool::new(false);
    match d.serve_listener(&ln, &stop) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("crosswire: {e}");
            1
        }
    }
}

/// One call's outcome, as the Go side prints it: the result as Go marshals it, or the error's
/// text.
fn line<T: serde::Serialize>(name: &str, r: Result<T, HelperError>) -> String {
    let mut m = serde_json::Map::new();
    m.insert("call".into(), name.into());
    match r {
        Ok(v) => {
            let raw = spectra_base::gojson::to_vec(&v).expect("json");
            m.insert("result".into(), serde_json::from_slice(&raw).expect("json"));
        }
        Err(e) => {
            m.insert("error".into(), e.to_string().into());
        }
    }
    serde_json::Value::Object(m).to_string()
}

fn call(sock: &str) -> i32 {
    let c = Client::with_path(sock);
    let bad_capture = NetCaptureStart { interface: "en0;rm".into(), ..NetCaptureStart::default() };
    let lines = [
        line("available", Ok(c.available())),
        line("health", c.health()),
        line("powermetrics_sample", c.powermetrics_sample(250)),
        line("powermetrics_tasks", c.powermetrics_tasks(0).map(|b| String::from_utf8_lossy(&b).into_owned())),
        line("tcc_ok", c.tcc_system_query("com.example.App-1")),
        line("tcc_invalid", c.tcc_system_query("x'; --")),
        line("process_tree", c.process_tree()),
        line("firewall_rules", c.firewall_rules()),
        line("fs_usage_no_pid", c.fs_usage_start(0, "filesys", 0)),
        line("fs_usage_bad_mode", c.fs_usage_start(42, "bad", 0)),
        line("fs_usage_stop_unknown", c.fs_usage_stop("fsu-9")),
        line("net_capture_bad", c.net_capture_start(&bad_capture)),
        line("net_capture_stop_unknown", c.net_capture_stop("netcap-9")),
        line("launchd_prepare", c.launchd_system_prepare("com.example.agentd", "disable")),
        line("launchd_prepare_invalid", c.launchd_system_prepare("../x", "disable")),
        line("launchd_change_bogus", c.launchd_system_change("disable", "bogus")),
        line("launchd_change_unknown_action", c.launchd_system_change("kickstart", "x")),
    ];
    for l in lines {
        println!("{l}");
    }
    0
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.as_slice() {
        [cmd, sock] if cmd == "serve" => serve(sock),
        [cmd, sock] if cmd == "call" => call(sock),
        _ => {
            eprintln!("usage: crosswire serve|call <socket>");
            2
        }
    };
    std::process::exit(code);
}
