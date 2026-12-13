//! - `inspect/` and `list/`: `spectra inspect` and `spectra list` over synthetic `.app` bundles
//!   (`tree.json` over `root/`) with recorded `plutil`, `otool`, `file`, `codesign`, `spctl`, `ps`
//!   and `sqlite3` answers: one bundle per framework layer, JSON and text, and their errors.
//! - `xattr-inspect/`, `whois/`, `web/` and `web-processes/`: the same over process-input cases.

use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{ProcessInput, inspect_ctx, process_ctx, replay_cases};

/// `spectra inspect`, JSON and verbose text, on one synthetic bundle per framework layer the
/// classifier tells apart (Electron, Flutter, Qt with Python, React Native, Compose, Eclipse RCP,
/// install4j, NetBeans, Swing, SwiftUI, AppKit+Swift, Catalyst, AppKit, WKWebView wrapper,
/// Tauri, Rust, Wails, Go+WebKit, Go, a framework shim, unknown) with their metadata, signing,
/// Gatekeeper prediction and sub-detections; `--network`, `--assess-gatekeeper`, failures, the
/// flag-only default dispatch, flag errors and the Linux refusal.
#[test]
fn inspect_matches_go_through_dispatch() {
    replay_cases("inspect", 68, &inspect_ctx);
}

/// `spectra list` (`inspect --all` over `/Applications` and `/Applications/Utilities`), JSON and
/// text, with an extra path, an empty `/Applications`, flag errors and the Linux refusal.
#[test]
fn list_matches_go_through_dispatch() {
    replay_cases("list", 11, &inspect_ctx);
}

/// The JSON `spectra inspect` prints is the `data` of a `spectra.inspect` v1 result, as the
/// protocol crate decodes it.
#[test]
fn inspect_result_validates_with_the_protocol_crate() {
    for case in spectra_contract::cases("inspect").iter().filter(|c| c.name.starts_with("json-") && c.expected_exit() == 0) {
        let data = String::from_utf8(case.expected_stdout()).expect("utf8");
        let result = format!(r#"{{"schema":{{"name":"spectra.inspect","version":1}},"spectra_version":"test","data":{}}}"#, data.trim());
        let resp = format!(r#"{{"protocol_version":"v1","request_id":"r","result":{result}}}"#);
        let resp: spectra_protocol::Response = serde_json::from_str(&resp).unwrap_or_else(|e| panic!("{}: {e}", case.name));
        let decoded =
            spectra_protocol::decode_result(&resp, &spectra_protocol::Operation::INSPECT).unwrap_or_else(|e| panic!("{}: {e}", case.name));
        assert_eq!(decoded.schema.name, spectra_protocol::SCHEMA_INSPECT);
    }
}

/// A process-table case: its recorded `ps` and libproc answers (or Linux `/proc` tree) and the
/// tools scripted beside them.
fn process_input_ctx(case: &Case) -> (Ctx, Vec<String>) {
    let input: ProcessInput = case.input();
    (process_ctx(case, &input), input.args)
}

/// `spectra xattr-inspect`, JSON and text, over a fixture tree with recorded `xattr` answers:
/// single files, a directory walk (symlinks skipped, an unreadable subdirectory tolerated),
/// unparseable values, failing calls, missing and unreadable roots, usage and flag errors, and
/// Linux without `xattr`.
#[test]
fn xattr_inspect_matches_go_through_dispatch() {
    replay_cases("xattr-inspect", 22, &inspect_ctx);
}

/// `spectra whois`, JSON and text, on a synthetic macOS process table with recorded `sample`
/// and `lsmp` answers: queue PIDs, the lsmp fallback, no clients, sudo, permission hints, tool
/// failures, duration rounding, usage and flag errors, and the Linux refusal.
#[test]
fn whois_matches_go_through_dispatch() {
    replay_cases("whois", 34, &process_input_ctx);
}

/// `spectra web asar-diff`, `fuses`, `symbolicate` and `leveldb-health`, JSON and text, over
/// fixture trees (synthetic Electron bundles inspected with recorded tools, framework binaries,
/// source maps, LevelDB stores), with their failures, usage and flag errors and the Linux paths.
#[test]
fn web_matches_go_through_dispatch() {
    replay_cases("web", 93, &inspect_ctx);
}

/// `spectra web processes`, JSON and text, on synthetic macOS process tables (every Chromium
/// role, renderer outliers, a tie in role memory) and a Linux `/proc` tree, and its errors.
#[test]
fn web_processes_matches_go_through_dispatch() {
    replay_cases("web-processes", 18, &process_input_ctx);
}

/// `spectra services`, JSON and text, over launchd plists in every domain (`tree.json` over
/// `root/`) and a recorded `launchctl list`: domains, filters, a failing launchctl, no home,
/// flag errors, and systemd's units on Linux over recorded `systemctl` answers. The cases carry
/// `inspect`'s inputs.
#[test]
fn services_matches_go_through_dispatch() {
    replay_cases("services", 18, &inspect_ctx);
}
