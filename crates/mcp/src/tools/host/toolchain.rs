//! `toolchain`: dev tools (JDKs, runtimes, build tools, brew) and drift (Go's `toolToolchain`,
//! `summarizeToolchains` and `toolchainDriftEvidence`).

use std::collections::BTreeMap;

use serde::{Serialize, Serializer};
use serde_json::value::RawValue;
use spectra_cli::api;
use spectra_cli::toolchain::Options;
use spectra_host::toolchain::Toolchains;

use crate::args::{Arg, Ty};
use crate::result::{ToolResult, tool_error, tool_text};
use crate::tools::host::decode;
use crate::tools::{Deps, Envelope};

const ARGS: &[Arg] = &[Arg::new("operation", "Operation", Ty::Str), Arg::new("include_raw", "IncludeRaw", Ty::Bool)];

/// A Go slice that is `nil` when nothing was found, which marshals as `null`, not `[]`.
struct Nil<'a, T>(&'a [T]);

impl<T: Serialize> Serialize for Nil<'_, T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.0.is_empty() { s.serialize_none() } else { self.0.serialize(s) }
    }
}

/// `map[string]interface{}{"node": ..., "python": ..., "go": ..., "ruby": ..., "rust": ...}`.
#[derive(Serialize)]
struct Runtimes<'a> {
    #[serde(rename = "go")]
    go_lang: Nil<'a, spectra_host::toolchain::RuntimeInstall>,
    node: Nil<'a, spectra_host::toolchain::RuntimeInstall>,
    python: Nil<'a, spectra_host::toolchain::RuntimeInstall>,
    ruby: Nil<'a, spectra_host::toolchain::RuntimeInstall>,
    rust: Nil<'a, spectra_host::toolchain::RustToolchain>,
}

pub(super) fn toolchain(deps: &Deps, raw: Option<&RawValue>) -> ToolResult {
    let a = match decode(raw, ARGS) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let tc = api::toolchain(&deps.cli, Options::default());
    let include_raw = a.bool("include_raw");
    let operation = a.string("operation");
    match operation.as_str() {
        "scan" | "" => deps.envelope(summarize(&tc), include_raw.then_some(&tc)),
        "jdk" => deps.envelope(format!("found {} JDK install(s)", tc.jdks.len()), Some(Nil(&tc.jdks))),
        "runtimes" => deps.envelope(
            "collected language runtimes",
            Some(Runtimes { go_lang: Nil(&tc.go), node: Nil(&tc.node), python: Nil(&tc.python), ruby: Nil(&tc.ruby), rust: Nil(&tc.rust) }),
        ),
        "build_tools" => deps.envelope(format!("found {} build tool install(s)", tc.build_tools.len()), Some(Nil(&tc.build_tools))),
        "brew" => deps.envelope(
            format!("brew: {} formulae, {} casks, {} taps", tc.brew.formulae.len(), tc.brew.casks.len(), tc.brew.taps.len()),
            Some(&tc.brew),
        ),
        "drift" => {
            let findings = drift_evidence(&tc);
            tool_text(&Envelope {
                summary: format!("found {} toolchain drift signal(s)", findings.len()),
                evidence: findings,
                next_actions: Vec::new(),
                raw: include_raw.then_some(&tc),
                timestamp: deps.now(),
            })
        }
        _ => tool_error(format!("unknown toolchain operation: {operation}")),
    }
}

/// Go's `summarizeToolchains`.
fn summarize(tc: &Toolchains) -> String {
    format!(
        "toolchains jdks={} node={} python={} go={} ruby={} rust={} build_tools={}",
        tc.jdks.len(),
        tc.node.len(),
        tc.python.len(),
        tc.go.len(),
        tc.ruby.len(),
        tc.rust.len(),
        tc.build_tools.len()
    )
}

/// Go's `toolchainDriftEvidence`: repeated JDK majors (Go lists them in map order; here by
/// ascending major) and a `JAVA_HOME` that no discovered JDK matches.
pub(super) fn drift_evidence(tc: &Toolchains) -> Vec<String> {
    let mut by_major: BTreeMap<i64, usize> = BTreeMap::new();
    for jdk in &tc.jdks {
        *by_major.entry(jdk.version_major).or_default() += 1;
    }
    let mut out: Vec<String> = by_major
        .into_iter()
        .filter(|&(_, count)| count > 1)
        .map(|(major, count)| format!("multiple JDK {major} installs: {count}"))
        .collect();
    let java_home = &tc.env.java_home;
    if !java_home.is_empty() && !tc.jdks.iter().any(|jdk| java_home.starts_with(&jdk.path) || jdk.path.starts_with(java_home.as_str())) {
        out.push(format!("JAVA_HOME does not match a discovered JDK: {java_home}"));
    }
    out
}
