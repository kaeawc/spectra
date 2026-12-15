//! The helper's method allowlist (Go's `helper/methods.go`): health, powermetrics, the full
//! process tree, pf rules, system TCC grants, fs_usage and tcpdump sessions, the launchd
//! methods, and the bounded eslogger window (`helper.eslogger.sample`). Every parameter is validated before anything runs.

use std::sync::Arc;

use serde_json::{Map, Value};
use spectra_base::proc::{Cmd, OsRunner, Runner};

use crate::dispatcher::{Dispatcher, HandlerError, HandlerResult, encode};
use crate::jsonin::{self, Spec};
use crate::random::{OsRandom, Random};
use crate::session::{OsStarter, Starter};
use crate::{eslogger, fsusage, launchd, netcapture, session, systemd};

/// Runs one fixed command and returns its stdout (Go's `CmdRunner`); the error is Go's text.
pub type CmdRunner = dyn Fn(&str, &[String]) -> Result<Vec<u8>, String> + Send + Sync;

/// The real commands (Go's `exec.Command(name, args...).Output()`).
pub fn os_runner() -> Arc<CmdRunner> {
    Arc::new(|name: &str, args: &[String]| {
        let out = OsRunner.run(&Cmd::new(name, args.iter().cloned())).map_err(|e| match e {
            spectra_base::proc::RunError::Spawn { source, .. } => session::exec_error(name, &source),
            other => other.to_string(),
        })?;
        if out.exit_code != 0 {
            return Err(if out.exit_code < 0 { "signal: killed".into() } else { format!("exit status {}", out.exit_code) });
        }
        Ok(out.stdout)
    })
}

/// What [`register_all_with`] wires; `None` picks the real thing.
#[derive(Default)]
pub struct Options {
    pub run: Option<Arc<CmdRunner>>,
    pub fs_usage: Option<Arc<dyn Starter>>,
    pub net_capture: Option<netcapture::Manager>,
    pub eslogger: Option<eslogger::Manager>,
    pub launchd: launchd::Options,
    pub systemd: systemd::Options,
}

/// Registers every helper method on `d` with the real commands, filesystem and host (Go's
/// `RegisterAll(d, nil)`); the launchd methods are unsupported off macOS, the systemd ones off
/// Linux.
pub fn register_all(d: &Dispatcher) -> Arc<launchd::Service> {
    register_all_with(d, Options::default())
}

/// [`register_all`] with injected seams.
pub fn register_all_with(d: &Dispatcher, opts: Options) -> Arc<launchd::Service> {
    let run = opts.run.unwrap_or_else(os_runner);
    let fs_usage = Arc::new(fsusage::Manager::new(opts.fs_usage.unwrap_or_else(|| Arc::new(OsStarter))));
    let euid = u32::try_from(spectra_sys::euid()).unwrap_or(u32::MAX);
    let random: Arc<dyn Random> = Arc::new(OsRandom);
    let net = Arc::new(opts.net_capture.unwrap_or_else(|| netcapture::Manager::new(Arc::new(OsStarter), "", euid, random)));

    d.register("helper.health", |_, _| {
        let mut m = Map::new();
        m.insert("ok".into(), true.into());
        m.insert("helper".into(), true.into());
        encode(&m)
    });

    let r = Arc::clone(&run);
    d.register("helper.powermetrics.sample", move |_, params| {
        let (duration_ms, samplers) = parse_powermetrics_params(params).map_err(HandlerError::internal)?;
        let args = ["--samplers", &samplers, "-n", "1", "-i", &duration_ms.to_string(), "--format", "plist"].map(String::from);
        let out = r("powermetrics", &args).map_err(|e| HandlerError::internal(format!("powermetrics: {e}")))?;
        raw_result("raw_plist", &out)
    });

    let r = Arc::clone(&run);
    d.register("helper.process.tree", move |_, _| {
        // ps with full information, as the user-space collector runs it, but as root so system
        // daemons appear.
        let out = r("ps", &["-axwwo", "pid=,ppid=,rss=,vsz=,uid=,user=,command="].map(String::from))
            .map_err(|e| HandlerError::internal(format!("ps: {e}")))?;
        raw_result("raw_ps", &out)
    });

    let r = Arc::clone(&run);
    d.register("helper.firewall.rules", move |_, _| {
        let out = r("pfctl", &["-s", "rules"].map(String::from)).map_err(|e| HandlerError::internal(format!("pfctl rules: {e}")))?;
        raw_result("raw_rules", &out)
    });

    let f = Arc::clone(&fs_usage);
    d.register("helper.fs_usage.start", move |uid, params| {
        let p = fsusage::decode_start(params.unwrap_or_default())
            .map_err(|e| HandlerError::internal(format!("helper.fs_usage.start invalid params: {e}")))?;
        encode(&f.start(uid, &p).map_err(HandlerError::internal)?)
    });
    let f = Arc::clone(&fs_usage);
    d.register("helper.fs_usage.stop", move |uid, params| {
        let handle = fsusage::decode_stop(params.unwrap_or_default())
            .map_err(|e| HandlerError::internal(format!("helper.fs_usage.stop invalid params: {e}")))?;
        encode(&f.stop(uid, &handle).map_err(HandlerError::internal)?)
    });

    let n = Arc::clone(&net);
    d.register("helper.net_capture.start", move |uid, params| {
        let p = netcapture::decode_start(params.unwrap_or_default())
            .map_err(|e| HandlerError::internal(format!("helper.net_capture.start invalid params: {e}")))?;
        encode(&n.start(uid, &p).map_err(HandlerError::internal)?)
    });
    let n = Arc::clone(&net);
    d.register("helper.net_capture.stop", move |uid, params| {
        let handle = netcapture::decode_stop(params.unwrap_or_default())
            .map_err(|e| HandlerError::internal(format!("helper.net_capture.stop invalid params: {e}")))?;
        encode(&n.stop(uid, &handle).map_err(HandlerError::internal)?)
    });

    let r = Arc::clone(&run);
    d.register("helper.tcc.system.query", move |_, params| tcc_query(r.as_ref(), params));

    let es = Arc::new(opts.eslogger.unwrap_or_else(eslogger::Manager::host).with_audit(d.audit_log(), d.clock()));
    d.register_cancellable(eslogger::METHOD, move |uid, params, cancel| {
        encode(&es.sample(uid, params, cancel).map_err(HandlerError::internal)?)
    });

    systemd::register(d, opts.systemd);
    launchd::register(d, opts.launchd)
}

fn raw_result(key: &str, out: &[u8]) -> HandlerResult {
    let mut m = Map::new();
    m.insert(key.into(), Value::String(String::from_utf8_lossy(out).into_owned()));
    encode(&m)
}

/// The sampler names untrusted callers may ask powermetrics for.
const ALLOWED_SAMPLERS: [&str; 8] = ["tasks", "cpu_power", "gpu_power", "ane_power", "network", "disk", "interrupts", "thermal"];
const DEFAULT_DURATION_MS: i64 = 500;
/// Bounds how long one request can hold the root helper inside a powermetrics sample.
const MAX_DURATION_MS: i64 = 10_000;
const DEFAULT_SAMPLERS: &str = "cpu_power,gpu_power,network,disk";

/// Go's `validatePowermetricsSamplers`: the deduplicated, joined samplers when every one is
/// allowlisted; "" (the helper default) for none or any unknown one.
pub fn validate_samplers(input: &[String]) -> String {
    let mut out: Vec<&str> = Vec::new();
    for s in input {
        if !ALLOWED_SAMPLERS.contains(&s.as_str()) {
            return String::new();
        }
        if !out.contains(&s.as_str()) {
            out.push(s);
        }
    }
    out.join(",")
}

const POWERMETRICS_SPEC: Spec = Spec {
    name: "",
    type_string: "struct { DurationMS *int \"json:\\\"duration_ms\\\"\"; Samplers []string \"json:\\\"samplers\\\"\" }",
    fields: &["duration_ms", "samplers"],
};

/// Go's `parsePowermetricsParams`: an omitted `duration_ms` is the default; an explicit one
/// must be in (0, 10000].
pub fn parse_powermetrics_params(params: Option<&[u8]>) -> Result<(i64, String), String> {
    let (mut duration, mut samplers): (Option<i64>, Option<Vec<String>>) = (None, None);
    if let Some(raw) = params
        && !raw.is_empty()
        && raw != b"null"
    {
        jsonin::unmarshal(raw, &POWERMETRICS_SPEC, &mut |name, v, f| {
            if name == "duration_ms" {
                if v == b"null" {
                    duration = None;
                } else if let Some(n) = f.int(v) {
                    duration = Some(n);
                }
            } else if let Some(s) = f.strings(v, &samplers) {
                samplers = s;
            }
        })
        .map_err(|e| format!("helper.powermetrics.sample invalid params: {e}"))?;
    }
    let duration = duration.unwrap_or(DEFAULT_DURATION_MS);
    if duration <= 0 || duration > MAX_DURATION_MS {
        return Err(format!("helper.powermetrics.sample requires 0 < duration_ms <= {MAX_DURATION_MS}"));
    }
    let mut s = validate_samplers(samplers.as_deref().unwrap_or_default());
    if s.is_empty() {
        s = DEFAULT_SAMPLERS.into();
    }
    Ok((duration, s))
}

const TCC_SPEC: Spec = Spec { name: "", type_string: "struct { BundleID string \"json:\\\"bundle_id\\\"\" }", fields: &["bundle_id"] };
const TCC_DB: &str = "/Library/Application Support/com.apple.TCC/TCC.db";

fn tcc_query(run: &CmdRunner, params: Option<&[u8]>) -> HandlerResult {
    let mut id = String::new();
    let decoded = jsonin::unmarshal(params.unwrap_or_default(), &TCC_SPEC, &mut |_, v, f| {
        if let Some(s) = f.string(v) {
            id = s;
        }
    });
    if decoded.is_err() || id.is_empty() {
        return Err(HandlerError::internal("helper.tcc.system.query requires {\"bundle_id\":\"...\"}"));
    }
    if !spectra_macos::bundleid::valid(&id) {
        return Err(HandlerError::internal(format!(
            "helper.tcc.system.query rejects invalid bundle_id {}",
            spectra_host::goerr::quote(&id)
        )));
    }
    // The id is allowlisted ([A-Za-z0-9._-]), so Go's %q of it is the id in double quotes.
    let query = format!("SELECT service, auth_value FROM access WHERE client={}", spectra_host::goerr::quote(&id));
    let out = run("sqlite3", &[TCC_DB.to_string(), query])
        .map_err(|e| HandlerError::internal(format!("tcc query: {e} (is Full Disk Access granted to the helper?)")))?;
    let mut m = Map::new();
    m.insert("raw_rows".into(), Value::String(String::from_utf8_lossy(&out).into_owned()));
    m.insert("bundle_id".into(), id.into());
    encode(&m)
}

#[cfg(test)]
mod tests;
