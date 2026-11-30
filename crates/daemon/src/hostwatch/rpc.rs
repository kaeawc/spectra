//! The host-watch methods (Go's `rpc.go`): `watch.current`, `watch.samples`, `alerts.list`,
//! `alerts.ack`, `alerts.subscribe`, `process.history` and `process.origins`.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Serialize;
use spectra_base::gojson::GoTime;
use spectra_base::gojsondecode::{self, Decoder, Field, Value, match_field};
use spectra_base::logger::Value as LogValue;
use spectra_host::spawnorigin::{self, Query};
use tokio::sync::mpsc;

use super::model::{Alert, Sample};
use super::service::{Notification, Service};
use crate::rpc::{Kind, Scalar, Spec, decode_go_params, decode_scalars};
use crate::server::{HandlerError, HandlerResult, Request, Server, reply};

/// The method that looks up recorded spawn origins by (pid, start time).
pub const METHOD_PROCESS_ORIGINS: &str = "process.origins";

/// Registers the service's methods on `server` (Go's `RegisterMethods`).
pub fn register_methods(server: &Server, svc: &Arc<Service>) {
    let s = Arc::clone(svc);
    server.register_blocking("watch.current", move |_req| current_rpc(&s));
    let s = Arc::clone(svc);
    server.register_blocking("watch.samples", move |req| samples_rpc(&s, &req));
    let s = Arc::clone(svc);
    server.register_blocking("alerts.list", move |req| alerts_rpc(&s, &req));
    let s = Arc::clone(svc);
    server.register_blocking("alerts.ack", move |req| ack_rpc(&s, &req));
    let s = Arc::clone(svc);
    server.register(
        "alerts.subscribe",
        Arc::new(move |req| {
            let s = Arc::clone(&s);
            Box::pin(async move { subscribe_rpc(&s, req) })
        }),
    );
    let s = Arc::clone(svc);
    server.register_blocking("process.history", move |req| history_rpc(&s, &req));
    let s = Arc::clone(svc);
    server.register_blocking(METHOD_PROCESS_ORIGINS, move |req| origins_rpc(&s, &req));
}

pub(super) fn current_rpc(svc: &Service) -> HandlerResult {
    #[derive(Serialize)]
    struct Current {
        sample: Sample,
        active_alerts: Vec<Alert>,
    }
    let (sample, active_alerts) = svc.current();
    reply(&Current { sample, active_alerts })
}

pub(super) fn samples_rpc(svc: &Service, req: &Request) -> HandlerResult {
    const SPEC: Spec = Spec {
        go_type: "struct { Since string \"json:\\\"since\\\"\"; Limit int \"json:\\\"limit\\\"\" }",
        fields: &[("since", Kind::Str), ("limit", Kind::Int)],
    };
    let p = decode_scalars(req, &SPEC)?;
    let (since, limit) = (Scalar::text(&p, "since"), Scalar::int(&p, "limit"));
    if !(0..=2000).contains(&limit) {
        return Err(HandlerError::invalid_params("limit must be 1..2000"));
    }
    let since = if since.is_empty() {
        None
    } else {
        Some(GoTime::parse_rfc3339(&since).map_err(|_| HandlerError::invalid_params("since must be RFC3339"))?)
    };
    reply(&svc.samples(since, limit).map_err(HandlerError::internal)?)
}

pub(super) fn alerts_rpc(svc: &Service, req: &Request) -> HandlerResult {
    const SPEC: Spec = Spec {
        go_type: "struct { State string \"json:\\\"state\\\"\"; Limit int \"json:\\\"limit\\\"\" }",
        fields: &[("state", Kind::Str), ("limit", Kind::Int)],
    };
    let p = decode_scalars(req, &SPEC)?;
    let (mut state, limit) = (Scalar::text(&p, "state"), Scalar::int(&p, "limit"));
    if state.is_empty() {
        state = "firing".to_string();
    }
    if !["all", "firing", "resolved"].contains(&state.as_str()) {
        return Err(HandlerError::invalid_params("state must be firing, resolved, or all"));
    }
    if !(0..=2000).contains(&limit) {
        return Err(HandlerError::invalid_params("limit must be 1..2000"));
    }
    reply(&svc.alerts(&state, limit).map_err(HandlerError::internal)?)
}

pub(super) fn ack_rpc(svc: &Service, req: &Request) -> HandlerResult {
    const SPEC: Spec = Spec { go_type: "struct { ID string \"json:\\\"id\\\"\" }", fields: &[("id", Kind::Str)] };
    let id = Scalar::text(&decode_scalars(req, &SPEC)?, "id");
    if id.is_empty() {
        return Err(HandlerError::invalid_params("id is required"));
    }
    match svc.ack(&id) {
        Ok(a) => reply(&a),
        Err(e) if e.not_found => Err(HandlerError::invalid_params("unknown alert id")),
        Err(e) => Err(HandlerError::internal(e.to_string())),
    }
}

pub(super) fn subscribe_rpc(svc: &Arc<Service>, req: Request) -> HandlerResult {
    const SPEC: Spec = Spec { go_type: "struct { Samples bool \"json:\\\"samples\\\"\" }", fields: &[("samples", Kind::Bool)] };
    let samples = Scalar::flag(&decode_scalars(&req, &SPEC)?, "samples");
    svc.start_subscription(req.notifier.clone(), req.done.clone(), samples);
    reply(&BTreeMap::from([("subscribed", true)]))
}

pub(super) fn history_rpc(svc: &Service, req: &Request) -> HandlerResult {
    const SPEC: Spec = Spec {
        go_type: "struct { PID int \"json:\\\"pid\\\"\"; Limit int \"json:\\\"limit\\\"\" }",
        fields: &[("pid", Kind::Int), ("limit", Kind::Int)],
    };
    let p = decode_scalars(req, &SPEC)?;
    let (pid, limit) = (Scalar::int(&p, "pid"), Scalar::int(&p, "limit"));
    if pid <= 0 || !(0..=2000).contains(&limit) {
        return Err(HandlerError::invalid_params("positive pid and limit <= 2000 required"));
    }
    reply(&svc.process_history(pid, limit).map_err(HandlerError::internal)?)
}

pub(super) fn origins_rpc(svc: &Service, req: &Request) -> HandlerResult {
    let slice: GoSlice = decode_go_params(req, ORIGINS_PARAMS, origins_params)?;
    let mut processes = slice.backing;
    processes.truncate(slice.len);
    if processes.len() > spawnorigin::MAX_QUERIES {
        return Err(HandlerError::invalid_params(format!("at most {} processes per call", spawnorigin::MAX_QUERIES)));
    }
    reply(&svc.origins(&processes))
}

const ORIGINS_PARAMS: &str = "struct { Processes []spawnorigin.Query \"json:\\\"processes\\\"\" }";

/// A Go `[]spawnorigin.Query`: `backing` up to its capacity, of which the first `len` are the
/// slice. A repeated key decodes into it again, and Go grows within the capacity without zeroing,
/// so an element cut off by a shorter array comes back when a later, longer one reaches it.
#[derive(Default)]
struct GoSlice {
    backing: Vec<Query>,
    len: usize,
}

/// The fields of `process.origins`' params (`struct { Processes []spawnorigin.Query }`), as Go's
/// `json.Unmarshal` fills them: elements decode into what the slice already holds (a `null`
/// element keeps it); an empty array or `null` drops the capacity too.
fn origins_params(d: &mut Decoder, pairs: &[(String, Value<'_>)], out: &mut GoSlice) -> Result<(), String> {
    for (key, val) in pairs {
        if match_field(key, &["processes"]).is_none() {
            continue;
        }
        match val {
            Value::Array(items) if items.is_empty() => *out = GoSlice::default(),
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    if i >= out.backing.len() {
                        out.backing.push(Query::default());
                    }
                    match item {
                        Value::Object(fields) => query_fields(d, fields, &mut out.backing[i])?,
                        Value::Null => {}
                        other => anon_field_error(d, other.kind(), "processes", "spawnorigin.Query"),
                    }
                }
                out.len = items.len();
            }
            Value::Null => *out = GoSlice::default(),
            other => anon_field_error(d, other.kind(), "processes", "[]spawnorigin.Query"),
        }
    }
    Ok(())
}

fn query_fields(d: &mut Decoder, pairs: &[(String, Value<'_>)], q: &mut Query) -> Result<(), String> {
    for (key, val) in pairs {
        match match_field(key, &["pid", "start_time"]) {
            Some("pid") => d.int(val, &Field { strukt: "Query", path: "processes.pid" }, "int", &mut q.pid),
            Some(_) => gojsondecode::time(val, &mut q.start_time)?,
            None => {}
        }
    }
    Ok(())
}

/// Go's type error for a field of an anonymous struct, which it names with an empty struct name
/// (`Go struct field .processes`).
fn anon_field_error(d: &mut Decoder, kind: &str, path: &str, go_type: &str) {
    d.first_error.get_or_insert_with(|| format!("json: cannot unmarshal {kind} into Go struct field .{path} of type {go_type}"));
}

impl Service {
    /// Sends the caller the alert events (and the samples, when asked) until its connection
    /// closes (Go's `subscribe`). Must run inside the server's runtime.
    pub(super) fn start_subscription(self: &Arc<Service>, notifier: crate::server::Notifier, done: crate::server::Signal, samples: bool) {
        let (id, mut rx): (u64, mpsc::Receiver<Notification>) = self.add_subscriber(samples);
        let svc = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = done.wait() => break,
                    n = rx.recv() => {
                        let Some(n) = n else { break };
                        let sent = match &n {
                            Notification::Sample(s) => notifier.notify_wait("watch.sample", s).await,
                            Notification::Event(e) => notifier.notify_wait("alerts.event", e).await,
                        };
                        if let Err(e) = sent {
                            svc.logger.warn("watch subscriber notify failed", &[("error", LogValue::from(e.to_string()))]);
                            break;
                        }
                    }
                }
            }
            svc.unsubscribe(id);
        });
    }
}
