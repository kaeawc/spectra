//! One MCP session over stdio: the go-sdk server's request handling and Spectra's transport
//! wrappers around it (`internal/mcp/server.go`, `transport.go`).
//!
//! Requests are read in order. `tools/call` runs on its own thread, as the SDK serves calls
//! concurrently; every other method answers before the next message is read. Tool calls other
//! than the job tools take turns through a one-call slot (a call cancelled while queued never
//! runs). A `notifications/cancelled` cancels its call and drops the call's reply. At the end of
//! input the session waits (up to `eof_wait`) for open calls to reply, then cancels what is left
//! and closes the job store.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::clock::{Clock, SystemClock};
use spectra_base::gojson::{self, GoFormatter, Layout};
use spectra_base::hostos::Kind;
use spectra_base::logger::{self, Logger};

use crate::ctx::{CallCtx, Cancel, PROGRESS_EVERY, Progress, ProgressUpdate, lock};
use crate::jobs::{JobConfig, JobStore, Owner};
use crate::jobtools;
use crate::reader::FrameReader;
use crate::registry::Registry;
use crate::result::{empty_object, encode_call_result, raw};
use crate::sessionless;
use crate::surface::{self, CAPABILITIES};
use crate::tasks;
use crate::wire::{self, CODE_INVALID_PARAMS, CODE_INVALID_REQUEST, CODE_METHOD_NOT_FOUND, Id, Message, Request, RpcError, kind, quote};

/// Go's `defaultEOFWait`.
pub const DEFAULT_EOF_WAIT: Duration = Duration::from_secs(30);

/// The session's settings.
#[derive(Clone)]
pub struct Config {
    /// `serverInfo.version`.
    pub version: String,
    /// How long a session whose input closed waits for open calls to reply.
    pub eof_wait: Duration,
    pub jobs: JobConfig,
    /// Times direct calls' progress (wall time).
    pub progress_clock: Arc<dyn Clock>,
    /// The period of elapsed-time progress.
    pub progress_every: Duration,
    /// Lifecycle records (`--verbose`); discards them by default.
    pub logger: Arc<dyn Logger>,
    /// The OS `tools/list` lists for ([`surface::tools_for`]); the host's by default.
    pub os: Kind,
}

impl Config {
    pub fn new(version: &str) -> Config {
        Config {
            version: version.to_string(),
            eof_wait: DEFAULT_EOF_WAIT,
            jobs: JobConfig::default(),
            progress_clock: Arc::new(SystemClock),
            progress_every: PROGRESS_EVERY,
            logger: logger::discard(),
            os: Kind::Unknown,
        }
    }
}

/// The server: the tool registry and the session settings.
pub struct Server {
    registry: Arc<Registry>,
    cfg: Config,
    live: Arc<Mutex<Option<Arc<Session>>>>,
}

/// Ends the session [`Server::run`] is serving from another thread (a termination signal).
#[derive(Clone)]
pub struct Stopper {
    live: Arc<Mutex<Option<Arc<Session>>>>,
    log: Arc<dyn Logger>,
}

impl Stopper {
    /// Go's cancelled run context: the session's calls are cancelled, nothing more is written
    /// and its jobs are closed. The caller then ends the process.
    pub fn stop(&self) {
        self.log.info("server session disconnected", &[("session_id", "".into())]);
        if let Some(session) = lock(&self.live).take() {
            session.shutdown();
        }
        self.log.error("server run cancelled", &[("error", "context canceled".into())]);
    }
}

impl Server {
    pub fn new(registry: Registry, cfg: Config) -> Server {
        Server { registry: Arc::new(registry), cfg, live: Arc::new(Mutex::new(None)) }
    }

    /// A handle that ends [`Server::run`]'s session from another thread.
    pub fn stopper(&self) -> Stopper {
        Stopper { live: Arc::clone(&self.live), log: Arc::clone(&self.cfg.logger) }
    }

    /// Serves one session until the input ends. An error is what ended the session early
    /// (Go's `mcp session: ...`); `spectra-mcp` exits 1 on it.
    pub fn run<R: BufRead, W: Write + Send + 'static>(&self, input: R, output: W) -> Result<(), String> {
        let log = Arc::clone(&self.cfg.logger);
        log.info("server run start", &[]);
        log.info("server connecting", &[]);
        let session = Arc::new(Session {
            registry: Arc::clone(&self.registry),
            cfg: self.cfg.clone(),
            out: Output::new(Box::new(output)),
            state: Mutex::new(SessionState::default()),
            calls: Mutex::new(HashMap::new()),
            slot: Slot::default(),
            jobs: JobStore::new(self.cfg.jobs.clone()),
            owner: 1,
            batches: Mutex::new(HashMap::new()),
            log: Arc::clone(&log),
            subs: Mutex::new(proto::Subs::default()),
        });
        *lock(&self.live) = Some(Arc::clone(&session));
        session.attach();
        log.info("server session connected", &[("session_id", "".into())]);
        let mut reader = FrameReader::new(input);
        let end = loop {
            match reader.next_value() {
                Ok(Some(frame)) => {
                    if let Err(e) = session.frame(&frame) {
                        break Err(e);
                    }
                }
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        if end.is_ok() {
            session.out.wait_idle(self.cfg.eof_wait);
        }
        // A stopped session was already shut down and logged by its stopper.
        if lock(&self.live).take().is_some() {
            session.shutdown();
            log.info("server session disconnected", &[("session_id", "".into())]);
            match &end {
                Ok(()) => log.info("server session ended", &[]),
                Err(e) => log.error("server session ended with error", &[("error", e.as_str().into())]),
            }
        }
        end.map_err(|e| format!("mcp session: {e}"))
    }
}

#[derive(Default)]
struct SessionState {
    initialized: bool,
    /// The negotiated revision; empty before `initialize`.
    protocol: String,
    /// The revision the client asked for at `initialize`; empty before it.
    requested: String,
}

struct Session {
    registry: Arc<Registry>,
    cfg: Config,
    out: Output,
    state: Mutex<SessionState>,
    /// Running `tools/call` requests, for `notifications/cancelled`.
    calls: Mutex<HashMap<Id, Cancel>>,
    slot: Slot,
    jobs: Arc<JobStore>,
    owner: Owner,
    /// Go's `ioConn.batches`: the open batches by the id of each request they wait on.
    batches: Mutex<HashMap<BatchKey, Arc<Batch>>>,
    log: Arc<dyn Logger>,
    /// What the client subscribed to (resources and `subscriptions/listen`).
    subs: Mutex<proto::Subs>,
}

/// What a batch tracks a request by: its id, or the zero id every notification carries (Go's
/// `jsonrpc2.ID{}`), which never gets a reply.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum BatchKey {
    Zero,
    Id(Id),
}

impl BatchKey {
    /// `%q` of the id struct, as Go's "duplicate message ID" prints it.
    fn quoted(&self) -> String {
        match self {
            BatchKey::Zero => "{<nil>}".to_string(),
            BatchKey::Id(Id::Int(n)) => format!("{{{}}}", wire::quote_rune(*n)),
            BatchKey::Id(Id::Str(s)) => format!("{{{}}}", quote(s)),
        }
    }

    /// `%v` of `id.Raw()`.
    fn raw(&self) -> String {
        match self {
            BatchKey::Zero => "<nil>".to_string(),
            BatchKey::Id(Id::Int(n)) => n.to_string(),
            BatchKey::Id(Id::Str(s)) => s.clone(),
        }
    }
}

/// An incoming batch (Go's `msgBatch`): it answers once every request in it has, which a
/// notification in it never does, so a batch holding one is never answered.
struct Batch {
    state: Mutex<BatchState>,
}

struct BatchState {
    /// The reply slot of each request still owed a reply.
    index: HashMap<BatchKey, usize>,
    replies: Vec<Option<IdReply>>,
}

impl Batch {
    /// Records the reply to `id`; the batch's replies once none is owed.
    fn record(&self, id: &Id, bytes: Vec<u8>) -> Option<Vec<IdReply>> {
        let mut st = lock(&self.state);
        let slot = st.index.remove(&BatchKey::Id(id.clone()))?;
        st.replies[slot] = Some((id.clone(), bytes));
        st.index.is_empty().then(|| st.replies.iter_mut().filter_map(Option::take).collect())
    }
}

/// A written reply and the call it answers.
type IdReply = (Id, Vec<u8>);

type Reply = Result<Box<RawValue>, RpcError>;

/// Go's `methodInfo` flags and params type, for the methods the SDK server registers.
struct MethodInfo {
    notification: bool,
    params_optional: bool,
    go_type: &'static str,
}

fn method_info(method: &str) -> Option<MethodInfo> {
    let (notification, params_optional, go_type) = match method {
        "completion/complete" => (false, false, "CompleteParams"),
        "initialize" => (false, false, "initializeParamsV2"),
        "ping" => (false, true, "PingParams"),
        "prompts/list" => (false, true, "ListPromptsParams"),
        "prompts/get" => (false, false, "GetPromptParams"),
        "tools/list" => (false, true, "ListToolsParams"),
        "tools/call" => (false, false, "CallToolParamsRaw"),
        "tasks/get" => (false, false, "GetTaskParams"),
        "tasks/cancel" => (false, false, "CancelTaskParams"),
        "tasks/update" => (false, false, "UpdateTaskParams"),
        "resources/list" => (false, true, "ListResourcesParams"),
        "resources/templates/list" => (false, true, "ListResourceTemplatesParams"),
        "resources/read" => (false, false, "ReadResourceParams"),
        "logging/setLevel" => (false, false, "SetLoggingLevelParams"),
        "resources/subscribe" => (false, false, "SubscribeParams"),
        "subscriptions/listen" => (false, false, "SubscriptionsListenParams"),
        "resources/unsubscribe" => (false, false, "UnsubscribeParams"),
        "notifications/cancelled" => (true, true, "CancelledParams"),
        "notifications/initialized" => (true, true, "InitializedParams"),
        "notifications/roots/list_changed" => (true, true, "RootsListChangedParams"),
        "notifications/progress" => (true, false, "ProgressNotificationParams"),
        _ => return None,
    };
    Some(MethodInfo { notification, params_optional, go_type })
}

/// Methods a sessionless request cannot call: they belong to the session `initialize` opens.
fn removed_when_sessionless(method: &str) -> bool {
    matches!(
        method,
        "initialize"
            | "ping"
            | "logging/setLevel"
            | "resources/subscribe"
            | "resources/unsubscribe"
            | "notifications/initialized"
            | "notifications/roots/list_changed"
    )
}

/// Methods served before `initialize` (go-sdk's `ServerSession.handle`).
fn allowed_before_initialize(method: &str) -> bool {
    matches!(
        method,
        "initialize"
            | "ping"
            | "notifications/initialized"
            | "notifications/roots/list_changed"
            | "logging/setLevel"
            | "resources/subscribe"
            | "resources/unsubscribe"
            | "server/discover"
    )
}

fn rpc(code: i64, message: impl Into<String>) -> Reply {
    Err(RpcError::new(code, message))
}

/// The members of a params object, in order, with each value's byte offset in `raw`.
fn members(raw: &str) -> Vec<(String, usize, &str)> {
    let Ok(map) = serde_json::from_str::<HashMap<String, &RawValue>>(raw) else { return Vec::new() };
    let base = raw.as_ptr() as usize;
    let mut out: Vec<(String, usize, &str)> = map.into_iter().map(|(k, v)| (k, v.get().as_ptr() as usize - base, v.get())).collect();
    out.sort_by_key(|m| m.1);
    out
}

/// A string member of the params object (exact key, last duplicate wins), or the SDK
/// decoder's type error, which quotes the input from the bad value on.
fn string_member(method: &str, go_type: &str, raw: &str, key: &str) -> Result<Option<String>, RpcError> {
    let Some((_, off, value)) = members(raw).into_iter().rev().find(|m| m.0 == key) else { return Ok(None) };
    match kind(value) {
        "string" => Ok(serde_json::from_str::<String>(value).ok()),
        "null" => Ok(None),
        _ => Err(RpcError::new(
            CODE_INVALID_PARAMS,
            format!(
                "handling '{method}': invalid params: unmarshaling {} into a *mcp.{go_type}: json: cannot unmarshal {} into Go struct field mcp.{go_type}.{key} of type string",
                quote(raw),
                wire::quote_prefix(&raw[off..])
            ),
        )),
    }
}

/// Whether the request declares the Tasks extension: its `_meta` client capabilities carry
/// `extensions` with the extension's key. The declaration is per request; malformed or absent
/// `_meta` never declares it.
fn declares_tasks(params: Option<&RawValue>) -> bool {
    let Some(p) = params else { return false };
    let Some(meta) = members(p.get()).into_iter().rev().find(|m| m.0 == "_meta").map(|m| m.2) else { return false };
    let Some(caps) = members(meta).into_iter().rev().find(|m| m.0 == "io.modelcontextprotocol/clientCapabilities").map(|m| m.2) else {
        return false;
    };
    let Some(extensions) = members(caps).into_iter().rev().find(|m| m.0 == "extensions").map(|m| m.2) else { return false };
    members(extensions).iter().any(|m| m.0 == tasks::EXTENSION)
}

impl Session {
    fn protocol(&self) -> String {
        lock(&self.state).protocol.clone()
    }

    /// One frame: a message or a batch.
    fn frame(self: &Arc<Self>, frame: &RawValue) -> Result<(), String> {
        let (msgs, batch) = wire::split_frame(frame)?;
        if !batch {
            if let Some(Message::Request(req)) = msgs.into_iter().next() {
                self.request(req);
            }
            return Ok(());
        }
        let protocol = self.protocol();
        if protocol.as_str() >= "2025-06-18" {
            return Err(format!("JSON-RPC batching is not supported in 2025-06-18 and later (request version: {protocol})"));
        }
        self.track_batch(&msgs)?;
        for m in msgs {
            if let Message::Request(req) = m {
                self.request(req);
            }
        }
        Ok(())
    }

    /// Go's `ioConn.Read` for a batch: each request in it, notifications included, takes a slot
    /// keyed by its id (a notification by the zero id), so a second notification, or an id an
    /// open batch already waits on, ends the session.
    fn track_batch(&self, msgs: &[Message]) -> Result<(), String> {
        let mut index = HashMap::new();
        let mut order = Vec::new();
        for m in msgs {
            if let Message::Request(req) = m {
                let key = req.id.clone().map_or(BatchKey::Zero, BatchKey::Id);
                if index.insert(key.clone(), order.len()).is_some() {
                    return Err(format!("duplicate message ID {}", key.quoted()));
                }
                order.push(key);
            }
        }
        if order.is_empty() {
            return Ok(());
        }
        let mut open = lock(&self.batches);
        if let Some(seen) = order.iter().find(|k| open.contains_key(k)) {
            return Err(format!("invalid request: batch contains previously seen request {}", seen.raw()));
        }
        let batch = Arc::new(Batch { state: Mutex::new(BatchState { index, replies: vec![None; order.len()] }) });
        for key in order {
            open.insert(key, Arc::clone(&batch));
        }
        Ok(())
    }

    fn request(self: &Arc<Self>, req: Request) {
        if let Some(id) = &req.id {
            self.out.request(id);
        }
        if req.method == "notifications/cancelled" {
            self.cancelled(req.params.as_deref());
        }
        if let Some(reply) = self.handle(&req)
            && let Some(id) = &req.id
        {
            self.deliver(id, reply);
        }
    }

    /// Go's preempter for `notifications/cancelled`: the call's context ends and its reply is
    /// dropped.
    fn cancelled(&self, params: Option<&RawValue>) {
        let Some(params) = params else { return };
        let Some((_, _, id)) = members(params.get()).into_iter().rev().find(|m| m.0 == "requestId") else { return };
        let id = match kind(id) {
            "string" => serde_json::from_str::<String>(id).ok().map(Id::Str),
            "number" => id.parse::<f64>().ok().map(|f| {
                #[allow(clippy::cast_possible_truncation)]
                Id::Int(f as i64)
            }),
            _ => None,
        };
        let Some(id) = id else { return };
        self.out.cancel(&id);
        if let Some(c) = lock(&self.calls).get(&id) {
            c.cancel();
        }
    }

    /// Go's `ioConn.Write` of a response: one that an open batch waits on goes to the batch,
    /// which is written once all its replies are in; any other is written at once.
    fn deliver(&self, id: &Id, reply: Reply) {
        let bytes = match reply {
            Ok(result) => wire::encode_result(id, &result),
            Err(e) => wire::encode_error(id, &e),
        };
        let batch = lock(&self.batches).remove(&BatchKey::Id(id.clone()));
        match batch {
            None => self.out.reply(id, &bytes),
            Some(batch) => {
                if let Some(replies) = batch.record(id, bytes) {
                    self.out.reply_batch(&replies);
                }
            }
        }
    }

    /// Answers a request, or starts a `tools/call` that answers later (`None`). Notifications
    /// never answer.
    fn handle(self: &Arc<Self>, req: &Request) -> Option<Reply> {
        let is_call = req.id.is_some();
        let method = req.method.as_str();
        // Go's `ServerSession.handle`: a call carrying the 2026-07-28 `_meta` is served without
        // `initialize`, and a few methods do not exist for it.
        let requested = if is_call {
            match sessionless::validate(req.params.as_deref()) {
                Ok(r) => r,
                Err(e) => return Some(Err(e)),
            }
        } else {
            None
        };
        let sessionless = requested.is_some();
        if let Some(version) = requested {
            if removed_when_sessionless(method) {
                self.log.error("method removed in the new protocol", &[("method", method.into())]);
                return Some(rpc(CODE_METHOD_NOT_FOUND, format!("method not found: {}", quote(method))));
            }
            // The first call opens the session; its revision is what `initialize` would have asked
            // for (go-sdk stores the call's `_meta` as the session's initialize params).
            let mut st = lock(&self.state);
            if !st.initialized {
                st.initialized = true;
                st.requested = version;
            }
        } else if !allowed_before_initialize(method) && !lock(&self.state).initialized && is_call {
            self.log.error("method invalid during initialization", &[("method", method.into())]);
            return Some(rpc(0, format!("method {} is invalid during session initialization", quote(method))));
        }
        let reply = self.dispatch(req, sessionless)?;
        Some(if sessionless { reply.map(|r| sessionless::annotate(method, &self.cfg.version, &r)) } else { reply })
    }

    fn dispatch(self: &Arc<Self>, req: &Request, sessionless: bool) -> Option<Reply> {
        let is_call = req.id.is_some();
        let method = req.method.as_str();
        if sessionless && method == "server/discover" {
            return Some(Ok(sessionless::discover()));
        }
        let Some(info) = method_info(method) else {
            return is_call.then(|| rpc(CODE_METHOD_NOT_FOUND, format!("method not found: {}", quote(method))));
        };
        if info.notification && is_call {
            return Some(rpc(CODE_INVALID_REQUEST, format!("invalid request: unexpected id for {}", quote(method))));
        }
        if !info.notification && !is_call {
            return None;
        }
        if info.notification {
            if method == "notifications/initialized" {
                self.log.info("session initialized", &[]);
            }
            return None;
        }
        if matches!(method, "tasks/get" | "tasks/cancel" | "tasks/update") && !declares_tasks(req.params.as_deref()) {
            return Some(Err(tasks::missing_capability()));
        }
        let params = match self.params(method, &info, req.params.as_deref()) {
            Ok(p) => p,
            Err(e) => return Some(Err(e)),
        };
        match method {
            "initialize" => Some(self.initialize(params)),
            "ping" => Some(Ok(empty_object())),
            "logging/setLevel" => Some(Ok(empty_object())),
            "tools/list" => Some(tools_list(params, self.cfg.os)),
            "tools/call" => {
                let id = req.id.clone()?;
                self.call_tool(id, params, sessionless)
            }
            "tasks/get" | "tasks/cancel" | "tasks/update" => self.task_call(method, params),
            "resources/list"
            | "resources/templates/list"
            | "resources/read"
            | "prompts/list"
            | "prompts/get"
            | "completion/complete"
            | "resources/subscribe"
            | "resources/unsubscribe"
            | "subscriptions/listen" => self.proto_call(req, params, sessionless),
            // Every method `method_info` lists is matched above.
            _ => Some(rpc(CODE_METHOD_NOT_FOUND, format!("method not found: {}", quote(method)))),
        }
    }

    /// The params checks of go-sdk's `checkRequest` and `unmarshalParams`: the object itself,
    /// or `None` for a method whose params may be absent or `null`.
    fn params<'a>(&self, method: &str, info: &MethodInfo, params: Option<&'a RawValue>) -> Result<Option<&'a RawValue>, RpcError> {
        let Some(p) = params else {
            if info.params_optional {
                return Ok(None);
            }
            return Err(RpcError::new(CODE_INVALID_REQUEST, "invalid request: missing required \"params\""));
        };
        let initialize = method == "initialize";
        match kind(p.get()) {
            "object" => Ok(Some(p)),
            "null" if info.params_optional => Ok(None),
            "null" if initialize => Err(RpcError::new(0, "handling 'initialize': missing required \"params\"")),
            "null" => {
                Err(RpcError::new(CODE_INVALID_REQUEST, format!("handling '{method}': invalid request: missing required \"params\"")))
            }
            _ if initialize => {
                let (q, v) = (quote(p.get()), wire::quote_prefix(p.get()));
                Err(RpcError::new(
                    0,
                    format!(
                        "handling 'initialize': unmarshaling {q} into a **mcp.initializeParamsV2: json: cannot unmarshal {v} into Go value of type mcp.initializeParamsV2"
                    ),
                ))
            }
            _ => {
                let (q, v, t) = (quote(p.get()), wire::quote_prefix(p.get()), info.go_type);
                Err(RpcError::new(
                    CODE_INVALID_PARAMS,
                    format!(
                        "handling '{method}': invalid params: unmarshaling {q} into a *mcp.{t}: json: cannot unmarshal {v} into Go value of type mcp.{t}"
                    ),
                ))
            }
        }
    }

    fn initialize(&self, params: Option<&RawValue>) -> Reply {
        let requested = match params {
            Some(p) => string_member("initialize", "initializeParamsV2", p.get(), "protocolVersion")
                .map_err(|e| RpcError::new(0, e.message.replacen("invalid params: ", "", 1)))?
                .unwrap_or_default(),
            None => String::new(),
        };
        let mut st = lock(&self.state);
        if st.initialized {
            self.log.error("duplicate initialize request", &[]);
            return rpc(0, "duplicate \"initialize\" received");
        }
        st.initialized = true;
        st.protocol = surface::negotiate(&requested).to_string();
        st.requested = requested;
        let result = format!(
            r#"{{"capabilities":{CAPABILITIES},"protocolVersion":{},"serverInfo":{{"name":"spectra-mcp","version":{}}}}}"#,
            wire::json_string(&st.protocol, false),
            wire::json_string(&self.cfg.version, false)
        );
        Ok(raw(result.into_bytes()))
    }

    /// A `tasks/*` call: the caller already declared the extension (checked in `dispatch`), so
    /// this decodes `taskId` and answers from the job store under the session's owner.
    fn task_call(&self, method: &str, params: Option<&RawValue>) -> Option<Reply> {
        let go_type = method_info(method).map_or("", |i| i.go_type);
        let raw = params.map_or("{}", RawValue::get);
        let task_id = match string_member(method, go_type, raw, "taskId") {
            Ok(Some(id)) if !id.is_empty() => id,
            Ok(_) => return Some(Err(RpcError::new(CODE_INVALID_PARAMS, "invalid params: missing required 'taskId' field"))),
            Err(e) => return Some(Err(e)),
        };
        let reply = match method {
            "tasks/get" => tasks::get(&self.jobs, self.owner, &task_id),
            "tasks/cancel" => tasks::cancel(&self.jobs, self.owner, &task_id),
            _ => tasks::update(&self.jobs, self.owner, &task_id),
        };
        Some(reply)
    }

    fn call_tool(self: &Arc<Self>, id: Id, params: Option<&RawValue>, sessionless: bool) -> Option<Reply> {
        let p = params.map(RawValue::get).unwrap_or("{}");
        let name = match string_member("tools/call", "CallToolParamsRaw", p, "name") {
            Ok(n) => n.unwrap_or_default(),
            Err(e) => return Some(Err(e)),
        };
        if !surface::is_tool(&name) {
            return Some(rpc(CODE_INVALID_PARAMS, format!("unknown tool {}", quote(&name))));
        }
        let args: Option<Box<RawValue>> =
            members(p).into_iter().rev().find(|m| m.0 == "arguments").and_then(|m| RawValue::from_string(m.2.to_string()).ok());
        // A declaring client calling a job-wrapped tool gets a task instead of a result: the
        // job registers synchronously (its checks mirroring `job_start`), so the reply can be
        // the creation result at once. A failed check is a normal tool-error result, no task.
        if declares_tasks(params) && surface::JOB_WRAPPED_TOOLS.contains(&name.as_str()) {
            return Some(match tasks::start(&self.jobs, &self.registry, &Cancel::new(), self.owner, &name, args) {
                Ok(rec) => Ok(tasks::create_result(&rec)),
                Err(res) => {
                    let encoded = encode_call_result(&res);
                    // Sessionless annotation happens in `handle`; a legacy session that asked
                    // for 2026-07-28 gets its `resultType` here, as the threaded path adds it.
                    Ok(if sessionless || !self.multi_round_trip() { encoded } else { sessionless::with_result_type(&encoded) })
                }
            });
        }
        let cancel = Cancel::new();
        lock(&self.calls).insert(id.clone(), cancel.clone());
        let progress = self.progress_reporter(p);
        let session = Arc::clone(self);
        std::thread::spawn(move || {
            let ctx = CallCtx { cancel, progress };
            let res = session.run_tool(&ctx, &name, args.as_deref());
            lock(&session.calls).remove(&id);
            let reply = match res {
                Some(r) if sessionless => Ok(sessionless::annotate("tools/call", &session.cfg.version, &encode_call_result(&r))),
                Some(r) if session.multi_round_trip() => Ok(sessionless::with_result_type(&encode_call_result(&r))),
                Some(r) => Ok(encode_call_result(&r)),
                // The client cancelled (the reply is dropped) or the session is closing.
                None => rpc(0, "context canceled"),
            };
            session.deliver(&id, reply);
        });
        None
    }

    /// Runs a tool; `None` when the call was cancelled before it could answer.
    fn run_tool(&self, ctx: &CallCtx, name: &str, args: Option<&RawValue>) -> Option<crate::result::ToolResult> {
        if surface::is_job_tool(name) {
            if ctx.is_cancelled() {
                return None;
            }
            let res = jobtools::call(&self.jobs, &self.registry, &ctx.cancel, self.owner, name, args);
            if ctx.is_cancelled() && jobtools::read_only(name) {
                return None;
            }
            return Some(res);
        }
        let handler = self.registry.handler(name);
        if !self.slot.acquire(&ctx.cancel) {
            return None;
        }
        let res = handler(ctx, args);
        self.slot.release();
        (!ctx.is_cancelled()).then_some(res)
    }

    /// A reporter sending `notifications/progress` when the call carries a progress token.
    fn progress_reporter(&self, params: &str) -> Option<Arc<Progress>> {
        let (_, _, meta) = members(params).into_iter().rev().find(|m| m.0 == "_meta")?;
        let (_, _, token) = members(meta).into_iter().rev().find(|m| m.0 == "progressToken")?;
        let token: serde_json::Value = serde_json::from_str(token).ok()?;
        if token.is_null() {
            return None;
        }
        let out = Arc::clone(&self.out.inner);
        let sink = Box::new(move |u: ProgressUpdate| {
            let params = ProgressParams { token: GoAny(&token), message: &u.message, progress: u.progress, total: u.total };
            let mut buf = Vec::new();
            let mut ser = serde_json::Serializer::with_formatter(&mut buf, GoFormatter::with_escape_html(Layout::Compact, false));
            if params.serialize(&mut ser).is_ok() {
                out.notify(&wire::encode_notification("notifications/progress", &raw(buf)));
            }
        });
        Some(Arc::new(Progress::new(sink, Arc::clone(&self.cfg.progress_clock), self.cfg.progress_every)))
    }

    fn shutdown(&self) {
        self.out.close();
        for c in lock(&self.calls).values() {
            c.cancel();
        }
        self.detach();
        self.jobs.close();
    }
}

fn tools_list(params: Option<&RawValue>, os: Kind) -> Reply {
    if let Some(p) = params
        && let Some(cursor) = string_member("tools/list", "ListToolsParams", p.get(), "cursor")?
        && !cursor.is_empty()
    {
        return rpc(CODE_INVALID_PARAMS, "invalid params");
    }
    let mut out = br#"{"ttlMs":0,"cacheScope":"public","tools":"#.to_vec();
    out.extend_from_slice(surface::tools_for(os).get().as_bytes());
    out.push(b'}');
    // The checked-in list is indented: compact it as the SDK's encoder does a RawMessage.
    let mut compact = Vec::with_capacity(out.len());
    let mut ser = serde_json::Serializer::with_formatter(&mut compact, GoFormatter::with_escape_html(Layout::Compact, false));
    raw(out).serialize(&mut ser).map_err(|e| RpcError::new(0, e.to_string()))?;
    Ok(raw(compact))
}

/// Go's `ProgressNotificationParams`.
#[derive(Serialize)]
struct ProgressParams<'a> {
    #[serde(rename = "progressToken")]
    token: GoAny<'a>,
    #[serde(skip_serializing_if = "str::is_empty")]
    message: &'a str,
    progress: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    total: f64,
}

/// A decoded `any` re-encoded as Go does: numbers are `float64`.
struct GoAny<'a>(&'a serde_json::Value);

impl Serialize for GoAny<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            serde_json::Value::Number(n) => s.serialize_f64(n.as_f64().unwrap_or_default()),
            v => v.serialize(s),
        }
    }
}

/// The output stream and the calls still owed a reply (Go's `replyTracker` and
/// `replyWriter`).
struct Output {
    inner: Arc<OutputInner>,
}

struct OutputInner {
    w: Mutex<Option<Box<dyn Write + Send>>>,
    /// Open calls: id -> cancelled by the client.
    pending: Mutex<HashMap<Id, bool>>,
    changed: Condvar,
}

impl Output {
    fn new(w: Box<dyn Write + Send>) -> Output {
        Output { inner: Arc::new(OutputInner { w: Mutex::new(Some(w)), pending: Mutex::new(HashMap::new()), changed: Condvar::new() }) }
    }

    fn request(&self, id: &Id) {
        lock(&self.inner.pending).insert(id.clone(), false);
    }

    /// Marks an open call cancelled: its reply is dropped and the end of input no longer waits
    /// for it.
    fn cancel(&self, id: &Id) {
        let mut p = lock(&self.inner.pending);
        if let Some(c) = p.get_mut(id) {
            *c = true;
        }
        self.inner.changed.notify_all();
    }

    fn reply(&self, id: &Id, bytes: &[u8]) {
        let cancelled = lock(&self.inner.pending).get(id).copied().unwrap_or(false);
        if !cancelled {
            self.inner.write(bytes);
        }
        lock(&self.inner.pending).remove(id);
        self.inner.changed.notify_all();
    }

    /// A batch's replies, less those the client cancelled.
    fn reply_batch(&self, replies: &[(Id, Vec<u8>)]) {
        let keep: Vec<Vec<u8>> = {
            let p = lock(&self.inner.pending);
            replies.iter().filter(|(id, _)| !p.get(id).copied().unwrap_or(false)).map(|(_, b)| b.clone()).collect()
        };
        if !keep.is_empty() {
            self.inner.write(&wire::encode_batch(&keep));
        }
        let mut p = lock(&self.inner.pending);
        for (id, _) in replies {
            p.remove(id);
        }
        self.inner.changed.notify_all();
    }

    /// Waits until no uncancelled call is open, or `timeout` passes.
    fn wait_idle(&self, timeout: Duration) {
        let p = lock(&self.inner.pending);
        let _ = self.inner.changed.wait_timeout_while(p, timeout, |p| p.values().any(|cancelled| !cancelled));
    }

    /// Nothing more is written.
    fn close(&self) {
        if let Some(mut w) = lock(&self.inner.w).take() {
            let _ = w.flush();
        }
    }
}

impl OutputInner {
    /// One frame and its newline, as one write.
    fn write(&self, bytes: &[u8]) {
        let mut g = lock(&self.w);
        if let Some(w) = g.as_mut() {
            let mut frame = Vec::with_capacity(bytes.len() + 1);
            frame.extend_from_slice(bytes);
            frame.push(b'\n');
            let _ = w.write_all(&frame).and_then(|()| w.flush());
        }
    }

    fn notify(&self, bytes: &[u8]) {
        self.write(bytes);
    }
}

/// The one-call slot, first come first served (Go's 1-slot channel).
#[derive(Default)]
struct Slot {
    state: Mutex<SlotState>,
    cv: Condvar,
}

#[derive(Default)]
struct SlotState {
    busy: bool,
    queue: VecDeque<u64>,
    next: u64,
}

/// How often a queued call checks whether it was cancelled.
const SLOT_POLL: Duration = Duration::from_millis(10);

impl Slot {
    /// Waits for the slot; false when `cancel` fired first (the call never runs).
    fn acquire(&self, cancel: &Cancel) -> bool {
        let mut st = lock(&self.state);
        let ticket = st.next;
        st.next += 1;
        st.queue.push_back(ticket);
        loop {
            if cancel.is_cancelled() {
                st.queue.retain(|t| *t != ticket);
                self.cv.notify_all();
                return false;
            }
            if !st.busy && st.queue.front() == Some(&ticket) {
                st.queue.pop_front();
                st.busy = true;
                return true;
            }
            st = self.cv.wait_timeout(st, SLOT_POLL).map(|(g, _)| g).unwrap_or_else(|e| e.into_inner().0);
        }
    }

    fn release(&self) {
        lock(&self.state).busy = false;
        self.cv.notify_all();
    }
}

mod proto;

#[cfg(test)]
mod tests;
