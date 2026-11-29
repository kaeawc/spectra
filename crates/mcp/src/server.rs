//! One MCP session over stdio: the go-sdk server's request handling and Spectra's transport
//! wrappers around it (`internal/mcp/server.go`, `transport.go`).
//!
//! Requests are read in order. `tools/call` runs on its own thread, as the SDK serves calls
//! concurrently; every other method answers before the next message is read. Tool calls other
//! than the job tools take turns through a one-call slot (a call cancelled while queued never
//! runs). A `notifications/cancelled` cancels its call and drops the call's reply. At the end of
//! input the session waits (up to `eof_wait`) for open calls to reply, then cancels what is left
//! and closes the job store.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use serde::Serialize;
use serde_json::value::RawValue;
use spectra_base::clock::{Clock, SystemClock};
use spectra_base::gojson::{self, GoFormatter, Layout};

use crate::ctx::{CallCtx, Cancel, PROGRESS_EVERY, Progress, ProgressUpdate, lock};
use crate::jobs::{JobConfig, JobStore, Owner};
use crate::jobtools;
use crate::reader::FrameReader;
use crate::registry::Registry;
use crate::result::{empty_object, encode_call_result, raw};
use crate::surface::{self, CAPABILITIES};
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
}

impl Config {
    pub fn new(version: &str) -> Config {
        Config {
            version: version.to_string(),
            eof_wait: DEFAULT_EOF_WAIT,
            jobs: JobConfig::default(),
            progress_clock: Arc::new(SystemClock),
            progress_every: PROGRESS_EVERY,
        }
    }
}

/// The server: the tool registry and the session settings.
pub struct Server {
    registry: Arc<Registry>,
    cfg: Config,
}

impl Server {
    pub fn new(registry: Registry, cfg: Config) -> Server {
        Server { registry: Arc::new(registry), cfg }
    }

    /// Serves one session until the input ends. An error is what ended the session early
    /// (Go's `mcp session: ...`); `spectra-mcp` exits 1 on it.
    pub fn run<R: BufRead, W: Write + Send + 'static>(&self, input: R, output: W) -> Result<(), String> {
        let session = Arc::new(Session {
            registry: Arc::clone(&self.registry),
            cfg: self.cfg.clone(),
            out: Output::new(Box::new(output)),
            state: Mutex::new(SessionState::default()),
            calls: Mutex::new(HashMap::new()),
            slot: Slot::default(),
            jobs: JobStore::new(self.cfg.jobs.clone()),
            owner: 1,
        });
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
        session.shutdown();
        end.map_err(|e| format!("mcp session: {e}"))
    }
}

#[derive(Default)]
struct SessionState {
    initialized: bool,
    /// The negotiated revision; empty before `initialize`.
    protocol: String,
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
}

/// Where a call's reply goes.
#[derive(Clone)]
enum Sink {
    Direct,
    Batch(Arc<BatchReplies>, usize),
}

/// The replies of one batch, written together once every call in it has answered.
struct BatchReplies {
    /// Each call's reply by position, and how many are still owed.
    slots: Mutex<(Vec<Option<IdReply>>, usize)>,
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
                quote(&raw[off..])
            ),
        )),
    }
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
                self.request(req, Sink::Direct);
            }
            return Ok(());
        }
        let protocol = self.protocol();
        if protocol.as_str() >= "2025-06-18" {
            return Err(format!("JSON-RPC batching is not supported in 2025-06-18 and later (request version: {protocol})"));
        }
        let mut seen = HashSet::new();
        let calls = msgs.iter().filter(|m| matches!(m, Message::Request(r) if r.id.is_some())).count();
        for m in &msgs {
            if let Message::Request(Request { id: Some(id), .. }) = m
                && !seen.insert(id.clone())
            {
                let shown = match id {
                    Id::Int(n) => n.to_string(),
                    Id::Str(s) => s.clone(),
                };
                return Err(format!("duplicate message ID {}", quote(&shown)));
            }
        }
        let replies = Arc::new(BatchReplies { slots: Mutex::new((vec![None; calls], calls)) });
        let mut index = 0;
        for m in msgs {
            if let Message::Request(req) = m {
                let sink = if req.id.is_some() {
                    index += 1;
                    Sink::Batch(Arc::clone(&replies), index - 1)
                } else {
                    Sink::Direct
                };
                self.request(req, sink);
            }
        }
        Ok(())
    }

    fn request(self: &Arc<Self>, req: Request, sink: Sink) {
        if let Some(id) = &req.id {
            self.out.request(id);
        }
        if req.method == "notifications/cancelled" {
            self.cancelled(req.params.as_deref());
        }
        if let Some(reply) = self.handle(&req, &sink)
            && let Some(id) = &req.id
        {
            self.deliver(&sink, id, reply);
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

    fn deliver(&self, sink: &Sink, id: &Id, reply: Reply) {
        let bytes = match reply {
            Ok(result) => wire::encode_result(id, &result),
            Err(e) => wire::encode_error(id, &e),
        };
        match sink {
            Sink::Direct => self.out.reply(id, &bytes),
            Sink::Batch(batch, i) => {
                let done = {
                    let mut slots = lock(&batch.slots);
                    if slots.0[*i].is_none() {
                        slots.0[*i] = Some((id.clone(), bytes));
                        slots.1 -= 1;
                    }
                    if slots.1 == 0 { Some(slots.0.iter_mut().filter_map(Option::take).collect::<Vec<_>>()) } else { None }
                };
                if let Some(replies) = done {
                    self.out.reply_batch(&replies);
                }
            }
        }
    }

    /// Answers a request, or starts a `tools/call` that answers later (`None`). Notifications
    /// never answer.
    fn handle(self: &Arc<Self>, req: &Request, sink: &Sink) -> Option<Reply> {
        let is_call = req.id.is_some();
        let method = req.method.as_str();
        if !allowed_before_initialize(method) && !lock(&self.state).initialized && is_call {
            return Some(rpc(0, format!("method {} is invalid during session initialization", quote(method))));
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
            return None;
        }
        let params = match self.params(method, &info, req.params.as_deref()) {
            Ok(p) => p,
            Err(e) => return Some(Err(e)),
        };
        match method {
            "initialize" => Some(self.initialize(params)),
            "ping" => Some(Ok(empty_object())),
            "logging/setLevel" => Some(Ok(empty_object())),
            "tools/list" => Some(tools_list(params)),
            "tools/call" => {
                let id = req.id.clone()?;
                self.call_tool(id, params, sink.clone())
            }
            _ => Some(rpc(0, format!("method {} is not yet ported to the Rust build of spectra-mcp; use the Go build", quote(method)))),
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
                let q = quote(p.get());
                Err(RpcError::new(
                    0,
                    format!(
                        "handling 'initialize': unmarshaling {q} into a **mcp.initializeParamsV2: json: cannot unmarshal {q} into Go value of type mcp.initializeParamsV2"
                    ),
                ))
            }
            _ => {
                let (q, t) = (quote(p.get()), info.go_type);
                Err(RpcError::new(
                    CODE_INVALID_PARAMS,
                    format!(
                        "handling '{method}': invalid params: unmarshaling {q} into a *mcp.{t}: json: cannot unmarshal {q} into Go value of type mcp.{t}"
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
            return rpc(0, "duplicate \"initialize\" received");
        }
        st.initialized = true;
        st.protocol = surface::negotiate(&requested).to_string();
        let result = format!(
            r#"{{"capabilities":{CAPABILITIES},"protocolVersion":{},"serverInfo":{{"name":"spectra-mcp","version":{}}}}}"#,
            wire::json_string(&st.protocol, false),
            wire::json_string(&self.cfg.version, false)
        );
        Ok(raw(result.into_bytes()))
    }

    fn call_tool(self: &Arc<Self>, id: Id, params: Option<&RawValue>, sink: Sink) -> Option<Reply> {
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
        let cancel = Cancel::new();
        lock(&self.calls).insert(id.clone(), cancel.clone());
        let progress = self.progress_reporter(p);
        let session = Arc::clone(self);
        std::thread::spawn(move || {
            let ctx = CallCtx { cancel, progress };
            let res = session.run_tool(&ctx, &name, args.as_deref());
            lock(&session.calls).remove(&id);
            let reply = match res {
                Some(r) => Ok(encode_call_result(&r)),
                // The client cancelled (the reply is dropped) or the session is closing.
                None => rpc(0, "context canceled"),
            };
            session.deliver(&sink, &id, reply);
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
        self.jobs.close();
    }
}

fn tools_list(params: Option<&RawValue>) -> Reply {
    if let Some(p) = params
        && let Some(cursor) = string_member("tools/list", "ListToolsParams", p.get(), "cursor")?
        && !cursor.is_empty()
    {
        return rpc(CODE_INVALID_PARAMS, "invalid params");
    }
    let mut out = br#"{"ttlMs":0,"cacheScope":"public","tools":"#.to_vec();
    out.extend_from_slice(surface::tools().get().as_bytes());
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

#[cfg(test)]
mod tests;
