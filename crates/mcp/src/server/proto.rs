//! The session's half of resources, prompts, completions and subscriptions: decoding the
//! params, taking the call slot where Go's handlers do, and the subscriptions a session holds
//! (go-sdk's `resourceSubscriptions`) with the notifications they receive.

use serde::Serialize;

use super::*;
use crate::params::{self, Fields};
use crate::protocol::Protocol;
use crate::resources::{self, Read};

/// A client at this revision or later gets `resultType` on reads and prompts, and its
/// subscription notifications carry the subscription id.
const MULTI_ROUND_TRIP_FROM: &str = "2026-07-28";

/// What a session subscribed to.
#[derive(Default)]
pub(super) struct Subs {
    /// Each subscribed resource and the id of the request that subscribed (a `resources/subscribe`
    /// or a `subscriptions/listen`).
    resources: HashMap<String, Id>,
}

/// The hub's id for the one session of a stdio server.
const SESSION: u64 = 1;

fn invalid(message: impl Into<String>) -> RpcError {
    RpcError::new(CODE_INVALID_PARAMS, message)
}

#[derive(Serialize)]
struct Meta<'a> {
    #[serde(rename = "io.modelcontextprotocol/serverInfo", skip_serializing_if = "Option::is_none")]
    server_info: Option<ServerInfo<'a>>,
    #[serde(rename = "io.modelcontextprotocol/subscriptionId")]
    subscription_id: &'a Id,
}

#[derive(Serialize)]
struct ServerInfo<'a> {
    name: &'static str,
    version: &'a str,
}

#[derive(Serialize)]
struct ListenResult<'a> {
    #[serde(rename = "resultType", skip_serializing_if = "Option::is_none")]
    result_type: Option<&'static str>,
    #[serde(rename = "_meta")]
    meta: Meta<'a>,
}

#[derive(Serialize, Default)]
struct Allowed<'a> {
    #[serde(rename = "resourceSubscriptions", skip_serializing_if = "<[String]>::is_empty")]
    resource_subscriptions: &'a [String],
}

#[derive(Serialize)]
struct Ack<'a> {
    #[serde(rename = "_meta")]
    meta: Meta<'a>,
    notifications: Allowed<'a>,
}

#[derive(Serialize)]
struct Updated<'a> {
    #[serde(rename = "_meta", skip_serializing_if = "Option::is_none")]
    meta: Option<SubscriptionMeta<'a>>,
    uri: &'a str,
}

#[derive(Serialize)]
struct SubscriptionMeta<'a> {
    #[serde(rename = "io.modelcontextprotocol/subscriptionId")]
    subscription_id: &'a Id,
}

/// The result of a finished `subscriptions/listen`: its subscription id, and for a sessionless
/// request the result type and the server's identity.
fn session_result(version: &str, id: &Id, sessionless: bool) -> Reply {
    let server_info = sessionless.then_some(ServerInfo { name: "spectra-mcp", version });
    resources::encode(&ListenResult { result_type: sessionless.then_some("complete"), meta: Meta { server_info, subscription_id: id } })
}

impl Session {
    /// Whether the client asked for 2026-07-28 or later at `initialize` (Go's
    /// `clientSupportsMultiRoundTrip` on the session's initialize params).
    pub(super) fn multi_round_trip(&self) -> bool {
        lock(&self.state).requested.as_str() >= MULTI_ROUND_TRIP_FROM
    }

    /// Answers one of the resource, prompt, completion and subscription methods, or starts the
    /// ones that answer later (`None`).
    pub(super) fn proto_call(self: &Arc<Self>, req: &Request, params: Option<&RawValue>, sessionless: bool) -> Option<Reply> {
        let Some(proto) = self.registry.protocol().cloned() else {
            let method = req.method.as_str();
            return Some(rpc(0, format!("method {} is not yet ported to the Rust build of spectra-mcp; use the Go build", quote(method))));
        };
        let method = req.method.as_str();
        let go_type = method_info(method).map_or("", |i| i.go_type);
        let raw = params.map_or("{}", RawValue::get);
        let complete = !sessionless && self.multi_round_trip();
        let schema = match method {
            "resources/list" | "resources/templates/list" | "prompts/list" => params::LIST,
            "resources/read" => params::READ,
            "prompts/get" => params::GET_PROMPT,
            "completion/complete" => params::COMPLETE,
            "subscriptions/listen" => params::LISTEN,
            _ => params::SUBSCRIBE,
        };
        let fields = match params::decode(method, go_type, raw, schema) {
            Ok(f) => f,
            Err(e) => return Some(Err(e)),
        };
        match method {
            "resources/list" => Some(resources::list(&fields)),
            "resources/templates/list" => Some(resources::list_templates(&fields)),
            "prompts/list" => Some(crate::prompts::list(&fields)),
            "prompts/get" => Some(crate::prompts::get(&fields, complete)),
            "completion/complete" => Some(proto.complete(&Cancel::new(), &fields)),
            "resources/read" => self.read_resource(req.id.clone()?, &proto, fields.str("uri"), complete, sessionless),
            "resources/subscribe" => Some(self.subscribe(req.id.clone()?, &proto, fields.str("uri"))),
            "resources/unsubscribe" => Some(self.unsubscribe(&proto, fields.str("uri"))),
            _ => self.listen(req.id.clone()?, &proto, &fields, sessionless),
        }
    }

    /// `resources/read`: a markdown resource answers at once; the artifacts and the live
    /// resources take the call slot like a tool call and so answer from their own thread.
    fn read_resource(self: &Arc<Self>, id: Id, proto: &Arc<Protocol>, uri: &str, complete: bool, sessionless: bool) -> Option<Reply> {
        if !Protocol::read_takes_slot(uri) {
            let reply = proto.read(&Cancel::new(), uri).and_then(|r| resources::encode_read(&r, complete));
            return Some(reply);
        }
        let (session, proto, uri) = (Arc::clone(self), Arc::clone(proto), uri.to_string());
        let cancel = Cancel::new();
        lock(&self.calls).insert(id.clone(), cancel.clone());
        std::thread::spawn(move || {
            let read = session.read_under_slot(&proto, &cancel, &uri);
            lock(&session.calls).remove(&id);
            let reply = match read {
                // The client cancelled (the reply is dropped) or the session is closing.
                None => rpc(0, "context canceled"),
                Some(r) => r.and_then(|read| resources::encode_read(&read, complete)).map(|result| {
                    if sessionless { sessionless::annotate("resources/read", &session.cfg.version, &result) } else { result }
                }),
            };
            session.deliver(&id, reply);
        });
        None
    }

    fn read_under_slot(&self, proto: &Protocol, cancel: &Cancel, uri: &str) -> Option<Result<Read, RpcError>> {
        if !self.slot.acquire(cancel) {
            return None;
        }
        let read = proto.read(cancel, uri);
        self.slot.release();
        (!cancel.is_cancelled()).then_some(read)
    }

    /// Go's `liveHub.subscribe` and the SDK's `subscribe`.
    fn subscribe(&self, id: Id, proto: &Protocol, uri: &str) -> Reply {
        self.subscribe_one(&id, proto, uri)?;
        Ok(empty_object())
    }

    fn subscribe_one(&self, id: &Id, proto: &Protocol, uri: &str) -> Result<(), RpcError> {
        if !resources::known(uri) {
            return Err(invalid(format!("unknown resource {}", quote(uri))));
        }
        // Static resources never change; accept the subscription and send nothing.
        proto.hub().add(SESSION, uri);
        lock(&self.subs).resources.insert(uri.to_string(), id.clone());
        Ok(())
    }

    fn unsubscribe(&self, proto: &Protocol, uri: &str) -> Reply {
        self.unsubscribe_one(proto, uri);
        Ok(empty_object())
    }

    fn unsubscribe_one(&self, proto: &Protocol, uri: &str) {
        proto.hub().remove(SESSION, uri);
        lock(&self.subs).resources.remove(uri);
    }

    /// The SDK's `ResourceUpdated`: a client subscribed to `uri` is told it changed. A client at
    /// 2026-07-28 or later gets the id of the request that subscribed in `_meta`.
    pub(super) fn resource_updated(&self, uri: &str) {
        let Some(id) = lock(&self.subs).resources.get(uri).cloned() else { return };
        let meta = self.multi_round_trip().then_some(SubscriptionMeta { subscription_id: &id });
        if let Ok(params) = resources::encode(&Updated { meta, uri }) {
            self.out.inner.notify(&wire::encode_notification("notifications/resources/updated", &params));
        }
    }

    /// Wires the hub's notifications to this session; the hub stops with the session.
    pub(super) fn attach(self: &Arc<Self>) {
        let Some(proto) = self.registry.protocol() else { return };
        proto.hub().reopen();
        let weak = Arc::downgrade(self);
        proto.hub().set_notify(move |uri| {
            if let Some(session) = weak.upgrade() {
                session.resource_updated(uri);
            }
        });
        proto.warm_completions();
    }

    /// Ends the session's subscriptions and its watcher.
    pub(super) fn detach(&self) {
        if let Some(proto) = self.registry.protocol() {
            proto.hub().drop_session(SESSION);
            proto.hub().close();
        }
    }

    /// `subscriptions/listen`: the notifications the client wants on this stream. Only resource
    /// updates are on offer (the server has no list-changed notifications); each wanted resource
    /// is subscribed as `resources/subscribe` would, the acknowledgement names what was agreed,
    /// and the call stays open until the client cancels it. With nothing to wait for it answers
    /// at once.
    fn listen(self: &Arc<Self>, id: Id, proto: &Arc<Protocol>, fields: &Fields, sessionless: bool) -> Option<Reply> {
        let Some(want) = fields.obj("notifications") else {
            return Some(Err(invalid("invalid params: missing required 'notifications' field")));
        };
        let uris: Vec<String> = want.list("resourceSubscriptions").to_vec();
        let mut done: Vec<&str> = Vec::new();
        for uri in &uris {
            if let Err(e) = self.subscribe_one(&id, proto, uri) {
                for u in &done {
                    self.unsubscribe_one(proto, u);
                }
                return Some(Err(e));
            }
            done.push(uri.as_str());
        }
        let ack = Ack { meta: Meta { server_info: None, subscription_id: &id }, notifications: Allowed { resource_subscriptions: &uris } };
        match resources::encode(&ack) {
            Ok(params) => self.out.inner.notify(&wire::encode_notification("notifications/subscriptions/acknowledged", &params)),
            Err(e) => return Some(Err(e)),
        }
        if uris.is_empty() {
            return Some(session_result(&self.cfg.version, &id, sessionless));
        }
        let cancel = Cancel::new();
        lock(&self.calls).insert(id.clone(), cancel.clone());
        let (session, proto) = (Arc::clone(self), Arc::clone(proto));
        std::thread::spawn(move || {
            while !cancel.wait_timeout(Duration::from_secs(3600)) {}
            for uri in &uris {
                session.unsubscribe_one(&proto, uri);
            }
            lock(&session.calls).remove(&id);
            // A cancelled call's reply is dropped.
            let reply = session_result(&session.cfg.version, &id, sessionless);
            session.deliver(&id, reply);
        });
        None
    }
}
