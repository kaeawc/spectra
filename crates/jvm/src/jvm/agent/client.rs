//! The agent's HTTP API (Go's `AgentClient`, `HTTPAgentTransport`, `UnixAgentTransport` and
//! `doAgentRequest`): `GET /mbeans`, `GET /probes`, `GET /mbean-attribute` and
//! `POST /mbean-operation`, each authenticated with the token the agent published in the JVM's
//! system properties.
//!
//! The wire is a [`Transport`]: [`super::http::HostTransport`] talks to the agent over loopback
//! TCP or its Unix socket; [`FixedTransport`] replays recorded exchanges, so the client's logic
//! (the not-attached and HTTP-status errors, Go's `url.Error` texts and `json.Unmarshal`
//! decoding) runs offline.

use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use spectra_base::gojson;
use spectra_base::proc::Runner;
use spectra_host::goerr;

use super::decode;
use super::{AgentStatus, agent_status_for_pid, not_attached_error, url_query_escape};

/// A decoded `any`: whatever JSON the agent sent, numbers as `float64`.
pub type Any = serde_json::Value;

/// `GET /mbeans` (Go's `MBeansResult`); `mbeans` is `null` when the agent sent none.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct MBeansResult {
    pub mbeans: Option<Vec<MBean>>,
}

/// Go's `MBean`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct MBean {
    pub name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub class: String,
    #[serde(skip_serializing_if = "gojson::nil_or_empty")]
    pub attributes: Option<Vec<MBeanAttribute>>,
    #[serde(skip_serializing_if = "gojson::nil_or_empty")]
    pub operations: Option<Vec<MBeanOperation>>,
}

/// Go's `MBeanAttribute`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct MBeanAttribute {
    pub name: String,
    #[serde(rename = "type", skip_serializing_if = "gojson::is_empty")]
    pub attr_type: String,
    pub readable: bool,
    pub writable: bool,
}

/// Go's `MBeanOperation`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct MBeanOperation {
    pub name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub return_type: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub impact: i64,
    #[serde(skip_serializing_if = "gojson::nil_or_empty")]
    pub parameters: Option<Vec<MBeanParameter>>,
}

/// Go's `MBeanParameter`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct MBeanParameter {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub name: String,
    #[serde(rename = "type", skip_serializing_if = "gojson::is_empty")]
    pub param_type: String,
}

/// `GET /probes` (Go's `AgentProbes`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct AgentProbes {
    pub runtime: RuntimeProbe,
    pub threads: ThreadsProbe,
    #[serde(skip_serializing_if = "gojson::nil_or_empty")]
    pub counters: Option<Vec<AgentCounter>>,
    #[serde(skip_serializing_if = "gojson::nil_or_empty")]
    pub workflows: Option<Vec<WorkflowProbe>>,
}

/// `AgentProbes.Runtime`, an anonymous struct in Go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RuntimeProbe {
    pub available_processors: i64,
    pub free_memory: i64,
    pub total_memory: i64,
    pub max_memory: i64,
}

/// `AgentProbes.Threads`, an anonymous struct in Go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ThreadsProbe {
    pub live: i64,
}

/// Go's `AgentCounter`; `value` is whatever JSON the agent sent (`any`), numbers as `float64`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct AgentCounter {
    pub name: String,
    pub mbean: String,
    pub attribute: String,
    #[serde(rename = "type", skip_serializing_if = "gojson::is_empty")]
    pub value_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
}

/// Go's `WorkflowProbe`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct WorkflowProbe {
    pub name: String,
    #[serde(skip_serializing_if = "gojson::nil_or_empty")]
    pub counters: Option<Vec<AgentCounter>>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
}

/// `GET /mbean-attribute` (Go's `MBeanAttributeValue`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct MBeanAttributeValue {
    pub mbean: String,
    pub attribute: String,
    #[serde(rename = "type", skip_serializing_if = "gojson::is_empty")]
    pub value_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
}

/// `POST /mbean-operation` (Go's `MBeanInvocation`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct MBeanInvocation {
    pub mbean: String,
    pub operation: String,
    #[serde(rename = "type", skip_serializing_if = "gojson::is_empty")]
    pub value_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
}

/// Where the agent listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// `127.0.0.1:<port>`.
    Tcp(i64),
    /// A Unix socket path.
    Unix(String),
}

impl Endpoint {
    /// The `endpoint` a recorded exchange names: `tcp:127.0.0.1:<port>` or `unix:<path>`.
    pub fn label(&self) -> String {
        match self {
            Endpoint::Tcp(port) => format!("tcp:127.0.0.1:{port}"),
            Endpoint::Unix(path) => format!("unix:{path}"),
        }
    }
}

/// One request to the agent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    /// `GET` or `POST`.
    pub method: String,
    /// The full URL (`http://127.0.0.1:<port>/mbeans`, `http://spectra-agent/mbeans`).
    pub url: String,
    /// The `X-Spectra-Agent-Token` header.
    pub token: String,
    /// The JSON body of a `POST`; `None` for a `GET`.
    pub body: Option<Vec<u8>>,
}

/// The agent's answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    /// Why reading the body failed part way (Go's `io.ReadAll` error).
    pub read_error: Option<String>,
}

/// One HTTP exchange with the agent. `Err` is what Go's round tripper (with the client's timeout)
/// reports: `dial tcp 127.0.0.1:41234: connect: connection refused`, which the client wraps as
/// `Get "<url>": ...`.
pub trait Transport: Send + Sync {
    fn round_trip(&self, endpoint: &Endpoint, req: &Request) -> Result<Response, String>;
}

/// Go's `urlErrorOp`: `Get`, `Post`.
fn url_error_op(method: &str) -> String {
    let mut chars = method.chars();
    match chars.next() {
        Some(first) => std::iter::once(first).chain(chars.flat_map(char::to_lowercase)).collect(),
        None => String::new(),
    }
}

/// Go's `url.Parse` rejecting the URL, which `http.NewRequest` returns unwrapped.
fn check_url(url: &str) -> Result<(), String> {
    if url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("parse {}: net/url: invalid control character in URL", goerr::quote(url)));
    }
    Ok(())
}

/// Go's `AgentClient` with a [`CmdStatusProvider`](agent_status_for_pid): the status from
/// `jcmd <pid> VM.system_properties`, then one exchange over `transport`.
pub struct AgentClient<'a> {
    pub runner: &'a dyn Runner,
    pub transport: &'a dyn Transport,
}

impl AgentClient<'_> {
    /// Go's `MBeans`.
    pub fn mbeans(&self, pid: i64) -> Result<MBeansResult, String> {
        let raw = self.exchange(pid, "GET", "/mbeans", None)?;
        decode::mbeans(&raw)
    }

    /// Go's `Probes`.
    pub fn probes(&self, pid: i64) -> Result<AgentProbes, String> {
        let raw = self.exchange(pid, "GET", "/probes", None)?;
        decode::probes(&raw)
    }

    /// Go's `ReadMBeanAttribute`.
    pub fn read_mbean_attribute(&self, pid: i64, mbean: &str, attribute: &str) -> Result<MBeanAttributeValue, String> {
        let path = format!("/mbean-attribute?name={}&attribute={}", url_query_escape(mbean), url_query_escape(attribute));
        let raw = self.exchange(pid, "GET", &path, None)?;
        decode::attribute_value(&raw)
    }

    /// Go's `InvokeMBeanOperation`: a zero-argument operation (it can change the JVM's state).
    pub fn invoke_mbean_operation(&self, pid: i64, mbean: &str, operation: &str) -> Result<MBeanInvocation, String> {
        let body: std::collections::BTreeMap<&str, &str> = [("name", mbean), ("operation", operation)].into_iter().collect();
        let body = gojson::to_vec(&body).map_err(|e| format!("encode agent request: {e}"))?;
        let raw = self.exchange(pid, "POST", "/mbean-operation", Some(body))?;
        decode::invocation(&raw)
    }

    /// Go's `deps`, the transport's `doJSON` and `doAgentRequest` up to the decode: the body of a
    /// 200 answer.
    fn exchange(&self, pid: i64, method: &str, path: &str, body: Option<Vec<u8>>) -> Result<Vec<u8>, String> {
        let status = agent_status_for_pid(pid, self.runner);
        exchange(&status, self.transport, method, path, body)
    }
}

/// One exchange for an already-known status (Go's `NewAgentClientForStatus`'s calls).
pub fn exchange(
    status: &AgentStatus,
    transport: &dyn Transport,
    method: &str,
    path: &str,
    body: Option<Vec<u8>>,
) -> Result<Vec<u8>, String> {
    if !status.attached {
        return Err(not_attached_error(status.pid));
    }
    let unix = status.transport == "unix" || !status.socket.is_empty();
    let (endpoint, url) = if unix {
        if status.socket.is_empty() {
            return Err(format!("spectra agent did not publish a Unix socket for PID {}", status.pid));
        }
        (Endpoint::Unix(status.socket.clone()), format!("http://spectra-agent{path}"))
    } else {
        (Endpoint::Tcp(status.port), format!("http://127.0.0.1:{}{path}", status.port))
    };
    check_url(&url)?;
    let req = Request { method: method.to_string(), url, token: status.token.clone(), body };
    let resp = transport
        .round_trip(&endpoint, &req)
        .map_err(|e| format!("agent request: {} {}: {e}", url_error_op(method), goerr::quote(&req.url)))?;
    if let Some(e) = resp.read_error {
        return Err(format!("read agent response: {e}"));
    }
    if resp.status != 200 {
        let text = crate::goio::go_string(&resp.body);
        return Err(format!("agent returned HTTP {}: {}", resp.status, text.trim()));
    }
    Ok(resp.body)
}

/// One recorded exchange (`agent.json` in a contract case): the request Go sent and the answer
/// it got, or its round tripper's error.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Exchange {
    pub endpoint: String,
    pub method: String,
    pub url: String,
    pub token: String,
    pub content_type: String,
    pub body: String,
    pub status: u16,
    pub response: String,
    pub error: String,
}

/// Replays recorded exchanges in order and logs what was asked, for a replay to compare with
/// the recording.
#[derive(Debug, Default)]
pub struct FixedTransport {
    answers: Vec<Exchange>,
    log: Mutex<Vec<Exchange>>,
}

impl FixedTransport {
    pub fn new(answers: Vec<Exchange>) -> FixedTransport {
        FixedTransport { answers, log: Mutex::new(Vec::new()) }
    }

    /// The exchanges so far: each request with the answer it was given.
    pub fn log(&self) -> Vec<Exchange> {
        self.log.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

impl Transport for FixedTransport {
    fn round_trip(&self, endpoint: &Endpoint, req: &Request) -> Result<Response, String> {
        let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
        let answer =
            self.answers.get(log.len()).cloned().unwrap_or_else(|| Exchange { error: "no recorded answer".into(), ..Exchange::default() });
        let content_type = if req.body.is_some() { "application/json" } else { "" };
        log.push(Exchange {
            endpoint: endpoint.label(),
            method: req.method.clone(),
            url: req.url.clone(),
            token: req.token.clone(),
            content_type: content_type.into(),
            body: req.body.as_deref().map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default(),
            ..answer.clone()
        });
        if !answer.error.is_empty() {
            return Err(answer.error);
        }
        Ok(Response { status: answer.status, body: answer.response.into_bytes(), read_error: None })
    }
}

#[cfg(test)]
mod tests;
