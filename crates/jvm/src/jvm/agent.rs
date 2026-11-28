//! The in-process `spectra-agent.jar` (Go's `agent.go`): the embedded jar, the attach arguments,
//! and the agent status a JVM publishes through its system properties. The agent's HTTP and
//! Unix-socket transports (`mbeans`, `probe`, `mbean-read`, `mbean-invoke`) are not ported yet.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use spectra_base::env::Env;
use spectra_base::fs::Fs;
use spectra_base::gojson;
use spectra_base::proc::Runner;
use spectra_host::pressure::gopath;

/// `agent/spectra-agent.jar`, built from `agent/src` (Java). Go finds the jar on disk
/// ([`find_agent_jar`]); the bytes travel with the Rust build for the attach port to write out.
/// The crate carries its own copy (`crates/jvm/agent/`) so `cargo package` includes it; CI checks
/// it is byte-identical to the repository's `agent/spectra-agent.jar`.
pub const AGENT_JAR: &[u8] = include_bytes!("../../agent/spectra-agent.jar");

const PORT_PROPERTY: &str = "spectra.agent.port";
const TOKEN_PROPERTY: &str = "spectra.agent.token";
const SOCKET_PROPERTY: &str = "spectra.agent.socket";

/// Whether the agent is attached to `pid` and where it listens (Go's `AgentStatus`). The token
/// never prints.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AgentStatus {
    pub pid: i64,
    pub attached: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub transport: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub port: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub socket: String,
    #[serde(skip)]
    pub token: String,
}

/// Go's `NotAttachedError` text.
pub fn not_attached_error(pid: i64) -> String {
    format!("spectra agent is not attached to PID {pid}; run `spectra jvm attach {pid}` first")
}

/// Go's `AttachOptions`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttachOptions {
    pub jar_path: String,
    pub transport: String,
    pub socket: String,
    pub counters: Vec<String>,
    pub workflows: Vec<String>,
}

/// Go's `attachAgentArgs`: the agent argument string `AttachMain` passes to the agent.
pub fn attach_agent_args(opts: &AttachOptions) -> String {
    let mut parts = Vec::new();
    if !opts.transport.is_empty() {
        parts.push(format!("transport={}", opts.transport));
    }
    if !opts.socket.is_empty() {
        parts.push(format!("socket={}", opts.socket));
    }
    if !opts.counters.is_empty() {
        parts.push(format!("counters={}", opts.counters.join("|")));
    }
    if !opts.workflows.is_empty() {
        parts.push(format!("workflows={}", opts.workflows.join("|")));
    }
    parts.join(";")
}

/// Go's `AgentStatusFromSysProps`: attached over HTTP with a port and token, over a Unix socket
/// with a socket and token (the socket wins).
pub fn agent_status_from_sys_props(pid: i64, props: &BTreeMap<String, String>) -> AgentStatus {
    let mut status = AgentStatus { pid, ..AgentStatus::default() };
    let get = |k: &str| props.get(k).map_or("", String::as_str);
    let token = get(TOKEN_PROPERTY);
    if let Ok(port) = spectra_host::goerr::parse_int(get(PORT_PROPERTY).trim())
        && port > 0
        && !token.is_empty()
    {
        status.attached = true;
        status.transport = "http".into();
        status.port = port;
        status.token = token.into();
    }
    if !get(SOCKET_PROPERTY).is_empty() && !token.is_empty() {
        status.attached = true;
        status.transport = "unix".into();
        status.socket = get(SOCKET_PROPERTY).into();
        status.token = token.into();
    }
    status
}

/// Go's `AgentStatusForPID`: the agent properties from `jcmd <pid> VM.system_properties`.
pub fn agent_status_for_pid(pid: i64, runner: &dyn Runner) -> AgentStatus {
    agent_status_from_sys_props(pid, &collect_agent_sys_props(pid, runner))
}

fn collect_agent_sys_props(pid: i64, runner: &dyn Runner) -> BTreeMap<String, String> {
    let Ok(out) = super::output(runner, "jcmd", &[&pid.to_string(), "VM.system_properties"]) else { return BTreeMap::new() };
    let mut props = BTreeMap::new();
    for line in String::from_utf8_lossy(&out).split('\n') {
        let Some((k, v)) = line.split_once('=') else { continue };
        let k = k.trim();
        if k == PORT_PROPERTY || k == TOKEN_PROPERTY || k == SOCKET_PROPERTY {
            props.insert(k.to_string(), v.trim().to_string());
        }
    }
    props
}

/// Go's `FindAgentJar`: `$SPECTRA_AGENT_JAR`, then beside the executable (`exe`, when known),
/// then `./spectra-agent.jar` and `./agent/spectra-agent.jar`.
pub fn find_agent_jar(env: &dyn Env, fs: &dyn Fs, exe: Option<&str>) -> Result<String, String> {
    if let Some(p) = env.var("SPECTRA_AGENT_JAR").filter(|p| !p.is_empty()) {
        return Ok(p);
    }
    if let Some(exe) = exe {
        let dir = gopath::dir(exe);
        for p in [gopath::join(&[&dir, "spectra-agent.jar"]), gopath::join(&[&dir, "agent", "spectra-agent.jar"])] {
            if fs.metadata(Path::new(&p)).is_ok() {
                return Ok(p);
            }
        }
    }
    for p in ["spectra-agent.jar", "agent/spectra-agent.jar"] {
        if fs.metadata(Path::new(p)).is_ok() {
            return Ok(p.to_string());
        }
    }
    Err("spectra-agent.jar not found; run `make agent` or set SPECTRA_AGENT_JAR".into())
}

/// Go's `urlQueryEscape`: the agent's query escaping.
pub fn url_query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '%' => out.push_str("%25"),
            ' ' => out.push_str("%20"),
            '&' => out.push_str("%26"),
            '=' => out.push_str("%3D"),
            '?' => out.push_str("%3F"),
            '#' => out.push_str("%23"),
            '+' => out.push_str("%2B"),
            ',' => out.push_str("%2C"),
            ':' => out.push_str("%3A"),
            '"' => out.push_str("%22"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use spectra_base::env::MapEnv;

    use super::*;
    use crate::jvm::zip::Archive;
    use crate::testfs::MapFs;

    fn props(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn embedded_jar_is_the_agent() {
        let fs = MapFs::new([("/agent.jar", AGENT_JAR)]);
        let jar = PathBuf::from("/agent.jar");
        let zr = Archive::open(&fs, &jar, AGENT_JAR.len() as u64).expect("zip");
        assert!(zr.entries.iter().any(|e| e.name == "com/spectra/agent/AttachMain.class"));
        let mf = String::from_utf8(zr.read_entry("META-INF/MANIFEST.MF", 1 << 20).expect("manifest")).expect("utf8");
        assert!(mf.contains("Agent-Class: com.spectra.agent.SpectraAgent"), "{mf}");
    }

    #[test]
    fn status_from_sys_props() {
        let got = agent_status_from_sys_props(42, &props(&[(PORT_PROPERTY, "49152"), (TOKEN_PROPERTY, "secret")]));
        assert!(got.attached);
        assert_eq!((got.pid, got.port, got.token.as_str()), (42, 49152, "secret"));
    }

    #[test]
    fn status_requires_token_and_port() {
        for p in [
            props(&[(PORT_PROPERTY, "49152")]),
            props(&[(TOKEN_PROPERTY, "secret")]),
            props(&[(PORT_PROPERTY, "nope"), (TOKEN_PROPERTY, "secret")]),
        ] {
            assert!(!agent_status_from_sys_props(42, &p).attached, "{p:?}");
        }
    }

    #[test]
    fn status_supports_unix_socket() {
        let got = agent_status_from_sys_props(42, &props(&[(SOCKET_PROPERTY, "/tmp/spectra.sock"), (TOKEN_PROPERTY, "secret")]));
        assert!(got.attached);
        assert_eq!((got.transport.as_str(), got.socket.as_str(), got.token.as_str()), ("unix", "/tmp/spectra.sock", "secret"));
        assert_eq!(
            String::from_utf8(gojson::to_vec(&got).expect("json")).expect("utf8"),
            r#"{"pid":42,"attached":true,"transport":"unix","socket":"/tmp/spectra.sock"}"#
        );
    }

    #[test]
    fn attach_args_include_transport_counters_and_workflows() {
        let got = attach_agent_args(&AttachOptions {
            transport: "unix".into(),
            socket: "/tmp/spectra.sock".into(),
            counters: vec!["heap=java.lang:type=Memory:HeapMemoryUsage".into()],
            workflows: vec!["memory=heap=java.lang:type=Memory:HeapMemoryUsage".into()],
            ..AttachOptions::default()
        });
        assert_eq!(
            got,
            "transport=unix;socket=/tmp/spectra.sock;counters=heap=java.lang:type=Memory:HeapMemoryUsage;workflows=memory=heap=java.lang:type=Memory:HeapMemoryUsage"
        );
    }

    #[test]
    fn find_agent_jar_order() {
        let fs = MapFs::new([("/opt/spectra/bin/agent/spectra-agent.jar", &b"jar"[..])]);
        let env = MapEnv::default();
        assert_eq!(find_agent_jar(&env, &fs, Some("/opt/spectra/bin/spectra")).as_deref(), Ok("/opt/spectra/bin/agent/spectra-agent.jar"));
        assert!(find_agent_jar(&env, &fs, None).is_err());
        let env = MapEnv([("SPECTRA_AGENT_JAR".to_string(), "/x.jar".to_string())].into_iter().collect());
        assert_eq!(find_agent_jar(&env, &fs, None).as_deref(), Ok("/x.jar"));
    }

    #[test]
    fn query_escape() {
        assert_eq!(url_query_escape("java.lang:type=Memory, a&b"), "java.lang%3Atype%3DMemory%2C%20a%26b");
    }
}
