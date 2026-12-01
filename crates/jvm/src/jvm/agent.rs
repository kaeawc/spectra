//! The in-process `spectra-agent.jar` (Go's `agent.go`): the embedded jar, attaching it, the
//! agent status a JVM publishes through its system properties, and its HTTP API ([`client`])
//! over loopback TCP or a Unix socket ([`http`]), behind the [`AgentSource`] seam.

pub mod client;
mod decode;
pub mod http;

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use spectra_base::env::Env;
use spectra_base::fs::Fs;
use spectra_base::gojson;
use spectra_base::proc::Runner;
use spectra_host::pressure::gopath;

/// `agent/spectra-agent.jar`, built from `agent/src` (Java). Go finds the jar on disk
/// ([`find_agent_jar`]) and so does [`attach_agent`]; the bytes travel with the Rust build.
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

/// The host side of the agent: this binary's path (Go's `os.Executable`, for a jar beside it) and
/// the wire to an attached agent.
pub trait AgentSource: Send + Sync {
    fn executable(&self) -> Option<String>;
    fn transport(&self) -> &dyn client::Transport;
}

/// This host: the running binary and [`http::HostTransport`].
#[derive(Clone, Copy, Debug, Default)]
pub struct HostAgent;

impl AgentSource for HostAgent {
    fn executable(&self) -> Option<String> {
        std::env::current_exe().ok().map(|p| p.to_string_lossy().into_owned())
    }

    fn transport(&self) -> &dyn client::Transport {
        &http::HostTransport
    }
}

/// A recorded host: a fixed binary path and replayed exchanges.
#[derive(Debug, Default)]
pub struct FixedAgent {
    pub executable: Option<String>,
    pub transport: client::FixedTransport,
}

impl AgentSource for FixedAgent {
    fn executable(&self) -> Option<String> {
        self.executable.clone()
    }

    fn transport(&self) -> &dyn client::Transport {
        &self.transport
    }
}

/// What [`attach_agent`] reads the host through.
pub struct AttachSeams<'a> {
    pub runner: &'a dyn Runner,
    pub env: &'a dyn Env,
    /// Stats the jar (relative paths against the working directory).
    pub fs: &'a dyn Fs,
    /// This binary's path, for a jar beside it.
    pub executable: Option<&'a str>,
}

/// Go's `AttachAgentWithOptions`: the jar (`opts.jar_path`, or [`find_agent_jar`]) loaded into
/// `pid` by `java ... com.spectra.agent.AttachMain`, then the status the agent published. `Err` is
/// Go's text.
pub fn attach_agent(pid: i64, opts: &AttachOptions, s: &AttachSeams<'_>) -> Result<AgentStatus, String> {
    let jar = if opts.jar_path.is_empty() { find_agent_jar(s.env, s.fs, s.executable)? } else { opts.jar_path.clone() };
    if let Err(e) = s.fs.metadata(Path::new(&jar)) {
        return Err(format!("agent jar {jar}: {}", spectra_host::goerr::path_error("stat", &jar, &e)));
    }
    let pid_s = pid.to_string();
    let agent_args = attach_agent_args(opts);
    let mut args = vec!["--add-modules", "jdk.attach", "-cp", jar.as_str(), "com.spectra.agent.AttachMain", pid_s.as_str(), jar.as_str()];
    if !agent_args.is_empty() {
        args.push(&agent_args);
    }
    super::output(s.runner, "java", &args).map_err(|e| format!("attach agent: {e}"))?;
    let status = agent_status_for_pid(pid, s.runner);
    if !status.attached {
        return Err(format!("agent loaded but did not publish {PORT_PROPERTY}/{TOKEN_PROPERTY}"));
    }
    Ok(status)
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
    fn attach_runs_attach_main_and_reads_the_status() {
        use crate::testrun::{FnRunner, exit, ok};
        let fs = MapFs::new([("/opt/agent.jar", &b"jar"[..])]);
        let env = MapEnv::default();
        let run = FnRunner::new(|name: &str, args: &[String]| match (name, args.get(5).map(String::as_str)) {
            ("java", Some("42")) => ok(""),
            ("java", _) => exit(1, ""),
            (_, _) if args[0] == "42" => ok("42:\nspectra.agent.port=49152\nspectra.agent.token=secret\n"),
            _ => ok("43:\n"),
        });
        let s = AttachSeams { runner: &run, env: &env, fs: &fs, executable: None };
        let opts = AttachOptions { jar_path: "/opt/agent.jar".into(), transport: "http".into(), ..AttachOptions::default() };
        let got = attach_agent(42, &opts, &s).expect("attach");
        assert_eq!((got.attached, got.port), (true, 49152));
        assert_eq!(
            run.calls()[0],
            [
                "java",
                "--add-modules",
                "jdk.attach",
                "-cp",
                "/opt/agent.jar",
                "com.spectra.agent.AttachMain",
                "42",
                "/opt/agent.jar",
                "transport=http"
            ]
        );
        assert_eq!(attach_agent(43, &opts, &s), Err("attach agent: exit status 1".into()));
        let missing = AttachOptions { jar_path: "/nope.jar".into(), ..AttachOptions::default() };
        assert_eq!(attach_agent(42, &missing, &s), Err("agent jar /nope.jar: stat /nope.jar: no such file or directory".into()));
        assert_eq!(
            attach_agent(42, &AttachOptions::default(), &s),
            Err("spectra-agent.jar not found; run `make agent` or set SPECTRA_AGENT_JAR".into())
        );
    }

    #[test]
    fn query_escape() {
        assert_eq!(url_query_escape("java.lang:type=Memory, a&b"), "java.lang%3Atype%3DMemory%2C%20a%26b");
    }
}
