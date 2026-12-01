//! How each orphan candidate started (Go's `origin.go`), from the process-spawn record the
//! per-user daemon keeps.

use std::collections::HashMap;

use serde::Serialize;
use spectra_base::gojson::{self, GoTime};

use super::FindResult;
use crate::classify::{Input, Role};
use crate::process::Info;
use crate::spawnorigin::{Answer, Key, Query, Record, Response, START_TOLERANCE, key_of};

/// What the daemon recorded about how a candidate started. `known` is false, with `reason` saying
/// why, when there is no daemon, no record, or the record has no parent (the daemon first saw the
/// process already orphaned).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Origin {
    pub known: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recording_since: Option<GoTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<GoTime>,
    /// The parent the process had when the daemon first saw it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<Ancestor>,
    /// The nearest ancestor that is an AI agent, terminal or shell; `agent` is the nearest AI
    /// agent, which may be further up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<Ancestor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<Ancestor>,
}

/// One recorded ancestor. `depth` 1 is the parent. `exited_at` is the first daemon probe that no
/// longer saw it (the exit was at most one probe interval earlier); it is unset while alive or
/// when the daemon has not noticed the exit yet. `role` is classified from the recorded name and
/// argv only, so it is argv-based evidence, not a verified executable.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Ancestor {
    pub pid: i64,
    #[serde(skip_serializing_if = "GoTime::is_zero")]
    pub start_time: GoTime,
    pub command: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub command_line: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cwd: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub role: String,
    pub alive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exited_at: Option<GoTime>,
    pub depth: i64,
}

/// The daemon's answer, or why there is none.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct OriginSource {
    pub response: Response,
    /// Why the daemon could not be asked, when it could not.
    pub unavailable: String,
}

/// Where the daemon's recorded spawn origins come from. The real one is
/// [`crate::orphans::origin::HostOrigins`]; a recorded case replays a [`FixedOrigins`].
pub trait OriginsSource: Send + Sync {
    /// Asks the running daemon (it never starts one) for `queries`' origins.
    fn origins(&self, queries: &[Query]) -> OriginSource;
}

/// The origin text when no daemon answered (Go's `OriginNoDaemon`).
pub const ORIGIN_NO_DAEMON: &str = "spectra daemon is not running, so no spawn origins were recorded";

/// Reasons an origin is unknown.
pub const REASON_NO_START_TIME: &str = "start time unknown, so no record can be matched safely";
pub const REASON_NO_RECORD: &str = "not recorded by the daemon (started before recording began, or exited and was evicted)";
pub const REASON_NO_PARENT: &str = "the daemon first saw this process already without its original parent";

/// Go's `OriginLookupError`: explains a failed daemon origin lookup, from the RPC error code when
/// the daemon answered with one.
pub fn origin_lookup_error(rpc_code: Option<i64>, err: &str) -> String {
    /// The daemon's `CodeMethodNotFound`.
    const METHOD_NOT_FOUND: i64 = -32601;
    if rpc_code == Some(METHOD_NOT_FOUND) {
        return "the running daemon predates spawn-origin recording; restart it to record origins".to_string();
    }
    format!("daemon origin lookup failed: {err}")
}

/// What the Rust build can answer without a daemon client (which it does not have yet): the
/// daemon is never asked, and the reason says so.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostOrigins;

impl OriginsSource for HostOrigins {
    fn origins(&self, _queries: &[Query]) -> OriginSource {
        OriginSource {
            unavailable: "the Rust build does not read spawn origins from the daemon yet".to_string(),
            ..OriginSource::default()
        }
    }
}

/// A recorded daemon answer.
#[derive(Clone, Debug, Default)]
pub struct FixedOrigins(pub OriginSource);

impl OriginsSource for FixedOrigins {
    fn origins(&self, _queries: &[Query]) -> OriginSource {
        self.0.clone()
    }
}

fn start_of(p: &Info) -> GoTime {
    if p.start_time.is_zero() { p.started_at } else { p.start_time }
}

/// Go's `Queries`: the daemon lookup keys for every candidate in `res`.
pub fn queries(res: &FindResult, procs: &[Info]) -> Vec<Query> {
    let by_pid: HashMap<i64, &Info> = procs.iter().map(|p| (p.pid, p)).collect();
    let mut out = Vec::new();
    for g in &res.groups {
        for row in &g.processes {
            let start = by_pid.get(&row.pid).map(|p| start_of(p)).unwrap_or_default();
            if !start.is_zero() {
                out.push(Query { pid: row.pid, start_time: start });
            }
        }
    }
    out
}

/// Classifies recorded ancestors, one role per input in order.
pub type RoleFunc<'a> = &'a dyn Fn(&[Input]) -> Vec<Role>;

/// Go's `AttachOrigins`: sets the origin on every candidate in `groups`. `procs` is the current
/// process table, used to tell live ancestors from dead ones.
pub fn attach_origins(groups: &mut [super::Group], procs: &[Info], src: &OriginSource, roles: Option<RoleFunc<'_>>) {
    let live: HashMap<i64, GoTime> = procs.iter().map(|p| (p.pid, start_of(p))).collect();
    let answers: HashMap<Key, &Answer> = src.response.answers.iter().map(|a| (key_of(a.pid, &a.start_time), a)).collect();
    let mut chains: Vec<Vec<Ancestor>> = Vec::new();
    let mut targets: Vec<(usize, usize)> = Vec::new();
    for (gi, g) in groups.iter_mut().enumerate() {
        for (pi, row) in g.processes.iter_mut().enumerate() {
            let (o, chain) = origin_of(row.pid, &live, &answers, src);
            let known = o.known;
            row.origin = Some(o);
            if known {
                targets.push((gi, pi));
                chains.push(chain);
            }
        }
    }
    classify_chains(&mut chains, roles);
    for ((gi, pi), chain) in targets.into_iter().zip(chains) {
        if let Some(o) = groups[gi].processes[pi].origin.as_mut() {
            fill_sessions(o, &chain);
        }
    }
}

fn origin_of(pid: i64, live: &HashMap<i64, GoTime>, answers: &HashMap<Key, &Answer>, src: &OriginSource) -> (Origin, Vec<Ancestor>) {
    if !src.unavailable.is_empty() {
        return (Origin { reason: src.unavailable.clone(), ..Origin::default() }, Vec::new());
    }
    let mut o = Origin::default();
    if !src.response.recording_since.is_zero() {
        o.recording_since = Some(src.response.recording_since);
    }
    let start = live.get(&pid).copied().unwrap_or_default();
    if start.is_zero() {
        o.reason = REASON_NO_START_TIME.to_string();
        return (o, Vec::new());
    }
    let Some(a) = answers.get(&key_of(pid, &start)).filter(|a| a.found && a.record.is_some()) else {
        o.reason = REASON_NO_RECORD.to_string();
        return (o, Vec::new());
    };
    let Some(rec) = a.record.as_ref() else { return (o, Vec::new()) };
    o.first_seen = Some(rec.first_seen);
    let chain = chain_of(rec, &a.chain, live);
    if chain.is_empty() {
        o.reason = REASON_NO_PARENT.to_string();
        return (o, Vec::new());
    }
    o.known = true;
    o.parent = Some(chain[0].clone());
    (o, chain)
}

/// Go's `chainOf`: turns the recorded ancestors into [`Ancestor`]s, nearest first. When the chain
/// ends at a parent the daemon did not record (another user's process), that parent is appended
/// from its name alone.
fn chain_of(rec: &Record, recorded: &[Record], live: &HashMap<i64, GoTime>) -> Vec<Ancestor> {
    let mut out = Vec::new();
    let mut cur = rec;
    for r in recorded {
        if r.pid != cur.ppid {
            break;
        }
        out.push(ancestor_of(r, out.len() as i64 + 1, live));
        cur = r;
    }
    if cur.ppid > 1 && !cur.parent_start_time.is_zero() {
        let parent = Record { pid: cur.ppid, start_time: cur.parent_start_time, comm: cur.parent_comm.clone(), ..Record::default() };
        out.push(ancestor_of(&parent, out.len() as i64 + 1, live));
    }
    out
}

fn ancestor_of(r: &Record, depth: i64, live: &HashMap<i64, GoTime>) -> Ancestor {
    let mut a = Ancestor {
        pid: r.pid,
        start_time: r.start_time,
        command: r.comm.clone(),
        command_line: r.argv.clone(),
        cwd: r.cwd.clone(),
        depth,
        ..Ancestor::default()
    };
    match live.get(&r.pid) {
        Some(s) if !s.is_zero() && same_start(s, &r.start_time) => a.alive = true,
        _ if !r.exited_at.is_zero() => a.exited_at = Some(r.exited_at),
        _ => {}
    }
    a
}

fn same_start(a: &GoTime, b: &GoTime) -> bool {
    (a.instant.as_nanosecond() - b.instant.as_nanosecond()).abs() <= START_TOLERANCE.as_nanos() as i128
}

fn classify_chains(chains: &mut [Vec<Ancestor>], roles: Option<RoleFunc<'_>>) {
    let Some(roles) = roles else { return };
    let inputs: Vec<Input> = chains
        .iter()
        .flatten()
        .map(|a| Input { pid: a.pid, command: a.command.clone(), command_line: a.command_line.clone(), ..Input::default() })
        .collect();
    if inputs.is_empty() {
        return;
    }
    let out = roles(&inputs);
    for (i, a) in chains.iter_mut().flatten().enumerate() {
        if let Some(r) = out.get(i) {
            a.role = r.as_str().to_string();
        }
    }
}

fn fill_sessions(o: &mut Origin, chain: &[Ancestor]) {
    if let Some(first) = chain.first() {
        o.parent = Some(first.clone());
    }
    for a in chain {
        match Role::from_name(&a.role) {
            Role::AiAgent => {
                o.agent.get_or_insert_with(|| a.clone());
                o.session.get_or_insert_with(|| a.clone());
            }
            Role::Terminal | Role::Shell => {
                o.session.get_or_insert_with(|| a.clone());
            }
            _ => {}
        }
    }
}
