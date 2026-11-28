//! The tallies of a trace (Go's `summary.go`): spawns per parent and per command, respawn loops
//! and the shortest-lived processes.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

use super::{Event, KIND_EXIT, KIND_START};
use crate::process::duration_seconds;

/// How many starts of the same command under the same parent count as a respawn loop.
pub const LOOP_THRESHOLD: i64 = 3;
const SHORTEST_KEPT: usize = 5;
/// How many by-parent and by-command entries are listed.
pub const TOP_KEPT: usize = 10;

/// A named tally.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Count {
    pub name: String,
    pub count: i64,
}

/// An exited process and how long it lasted (nanoseconds).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lived {
    pub pid: i64,
    pub command: String,
    pub lifetime: i64,
}

/// A command that was started repeatedly by one parent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Loop {
    pub parent: String,
    pub command: String,
    pub count: i64,
}

/// Aggregates a trace. Use [`Summary::add`] to feed events and [`Summary::result`] for the sorted
/// final form. Durations are nanoseconds.
#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub starts: i64,
    pub exits: i64,
    pub polls: i64,
    pub skipped_ticks: i64,
    pub duration: i64,
    pub interval: i64,
    pub effective_interval: i64,
    pub note: String,
    pub by_parent: Vec<Count>,
    pub by_command: Vec<Count>,
    /// The distinct counts before the lists are cut to the top [`TOP_KEPT`] entries.
    pub by_parent_total: i64,
    pub by_command_total: i64,
    pub root_exited: bool,
    pub root_not_found: bool,
    pub shortest: Vec<Lived>,
    pub loops: Vec<Loop>,
    parents: BTreeMap<String, i64>,
    commands: BTreeMap<String, i64>,
    loop_counts: HashMap<(i64, String), (String, i64)>,
    lived: Vec<Lived>,
}

fn parent_label(e: &Event) -> String {
    match e.chain.first() {
        None => format!("pid {}", e.ppid),
        Some(c) => format!("{c}[{}]", e.ppid),
    }
}

impl Summary {
    /// An empty summary (Go's `NewSummary`).
    pub fn new() -> Summary {
        Summary::default()
    }

    /// Folds one event into the summary.
    pub fn add(&mut self, e: &Event) {
        match e.kind {
            KIND_START => {
                self.starts += 1;
                let label = parent_label(e);
                *self.commands.entry(e.command.clone()).or_default() += 1;
                let v = self.loop_counts.entry((e.ppid, e.command.clone())).or_default();
                v.1 += 1;
                v.0.clone_from(&label);
                *self.parents.entry(label).or_default() += 1;
            }
            KIND_EXIT => {
                self.exits += 1;
                self.add_lived(Lived { pid: e.pid, command: e.command.clone(), lifetime: e.lifetime });
            }
            _ => {}
        }
    }

    /// Keeps only the shortest lifetimes, sorted ascending.
    fn add_lived(&mut self, l: Lived) {
        let i = self.lived.partition_point(|x| x.lifetime <= l.lifetime);
        if i >= SHORTEST_KEPT {
            return;
        }
        self.lived.insert(i, l);
        self.lived.truncate(SHORTEST_KEPT);
    }

    /// A copy with the ranked lists filled in (Go's `Result`).
    pub fn result(&self) -> Summary {
        let mut out = self.clone();
        out.by_parent = ranked(&self.parents);
        out.by_command = ranked(&self.commands);
        out.by_parent_total = self.parents.len() as i64;
        out.by_command_total = self.commands.len() as i64;
        out.shortest.clone_from(&self.lived);
        out.loops = Vec::new();
        for ((_, command), (parent, n)) in &self.loop_counts {
            if *n >= LOOP_THRESHOLD {
                out.loops.push(Loop { parent: parent.clone(), command: command.clone(), count: *n });
            }
        }
        out.loops.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.parent.cmp(&b.parent)).then_with(|| a.command.cmp(&b.command)));
        out
    }
}

fn ranked(m: &BTreeMap<String, i64>) -> Vec<Count> {
    let mut out: Vec<Count> = m.iter().map(|(k, v)| Count { name: k.clone(), count: *v }).collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    out.truncate(TOP_KEPT);
    out
}

#[derive(Serialize)]
struct LivedWire<'a> {
    pid: i64,
    command: &'a str,
    lifetime_seconds: f64,
}

/// Go's `Summary.MarshalJSON`: the plain fields, then the durations in seconds, and the shortest
/// lifetimes last with their own seconds.
#[derive(Serialize)]
struct SummaryWire<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    starts: i64,
    exits: i64,
    polls: i64,
    skipped_ticks: i64,
    note: &'a str,
    by_parent: &'a [Count],
    by_command: &'a [Count],
    by_parent_total: i64,
    by_command_total: i64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    root_exited: bool,
    respawn_loops: &'a [Loop],
    duration_seconds: f64,
    interval_seconds: f64,
    effective_interval_seconds: f64,
    /// Go leaves it nil, which prints `null`, when nothing exited.
    shortest_lived: Option<Vec<LivedWire<'a>>>,
}

impl Serialize for Summary {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let shortest: Vec<LivedWire<'_>> = self
            .shortest
            .iter()
            .map(|l| LivedWire { pid: l.pid, command: &l.command, lifetime_seconds: duration_seconds(l.lifetime) })
            .collect();
        SummaryWire {
            kind: "summary",
            starts: self.starts,
            exits: self.exits,
            polls: self.polls,
            skipped_ticks: self.skipped_ticks,
            note: &self.note,
            by_parent: &self.by_parent,
            by_command: &self.by_command,
            by_parent_total: self.by_parent_total,
            by_command_total: self.by_command_total,
            root_exited: self.root_exited,
            respawn_loops: &self.loops,
            duration_seconds: duration_seconds(self.duration),
            interval_seconds: duration_seconds(self.interval),
            effective_interval_seconds: duration_seconds(self.effective_interval),
            shortest_lived: (!shortest.is_empty()).then_some(shortest),
        }
        .serialize(serializer)
    }
}

/// Go's `d.Round(time.Millisecond)`: halves round away from zero.
pub fn round_ms(d: i64) -> i64 {
    const M: i64 = 1_000_000;
    let r = d % M;
    if d < 0 {
        let r = -r;
        if r + r < M {
            return d + r;
        }
        return d.saturating_sub(M - r);
    }
    if r + r < M {
        return d - r;
    }
    d.saturating_add(M - r)
}
