//! Collector-independent profiling models (Go's `internal/profile`): folded stacks, hot methods,
//! call trees and the session spec frontends plan captures with.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;
use spectra_base::gojson::{self, GoDuration};

// --- collapsed stacks (Go's collapsed.go) ------------------------------------------------------

/// One weighted stack from a profiler (Go's `StackSample`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct StackSample {
    pub frames: Vec<String>,
    pub value: i64,
}

/// A method's inclusive and exclusive totals (Go's `MethodStat`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct MethodStat {
    pub name: String,
    pub inclusive: i64,
    pub exclusive: i64,
}

/// A call tree node (Go's `CallTreeNode`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CallTreeNode {
    pub name: String,
    pub value: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    #[serde(rename = "self")]
    pub self_value: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub children: Vec<CallTreeNode>,
}

/// Go's `ParseCollapsedStacks`: lines shaped like `a;b;c 42`, `#` comments and blank lines
/// skipped. `Err` is Go's error text.
pub fn parse_collapsed_stacks(input: &str) -> Result<Vec<StackSample>, String> {
    let mut samples = Vec::new();
    for (i, raw) in input.lines().enumerate() {
        let line_no = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((stack, value_text)) = line.split_once(' ') else {
            return Err(format!("collapsed stack line {line_no} missing value"));
        };
        let value = spectra_host::goerr::parse_int(value_text.trim()).map_err(|e| format!("collapsed stack line {line_no} value: {e}"))?;
        if value < 0 {
            return Err(format!("collapsed stack line {line_no} value must be non-negative"));
        }
        let frames: Vec<String> = stack.split(';').map(str::trim).filter(|f| !f.is_empty()).map(str::to_string).collect();
        if frames.is_empty() {
            continue;
        }
        samples.push(StackSample { frames, value });
    }
    Ok(samples)
}

/// Go's `HotMethods`: by inclusive value, highest first, then by name.
pub fn hot_methods(samples: &[StackSample]) -> Vec<MethodStat> {
    let mut by_name: HashMap<&str, MethodStat> = HashMap::new();
    for sample in samples {
        let mut seen: Vec<&str> = Vec::with_capacity(sample.frames.len());
        for (i, frame) in sample.frames.iter().enumerate() {
            let stat = by_name.entry(frame).or_insert_with(|| MethodStat { name: frame.clone(), ..MethodStat::default() });
            if !seen.contains(&frame.as_str()) {
                stat.inclusive += sample.value;
                seen.push(frame);
            }
            if i == sample.frames.len() - 1 {
                stat.exclusive += sample.value;
            }
        }
    }
    let mut out: Vec<MethodStat> = by_name.into_values().collect();
    out.sort_by(|a, b| b.inclusive.cmp(&a.inclusive).then_with(|| a.name.cmp(&b.name)));
    out
}

#[derive(Default)]
struct TreeNode {
    value: i64,
    self_value: i64,
    children: BTreeMap<String, TreeNode>,
}

impl TreeNode {
    fn export(&self, name: &str) -> CallTreeNode {
        CallTreeNode {
            name: name.to_string(),
            value: self.value,
            self_value: self.self_value,
            children: self.children.iter().map(|(n, c)| c.export(n)).collect(),
        }
    }
}

/// Go's `BuildCallTree`: children in name order under a `root` node.
pub fn build_call_tree(samples: &[StackSample]) -> CallTreeNode {
    let mut root = TreeNode::default();
    for sample in samples {
        let mut node = &mut root;
        node.value += sample.value;
        for frame in &sample.frames {
            node = node.children.entry(frame.clone()).or_default();
            node.value += sample.value;
        }
        node.self_value += sample.value;
    }
    root.export("root")
}

// --- sessions (Go's session.go) ----------------------------------------------------------------

/// What is profiled (Go's `Architecture`).
pub const ARCH_UNKNOWN: &str = "unknown";
pub const ARCH_JVM: &str = "jvm";
pub const ARCH_NATIVE: &str = "native";
pub const ARCH_NODE: &str = "node";
pub const ARCH_PYTHON: &str = "python";
pub const ARCH_BROWSER: &str = "browser";

/// The profiling mechanism (Go's `Workflow`).
pub const WORKFLOW_SAMPLING: &str = "sampling";
pub const WORKFLOW_INSTRUMENTATION: &str = "instrumentation";

/// Analysis views (Go's `View`).
pub const VIEW_CALL_TREE: &str = "call_tree";
pub const VIEW_HOT_METHODS: &str = "hot_methods";
pub const VIEW_ALLOCATION_TIMELINE: &str = "allocation_timeline";
pub const VIEW_LOCK_CONTENTION: &str = "lock_contention";

/// What a session attaches to (Go's `Target`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Target {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub architecture: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub bundle_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub executable: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub runtime_id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub labels: BTreeMap<String, String>,
}

/// The planning shape of a capture (Go's `SessionSpec`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SessionSpec {
    pub target: Target,
    /// Kept for callers that predate `target`.
    pub target_pid: i64,
    pub collector: String,
    pub event: String,
    pub workflow: String,
    pub duration: GoDuration,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub views: Vec<String>,
}

/// A collector's output (Go's `Artifact`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Artifact {
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub mime_type: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

/// Go's `NormalizeSession`: Spectra's defaults, then the transport-independent checks. `Err` is
/// Go's error text.
pub fn normalize_session(mut spec: SessionSpec) -> Result<SessionSpec, String> {
    if spec.target.pid == 0 && spec.target_pid != 0 {
        spec.target.pid = spec.target_pid;
    }
    if spec.target.architecture.is_empty() {
        spec.target.architecture = ARCH_UNKNOWN.into();
    }
    spec.collector = match spec.collector.trim() {
        "" => default_collector(&spec.target.architecture).into(),
        c => c.to_string(),
    };
    spec.event = match spec.event.trim() {
        "" => "cpu".into(),
        e => e.to_string(),
    };
    if spec.workflow.is_empty() {
        spec.workflow = default_workflow(&spec.collector, &spec.event).into();
    }
    if spec.duration.0 == 0 {
        spec.duration = GoDuration(30_000_000_000);
    }
    if spec.workflow != WORKFLOW_SAMPLING && spec.workflow != WORKFLOW_INSTRUMENTATION {
        return Err(format!("unknown profiling workflow {}", spectra_host::goerr::quote(&spec.workflow)));
    }
    if spec.duration.0 < 0 {
        return Err("duration must be greater than zero".into());
    }
    let t = &spec.target;
    if !(t.pid > 0 || !t.bundle_id.is_empty() || !t.executable.is_empty() || !t.runtime_id.is_empty()) {
        return Err("profile target is required".into());
    }
    if spec.views.is_empty() {
        spec.views = default_views(&spec.event);
    }
    spec.target_pid = spec.target.pid;
    Ok(spec)
}

/// Go's `DefaultCollector`.
pub fn default_collector(architecture: &str) -> &'static str {
    match architecture {
        ARCH_JVM => "async-profiler",
        ARCH_NATIVE => "sample",
        ARCH_NODE => "node-profiler",
        ARCH_PYTHON => "py-spy",
        ARCH_BROWSER => "browser-profiler",
        _ => "process-sampler",
    }
}

/// Go's `DefaultViews`.
pub fn default_views(event: &str) -> Vec<String> {
    let views: &[&str] = match event.trim().to_lowercase().as_str() {
        "alloc" | "allocation" | "objectallocationinsample" | "jdk.objectallocationinsample" => {
            &[VIEW_HOT_METHODS, VIEW_CALL_TREE, VIEW_ALLOCATION_TIMELINE]
        }
        "lock" | "monitor-blocked" | "jdk.javamonitorenter" => &[VIEW_LOCK_CONTENTION, VIEW_HOT_METHODS, VIEW_CALL_TREE],
        _ => &[VIEW_HOT_METHODS, VIEW_CALL_TREE],
    };
    views.iter().map(|v| v.to_string()).collect()
}

fn default_workflow(collector: &str, event: &str) -> &'static str {
    if collector.trim().eq_ignore_ascii_case("jfr") {
        return WORKFLOW_INSTRUMENTATION;
    }
    match event.trim().to_lowercase().as_str() {
        "cpu" | "wall" | "alloc" | "lock" => WORKFLOW_SAMPLING,
        _ => WORKFLOW_INSTRUMENTATION,
    }
}

#[cfg(test)]
mod tests;
