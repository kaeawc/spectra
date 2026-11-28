//! The JVM's diagnostic support posture by version (Go's `capability.go`): data, not control
//! flow, so JSON, rules and other runtimes share the [`Matrix`] shape.

use crate::diag::{CAPABILITY_AVAILABLE, CAPABILITY_UNAVAILABLE, CAPABILITY_UNKNOWN, Capability, Matrix, Provider};

/// A JVM version as a [`Provider`] (Go's `DiagnosticsProvider`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiagnosticsProvider {
    pub version: String,
}

impl Provider for DiagnosticsProvider {
    fn diagnostics_matrix(&self) -> Matrix {
        diagnostics_matrix(&self.version)
    }
}

/// Go's `DiagnosticsMatrix`.
pub fn diagnostics_matrix(version: &str) -> Matrix {
    let major = parse_java_major(version);
    let vt_limitations = if major > 0 && major < 21 {
        "Virtual threads are not a production feature before JDK 21."
    } else {
        "Requires JDK 21+ target support; output can be large for applications with many virtual threads."
    };
    Matrix {
        architecture: "jvm".into(),
        runtime: "HotSpot-compatible JVM".into(),
        version: version.into(),
        capabilities: vec![
            capability(
                "jvm.jcmd",
                "tooling",
                major,
                8,
                &["jcmd", "<pid>", "help"],
                "HotSpot diagnostic command transport used by most live JVM inspections.",
                "",
            ),
            capability(
                "jvm.thread_dump.platform",
                "threads",
                major,
                8,
                &["jcmd", "<pid>", "Thread.print"],
                "Traditional live thread dump for platform threads, monitors, and deadlock clues.",
                "On virtual-thread-heavy JVMs this is not the preferred full inventory view.",
            ),
            capability(
                "jvm.thread_dump.virtual",
                "threads",
                major,
                21,
                &["jcmd", "<pid>", "Thread.dump_to_file", "-format=json", "<path>"],
                "Virtual-thread-aware thread inventory suitable for Loom-era diagnostics.",
                vt_limitations,
            ),
            capability(
                "jvm.jfr.virtual_threads",
                "flight_recorder",
                major,
                21,
                &["jcmd", "<pid>", "JFR.start", "settings=profile"],
                "JFR virtual-thread lifecycle and pinning events for post-capture analysis.",
                "",
            ),
            capability("jvm.jstat.gc", "gc", major, 8, &["jstat", "-gc", "<pid>"], "One-shot GC and memory-pool counters.", ""),
            capability(
                "jvm.jfr.control",
                "flight_recorder",
                major,
                11,
                &["jcmd", "<pid>", "JFR.start"],
                "Start, stop, dump, and summarize Java Flight Recorder recordings.",
                "JFR exists in many JDK 8 vendor builds, but Spectra treats JDK 11+ as the portable baseline.",
            ),
            capability(
                "jvm.native_memory",
                "memory",
                major,
                8,
                &["jcmd", "<pid>", "VM.native_memory", "summary"],
                "Native memory tracking category summary.",
                "Requires the target JVM to have started with NativeMemoryTracking enabled.",
            ),
            capability(
                "jvm.jmx.local",
                "management",
                major,
                8,
                &["jcmd", "<pid>", "ManagementAgent.status"],
                "Local JMX management-agent discovery and startup.",
                "",
            ),
        ],
    }
}

fn capability(id: &str, category: &str, major: i64, since: i64, command: &[&str], description: &str, limitations: &str) -> Capability {
    Capability {
        id: id.into(),
        category: category.into(),
        status: status_since(major, since).into(),
        since: since.to_string(),
        command: command.iter().map(|c| c.to_string()).collect(),
        description: description.into(),
        limitations: limitations.into(),
    }
}

fn status_since(major: i64, since: i64) -> &'static str {
    if major == 0 {
        CAPABILITY_UNKNOWN
    } else if major < since {
        CAPABILITY_UNAVAILABLE
    } else {
        CAPABILITY_AVAILABLE
    }
}

/// Go's `parseJavaMajor`: `1.8.0_392` is 8, `21.0.6` is 21, anything unreadable 0.
pub fn parse_java_major(version: &str) -> i64 {
    let version = version.trim();
    if version.is_empty() {
        return 0;
    }
    if let Some(rest) = version.strip_prefix("1.") {
        // Go: strings.Split(version, ".")[1], with the Atoi error ignored.
        let second = rest.split('.').next().unwrap_or_default();
        return spectra_host::goerr::parse_int(second).unwrap_or_else(|e| e.value);
    }
    let digits: String = version.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return 0;
    }
    spectra_host::goerr::parse_int(&digits).unwrap_or(0)
}

/// Go's `virtualThreadEra`: where the version sits relative to virtual-thread milestones.
pub fn virtual_thread_era(version: &str) -> String {
    match parse_java_major(version) {
        0 => "unknown".into(),
        m if m < 21 => "pre-virtual-thread-production".into(),
        m if m < 24 => "virtual-thread-production-baseline".into(),
        m if m < 25 => "jdk24-virtual-thread-pinning-improvements".into(),
        m => format!("jdk{m}-virtual-thread-era"),
    }
}
