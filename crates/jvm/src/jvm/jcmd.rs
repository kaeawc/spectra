//! `jcmd` diagnostic commands and their parsers (Go's `jcmd.go`).

use std::collections::BTreeMap;

use spectra_base::gojson::GoTime;
use spectra_base::proc::Runner;

use super::{SELECTED_PROPS, output, pid_arg};

/// Go's `collectSysProps`: the allowlisted properties of `jcmd <pid> VM.system_properties`, or
/// `None` when jcmd failed or none were found.
pub fn collect_sys_props(pid: i64, runner: &dyn Runner) -> Option<BTreeMap<String, String>> {
    let out = output(runner, "jcmd", &[&pid_arg(pid), "VM.system_properties"]).ok()?;
    parse_sys_props(&String::from_utf8_lossy(&out))
}

/// Go's `parseSysProps`: `key=value` lines, literal `\n` in values unescaped, only
/// [`SELECTED_PROPS`] kept; `None` when there are none.
pub fn parse_sys_props(out: &str) -> Option<BTreeMap<String, String>> {
    let mut m = BTreeMap::new();
    for line in out.split('\n') {
        let Some((k, v)) = line.split_once('=') else { continue };
        let k = k.trim();
        if !SELECTED_PROPS.contains(&k) {
            continue;
        }
        m.insert(k.to_string(), v.replace("\\n", "\n").trim().to_string());
    }
    (!m.is_empty()).then_some(m)
}

/// Go's `collectCommandLineOK`: the VM flags and arguments of `jcmd <pid> VM.command_line`, and
/// whether jcmd succeeded (a JVM started without options prints no `jvm_args` line).
pub fn collect_command_line_ok(pid: i64, runner: &dyn Runner) -> (String, String, bool) {
    match output(runner, "jcmd", &[&pid_arg(pid), "VM.command_line"]) {
        Ok(out) => {
            let (flags, args) = parse_command_line(&String::from_utf8_lossy(&out));
            (flags, args, true)
        }
        Err(_) => (String::new(), String::new(), false),
    }
}

/// Go's `parseCommandLine`: the `VM Flags` and `jvm_args` lines.
pub fn parse_command_line(out: &str) -> (String, String) {
    let (mut flags, mut args) = (String::new(), String::new());
    for line in out.split('\n') {
        let Some((k, v)) = line.trim().split_once(':') else { continue };
        match k.trim() {
            "jvm_args" => args = v.trim().to_string(),
            "VM Flags" => flags = v.trim().to_string(),
            _ => {}
        }
    }
    (flags, args)
}

/// Go's `collectThreadCount`: the threads in `jcmd <pid> Thread.print`, 0 when it failed.
pub fn collect_thread_count(pid: i64, runner: &dyn Runner) -> i64 {
    match output(runner, "jcmd", &[&pid_arg(pid), "Thread.print"]) {
        Ok(out) => count_threads(&String::from_utf8_lossy(&out)),
        Err(_) => 0,
    }
}

/// Go's `countThreads`: the parsed thread entries.
pub fn count_threads(out: &str) -> i64 {
    let dump = super::threads::parse_thread_dump(out, GoTime::zero());
    i64::try_from(dump.threads().len()).unwrap_or(i64::MAX)
}

/// Go's `ThreadDump`: the raw `jcmd <pid> Thread.print` output.
pub fn thread_dump(pid: i64, runner: &dyn Runner) -> Result<Vec<u8>, String> {
    output(runner, "jcmd", &[&pid_arg(pid), "Thread.print"])
}

/// Go's `HeapHistogram`: the raw `jcmd <pid> GC.class_histogram` output.
pub fn heap_histogram(pid: i64, runner: &dyn Runner) -> Result<Vec<u8>, String> {
    output(runner, "jcmd", &[&pid_arg(pid), "GC.class_histogram"])
}

/// Go's `HeapDump`: `jcmd <pid> GC.heap_dump <dest>`, confirmed.
pub fn heap_dump(pid: i64, dest: &str, runner: &dyn Runner) -> Result<(), String> {
    run_jcmd_expect(runner, "Heap dump file created", &[&pid_arg(pid), "GC.heap_dump", dest])
}

/// Go's `JFRStart`.
pub fn jfr_start(pid: i64, name: &str, runner: &dyn Runner) -> Result<(), String> {
    run_jcmd_expect(runner, "Started recording", &[&pid_arg(pid), "JFR.start", &format!("name={name}")])
}

/// Go's `JFRDump`.
pub fn jfr_dump(pid: i64, name: &str, dest: &str, runner: &dyn Runner) -> Result<(), String> {
    run_jcmd_expect(runner, "Dumped recording", &[&pid_arg(pid), "JFR.dump", &format!("name={name}"), &format!("filename={dest}")])
}

/// Go's `JFRStop`: dumps to `dest` first when it is not empty.
pub fn jfr_stop(pid: i64, name: &str, dest: &str, runner: &dyn Runner) -> Result<(), String> {
    let (pid, name_arg, file_arg) = (pid_arg(pid), format!("name={name}"), format!("filename={dest}"));
    let mut args = vec![pid.as_str(), "JFR.stop", name_arg.as_str()];
    if !dest.is_empty() {
        args.push(&file_arg);
    }
    run_jcmd_expect(runner, "Stopped recording", &args)
}

/// Go's `runJcmdExpect`: jcmd exits 0 even when the diagnostic command failed ("Unable to create
/// x.hprof: File exists"), so its confirmation line is required.
fn run_jcmd_expect(runner: &dyn Runner, confirmation: &str, args: &[&str]) -> Result<(), String> {
    let out = output(runner, "jcmd", args)?;
    if !String::from_utf8_lossy(&out).contains(confirmation) {
        return Err(format!("jcmd {}: {}", args.get(1).copied().unwrap_or_default(), jcmd_message(&out)));
    }
    Ok(())
}

/// Go's `jcmdMessage`: the output without its leading `<pid>:` banner, non-empty lines joined.
pub fn jcmd_message(out: &[u8]) -> String {
    let text = String::from_utf8_lossy(out);
    let parts: Vec<&str> = text
        .split('\n')
        .enumerate()
        .map(|(i, l)| (i, l.trim()))
        .filter(|(i, l)| !l.is_empty() && !(*i == 0 && l.ends_with(':')))
        .map(|(_, l)| l)
        .collect();
    if parts.is_empty() {
        return "no confirmation in output".to_string();
    }
    parts.join("; ")
}
