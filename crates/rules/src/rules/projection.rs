//! The snapshot → rule data model projection (Go's `projection.go`). It is the compatibility
//! boundary for external rules: names and Go types match Go's `SnapshotActivation` key for key.

use std::collections::BTreeMap;

use spectra_host::process::Info as ProcessInfo;
use spectra_host::toolchain::{JdkInstall, Toolchains};
use spectra_intel::Dataset;
use spectra_jvm::jvm::{ClassStats, GcStats, Info as JvmInfo};
use spectra_macos::detect::Result as App;
use spectra_store::snapshot::history::samples_for;
use spectra_store::snapshot::{HostInfo, JvmSample, Snapshot};

use super::catalog::{parse_major, parse_xmx_mb};
use super::data::Data;
use super::gofmt::rfc3339;
use super::history::{has_trend_for, rising_old_gen_for};
use super::intel::tracker_facts;

type Fields = BTreeMap<String, Data>;

fn obj(entries: Vec<(&str, Data)>) -> Data {
    Data::Map(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect::<Fields>(), "interface {}")
}

fn any_list(items: Vec<Data>) -> Data {
    Data::List(items, "interface {}")
}

/// A slice of raw Go structs: its length is visible, its elements are opaque.
fn opaque_list<T>(items: &[T], elem: &'static str) -> Data {
    Data::List(items.iter().map(|_| Data::Opaque(elem)).collect(), elem)
}

/// Go's `SnapshotActivation`: the top-level variables of a CEL match and the dot of a template.
pub fn snapshot_activation(s: &Snapshot) -> BTreeMap<String, Data> {
    let mut m = Fields::new();
    m.insert(
        "snapshot".into(),
        obj(vec![("id", Data::str(&s.id)), ("taken_at", Data::String(rfc3339(&s.taken_at))), ("kind", Data::str(&s.kind))]),
    );
    m.insert("host".into(), project_host(&s.host));
    m.insert("apps".into(), any_list(s.apps.as_deref().unwrap_or(&[]).iter().map(project_app).collect()));
    m.insert("processes".into(), any_list(s.processes.iter().map(project_process).collect()));
    m.insert("jvms".into(), any_list(s.jvms.iter().map(|j| project_jvm(j, &s.jvm_history)).collect()));
    m.insert("toolchains".into(), project_toolchains(&s.toolchains));
    m.insert("network".into(), Data::Opaque("netstate.State"));
    m.insert("storage".into(), Data::Opaque("storagestate.State"));
    m.insert("power".into(), Data::Opaque("power.PowerState"));
    m.insert("sysctls".into(), Data::string_map(&s.sysctls));
    m.insert(
        "fd_limit".into(),
        obj(vec![
            ("soft", Data::Int(s.fd_limit.soft)),
            ("hard", Data::Int(s.fd_limit.hard)),
            ("hard_unlimited", Data::Bool(s.fd_limit.hard_unlimited)),
        ]),
    );
    m
}

fn project_host(h: &HostInfo) -> Data {
    obj(vec![
        ("hostname", Data::str(&h.hostname)),
        ("machine_uuid", Data::str(&h.machine_uuid)),
        ("os_name", Data::str(&h.os_name)),
        ("os_version", Data::str(&h.os_version)),
        ("os_build", Data::str(&h.os_build)),
        ("cpu_brand", Data::str(&h.cpu_brand)),
        ("cpu_cores", Data::Int(h.cpu_cores)),
        ("ram_bytes", Data::Uint(h.ram_bytes)),
        ("ram_mb", Data::Uint(h.ram_bytes / 1024 / 1024)),
        ("architecture", Data::str(&h.architecture)),
        ("uptime_seconds", Data::Int64(h.uptime_seconds)),
        ("spectra_version", Data::str(&h.spectra_version)),
    ])
}

fn project_app(app: &App) -> Data {
    obj(vec![
        ("path", Data::str(&app.path)),
        ("bundle_id", Data::str(&app.bundle_id)),
        ("version", Data::str(&app.app_version)),
        ("build_number", Data::str(&app.build_number)),
        ("ui", Data::str(&app.ui)),
        ("runtime", Data::str(&app.runtime)),
        ("language", Data::str(&app.language)),
        ("packaging", Data::str(&app.packaging)),
        ("confidence", Data::str(&app.confidence)),
        ("architectures", Data::strings(&app.architectures)),
        ("bundle_size_bytes", Data::Int64(app.bundle_size_bytes)),
        ("apparent_size_bytes", Data::Int64(app.apparent_size_bytes)),
        ("team_id", Data::str(&app.team_id)),
        ("hardened_runtime", Data::Bool(app.hardened_runtime)),
        ("sandboxed", Data::Bool(app.sandboxed)),
        ("entitlements", Data::strings(&app.entitlements)),
        ("granted_permissions", Data::strings(&app.granted_permissions)),
        ("privacy_descriptions", Data::string_map(&app.privacy_descriptions)),
        ("gatekeeper_status", Data::str(&app.gatekeeper_status)),
        ("gatekeeper_source", Data::str(&app.gatekeeper_source)),
        ("gatekeeper_likely", Data::str(&app.gatekeeper_likely)),
        ("gatekeeper_likely_source", Data::str(&app.gatekeeper_likely_source)),
        ("gatekeeper_likely_reason", Data::str(&app.gatekeeper_likely_reason)),
        ("gatekeeper_method", Data::str(&app.gatekeeper_method)),
        ("gatekeeper_error", Data::str(&app.gatekeeper_error)),
        ("storage_total_bytes", Data::Int64(app.storage.as_ref().map_or(0, |st| st.total))),
        ("login_items", opaque_list(&app.login_items, "detect.LoginItem")),
        ("network_endpoints", Data::strings(app.network_endpoints.as_deref().unwrap_or(&[]))),
        (
            "trackers",
            tracker_facts(
                Dataset::embedded(),
                app.network_endpoints.as_deref().unwrap_or(&[]).iter().map(String::as_str),
                std::iter::empty::<&str>(),
            ),
        ),
    ])
}

fn project_process(p: &ProcessInfo) -> Data {
    obj(vec![
        ("pid", Data::Int(p.pid)),
        ("ppid", Data::Int(p.ppid)),
        ("uid", Data::Int(p.uid)),
        ("user", Data::str(&p.user)),
        ("command", Data::str(&p.command)),
        ("full_command_line", Data::str(&p.full_command_line)),
        ("rss_kib", Data::Int64(p.rss_kib)),
        ("vsize_kib", Data::Int64(p.vsize_kib)),
        ("thread_count", Data::Int(p.thread_count)),
        ("cpu_pct", Data::Double(p.cpu_pct)),
        ("app_path", Data::str(&p.app_path)),
        ("open_fds", Data::Int(p.open_fds)),
        ("listening_ports", Data::List(p.listening_ports.iter().map(|n| Data::Int(*n)).collect(), "int")),
        ("outbound_connections", Data::strings(&p.outbound_connections)),
    ])
}

fn project_jvm(info: &JvmInfo, history: &[JvmSample]) -> Data {
    let gc_count = info.gc.as_ref().map_or(0, |gc| gc.ygc.wrapping_add(gc.fgc));
    obj(vec![
        ("pid", Data::Int(info.pid)),
        ("main_class", Data::str(&info.main_class)),
        ("java_home", Data::str(&info.java_home)),
        ("jdk_vendor", Data::str(&info.jdk_vendor)),
        ("jdk_version", Data::str(&info.jdk_version)),
        ("version_major", Data::Int(parse_major(&info.jdk_version))),
        ("jdk_install_id", Data::str(&info.jdk_install_id)),
        ("jdk_source", Data::str(&info.jdk_source)),
        ("jdk_path", Data::str(&info.jdk_path)),
        ("vm_args", Data::str(&info.vm_args)),
        ("max_heap_mb", Data::Int64(parse_xmx_mb(&info.vm_args))),
        ("vm_flags", Data::str(&info.vm_flags)),
        ("thread_count", Data::Int(info.thread_count)),
        ("sys_props", Data::string_map(&info.sys_props)),
        ("gc_count", Data::Int64(gc_count)),
        ("gc", info.gc.as_ref().map_or(Data::Null, project_gc)),
        ("classes", info.classes.as_ref().map_or(Data::Null, project_classes)),
        ("history", project_jvm_history(history, info.pid)),
    ])
}

fn project_gc(gc: &GcStats) -> Data {
    let pct = |used: f64, cap: f64| if cap > 0.0 { used * 100.0 / cap } else { 0.0 };
    obj(vec![
        ("ygc", Data::Int64(gc.ygc)),
        ("ygct", Data::Double(gc.ygct)),
        ("fgc", Data::Int64(gc.fgc)),
        ("fgct", Data::Double(gc.fgct)),
        ("gct", Data::Double(gc.gct)),
        ("s0c", Data::Double(gc.s0c)),
        ("s1c", Data::Double(gc.s1c)),
        ("s0u", Data::Double(gc.s0u)),
        ("s1u", Data::Double(gc.s1u)),
        ("ec", Data::Double(gc.ec)),
        ("eu", Data::Double(gc.eu)),
        ("oc", Data::Double(gc.oc)),
        ("ou", Data::Double(gc.ou)),
        ("mc", Data::Double(gc.mc)),
        ("mu", Data::Double(gc.mu)),
        ("ccsc", Data::Double(gc.ccsc)),
        ("ccsu", Data::Double(gc.ccsu)),
        ("full_gc_count", Data::Int64(gc.fgc)),
        ("full_gc_time_s", Data::Double(gc.fgct)),
        ("young_gc_count", Data::Int64(gc.ygc)),
        ("old_gen_used_pct", Data::Double(pct(gc.ou, gc.oc))),
        ("metaspace_used_pct", Data::Double(pct(gc.mu, gc.mc))),
    ])
}

fn project_classes(c: &ClassStats) -> Data {
    obj(vec![
        ("loaded", Data::Int64(c.loaded)),
        ("unloaded", Data::Int64(c.unloaded)),
        ("loaded_kib", Data::Double(c.loaded_kib)),
        ("unloaded_kib", Data::Double(c.unloaded_kib)),
        ("class_load_time", Data::Double(c.class_load_time)),
    ])
}

/// Go's `projectJVMHistory`: always the same keys, zero-valued without samples.
fn project_jvm_history(history: &[JvmSample], pid: i64) -> Data {
    let samples = samples_for(history, pid).unwrap_or_default();
    let (first, last) = (samples.first(), samples.last());
    obj(vec![
        ("sample_count", Data::Int(samples.len() as i64)),
        ("has_trend", Data::Bool(has_trend_for(history, pid))),
        ("rising_old_gen", Data::Bool(rising_old_gen_for(history, pid))),
        ("old_gen_pct_first", Data::Double(first.map_or(0.0, |s| s.old_gen_pct))),
        ("old_gen_pct_last", Data::Double(last.map_or(0.0, |s| s.old_gen_pct))),
        ("fgc_first", Data::Int64(first.map_or(0, |s| s.fgc))),
        ("fgc_last", Data::Int64(last.map_or(0, |s| s.fgc))),
        ("heap_mb_first", Data::Int64(first.map_or(0, |s| s.heap_mb))),
        ("heap_mb_last", Data::Int64(last.map_or(0, |s| s.heap_mb))),
    ])
}

fn project_toolchains(t: &Toolchains) -> Data {
    obj(vec![
        ("brew", Data::Opaque("toolchain.BrewInventory")),
        ("jdks", any_list(t.jdks.iter().map(project_jdk).collect())),
        ("node", opaque_list(&t.node, "toolchain.RuntimeInstall")),
        ("python", opaque_list(&t.python, "toolchain.RuntimeInstall")),
        ("go", opaque_list(&t.go, "toolchain.RuntimeInstall")),
        ("ruby", opaque_list(&t.ruby, "toolchain.RuntimeInstall")),
        ("rust", opaque_list(&t.rust, "toolchain.RustToolchain")),
        ("jvm_managers", Data::strings(&t.jvm_managers)),
        ("active_jvm_manager", Data::str(&t.active_jvm_manager)),
        ("build_tools", opaque_list(&t.build_tools, "toolchain.BuildTool")),
        ("env", Data::Opaque("toolchain.EnvSnapshot")),
    ])
}

fn project_jdk(jdk: &JdkInstall) -> Data {
    obj(vec![
        ("install_id", Data::str(&jdk.install_id)),
        ("path", Data::str(&jdk.path)),
        ("source", Data::str(&jdk.source)),
        ("version_major", Data::Int(jdk.version_major)),
        ("version_minor", Data::Int(jdk.version_minor)),
        ("version_patch", Data::Int(jdk.version_patch)),
        ("vendor", Data::str(&jdk.vendor)),
        ("release_string", Data::str(&jdk.release_string)),
        ("is_active_java_home", Data::Bool(jdk.is_active_java_home)),
    ])
}
