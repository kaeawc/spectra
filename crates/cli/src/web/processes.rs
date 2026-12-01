//! `spectra web processes <app>` (`cmd/spectra/web_processes.go`): a running Electron/Chromium
//! app's memory attributed to each helper role, from one process snapshot with the app's bundle
//! attributed (see [`crate::process`] for where it comes from).

use std::io::{self, Write};

use serde::Serialize;
use spectra_base::gojson;
use spectra_host::process::{self, CollectOptions, Info};

use crate::api::{Cli, Ctx};
use crate::flags::FlagSet;

/// A process's decoded Chromium role.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ChromiumRole {
    pub role: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub sub_type: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub client_id: String,
}

/// The processes of one role.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RoleGroup {
    pub role: String,
    pub count: i64,
    pub rss_kib: i64,
    pub pids: Vec<i64>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub details: Vec<String>,
}

/// The renderer far above the renderer median.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct RendererOutlier {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub client_id: String,
    pub rss_kib: i64,
    pub median_multiple: f64,
}

/// What `spectra web processes` reports (Go's `webProcTopology`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Topology {
    pub app: String,
    pub processes: i64,
    pub total_rss_kib: i64,
    pub roles: Vec<RoleGroup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outlier_renderer: Option<RendererOutlier>,
}

/// The processes attributed to `app` and their topology. `Err` is the line Go prints.
pub fn collect(ctx: &Ctx, app: &str) -> Result<Topology, String> {
    let opts = CollectOptions { bundle_paths: vec![app.to_string()], deep: false };
    let procs: Vec<Info> =
        process::collect_all(&ctx.process_seams(ctx.os.resolve()), &opts).into_iter().filter(|p| !p.app_path.is_empty()).collect();
    if procs.is_empty() {
        return Err(format!("{app}: no running processes found for this app"));
    }
    let base = app.rsplit('/').next().unwrap_or(app);
    Ok(build_topology(base.strip_suffix(".app").unwrap_or(base), &procs))
}

/// Go's `runWebProcesses`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("web processes");
    let as_json = fs.bool("json", false, "output JSON");
    fs.set_usage(Box::new(|_, out| {
        let _ = writeln!(out, "usage: spectra web processes [--json] <app.app>");
        let _ = writeln!(out, "Attribute a running Electron/Chromium app's memory to each helper role.");
    }));
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        fs.usage(cli.stderr);
        return 2;
    }
    let topo = match crate::api::web_processes(cli.ctx, fs.arg(0)) {
        Ok(t) => t,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        return super::encode_json(cli, &topo);
    }
    let _ = write_topology(cli.stdout, &topo);
    0
}

/// Go's `classifyChromiumRole`: a Chromium child's role from its argv; no `--type` is the main
/// (browser) process.
pub fn classify_chromium_role(cmdline: &str) -> ChromiumRole {
    let role = match flag_value(cmdline, "--type=") {
        "" => "browser",
        "gpu-process" => "gpu",
        other => other,
    };
    ChromiumRole {
        role: role.to_string(),
        sub_type: flag_value(cmdline, "--utility-sub-type=").to_string(),
        client_id: flag_value(cmdline, "--renderer-client-id=").to_string(),
    }
}

/// Go's `flagValue`: the value of the first `--flag=` field of a command line.
pub fn flag_value<'a>(cmdline: &'a str, prefix: &str) -> &'a str {
    cmdline.split_whitespace().find_map(|f| f.strip_prefix(prefix)).unwrap_or("")
}

/// Go's `buildTopology`: role groups in order of first appearance, then by RSS, largest first
/// (in Go's `sort.Slice` order, so ties land where Go puts them).
pub fn build_topology(app: &str, procs: &[Info]) -> Topology {
    let mut roles: Vec<RoleGroup> = Vec::new();
    let mut total = 0i64;
    let mut renderers = Vec::new();
    for p in procs {
        let role = classify_chromium_role(&p.full_command_line);
        let i = match roles.iter().position(|g| g.role == role.role) {
            Some(i) => i,
            None => {
                roles.push(RoleGroup { role: role.role.clone(), ..RoleGroup::default() });
                roles.len() - 1
            }
        };
        let g = &mut roles[i];
        g.count += 1;
        g.rss_kib += p.rss_kib;
        g.pids.push(p.pid);
        if let Some(d) = role_detail(&role) {
            g.details.push(format!("pid {} {d}", p.pid));
        }
        total += p.rss_kib;
        if role.role == "renderer" {
            renderers.push(p);
        }
    }
    spectra_host::gosort::slice(&mut roles, |a, b| a.rss_kib > b.rss_kib);
    Topology {
        app: app.to_string(),
        processes: procs.len() as i64,
        total_rss_kib: total,
        roles,
        outlier_renderer: find_renderer_outlier(&renderers),
    }
}

fn role_detail(r: &ChromiumRole) -> Option<String> {
    if !r.sub_type.is_empty() {
        Some(r.sub_type.clone())
    } else if !r.client_id.is_empty() {
        Some(format!("client-id {}", r.client_id))
    } else {
        None
    }
}

/// Go's `findRendererOutlier`: with at least three renderers, the largest when it is at least
/// 2.5x the renderer median.
pub fn find_renderer_outlier(renderers: &[&Info]) -> Option<RendererOutlier> {
    if renderers.len() < 3 {
        return None;
    }
    let mut rss: Vec<i64> = renderers.iter().map(|p| p.rss_kib).collect();
    rss.sort_unstable();
    let median = rss[rss.len() / 2];
    if median == 0 {
        return None;
    }
    let mut top = renderers[0];
    for p in renderers {
        if p.rss_kib > top.rss_kib {
            top = p;
        }
    }
    let mult = top.rss_kib as f64 / median as f64;
    if mult < 2.5 {
        return None;
    }
    Some(RendererOutlier {
        pid: top.pid,
        client_id: flag_value(&top.full_command_line, "--renderer-client-id=").to_string(),
        rss_kib: top.rss_kib,
        median_multiple: mult,
    })
}

/// Go's `renderTopology`.
pub fn write_topology(w: &mut dyn Write, t: &Topology) -> io::Result<()> {
    writeln!(w, "{} — Chromium process topology ({} processes, {})", t.app, t.processes, mib(t.total_rss_kib))?;
    for g in &t.roles {
        writeln!(w, "  {:<9} {:>2} proc  {:>10}", g.role, g.count, mib(g.rss_kib))?;
        for d in &g.details {
            writeln!(w, "                          {d}")?;
        }
    }
    if let Some(o) = &t.outlier_renderer {
        let id = if o.client_id.is_empty() { String::new() } else { format!(" (client-id {})", o.client_id) };
        writeln!(w, "\noutlier renderer: pid {}{id} {} = {:.1}x the renderer median", o.pid, mib(o.rss_kib), o.median_multiple)?;
    }
    Ok(())
}

fn mib(kib: i64) -> String {
    format!("{} MB", kib / 1024)
}
