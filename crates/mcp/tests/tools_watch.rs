//! Replays the `tool-watch-*` cases of `contract/cases/mcp/` (`internal/mcp/contract_watch_test.go`):
//! `host_health` and `alerts` against a daemon that answers each method with the case's canned
//! reply, no daemon, or `SPECTRA_NO_DAEMON` set.

mod common;

use std::sync::Arc;

use common::{Input, assert_case, fixture_ctx, tool_cases};
use serde::Deserialize;
use serde_json::value::RawValue;
use spectra_base::env::MapEnv;
use spectra_base::hostos::Kind;
use spectra_cli::api::Ctx;
use spectra_cli::daemon::FixedDaemon;
use spectra_contract::Case;

#[derive(Default, Deserialize)]
struct Host {
    #[serde(default)]
    daemon: Option<Daemon>,
    #[serde(default)]
    no_daemon: bool,
}

#[derive(Deserialize)]
struct Daemon {
    up: bool,
    #[serde(default)]
    current: String,
    #[serde(default)]
    samples: String,
    #[serde(default)]
    alerts: String,
    #[serde(default)]
    ack: String,
}

fn ctx(case: &Case, host: &Host) -> Ctx {
    let mut env = MapEnv::default();
    env.0.insert("HOME".to_string(), "/home/user".to_string());
    if host.no_daemon {
        env.0.insert("SPECTRA_NO_DAEMON".to_string(), "1".to_string());
    }
    let mut daemon = FixedDaemon::default();
    // A disabled daemon is "running" here: the environment must keep the tools away from it.
    daemon.discover = vec![host.no_daemon || host.daemon.as_ref().is_some_and(|d| d.up)];
    if let Some(d) = &host.daemon {
        for (method, reply) in
            [("watch.current", &d.current), ("watch.samples", &d.samples), ("alerts.list", &d.alerts), ("alerts.ack", &d.ack)]
        {
            if !reply.is_empty() {
                daemon.replies.insert(method.to_string(), RawValue::from_string(reply.clone()).expect("reply"));
            }
        }
    }
    Ctx { env: Arc::new(env), daemon: Arc::new(daemon), ..fixture_ctx(case, Kind::Linux) }
}

#[test]
fn watch_tools_match_go() {
    let cases = tool_cases("watch");
    assert_eq!(cases.len(), 15, "{:?}", cases.iter().map(|c| &c.name).collect::<Vec<_>>());
    for case in &cases {
        let input: Input = case.input();
        let host: Host = input.host.map(|h| serde_json::from_value(h).expect("host")).unwrap_or_default();
        assert_case(case, spectra_mcp::tools::registry(ctx(case, &host)));
    }
}

/// With the daemon tools registered, no listed tool is left to answer "not yet ported".
#[test]
fn every_listed_tool_has_a_handler() {
    let reg = spectra_mcp::tools::registry(Ctx::system("dev"));
    let missing: Vec<&String> =
        spectra_mcp::surface::tool_names().iter().filter(|n| !spectra_mcp::surface::is_job_tool(n) && !reg.is_registered(n)).collect();
    assert!(missing.is_empty(), "tools without a handler: {missing:?}");
}
