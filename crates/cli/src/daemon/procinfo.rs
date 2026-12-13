//! What the daemon's lineage, owner, services and logs methods collect (Go's
//! `daemonprocinfo.NewService` defaults): the CLI's own functions over a clone of the command
//! context, with every command tied to the call's cancel token.

use std::sync::Arc;

use spectra_base::gojson::GoDuration;
use spectra_base::goregexp;
use spectra_daemon::daemonprocinfo::{
    Collectors, DEFAULT_LOGS_LAST, DEFAULT_LOGS_TOP, LogsFn, LogsParams, OwnerQuery, ServicesFn, ServicesParams,
};
use spectra_daemon::jsonrpc::to_raw;
use spectra_daemon::server::{HandlerError, HandlerResult};
use spectra_macos::{logquery, services};

use super::collectors::bound;
use crate::api::Ctx;

fn encode<T: serde::Serialize>(v: &T) -> HandlerResult {
    to_raw(v).map_err(|e| HandlerError::internal(format!("json: {e}")))
}

pub fn procinfo_collectors(ctx: &Ctx) -> Collectors {
    let c = ctx.clone();
    let lineage: spectra_daemon::daemonprocinfo::LineageFn = Arc::new(move |pid, token| {
        let ctx = bound(&c, token);
        let report = crate::lineage::collect(&ctx, &crate::lineage::Options { pid }).map_err(|e| e.to_string())?;
        to_raw(&report).map_err(|e| format!("json: {e}"))
    });
    let c = ctx.clone();
    let owner: spectra_daemon::daemonprocinfo::OwnerFn = Arc::new(move |query, timeout, token| {
        let ctx = bound(&c, token);
        let (q, exclude) = match query {
            OwnerQuery::Target(t) => (crate::owner::Query::Target(t.clone()), 0),
            OwnerQuery::Under { dirs, exclude_pid } => (crate::owner::Query::Under(dirs.clone()), *exclude_pid),
        };
        let answer = crate::owner::resolve_for(&ctx, timeout, &q, exclude)?;
        to_raw(&answer).map_err(|e| format!("json: {e}"))
    });
    Collectors { lineage: Some(lineage), owner: Some(owner), services: Some(services_fn(ctx)), logs: Some(logs_fn(ctx)) }
}

fn services_fn(ctx: &Ctx) -> ServicesFn {
    let c = ctx.clone();
    Arc::new(move |p: &ServicesParams, token| {
        if !services::valid_domain(&p.domain) {
            return Err(HandlerError::invalid_params("domain must be system, user, or all"));
        }
        let ctx = bound(&c, token);
        let domain = if p.domain.is_empty() { "system".to_string() } else { p.domain.clone() };
        let filter = services::Filter { label: p.label.clone(), running: p.running, on_demand: p.on_demand };
        encode(&crate::services::collect(&ctx, &crate::services::Options { domain, filter }))
    })
}

fn logs_fn(ctx: &Ctx) -> LogsFn {
    let c = ctx.clone();
    Arc::new(move |p: &LogsParams, token| {
        let re = if p.grep.is_empty() {
            None
        } else {
            Some(goregexp::compile(&p.grep).map_err(|e| HandlerError::invalid_params(format!("grep: {e}")))?)
        };
        // `logquery::report` reads the systemd journal on Linux, as `spectra logs` does.
        let ctx = bound(&c, token);
        let last = if p.last_ms > 0 { GoDuration(p.last_ms.saturating_mul(1_000_000)) } else { GoDuration::from_std(DEFAULT_LOGS_LAST) };
        let query = logquery::Query {
            os: ctx.os,
            process: p.process.clone(),
            subsystem: p.subsystem.clone(),
            min_level: p.level.clone(),
            allow_long_window: p.allow_long_window,
            last,
            max_rows: if p.top > 0 { p.top } else { DEFAULT_LOGS_TOP },
            ..logquery::Query::default()
        };
        match logquery::report(ctx.runner.as_ref(), ctx.clock.as_ref(), &query, re.as_ref()) {
            Ok(result) => encode(&result),
            Err(e) => {
                let (message, code) = crate::logs::error_text(&e);
                // The window and the raw predicate are the caller's to fix; anything else failed here.
                Err(if matches!(e, logquery::Error::WindowTooLarge(..) | logquery::Error::UnsafePredicate) && code == 2 {
                    HandlerError::invalid_params(message)
                } else {
                    HandlerError::internal(message)
                })
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use spectra_base::proc::{CancelToken, FakeRunner, Output};

    use super::*;
    use spectra_base::hostos::Kind;

    // Go: TestDefaultsMatchCLIFlags.
    #[test]
    fn a_logs_call_without_flags_asks_for_the_last_hour() {
        let runner = Arc::new(FakeRunner::new());
        runner.on(Box::new(|c| c.name.ends_with("log")), Output::default());
        let ctx = Ctx { os: Kind::Darwin, runner: runner.clone(), ..Ctx::system("test") };
        logs_fn(&ctx)(&LogsParams::default(), &CancelToken::new()).unwrap_or_else(|_| panic!("the query failed"));
        let calls = runner.calls();
        assert_eq!(calls.len(), 1);
        let args = calls[0].args.join(" ");
        assert!(args.contains("--last 1h"), "log show args {args:?} lack the 1h default window");
    }

    fn logs_json(ctx: &Ctx, p: &LogsParams) -> serde_json::Value {
        let raw = logs_fn(ctx)(p, &CancelToken::new()).unwrap_or_else(|e| panic!("the query failed: {e:?}"));
        serde_json::from_str(raw.get()).expect("json")
    }

    #[test]
    fn a_linux_logs_call_reads_the_journal() {
        let runner = Arc::new(FakeRunner::new());
        let line =
            r#"{"__REALTIME_TIMESTAMP":"1795425300123456","PRIORITY":"3","SYSLOG_IDENTIFIER":"systemd","_PID":"1","MESSAGE":"boom"}"#;
        runner.on(Box::new(|c| c.name == "journalctl"), Output { stdout: format!("{line}\n").into_bytes(), ..Output::default() });
        let ctx = Ctx { os: Kind::Linux, runner: runner.clone(), ..Ctx::system("test") };
        let got = logs_json(&ctx, &LogsParams { process: "systemd".into(), ..LogsParams::default() });
        assert!(got.get("error").is_none(), "{got}");
        assert_eq!(got["entries"][0]["process"], "systemd");
        assert_eq!(got["entries"][0]["event_message"], "boom");
        let calls = runner.calls();
        assert_eq!(calls.len(), 1, "one journalctl run");
        assert!(calls[0].args.iter().any(|a| a == "--identifier=systemd"), "{:?}", calls[0].args);
    }

    #[test]
    fn a_darwin_logs_call_still_runs_log_show() {
        let runner = Arc::new(FakeRunner::new());
        runner.on(Box::new(|c| c.name.ends_with("log")), Output::default());
        let ctx = Ctx { os: Kind::Darwin, runner: runner.clone(), ..Ctx::system("test") };
        let got = logs_json(&ctx, &LogsParams { process: "Finder".into(), ..LogsParams::default() });
        assert_eq!(got["entries"], serde_json::Value::Null, "{got}");
        let calls = runner.calls();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].name.ends_with("log") && calls[0].args.first().map(String::as_str) == Some("show"), "{:?}", calls[0]);
        assert!(!calls.iter().any(|c| c.name == "journalctl"));
    }

    #[test]
    fn a_linux_services_call_reads_systemd() {
        let runner = Arc::new(FakeRunner::new());
        runner.on(
            Box::new(|c| c.name == "systemctl" && c.args.first().map(String::as_str) == Some("list-units")),
            Output {
                stdout: br#"[{"unit":"ssh.service","load":"loaded","active":"active","sub":"running"}]"#.to_vec(),
                ..Output::default()
            },
        );
        runner.on(
            Box::new(|c| c.name == "systemctl" && c.args.first().map(String::as_str) == Some("show") && c.args.get(1).map(String::as_str) == Some("--property=Id,LoadState,MainPID,ExecMainStatus,FragmentPath,Restart,UnitFileState,ExecStart,Unit,TimersCalendar,TimersMonotonic")),
            Output { stdout: b"Id=ssh.service\nLoadState=loaded\nMainPID=812\nUnitFileState=enabled\n".to_vec(), ..Output::default() },
        );
        let ctx = Ctx { os: Kind::Linux, runner: runner.clone(), ..Ctx::system("test") };
        let raw = services_fn(&ctx)(&ServicesParams::default(), &CancelToken::new()).unwrap_or_else(|e| panic!("services failed: {e:?}"));
        let got: serde_json::Value = serde_json::from_str(raw.get()).expect("json");
        assert_eq!(got["jobs"][0]["label"], "ssh.service", "{got}");
        assert_eq!(got["jobs"][0]["pid"], 812, "{got}");
        assert!(runner.calls().iter().all(|c| c.name == "systemctl"), "{:?}", runner.calls());
    }
}
