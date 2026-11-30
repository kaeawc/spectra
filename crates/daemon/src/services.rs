//! What `spectra daemon run` serves beyond the built-in `daemon.*` methods (the registrations of
//! Go's `daemonRun`): the host-watch service and, as they are ported, the collector, inventory,
//! profile and crash methods.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use spectra_base::hostos::Kind;
use spectra_base::logger::Value;
use spectra_store::store::{self, Db};

use crate::gatekeeper_refresh::{self, Refresher};
use crate::hostwatch::{self, DesktopNotifier, NoopNotifier, Notifier, RateLimitedNotifier, Service, ServiceOptions};
use crate::metrics;
use crate::server::{Server, ServiceEnv, Services};
use crate::stop::Stop;
use crate::{daemoncrash, daemonhost, daemoninventory, daemonjvm, daemonprocess, daemonprocinfo, daemonprofile};

/// How long shutdown waits for the host-watch loop to finish its tick and its writes.
const WATCH_STOP_WAIT: Duration = Duration::from_secs(10);

/// How long shutdown waits for the profile jobs' captures to end.
const PROFILE_CLOSE_WAIT: Duration = Duration::from_secs(5);

/// The services of this build: everything Go's `daemonRun` registers that has been ported.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostServices;

/// Where the host-watch store lives: `SPECTRA_WATCH_DB`, else `~/.spectra/spectra.db`.
fn db_path(env: &ServiceEnv) -> Result<PathBuf, String> {
    match env.host.env.var("SPECTRA_WATCH_DB") {
        Some(p) if !p.is_empty() => Ok(PathBuf::from(p)),
        _ => store::default_path(env.host.env.as_ref()).map_err(|e| format!("watch database path: {e}")),
    }
}

impl Services for HostServices {
    fn register(&self, server: &Server, env: &ServiceEnv) -> Result<(), String> {
        let db = Arc::new(Db::open(&db_path(env)?).map_err(|e| format!("watch database: {e}"))?);
        let watch_yml = format!("{}/watch.yml", env.paths.dir);
        let (cfg, cfg_err) = hostwatch::load_config(env.host.fs.as_ref(), &watch_yml);
        if let Some(e) = cfg_err {
            env.logger.warn("watch config invalid; using defaults", &[("error", Value::from(e))]);
        }
        let snapshots: Arc<dyn daemoninventory::SnapshotLister> = db.clone();
        let metrics = Arc::new(metrics::Collector::new());
        let notifier: Arc<dyn Notifier> = if env.no_notify {
            Arc::new(NoopNotifier)
        } else {
            let desktop = DesktopNotifier {
                os: env.host.os,
                runner: Arc::clone(&env.host.runner),
                fs: Arc::clone(&env.host.fs),
                env: Arc::clone(&env.host.env),
            };
            Arc::new(RateLimitedNotifier::new(Arc::new(desktop), Some(Arc::clone(&env.clock))))
        };
        let watch = Service::new(ServiceOptions {
            store: Some(db),
            metrics: Some(metrics),
            config: Some(cfg),
            interval: env.watch_interval,
            clock: Some(Arc::clone(&env.clock)),
            logger: Some(Arc::clone(&env.logger)),
            notifier: Some(notifier),
            host: Some(env.host.clone()),
            ..ServiceOptions::default()
        });
        hostwatch::register_methods(server, &watch);
        let mut collectors = env.collectors.clone();
        if let Some(build) = &env.whatswrong {
            collectors.whatswrong = Some(build(Arc::clone(&watch)));
        }
        start_watch(server, env, watch);
        let host_facts = daemonhost::Service::new(daemonhost::Options {
            collectors,
            clock: Arc::clone(&env.clock),
            timeout: Duration::ZERO,
            answer_within: Duration::ZERO,
        });
        Arc::new(host_facts).register(server);
        let interval = env.watch_interval;
        let processes = daemonprocess::Service::new(daemonprocess::Options {
            collectors: env.processes.clone(),
            clock: Arc::clone(&env.clock),
            ttl: Duration::ZERO,
            timeout: Duration::ZERO,
            interval,
            answer_within: Duration::ZERO,
            grace: Duration::ZERO,
        });
        if let Some(processes) = processes {
            processes.register(server);
        }
        daemonprocinfo::Service::new(daemonprocinfo::Options { collectors: env.procinfo.clone(), ..daemonprocinfo::Options::default() })
            .register(server);
        daemoninventory::Service::new(daemoninventory::Options {
            toolchain: env.toolchain.clone(),
            timeline: env.timeline.clone(),
            snapshots: Some(snapshots),
            snapshot_diff: env.snapshot_diff.clone(),
            logger: Some(Arc::clone(&env.logger)),
            toolchain_timeout: Duration::ZERO,
            timeline_timeout: Duration::ZERO,
            snapshot_list_timeout: Duration::ZERO,
            snapshot_diff_timeout: Duration::ZERO,
        })
        .register(server);
        daemoncrash::Service::new(daemoncrash::Options { collectors: env.crash.clone(), ..daemoncrash::Options::default() })
            .register(server);
        daemonjvm::Service::new(daemonjvm::Options {
            collectors: env.jvm.clone(),
            clock: Arc::clone(&env.clock),
            ttl: Duration::ZERO,
            list_timeout: Duration::ZERO,
            read_timeout: Duration::ZERO,
            findings_timeout: Duration::ZERO,
        })
        .register(server);
        start_profiles(server, env);
        start_gatekeeper(server, env);
        Ok(())
    }
}

/// Registers the profile jobs. They outlive their client connections, so they are cancelled as soon
/// as shutdown starts rather than after the connections drain, and then waited for.
fn start_profiles(server: &Server, env: &ServiceEnv) {
    let profiles = Arc::new(daemonprofile::Service::new(daemonprofile::Options {
        collectors: env.profile.clone(),
        clock: Arc::clone(&env.clock),
        fs: Arc::clone(&env.host.fs),
        ids: Arc::new(spectra_base::idgen::default_generator()),
        os: env.host.os,
        max_running: 0,
        max_finished: 0,
        max_result_bytes: 0,
        max_input_bytes: 0,
        create_perm: env.profile_create_perm,
        result_ttl: Duration::ZERO,
        slack: Duration::ZERO,
        poll_interval: Duration::ZERO,
        sweep_interval: Duration::ZERO,
    }));
    profiles.register(server);
    server.on_shutdown(move || profiles.close(PROFILE_CLOSE_WAIT));
}

/// Runs the background Gatekeeper refresher when asked for (`--assess-gatekeeper`, macOS only) and
/// stops it, waiting for the assessment in flight, as the server begins shutting down.
fn start_gatekeeper(server: &Server, env: &ServiceEnv) {
    let (true, Some(refresh), Kind::Darwin) = (env.assess_gatekeeper, env.gatekeeper_refresh.clone(), env.host.os.resolve()) else {
        return;
    };
    let refresher = Refresher::new(gatekeeper_refresh::Options {
        apps: env.gatekeeper_apps.clone(),
        refresh,
        interval: Duration::ZERO,
        pause: Duration::ZERO,
        wait: None,
        logger: Arc::clone(&env.logger),
    });
    let stop = Stop::new();
    let thread = {
        let stop = stop.clone();
        std::thread::spawn(move || refresher.run(&stop))
    };
    let thread = std::sync::Mutex::new(Some(thread));
    let logger = Arc::clone(&env.logger);
    server.on_shutdown(move || {
        stop.stop();
        if let Some(t) = thread.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
            && !crate::stop::join_within(t, WATCH_STOP_WAIT)
        {
            logger.warn("gatekeeper refresh still running after shutdown wait", &[]);
        }
    });
}

/// Runs the host-watch loop beside the server and stops it, waiting for its tick and writes, as
/// the server begins shutting down.
fn start_watch(server: &Server, env: &ServiceEnv, watch: Arc<Service>) {
    let stop = Stop::new();
    let logger = Arc::clone(&env.logger);
    let thread = {
        let (watch, stop, logger) = (Arc::clone(&watch), stop.clone(), Arc::clone(&logger));
        std::thread::spawn(move || {
            if let Err(e) = watch.run(&stop) {
                logger.error("watch stopped", &[("error", Value::from(e))]);
            }
        })
    };
    let thread = std::sync::Mutex::new(Some(thread));
    server.on_shutdown(move || {
        stop.stop();
        if let Some(t) = thread.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
            && !crate::stop::join_within(t, WATCH_STOP_WAIT)
        {
            logger.warn("watch still running after shutdown wait", &[]);
        }
    });
}
