//! What `spectra daemon run` serves beyond the built-in `daemon.*` methods (the registrations of
//! Go's `daemonRun`): the host-watch service and, as they are ported, the collector, inventory,
//! profile and crash methods.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use spectra_base::hostos::Kind;
use spectra_base::logger::{Logger, Value};
use spectra_store::store::{self, Db};

use crate::gatekeeper_refresh::{self, Refresher};
use crate::hostwatch::{self, DesktopNotifier, NoopNotifier, Notifier, RateLimitedNotifier, Service, ServiceOptions};
use crate::metrics;
use crate::server::{Server, ServiceEnv, Services};
use crate::stop::{RealTimer, Stop};
use crate::{daemoncrash, daemonfocus, daemonhost, daemoninventory, daemonjvm, daemonprocess, daemonprocinfo, daemonprofile};

/// How long shutdown waits for the host-watch loop to finish its tick and its writes.
pub(crate) const WATCH_STOP_WAIT: Duration = Duration::from_secs(10);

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
            timeline_range: env.timeline_range.clone(),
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
        start_focus(server, env);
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

/// Registers `process.focus` and, on macOS with a watcher, starts sampling the front app on a
/// dedicated thread (stopped as shutdown starts).
fn start_focus(server: &Server, env: &ServiceEnv) {
    let watcher = env.focus.clone();
    let focus = daemonfocus::Service::new(daemonfocus::Options {
        os: if watcher.is_some() { env.host.os } else { Kind::Unknown },
        sys: Arc::clone(&env.host.sys),
        clock: Arc::clone(&env.clock),
        watcher: watcher.unwrap_or_else(|| Arc::new(daemonfocus::NoWatcher)),
        logger: Arc::clone(&env.logger),
        tick: Duration::ZERO,
    });
    focus.register(server);
    if env.focus.is_some() {
        focus.start(server);
    }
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

/// Runs the host-watch loop beside the server once it holds the lock, and stops it, waiting for its
/// tick and writes, as the server begins shutting down.
fn start_watch(server: &Server, env: &ServiceEnv, watch: Arc<Service>) {
    let logger = Arc::clone(&env.logger);
    watch_while_serving(server, Arc::clone(&env.logger), move |stop| {
        if let Err(e) = watch.run(stop) {
            logger.error("watch stopped", &[("error", Value::from(e))]);
        }
    });
}

/// Runs `run` on its own thread from the moment `server` holds the lock and its socket
/// ([`Server::on_start`]) until shutdown, which raises its stop and waits up to
/// [`WATCH_STOP_WAIT`] for it to return. A daemon refused as a second instance never runs it.
pub(crate) fn watch_while_serving(server: &Server, logger: Arc<dyn Logger>, run: impl Fn(&Stop) + Send + Sync + 'static) {
    let stop = Stop::new();
    let done: Arc<std::sync::Mutex<Option<Stop>>> = Arc::default();
    let run = Arc::new(run);
    {
        let (stop, done) = (stop.clone(), Arc::clone(&done));
        server.on_start(move || {
            let (run, stop) = (Arc::clone(&run), stop.clone());
            let finished = crate::stop::spawn_until_done(move || run(&stop));
            *done.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(finished);
        });
    }
    server.on_shutdown(move || {
        let Some(done) = done.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() else { return };
        if !crate::stop::stop_and_wait(&stop, &done, &RealTimer, WATCH_STOP_WAIT) {
            logger.warn("watch still running after shutdown wait", &[]);
        }
    });
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)] // a real socket, temp files and a thread

    use std::sync::Mutex;

    use spectra_base::clock::FakeClock;
    use spectra_base::env::MapEnv;
    use spectra_base::fs::RootedFs;
    use spectra_base::proc::FakeRunner;

    use super::*;
    use crate::daemonhost::Collectors;
    use crate::testutil::{RunningServer, ShortDir};

    fn answer(text: &'static str) -> crate::cache::CollectFn {
        Arc::new(move |_| serde_json::value::RawValue::from_string(text.to_string()).map_err(|e| e.to_string()))
    }

    fn env(dir: &ShortDir, collectors: Collectors, whatswrong: Option<daemonhost::WatchedFn>) -> ServiceEnv {
        let db = dir.join("watch.db").to_string_lossy().into_owned();
        ServiceEnv {
            paths: crate::Paths::in_dir(&dir.join("d").to_string_lossy()),
            version: "dev".into(),
            logger: spectra_base::logger::discard(),
            watch_interval: Duration::from_secs(3600),
            no_notify: true,
            assess_gatekeeper: false,
            host: hostwatch::Host {
                os: Kind::Linux,
                runner: Arc::new(FakeRunner::new()),
                fs: Arc::new(RootedFs::new(dir.join("root"))),
                env: Arc::new(MapEnv::new([("SPECTRA_WATCH_DB", db)])),
                sys: Arc::new(hostwatch::FixedSys::default()),
                processes: Arc::new(spectra_host::process::FixedProcesses::default()),
            },
            clock: Arc::new(FakeClock::new(jiff::Timestamp::from_second(1000).expect("ts"))),
            collectors,
            whatswrong,
            processes: Default::default(),
            procinfo: Default::default(),
            jvm: Default::default(),
            crash: Default::default(),
            toolchain: None,
            gatekeeper_apps: None,
            gatekeeper_refresh: None,
            timeline: None,
            timeline_range: None,
            snapshot_diff: None,
            profile: Default::default(),
            profile_create_perm: 0,
            focus: None,
        }
    }

    fn whatswrong_current(env: &ServiceEnv) -> String {
        let dir = ShortDir::new();
        let server = Server::new(RunningServer::options(&dir));
        HostServices.register(&server, env).expect("register");
        let running = RunningServer::start(dir, &server);
        let params = serde_json::value::RawValue::from_string(r#"{"refresh":true}"#.into()).expect("params");
        let raw = running.client().call_raw("whatswrong.current", Some(&params), Duration::from_secs(5)).expect("whatswrong.current");
        raw.expect("a result").get().to_string()
    }

    // Go: daemonRun registers DefaultWhatswrong(watch) with the host watch it just built. Without
    // a builder the plain collector answers; with one, the builder is handed the watch once and
    // its collector replaces the plain one.
    #[test]
    fn whatswrong_current_is_built_from_the_host_watch_the_services_start() {
        let dir = ShortDir::new();
        let plain = Collectors { whatswrong: Some(answer(r#"{"from":"plain"}"#)), ..Collectors::default() };
        assert_eq!(whatswrong_current(&env(&dir, plain.clone(), None)), r#"{"from":"plain"}"#);

        let given: Arc<Mutex<Vec<Arc<Service>>>> = Arc::default();
        let build: daemonhost::WatchedFn = {
            let given = Arc::clone(&given);
            Arc::new(move |watch| {
                given.lock().expect("lock").push(watch);
                answer(r#"{"from":"watch"}"#)
            })
        };
        let dir = ShortDir::new();
        assert_eq!(whatswrong_current(&env(&dir, plain, Some(build))), r#"{"from":"watch"}"#);
        assert_eq!(given.lock().expect("lock").len(), 1, "the builder runs once, at registration");
    }
}
