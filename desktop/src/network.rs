//! Which processes are moving bytes right now: the command layer's `network top`, in-process,
//! measures a short window (5 s, one reading a second) off the UI thread, only while the Network
//! page is open, and rests between windows. What is listening, and the interface, VPN, proxy and DNS, come from the
//! Machine page's own `spectra network` reading, so the page runs nothing more for them.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use spectra_base::gojson::GoDuration;
use spectra_cli::Ctx;
use spectra_host::nettop;

use crate::app::App;
use crate::direct;
use crate::groups::Nav;
use crate::inspect::{Failure, called};
use crate::procs::ProcRow;
use crate::system::Port;

/// How long one window measures, in seconds.
pub const WINDOW_SECS: u64 = 5;
/// How often the counters are read during a window, in seconds.
pub const INTERVAL_SECS: i64 = 1;
/// Processes one window ranks.
pub const TOP: usize = 15;
/// Remote endpoints a row names before "+N more".
pub const REMOTES: usize = 3;
/// How long to rest, in seconds, between two good windows: a window keeps about one core busy.
pub const REST: f64 = 5.0;
/// How long one window may take before it's stopped: the window and a margin.
const DEADLINE: Duration = Duration::from_secs(WINDOW_SECS + 20);
/// How long to wait, in seconds, after a failed window before the next.
pub const RETRY_FAILED_SECS: f64 = 15.0;
/// How long to wait, in seconds, before trying again on a system that can't measure per process.
const RETRY_UNSUPPORTED: f64 = 60.0;

/// One process that moved bytes in the window.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct User {
    pub pid: u32,
    /// The short name the counters give, often cut to 15 characters.
    pub command: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Average bytes a second over the window.
    pub in_rate: f64,
    pub out_rate: f64,
    /// Remote endpoints, `203.0.113.4:443`.
    pub remotes: Vec<String>,
    /// First moved bytes after the window began.
    pub started: bool,
}

impl User {
    pub fn total(&self) -> u64 {
        self.bytes_in.saturating_add(self.bytes_out)
    }
}

/// One window, ranked.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Top {
    /// How long it measured, in milliseconds.
    pub duration_ms: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub in_rate: f64,
    pub out_rate: f64,
    /// Processes that moved anything, ranked or not.
    pub active: u64,
    /// By bytes moved, most first; none that moved nothing.
    pub users: Vec<User>,
}

fn bytes(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn rate(r: f64) -> f64 {
    if r.is_finite() { r.max(0.0) } else { 0.0 }
}

/// A process the window saw, or `None` for one without a pid.
fn user(p: &nettop::Process) -> Option<User> {
    let pid = u32::try_from(p.pid).ok().filter(|p| *p > 0)?;
    Some(User {
        pid,
        command: p.command.clone(),
        bytes_in: bytes(p.bytes_in),
        bytes_out: bytes(p.bytes_out),
        in_rate: rate(p.avg_in_rate),
        out_rate: rate(p.avg_out_rate),
        remotes: p
            .remotes
            .iter()
            .map(|r| r.trim())
            .filter(|r| !r.is_empty())
            .map(str::to_owned)
            .collect(),
        started: p.started,
    })
}

/// Ranks by bytes moved, most first, then by pid; drops what moved nothing.
pub fn rank(mut users: Vec<User>) -> Vec<User> {
    users.retain(|u| u.total() > 0);
    users.sort_by(|a, b| b.total().cmp(&a.total()).then(a.pid.cmp(&b.pid)));
    users
}

/// The window the command layer's `network top` measured, ranked.
pub fn top(r: &nettop::Report) -> Top {
    let t = &r.totals;
    Top {
        duration_ms: bytes(r.duration_ms),
        bytes_in: bytes(t.bytes_in),
        bytes_out: bytes(t.bytes_out),
        in_rate: rate(t.avg_in_rate),
        out_rate: rate(t.avg_out_rate),
        active: bytes(t.active_processes),
        users: rank(r.processes.iter().filter_map(user).collect()),
    }
}

/// Bytes as `512 B`, `48 KB` or `1.2 GB`.
pub fn fmt_amount(b: u64) -> String {
    if b < 1024 {
        format!("{b} B")
    } else {
        crate::tools::fmt_bytes(b)
    }
}

/// One window of `secs` seconds, the top [`TOP`] processes.
pub fn options(secs: u64) -> spectra_cli::network::top::Options {
    spectra_cli::network::top::Options {
        duration: GoDuration(i64::try_from(secs).unwrap_or(0) * 1_000_000_000),
        interval: GoDuration(INTERVAL_SECS * 1_000_000_000),
        top: TOP as i64,
        pid: 0,
    }
}

/// A name with `\xHH` escapes (how the socket listing writes a space) turned back into text.
pub fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("\\x") {
        out.push_str(&rest[..i]);
        let hex = rest.get(i + 2..i + 4);
        match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
            Some(b) if b.is_ascii() => {
                out.push(b as char);
                rest = &rest[i + 4..];
            }
            _ => {
                out.push_str("\\x");
                rest = &rest[i + 2..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Names the socket listing (9 characters) and the counters (15) cut short.
const CUT: usize = 9;

/// Whether the process the feed lists under a pid is the one Spectra saw there: the same name,
/// or one that starts with Spectra's name when Spectra's was cut short. A pid reused by another
/// process never matches, so its row opens nothing.
pub fn same_process(feed: &str, seen: &str) -> bool {
    let name = unescape(seen);
    if name.trim().is_empty() {
        return false;
    }
    feed == name || (seen.chars().count() >= CUT && feed.starts_with(&name))
}

/// Whether a bound address takes connections from every interface, not only this machine.
pub fn all_interfaces(addr: &str) -> bool {
    let a = addr.trim();
    matches!(a, "*" | "0.0.0.0" | "::" | "[::]" | "*:*")
        || a.starts_with("*:")
        || a.starts_with("0.0.0.0:")
        || a.starts_with("[::]:")
}

/// Whether a listening port is open on every interface.
pub fn exposed(p: &Port) -> bool {
    p.addrs.iter().any(|a| all_interfaces(a))
}

/// The listening ports, those open on every interface first, then by port.
pub fn listening(ports: &[Port]) -> Vec<&Port> {
    let mut out: Vec<&Port> = ports.iter().collect();
    out.sort_by(|a, b| {
        exposed(b)
            .cmp(&exposed(a))
            .then(a.port.cmp(&b.port))
            .then_with(|| a.proto.cmp(&b.proto))
            .then(a.pid.cmp(&b.pid))
    });
    out
}

/// Why a window has no ranking.
#[derive(Clone, Debug, PartialEq)]
pub enum Fail {
    /// This system can't measure traffic per process.
    Unsupported(String),
    Failed(String),
    /// Cancelled: the page was left, or the app quit.
    Stopped,
}

/// What a failed window means.
pub fn classify(why: &str) -> Fail {
    let lower = why.to_ascii_lowercase();
    if lower.contains("not supported") || lower.contains("unsupported") {
        Fail::Unsupported("Spectra can't measure traffic per process on this system.".into())
    } else {
        Fail::Failed(why.trim().to_owned())
    }
}

/// Measures a window. Tests swap in a fake.
pub trait Measure: Send + Sync {
    /// The window `opts` asks for, stopping at `deadline` or once `cancel` is set.
    fn top(
        &self,
        opts: spectra_cli::network::top::Options,
        deadline: Duration,
        cancel: &AtomicBool,
    ) -> Result<nettop::Report, Failure>;
}

/// The command layer's `network top`, in-process.
pub struct Direct(pub Arc<Ctx>);

impl Measure for Direct {
    fn top(
        &self,
        opts: spectra_cli::network::top::Options,
        deadline: Duration,
        cancel: &AtomicBool,
    ) -> Result<nettop::Report, Failure> {
        called(&self.0, "network top", deadline, cancel, |ctx| {
            spectra_cli::network::top::report(ctx, opts)
        })
    }
}

/// One window's result, for window number `job`.
pub struct Round {
    pub job: u64,
    pub result: Result<Top, Fail>,
}

/// A window in flight.
struct Flight {
    job: u64,
    cancel: Arc<AtomicBool>,
}

/// The Network page's state: the last window, and the one in flight.
pub struct NetworkPage {
    pub top: Option<Top>,
    /// What went wrong with the last window; cleared by a good one.
    pub error: Option<Fail>,
    /// The window clock when the last good window landed.
    pub updated: Option<f64>,
    /// The window clock before which no window starts.
    pub next: f64,
    /// False in sample scenes: their pids are made up, so nothing measures on its own.
    pub auto: bool,
    pub measure: Arc<dyn Measure>,
    flight: Option<Flight>,
    job: u64,
    tx: Sender<Round>,
    rx: Receiver<Round>,
}

impl Default for NetworkPage {
    fn default() -> NetworkPage {
        NetworkPage::new()
    }
}

impl NetworkPage {
    pub fn new() -> NetworkPage {
        let (tx, rx) = channel();
        NetworkPage {
            top: None,
            error: None,
            updated: None,
            next: 0.0,
            auto: true,
            measure: Arc::new(Direct(direct::host())),
            flight: None,
            job: 0,
            tx,
            rx,
        }
    }

    /// Whether a window is measuring.
    pub fn measuring(&self) -> bool {
        self.flight.is_some()
    }

    /// A window that never lands and runs nothing, so a sample scene shows the page measuring.
    pub fn sample_flight(&mut self) {
        self.job += 1;
        self.flight = Some(Flight {
            job: self.job,
            cancel: Arc::new(AtomicBool::new(false)),
        });
    }

    /// Stops the window in flight, if any. Its result, when it comes, is dropped.
    pub fn cancel(&mut self) {
        if let Some(f) = self.flight.take() {
            f.cancel.store(true, Ordering::SeqCst);
        }
    }
}

impl App {
    /// Whether the Network page is on screen, with no process page over it.
    pub fn network_open(&self) -> bool {
        self.nav == Nav::Network && !self.on_page()
    }

    /// Whether windows should run now: only while the page is open and the window is shown.
    pub fn network_wanted(&self) -> bool {
        self.network.auto && self.network_open() && self.window_shown()
    }

    /// Lands finished windows, stops the one in flight once the page is left, and starts the
    /// next once the page is open and the rest is over. True when anything landed.
    pub fn tick_network(&mut self) -> bool {
        let mut landed = false;
        while let Ok(r) = self.network.rx.try_recv() {
            landed |= self.land_network(r);
        }
        if !self.network_wanted() {
            self.network.cancel();
        } else if self.network.flight.is_none() && self.now >= self.network.next {
            self.start_network_round();
            // The status line now says a window is running: draw it.
            landed = true;
        }
        landed
    }

    fn start_network_round(&mut self) {
        let n = &mut self.network;
        n.job += 1;
        let (job, cancel) = (n.job, Arc::new(AtomicBool::new(false)));
        n.flight = Some(Flight {
            job,
            cancel: Arc::clone(&cancel),
        });
        let (measure, tx, wake) = (Arc::clone(&n.measure), n.tx.clone(), self.wake.clone());
        // Quit waits for this window from now until it's done, even before it starts.
        let hold = crate::run::pending();
        let thread_tx = tx.clone();
        let started = std::thread::Builder::new()
            .name("spectra-network-top".into())
            .spawn(move || {
                let result = match measure.top(options(WINDOW_SECS), DEADLINE, &cancel) {
                    Ok(r) => Ok(top(&r)),
                    Err(Failure::Cancelled) => Err(Fail::Stopped),
                    Err(Failure::Failed(why)) => Err(classify(&why)),
                };
                let _ = thread_tx.send(Round { job, result });
                drop(hold);
                if let Some(wake) = wake {
                    wake();
                }
            });
        if let Err(e) = started {
            let _ = tx.send(Round {
                job,
                result: Err(Fail::Failed(format!(
                    "Couldn't start a thread to measure the network: {e}."
                ))),
            });
        }
    }

    /// Lands one window, if it's the one in flight. True when it changed anything.
    pub fn land_network(&mut self, r: Round) -> bool {
        let now = self.now;
        let n = &mut self.network;
        if n.flight.as_ref().is_none_or(|f| f.job != r.job) {
            return false;
        }
        n.flight = None;
        match r.result {
            Ok(top) => {
                n.top = Some(top);
                n.error = None;
                n.updated = Some(now);
                n.next = now + REST;
            }
            Err(Fail::Stopped) => return false,
            Err(fail) => {
                n.next = now
                    + match fail {
                        Fail::Unsupported(_) => RETRY_UNSUPPORTED,
                        _ => RETRY_FAILED_SECS,
                    };
                n.error = Some(fail);
            }
        }
        true
    }

    /// Whether `pid` is in the process feed under the name Spectra gave it: only then does a
    /// row open its page.
    pub fn same_process(&self, pid: u32, seen: &str) -> bool {
        self.process(pid)
            .is_some_and(|p| same_process(&p.name(), seen))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::system::NetworkFigures;
    use std::sync::Mutex;
    use std::time::Instant;

    pub const TOP_JSON: &str = include_str!("../tests/fixtures/network/top.json");
    pub const NETWORK: &str = include_str!("../tests/fixtures/network/network.json");

    /// `TOP_JSON` as the command layer answers it.
    pub fn report() -> nettop::Report {
        serde_json::from_str(TOP_JSON).expect("the network top fixture reads")
    }

    #[test]
    fn the_fixture_ranks_by_bytes_moved() {
        let top = top(&report());
        let order: Vec<(u32, &str)> = top
            .users
            .iter()
            .map(|u| (u.pid, u.command.as_str()))
            .collect();
        assert_eq!(
            order,
            [
                (1320, "node"),
                (4101, "java"),
                (1200, "claude"),
                (901, "Slack Helper (R"),
                (1311, "gh"),
                (1201, "curl"),
            ],
            "node moved the most, though Spectra listed java first"
        );
        let java = &top.users[1];
        assert_eq!((java.bytes_in, java.bytes_out), (10_647_871, 31_375));
        assert_eq!(java.remotes.len(), 4);
        assert!((java.in_rate - 2_099_757.6).abs() < 0.1);
        let gh = &top.users[4];
        assert!(gh.started && gh.remotes.is_empty());
        assert!(!java.started);
        assert!(top.users[5].remotes.is_empty(), "null remotes read as none");
        assert_eq!(
            (top.bytes_in, top.bytes_out, top.active),
            (30_892_114, 104_936, 19)
        );
        assert_eq!(top.duration_ms, 5071);
    }

    #[test]
    fn a_process_without_a_pid_or_traffic_is_left_out() {
        let p = |pid, command: &str, bytes_in, bytes_out| nettop::Process {
            pid,
            command: command.into(),
            bytes_in,
            bytes_out,
            ..nettop::Process::default()
        };
        let r = nettop::Report {
            processes: vec![
                nettop::Process {
                    remotes: vec!["10.0.0.2:443".into(), " ".into()],
                    ..p(77, "syncd", 0, 2048)
                },
                p(78, "", 512, 0),
                p(0, "no pid", 99_999, 0),
                p(79, "idle", 0, 0),
                nettop::Process {
                    avg_in_rate: 819.2,
                    ..p(80, "Slack\\x20", 4096, 0)
                },
                p(-3, "below zero", 1, 0),
            ],
            ..nettop::Report::default()
        };
        let top = top(&r);
        let order: Vec<(u32, u64, u64)> = top
            .users
            .iter()
            .map(|u| (u.pid, u.bytes_in, u.bytes_out))
            .collect();
        assert_eq!(order, [(80, 4096, 0), (77, 0, 2048), (78, 512, 0)]);
        assert_eq!(
            top.users[1].remotes,
            ["10.0.0.2:443"],
            "a blank remote is none"
        );
        assert_eq!(top.users[2].command, "");
        assert_eq!(unescape(&top.users[0].command), "Slack ");
        assert!((top.users[0].in_rate - 819.2).abs() < 1e-9);
        let empty = super::top(&nettop::Report::default());
        assert!(empty.users.is_empty() && empty.bytes_in == 0);
    }

    #[test]
    fn ranking_breaks_ties_by_pid_and_drops_the_idle() {
        let u = |pid, i, o| User {
            pid,
            bytes_in: i,
            bytes_out: o,
            ..User::default()
        };
        let ranked = rank(vec![u(9, 10, 0), u(3, 0, 0), u(5, 4, 6), u(2, 1, 1)]);
        let pids: Vec<u32> = ranked.iter().map(|u| u.pid).collect();
        assert_eq!(pids, [5, 9, 2]);
    }

    #[test]
    fn all_interfaces_is_the_wildcard_address_on_either_family() {
        for a in [
            "*",
            "0.0.0.0",
            "::",
            "[::]",
            "*:*",
            "*:5000",
            "0.0.0.0:22",
            "[::]:80",
        ] {
            assert!(all_interfaces(a), "{a}");
        }
        for a in ["127.0.0.1", "[::1]", "::1", "192.168.1.5", "", "localhost"] {
            assert!(!all_interfaces(a), "{a}");
        }
        let n = crate::system::parse_network(NETWORK).unwrap();
        let shown: Vec<(u32, bool)> = listening(&n.ports())
            .iter()
            .map(|p| (p.port, exposed(p)))
            .collect();
        assert_eq!(
            shown,
            [
                (22, true),
                (5000, true),
                (5432, true),
                (7000, true),
                (8080, true),
                (3000, false),
                (11434, false),
                (49368, false),
            ],
            "every interface first, then by port; 8080's two families are one row"
        );
    }

    #[test]
    fn the_proxy_and_vpn_come_from_the_machine_reading() {
        let n = crate::system::parse_network(NETWORK).unwrap();
        assert_eq!(
            n.proxies(),
            ["HTTPS proxy.example.test:8443"],
            "an empty one isn't set"
        );
        assert!(n.vpn_active && n.vpn_interfaces == ["utun4"]);
        let none = crate::system::parse_network(r#"{"proxy": {}}"#).unwrap();
        assert!(none.proxies().is_empty());
        let null = crate::system::parse_network(r#"{"proxy": null}"#).unwrap();
        assert!(null.proxies().is_empty());
    }

    #[test]
    fn a_pid_links_only_when_its_name_matches() {
        assert!(same_process("node", "node"));
        assert!(
            same_process("Slack Helper (Renderer)", "Slack Helper (R"),
            "cut at 15"
        );
        assert!(same_process("ControlCenter", "ControlCe"), "cut at 9");
        assert!(
            same_process("Slack Helper (GPU)", "Slack\\x20"),
            "an escaped space"
        );
        assert!(!same_process("claude", "curl"), "a reused pid");
        assert!(
            !same_process("nodemon", "node"),
            "a short name must match whole"
        );
        assert!(!same_process("python3", "postgres"));
        assert!(!same_process("anything", ""));
        assert_eq!(unescape("a\\x20b\\xzz\\x"), "a b\\xzz\\x");
    }

    #[test]
    fn a_system_that_cant_measure_is_told_apart_from_a_failure() {
        assert!(matches!(
            classify("network top: not supported on windows"),
            Fail::Unsupported(_)
        ));
        assert_eq!(
            classify("network top: nettop: permission denied\n"),
            Fail::Failed("network top: nettop: permission denied".into())
        );
        let o = options(5);
        assert_eq!(
            (o.duration, o.interval, o.top, o.pid),
            (GoDuration(5_000_000_000), GoDuration(1_000_000_000), 15, 0)
        );
    }

    /// Answers `out`, or (with none) waits until cancelled, recording what it was asked.
    struct Fake {
        calls: Mutex<Vec<spectra_cli::network::top::Options>>,
        cancelled: AtomicBool,
        out: Option<Result<nettop::Report, String>>,
    }

    impl Measure for Fake {
        fn top(
            &self,
            opts: spectra_cli::network::top::Options,
            _: Duration,
            cancel: &AtomicBool,
        ) -> Result<nettop::Report, Failure> {
            self.calls.lock().unwrap().push(opts);
            if let Some(out) = &self.out {
                return out.clone().map_err(Failure::Failed);
            }
            let start = Instant::now();
            while !cancel.load(Ordering::SeqCst) {
                assert!(start.elapsed() < Duration::from_secs(10), "never cancelled");
                std::thread::sleep(Duration::from_millis(5));
            }
            self.cancelled.store(true, Ordering::SeqCst);
            Err(Failure::Cancelled)
        }
    }

    fn faked(out: Option<Result<nettop::Report, String>>) -> (App, Arc<Fake>) {
        let fake = Arc::new(Fake {
            calls: Mutex::new(Vec::new()),
            cancelled: AtomicBool::new(false),
            out,
        });
        let mut s = crate::app::init();
        s.network.measure = fake.clone();
        (s, fake)
    }

    fn calls(f: &Fake) -> usize {
        f.calls.lock().unwrap().len()
    }

    fn wait_for(what: &str, f: impl Fn() -> bool) {
        let start = Instant::now();
        while !f() {
            assert!(start.elapsed() < Duration::from_secs(5), "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn land(s: &mut App) {
        let start = Instant::now();
        while !s.tick_network() {
            assert!(start.elapsed() < Duration::from_secs(5), "no window landed");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn windows_run_only_while_the_page_is_open_and_stop_on_leave() {
        let (mut s, fake) = faked(None);
        s.tick_network();
        assert!(!s.network.measuring(), "nothing measures on the overview");
        s.show(Nav::System);
        s.tick_network();
        assert!(!s.network.measuring(), "nor on the Machine page");
        s.show(Nav::Network);
        s.tick_network();
        assert!(s.network.measuring());
        wait_for("the window started", || calls(&fake) == 1);
        assert_eq!(fake.calls.lock().unwrap()[0], options(WINDOW_SECS));
        s.tick_network();
        assert_eq!(calls(&fake), 1, "one window at a time");
        s.show(Nav::Activity);
        s.tick_network();
        assert!(!s.network.measuring());
        wait_for("leaving cancels it", || {
            fake.cancelled.load(Ordering::SeqCst)
        });
        // The cancelled window's answer lands nowhere.
        assert!(!s.tick_network());
        assert!(s.network.top.is_none() && s.network.error.is_none());
    }

    #[test]
    fn no_window_runs_while_the_window_is_hidden_and_one_starts_once_shown() {
        let (mut s, fake) = faked(None);
        s.show(Nav::Network);
        s.tick_network();
        assert!(s.network.measuring());
        s.visible = false;
        assert!(!s.network_wanted(), "nothing to wake for while hidden");
        s.tick_network();
        assert!(!s.network.measuring(), "hiding stops the window");
        wait_for("cancelled", || fake.cancelled.load(Ordering::SeqCst));
        for t in 1..100 {
            s.now = f64::from(t);
            s.tick_network();
            assert!(!s.network.measuring(), "no window starts while hidden");
        }
        assert_eq!(calls(&fake), 1);
        s.visible = true;
        s.tick_network();
        assert!(s.network.measuring(), "shown again, a window starts");
        wait_for("the next window started", || calls(&fake) == 2);
        s.network.cancel();
    }

    #[test]
    fn a_process_page_over_the_network_page_stops_the_window() {
        let (mut s, fake) = faked(None);
        crate::sample::sample_scene(&mut s);
        s.show(Nav::Network);
        s.tick_network();
        assert!(s.network.measuring());
        s.open(1320);
        s.tick_network();
        assert!(!s.network.measuring(), "a page over it is leaving it");
        wait_for("cancelled", || fake.cancelled.load(Ordering::SeqCst));
    }

    #[test]
    fn a_good_window_lands_then_rests() {
        let (mut s, fake) = faked(Some(Ok(report())));
        s.show(Nav::Network);
        s.now = 100.0;
        s.tick_network();
        land(&mut s);
        let top = s.network.top.as_ref().unwrap();
        assert_eq!(top.users[0].pid, 1320);
        assert_eq!(s.network.updated, Some(100.0));
        assert_eq!(s.network.next, 100.0 + REST);
        s.tick_network();
        assert!(!s.network.measuring(), "resting");
        assert_eq!(calls(&fake), 1);
        s.now = 100.0 + REST;
        s.tick_network();
        assert!(s.network.measuring(), "the next window after the rest");
        land(&mut s);
        assert_eq!(calls(&fake), 2);
    }

    #[test]
    fn a_failed_window_keeps_the_last_ranking_and_waits_longer() {
        let (mut s, _fake) = faked(Some(Err("nettop: permission denied".into())));
        s.network.top = Some(top(&report()));
        s.show(Nav::Network);
        s.now = 10.0;
        s.tick_network();
        land(&mut s);
        assert_eq!(
            s.network.error,
            Some(Fail::Failed("nettop: permission denied".into()))
        );
        assert!(s.network.top.is_some(), "the last ranking stays");
        assert_eq!(s.network.next, 10.0 + RETRY_FAILED_SECS);
    }

    #[test]
    fn the_sample_measures_nothing() {
        let mut s = crate::app::init();
        s.network.auto = false;
        s.show(Nav::Network);
        s.tick_network();
        assert!(!s.network.measuring());
    }

    /// A Linux machine where git (pid 200) has one TCP socket whose counters grow by 400 bytes
    /// out and 4000 in at each `ss` sample, each sample taking 40 ms on `clock`.
    struct Linux {
        clock: Arc<spectra_base::clock::FakeClock>,
        samples: std::sync::atomic::AtomicI64,
    }

    impl spectra_base::proc::Runner for Linux {
        fn run(
            &self,
            cmd: &spectra_base::proc::Cmd,
        ) -> Result<spectra_base::proc::Output, spectra_base::proc::RunError> {
            let out = |s: String| {
                Ok(spectra_base::proc::Output {
                    stdout: s.into_bytes(),
                    ..Default::default()
                })
            };
            match cmd.name.as_str() {
                "ss" => {
                    let n = self.samples.fetch_add(1, Ordering::SeqCst);
                    self.clock.advance(Duration::from_millis(40));
                    out(format!(
                        "ESTAB 0 0 10.0.0.5:51000 140.82.112.3:443 users:((\"git\",pid=200,fd=5))\n\t cubic bytes_acked:{} bytes_received:{}\n",
                        100 + 400 * n,
                        1000 + 4000 * n
                    ))
                }
                _ => Err(spectra_base::proc::RunError::Unmatched { cmd: cmd.display() }),
            }
        }
    }

    /// Each sleep moves `clock` on by as long.
    struct Ticking(Arc<spectra_base::clock::FakeClock>);

    impl spectra_base::clock::Sleeper for Ticking {
        fn sleep(&self, d: Duration) {
            self.0.advance(d);
        }
    }

    #[test]
    fn a_window_is_measured_in_process_through_the_command_layer() {
        let clock = Arc::new(spectra_base::clock::FakeClock::new(
            "2023-11-14T22:13:20Z".parse().unwrap(),
        ));
        let ctx = Ctx {
            os: spectra_base::hostos::Kind::Linux,
            env: Arc::new(spectra_base::env::MapEnv::default()),
            clock: clock.clone(),
            sleeper: Arc::new(Ticking(clock.clone())),
            runner: Arc::new(Linux {
                clock,
                samples: std::sync::atomic::AtomicI64::new(0),
            }),
            fs: Arc::new(spectra_base::fs::RootedFs::new(
                "/nonexistent-spectra-fixture",
            )),
            ..Ctx::system("test")
        };
        let never = AtomicBool::new(false);
        let r = Direct(Arc::new(ctx))
            .top(options(2), DEADLINE, &never)
            .unwrap();
        let t = top(&r);
        assert_eq!(r.basis, "ss-tcp");
        assert_eq!(
            t.users
                .iter()
                .map(|u| (u.pid, u.bytes_in, u.bytes_out))
                .collect::<Vec<_>>(),
            [(200, 8000, 800)],
            "two intervals of 4000 in and 400 out"
        );
        assert_eq!(t.users[0].remotes, ["140.82.112.3:443"]);
        let stopped = Direct(direct::host()).top(options(2), DEADLINE, &AtomicBool::new(true));
        assert_eq!(stopped, Err(Failure::Cancelled));
    }

    /// The command layer's `network top` on this machine, for one short window: `cargo test --
    /// --ignored network_top_live`.
    #[test]
    #[ignore]
    fn network_top_live() {
        let cancel = AtomicBool::new(false);
        let r = Direct(direct::host())
            .top(options(2), DEADLINE, &cancel)
            .unwrap();
        println!("{:?}", top(&r));
    }
}
