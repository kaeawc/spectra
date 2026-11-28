//! Calls into the command layer ([`spectra_cli::api`]) on a reading thread, bounded the way a
//! `spectra` run is: by a deadline and by the reader's cancel flag.
//!
//! There is no process group to kill. Instead every command the call runs gets a
//! [`CancelToken`] through its [`Cmd`] (so [`Runner`] kills that child), and every wait it makes
//! on its sleeper or interrupt (a sample window, a watch) ends once the token is cancelled. A
//! watcher on its own thread cancels the token when the flag is set or the deadline passes.
//! Pure computation between those points runs to its end; what it then returns is dropped.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use spectra_base::clock::Sleeper;
use spectra_base::env::Env;
use spectra_base::proc::{CancelToken, Cmd, Output, RunError, Runner};
use spectra_cli::Ctx;
use spectra_cli::api::Interrupt;

use crate::run::{Ended, RunError as Failed};

/// How often the watcher looks at the cancel flag and the clock.
const CHECK: Duration = Duration::from_millis(25);
/// The slice a bounded sleep waits in before it looks at the token again.
const SLICE: Duration = Duration::from_millis(20);

/// Every token one call's commands run under: the call's own, and any a collector made for its
/// command, which the call's cancel has to reach too.
#[derive(Default)]
struct Tokens {
    call: CancelToken,
    own: Mutex<Vec<CancelToken>>,
}

impl Tokens {
    fn cancel(&self) {
        self.call.cancel();
        for t in self
            .own
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            t.cancel();
        }
    }
}

/// Runs each command under the call's token.
struct Bounded {
    inner: Arc<dyn Runner>,
    tokens: Arc<Tokens>,
}

impl Runner for Bounded {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        let mut cmd = cmd.clone();
        match &cmd.cancel {
            Some(own) => {
                self.tokens
                    .own
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(own.clone());
                if self.tokens.call.is_cancelled() {
                    own.cancel();
                }
            }
            None => cmd.cancel = Some(self.tokens.call.clone()),
        }
        self.inner.run(&cmd)
    }
}

/// The call's token as the Ctrl-C the watch modes stop on.
struct Stopped(Arc<Tokens>);

impl Interrupt for Stopped {
    fn catch(&self) {}

    fn raised(&self) -> bool {
        self.0.call.is_cancelled()
    }
}

/// Sleeps in slices, ending once the call's token is cancelled.
struct Sliced {
    inner: Arc<dyn Sleeper>,
    tokens: Arc<Tokens>,
}

impl Sleeper for Sliced {
    fn sleep(&self, d: Duration) {
        let mut left = d;
        while !left.is_zero() && !self.tokens.call.is_cancelled() {
            let step = left.min(SLICE);
            self.inner.sleep(step);
            left -= step;
        }
    }
}

/// `ctx`'s environment with some variables set over it.
pub struct Overlay {
    pub inner: Arc<dyn Env>,
    pub set: Vec<(String, String)>,
}

impl Env for Overlay {
    fn var(&self, key: &str) -> Option<String> {
        match self.set.iter().find(|(k, _)| k == key) {
            Some((_, v)) => Some(v.clone()),
            None => self.inner.var(key),
        }
    }

    fn vars(&self) -> Vec<(String, String)> {
        let mut vars: Vec<(String, String)> = self
            .inner
            .vars()
            .into_iter()
            .filter(|(k, _)| !self.set.iter().any(|(s, _)| s == k))
            .collect();
        vars.extend(self.set.iter().cloned());
        vars
    }
}

/// `ctx` with HOME and the XDG cache folder at `home`: for a reading that would otherwise walk
/// the home folder.
pub fn with_home(ctx: &Ctx, home: &str) -> Ctx {
    let set = ["HOME", "XDG_CACHE_HOME"].map(|k| (k.to_owned(), home.to_owned()));
    Ctx {
        env: Arc::new(Overlay {
            inner: Arc::clone(&ctx.env),
            set: set.to_vec(),
        }),
        ..ctx.clone()
    }
}

/// The command layer's seams for this machine, made once and shared by every page that calls it
/// in-process.
pub fn host() -> Arc<Ctx> {
    static HOST: OnceLock<Arc<Ctx>> = OnceLock::new();
    Arc::clone(HOST.get_or_init(|| Arc::new(Ctx::system(env!("CARGO_PKG_VERSION")))))
}

/// What a call that ended early says, naming Spectra as a stopped run of it did.
pub fn ended(e: Ended) -> String {
    match e {
        Ended::Cancelled => "spectra was stopped".into(),
        Ended::Failed(e) => crate::procs::run_failure("spectra", e),
    }
}

/// `ctx` with every command, sleep and interrupt it makes bounded by `tokens`.
fn bounded(ctx: &Ctx, tokens: &Arc<Tokens>) -> Ctx {
    Ctx {
        runner: Arc::new(Bounded {
            inner: Arc::clone(&ctx.runner),
            tokens: Arc::clone(tokens),
        }),
        sleeper: Arc::new(Sliced {
            inner: Arc::clone(&ctx.sleeper),
            tokens: Arc::clone(tokens),
        }),
        interrupt: Arc::new(Stopped(Arc::clone(tokens))),
        ..ctx.clone()
    }
}

/// Runs `f` against `ctx` on this thread, stopping its commands and waits once `cancel` is set
/// or `deadline` passes; then its answer is dropped and the call ends as a run that was stopped
/// or ran out of time. A call cancelled before it starts never starts.
pub fn call<T>(
    ctx: &Ctx,
    deadline: Duration,
    cancel: &AtomicBool,
    f: impl FnOnce(&Ctx) -> T,
) -> Result<T, Ended> {
    call_with_token(ctx, deadline, cancel, |ctx, _| f(ctx))
}

/// [`call`], also handing `f` the call's token, for work the call's commands don't carry: work
/// on seams of its own that stops once the token is cancelled (a kept classifier's `codesign`
/// runs, say).
pub fn call_with_token<T>(
    ctx: &Ctx,
    deadline: Duration,
    cancel: &AtomicBool,
    f: impl FnOnce(&Ctx, &CancelToken) -> T,
) -> Result<T, Ended> {
    if cancel.load(Ordering::Relaxed) {
        return Err(Ended::Cancelled);
    }
    // Quit waits for this call as it waits for a run.
    let _pending = crate::run::pending();
    let tokens = Arc::new(Tokens::default());
    let ctx = bounded(ctx, &tokens);
    let start = Instant::now();
    let (done, finished) = channel::<()>();
    let watched = Arc::clone(&tokens);
    std::thread::scope(|s| {
        let watch = move || {
            loop {
                match finished.recv_timeout(CHECK) {
                    Err(RecvTimeoutError::Timeout) => {}
                    _ => return None,
                }
                let why = if cancel.load(Ordering::Relaxed) {
                    Ended::Cancelled
                } else if start.elapsed() >= deadline {
                    Ended::Failed(Failed::Timeout(deadline))
                } else {
                    continue;
                };
                watched.cancel();
                return Some(why);
            }
        };
        // Without a watcher thread the call still runs, only unbounded.
        let watcher = std::thread::Builder::new()
            .name("spectra-direct-watch".into())
            .spawn_scoped(s, watch)
            .ok();
        let out = f(&ctx, &tokens.call);
        drop(done);
        match watcher.and_then(|w| w.join().unwrap_or(None)) {
            Some(why) => Err(why),
            None => Ok(out),
        }
    })
}

/// Fixed sources for in-process tests: a macOS command layer that reads files from a folder of
/// the test's own and answers commands from a script, so nothing on this machine is read or run.
#[cfg(test)]
pub(crate) mod fixed {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use spectra_base::env::MapEnv;
    use spectra_base::fs::RootedFs;
    use spectra_base::hostos::Kind;
    use spectra_base::proc::{FakeRunner, Runner};
    use spectra_cli::Ctx;

    /// The home folder the fixed sources say the person has.
    pub const HOME: &str = "/Users/me";

    /// A fresh, empty folder for one test's files, named by `tag`.
    pub fn root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "spectra-desktop-fixed-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the fixture folder is made");
        dir
    }

    /// Writes `body` at the absolute path `at` under `root`.
    pub fn file(root: &Path, at: &str, body: &[u8]) {
        let p = root.join(at.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().expect("a file has a folder")).expect("mkdir");
        std::fs::write(p, body).expect("the fixture file is written");
    }

    /// macOS, its files under `root`, its commands answered by `runner`, HOME at [`HOME`].
    pub fn ctx(root: &Path, runner: Arc<dyn Runner>) -> Arc<Ctx> {
        Arc::new(Ctx {
            os: Kind::Darwin,
            env: Arc::new(MapEnv::new([("HOME", HOME), ("USER", "me")])),
            fs: Arc::new(RootedFs::new(root)),
            runner,
            ..Ctx::system("test")
        })
    }

    /// A script that answers nothing: every command it's asked fails to start.
    pub fn runner() -> Arc<FakeRunner> {
        Arc::new(FakeRunner::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_base::proc::OsRunner;

    fn ctx() -> Ctx {
        Ctx {
            runner: Arc::new(OsRunner),
            ..Ctx::system("test")
        }
    }

    fn sleep(ctx: &Ctx) -> Result<Output, RunError> {
        ctx.runner.run(&Cmd::new("/bin/sleep", ["5"]))
    }

    #[test]
    fn a_call_returns_what_it_answered() {
        let out = call(
            &ctx(),
            Duration::from_secs(10),
            &AtomicBool::new(false),
            |c| c.runner.run(&Cmd::new("/bin/echo", ["hi"])),
        );
        assert_eq!(out.unwrap().unwrap().stdout, b"hi\n");
    }

    #[test]
    fn a_call_cancelled_first_never_starts() {
        let started = AtomicBool::new(false);
        let out = call(
            &ctx(),
            Duration::from_secs(10),
            &AtomicBool::new(true),
            |_| started.store(true, Ordering::SeqCst),
        );
        assert_eq!(out, Err(Ended::Cancelled));
        assert!(!started.load(Ordering::SeqCst));
    }

    #[test]
    fn a_command_is_killed_at_the_deadline() {
        let start = Instant::now();
        let out = call(
            &ctx(),
            Duration::from_millis(200),
            &AtomicBool::new(false),
            sleep,
        );
        assert_eq!(
            out.map(|_| ()),
            Err(Ended::Failed(Failed::Timeout(Duration::from_millis(200))))
        );
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "the sleep was killed"
        );
    }

    #[test]
    fn a_command_and_a_wait_stop_when_cancelled() {
        let cancel = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(150));
                cancel.store(true, Ordering::SeqCst);
            });
            let start = Instant::now();
            let out = call(&ctx(), Duration::from_secs(20), &cancel, |c| {
                let ran = sleep(c);
                c.sleeper.sleep(Duration::from_secs(5));
                (ran, c.interrupt.raised())
            });
            assert_eq!(out.map(|_| ()), Err(Ended::Cancelled));
            assert!(start.elapsed() < Duration::from_secs(3));
        });
    }

    #[test]
    fn a_collectors_own_token_is_cancelled_too() {
        let own = CancelToken::new();
        let cancel = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(150));
                cancel.store(true, Ordering::SeqCst);
            });
            let out = call(&ctx(), Duration::from_secs(20), &cancel, |c| {
                c.runner
                    .run(&Cmd::new("/bin/sleep", ["5"]).cancel(own.clone()))
                    .map(|_| ())
            });
            assert_eq!(out.map(|_| ()), Err(Ended::Cancelled));
        });
        assert!(own.is_cancelled());
    }

    #[test]
    fn the_token_handed_over_is_cancelled_with_the_call() {
        let cancel = AtomicBool::new(false);
        let mut kept = None;
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(100));
                cancel.store(true, Ordering::SeqCst);
            });
            let out = call_with_token(&ctx(), Duration::from_secs(20), &cancel, |_, t| {
                while !t.is_cancelled() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                kept = Some(t.clone());
            });
            assert_eq!(out, Err(Ended::Cancelled));
        });
        assert!(kept.is_some_and(|t| t.is_cancelled()));
    }

    #[test]
    fn home_is_set_over_the_environment() {
        let ctx = with_home(&ctx(), "/var/empty");
        assert_eq!(ctx.env.var("HOME").as_deref(), Some("/var/empty"));
        assert_eq!(ctx.env.var("XDG_CACHE_HOME").as_deref(), Some("/var/empty"));
        let homes = ctx
            .env
            .vars()
            .into_iter()
            .filter(|(k, _)| k == "HOME")
            .count();
        assert_eq!(homes, 1);
    }
}
