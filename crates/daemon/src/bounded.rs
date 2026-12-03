//! One call run under its own deadline (Go's `call` in `daemonprocinfo` and `daemonjvm`).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use spectra_base::gojson::GoDuration;
use spectra_base::proc::CancelToken;

use crate::cancel::CancelOnDrop;
use crate::server::{HandlerError, HandlerResult, Signal};
use spectra_base::goduration::format_duration;

/// The texts a bounded call fails with.
pub(crate) struct Messages {
    pub timed_out: String,
    pub canceled: String,
    /// What a panic's own text follows (`<this>: boom`).
    pub panicked: String,
}

impl Messages {
    /// Go's `call`: `<name>: timed out after <timeout>: context deadline exceeded`,
    /// `<name>: context canceled` and `<name>: panicked: <panic>`.
    pub(crate) fn named(name: &str, timeout: Duration) -> Messages {
        Messages {
            timed_out: format!("{name}: timed out after {}: context deadline exceeded", format_duration(GoDuration::from_std(timeout))),
            canceled: format!("{name}: context canceled"),
            panicked: format!("{name}: panicked:"),
        }
    }
}

/// Runs `job` under `timeout` on a blocking thread, cancelling it when the client goes away (Go's
/// `call`). A job that ignores its token still releases the caller at the deadline, and a panic
/// becomes an error; a result that arrives after the deadline is not waited for. Like Go, a result
/// that arrives once the deadline has passed or the client is gone is dropped for the context's
/// error, so a finder's own timeout text never races the daemon's.
pub(crate) async fn bounded<F>(gone: &Signal, name: &str, timeout: Duration, job: F) -> HandlerResult
where
    F: FnOnce(&CancelToken) -> HandlerResult + Send + 'static,
{
    bounded_with(gone, timeout, Messages::named(name, timeout), job).await
}

/// [`bounded`] with its own error texts.
pub(crate) async fn bounded_with<F>(gone: &Signal, timeout: Duration, msg: Messages, job: F) -> HandlerResult
where
    F: FnOnce(&CancelToken) -> HandlerResult + Send + 'static,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let token = CancelToken::new();
    let _stop = CancelOnDrop(token.clone());
    let t = token.clone();
    let mut handle = tokio::task::spawn_blocking(move || catch_unwind(AssertUnwindSafe(|| job(&t))));
    tokio::select! {
        r = &mut handle => {
            if gone.is_set() {
                return Err(HandlerError::internal(msg.canceled));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(HandlerError::internal(msg.timed_out));
            }
            match r {
                Ok(Ok(result)) => result,
                Ok(Err(panic)) => Err(HandlerError::internal(format!("{} {}", msg.panicked, panic_text(&panic)))),
                Err(e) => Err(HandlerError::internal(format!("{} {e}", msg.panicked))),
            }
        }
        () = tokio::time::sleep_until(deadline) => {
            token.cancel();
            Err(HandlerError::internal(msg.timed_out))
        }
        () = gone.wait() => {
            token.cancel();
            Err(HandlerError::internal(msg.canceled))
        }
    }
}

fn panic_text(p: &Box<dyn std::any::Any + Send>) -> String {
    p.downcast_ref::<&str>().map(|s| (*s).to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "panic".into())
}
