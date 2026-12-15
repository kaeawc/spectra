//! The local SQLite database (Go's `internal/store`), at `~/.spectra/spectra.db` by default.
//!
//! The schema, migrations, pragmas and stored value formats are the Go build's, so a database
//! either build wrote opens and reads the same in the other ([`gotime`] holds the one subtle
//! part: how the Go driver writes and reads times).

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rusqlite::Connection;
use spectra_base::clock::{Clock, SystemClock};
use spectra_base::env::Env;
use spectra_base::idgen::{IdGen, OsRandom, UuidGen};

mod convert;
pub mod gotime;
mod hostwatch;
mod issues;
mod metrics;
mod rows;
mod samples;
mod schema;
mod snapshots;

#[cfg(test)]
mod tests;

pub use convert::{from_snapshot, granted_perms_from_snapshot, login_items_from_snapshot, processes_from_snapshot};
pub use hostwatch::{AlertRow, HostSampleRow};
pub use issues::{AppliedFixInput, AppliedFixRow, FindingInput, IssueRow, IssueStatus, issue_statuses, parse_issue_status};
pub use metrics::{AppChurnRow, ProcessMetricRow};
pub use rows::{GrantedPermRow, LoginItemRow, ProcessSnapshotRow, SnapshotRows};
pub use snapshots::{AppInput, AppRow, HostRow, SnapshotInput, SnapshotRow};

/// A store failure. [`Error::NotFound`] is Go's `ErrNotFound`; [`Error::InvalidIssueStatus`]
/// wraps Go's `ErrInvalidIssueStatus`; everything else carries Go's error text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A requested record does not exist (`store: not found`).
    NotFound,
    /// The whole message, `store: invalid issue status "x" (valid: ...)`.
    InvalidIssueStatus(String),
    Other(String),
}

impl Error {
    pub fn is_not_found(&self) -> bool {
        matches!(self, Error::NotFound)
    }

    /// `context: err`, Go's `fmt.Errorf("context: %w", err)`.
    pub(crate) fn wrap(context: &str, err: impl fmt::Display) -> Error {
        Error::Other(format!("{context}: {err}"))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotFound => f.write_str("store: not found"),
            Error::InvalidIssueStatus(msg) | Error::Other(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Error {
        Error::Other(sqlite_text(&e))
    }
}

/// The text modernc.org/sqlite gives a failed call: `errstr: errmsg (rc)`, or `errstr (rc)` when
/// SQLite has no more specific message.
pub(crate) fn sqlite_text(e: &rusqlite::Error) -> String {
    match e {
        rusqlite::Error::SqliteFailure(code, msg) => {
            let rc = code.extended_code;
            let s = rusqlite::ffi::code_to_str(rc.get());
            let busy = if code.code == rusqlite::ErrorCode::DatabaseBusy { " (SQLITE_BUSY)" } else { "" };
            match msg.as_deref() {
                Some(m) if m != s => format!("{s}: {m} ({rc}){busy}"),
                _ => format!("{s} ({rc}){busy}"),
            }
        }
        other => other.to_string(),
    }
}

/// Go's `DefaultPath` (`os.UserHomeDir` on Unix): `$HOME/.spectra/spectra.db`.
pub fn default_path(env: &dyn Env) -> Result<PathBuf, Error> {
    match env.var("HOME") {
        Some(home) if !home.is_empty() => Ok(Path::new(&home).join(".spectra").join("spectra.db")),
        _ => Err(Error::Other("$HOME is not defined".to_string())),
    }
}

/// What a [`Db`] uses for time and ids (Go's `Options`); `None` picks the real clock and random
/// ids.
#[derive(Clone, Default)]
pub struct Options {
    pub clock: Option<Arc<dyn Clock>>,
    pub ids: Option<Arc<dyn IdGen>>,
}

/// One open database (Go's `DB`). Like Go's single-connection pool, every call runs on one
/// connection, one at a time. Dropping it closes the database.
pub struct Db {
    conn: Mutex<Connection>,
    clock: Arc<dyn Clock>,
    ids: Arc<dyn IdGen>,
}

impl fmt::Debug for Db {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Db").finish_non_exhaustive()
    }
}

impl Db {
    /// Go's `Open`: opens (or creates) the database at `path`, applying the pragmas and the
    /// schema migration.
    pub fn open(path: &Path) -> Result<Db, Error> {
        Db::open_with_options(path, Options::default())
    }

    /// Go's `OpenWithOptions`.
    pub fn open_with_options(path: &Path, opts: Options) -> Result<Db, Error> {
        let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        create_dir_all_0700(dir).map_err(|e| {
            Error::Other(format!(
                "store: mkdir {}: {}",
                dir.display(),
                spectra_host::goerr::path_error("mkdir", &dir.display().to_string(), &e)
            ))
        })?;
        let conn = Connection::open(path).map_err(|e| Error::Other(format!("store: open {}: {}", path.display(), sqlite_text(&e))))?;
        // modernc.org/sqlite sets no busy timeout: a locked database fails at once.
        conn.busy_timeout(std::time::Duration::ZERO)?;
        schema::apply_pragmas(&conn)?;
        schema::migrate(&conn)?;
        Ok(Db {
            conn: Mutex::new(conn),
            clock: opts.clock.unwrap_or_else(|| Arc::new(SystemClock)),
            ids: opts.ids.unwrap_or_else(|| Arc::new(UuidGen::<OsRandom>::default())),
        })
    }

    /// The connection. A panic inside an earlier call already rolled its transaction back (the
    /// transaction's drop), so a poisoned lock is safe to reuse.
    pub(crate) fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn now(&self) -> jiff::Timestamp {
        self.clock.now()
    }

    /// Go's `nowString`: the clock in UTC, RFC 3339 seconds.
    pub(crate) fn now_string(&self) -> String {
        gotime::rfc3339_utc(self.clock.now())
    }

    pub(crate) fn new_id(&self) -> String {
        self.ids.next()
    }

    /// Runs `f` on the raw connection (tests and diagnostics).
    pub fn with_connection<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
        f(&self.conn())
    }
}

#[cfg(unix)]
fn create_dir_all_0700(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

#[cfg(not(unix))]
fn create_dir_all_0700(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// Go's `boolInt`.
pub(crate) fn bool_int(b: bool) -> i64 {
    i64::from(b)
}

/// Go's `errors.Join`: the messages, one per line; `Ok` when there are none.
pub(crate) fn join_errors(errs: Vec<Error>) -> Result<(), Error> {
    if errs.is_empty() {
        return Ok(());
    }
    Err(Error::Other(errs.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n")))
}

/// Go's `t.UnixNano()`, saturating outside the `i64` range as Go's overflow would not matter.
pub(crate) fn unix_nano(t: jiff::Timestamp) -> i64 {
    i64::try_from(t.as_nanosecond()).unwrap_or(if t.as_nanosecond() < 0 { i64::MIN } else { i64::MAX })
}

/// Go's `time.Unix(0, n).UTC()`.
pub(crate) fn from_unix_nano(n: i64) -> spectra_base::gojson::GoTime {
    spectra_base::gojson::GoTime::utc(jiff::Timestamp::from_nanosecond(i128::from(n)).unwrap_or(jiff::Timestamp::UNIX_EPOCH))
}

/// Go's `t.Unix()`: whole seconds, floored.
pub(crate) fn unix_seconds(t: jiff::Timestamp) -> i64 {
    let s = t.as_second();
    if t.subsec_nanosecond() < 0 { s - 1 } else { s }
}

/// Go's `now.Add(-days * 24h).UnixNano()`.
pub(crate) fn days_before_nano(now: jiff::Timestamp, days: i64) -> i64 {
    unix_nano(now) - days.saturating_mul(24 * 3600 * 1_000_000_000)
}
