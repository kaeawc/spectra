//! Who runs `spectra startup` and who owns its files (Go's `startup.Options` identity seams:
//! `EUID`, `LookupHome`, `LookupUser`, `LookupUserUUID` and the `Stat_t` owner of a plist).
//! [`HostAccounts`] reads the real user database; recorded cases replay [`FixedAccounts`].

use std::collections::BTreeMap;

/// The identity facts a startup listing reads.
pub trait Accounts: Send + Sync {
    /// The effective uid (Go's `os.Geteuid`).
    fn euid(&self) -> i64;
    /// A uid's home directory (Go's `user.LookupId(uid).HomeDir`).
    fn home(&self, uid: i64) -> Result<String, String>;
    /// A uid's login name (Go's `user.LookupId(uid).Username`); `Err` is Go's error text.
    fn login_name(&self, uid: i64) -> Result<String, String>;
    /// The name a file owner is shown as (Go's `LookupUser`): the login name, or the number.
    fn owner_name(&self, uid: u32) -> String;
    /// The owner uid of the file at `path`, following symlinks; `None` where Go's `Stat_t` is
    /// not available.
    fn file_uid(&self, path: &str) -> Option<u32>;
    /// A replacement for the `dscl` lookup of a uid's Open Directory GeneratedUID (Go's
    /// `LookupUserUUID`); `None` runs `dscl . -read /Users/<name> GeneratedUID`.
    fn user_uuid(&self, uid: i64) -> Option<Result<String, String>>;
}

/// Fixed answers: the identity a recorded case was captured with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FixedAccounts {
    pub euid: i64,
    /// Home directory by uid; a missing uid fails as unknown.
    pub homes: BTreeMap<i64, String>,
    /// Login name by uid; a missing uid is shown as its number.
    pub users: BTreeMap<i64, String>,
    /// The owner uid every file reports; `None` reports none.
    pub file_uid: Option<u32>,
    /// GeneratedUID by uid; `uuid_error` answers every other uid.
    pub uuids: BTreeMap<i64, String>,
    pub uuid_error: String,
}

fn unknown_uid(uid: i64) -> String {
    format!("user: unknown userid {uid}")
}

impl Accounts for FixedAccounts {
    fn euid(&self) -> i64 {
        self.euid
    }

    fn home(&self, uid: i64) -> Result<String, String> {
        self.homes.get(&uid).cloned().ok_or_else(|| format!("lookup uid {uid}: {}", unknown_uid(uid)))
    }

    fn login_name(&self, uid: i64) -> Result<String, String> {
        self.users.get(&uid).cloned().ok_or_else(|| unknown_uid(uid))
    }

    fn owner_name(&self, uid: u32) -> String {
        self.users.get(&i64::from(uid)).cloned().unwrap_or_else(|| uid.to_string())
    }

    fn file_uid(&self, _path: &str) -> Option<u32> {
        self.file_uid
    }

    fn user_uuid(&self, uid: i64) -> Option<Result<String, String>> {
        Some(self.uuids.get(&uid).cloned().ok_or_else(|| self.uuid_error.clone()))
    }
}

/// The real user database (`getpwuid_r`) and file owners.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostAccounts;

#[cfg(unix)]
impl Accounts for HostAccounts {
    fn euid(&self) -> i64 {
        spectra_sys::euid()
    }

    fn home(&self, uid: i64) -> Result<String, String> {
        lookup(uid).map(|u| u.home).map_err(|e| format!("lookup uid {uid}: {e}"))
    }

    fn login_name(&self, uid: i64) -> Result<String, String> {
        lookup(uid).map(|u| u.name)
    }

    fn owner_name(&self, uid: u32) -> String {
        lookup(i64::from(uid)).map(|u| u.name).unwrap_or_else(|_| uid.to_string())
    }

    // The one place a file's owner is read: `spectra_base::fs::FileInfo` carries no uid.
    #[allow(clippy::disallowed_methods)]
    fn file_uid(&self, path: &str) -> Option<u32> {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).ok().map(|m| m.uid())
    }

    fn user_uuid(&self, _uid: i64) -> Option<Result<String, String>> {
        None
    }
}

#[cfg(unix)]
fn lookup(uid: i64) -> Result<spectra_sys::passwd::User, String> {
    let id = u32::try_from(uid).map_err(|_| unknown_uid(uid))?;
    match spectra_sys::passwd::lookup_uid(id) {
        Ok(Some(u)) => Ok(u),
        Ok(None) => Err(unknown_uid(uid)),
        Err(e) => Err(format!("user: lookup userid {uid}: {e}")),
    }
}

#[cfg(not(unix))]
impl Accounts for HostAccounts {
    fn euid(&self) -> i64 {
        -1
    }

    fn home(&self, uid: i64) -> Result<String, String> {
        Err(format!("lookup uid {uid}: {}", unknown_uid(uid)))
    }

    fn login_name(&self, uid: i64) -> Result<String, String> {
        Err(unknown_uid(uid))
    }

    fn owner_name(&self, uid: u32) -> String {
        uid.to_string()
    }

    fn file_uid(&self, _path: &str) -> Option<u32> {
        None
    }

    fn user_uuid(&self, _uid: i64) -> Option<Result<String, String>> {
        None
    }
}
