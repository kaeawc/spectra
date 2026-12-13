//! Confirmation tokens (Go's `launchd_token.go`): what a token is bound to, the in-memory store
//! keyed by the token's SHA-256, and the per-uid sliding-window limits.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use base64::Engine;
use jiff::Timestamp;

use super::checks::Verified;
use super::{Check, MAX_LIVE_TOKENS, TOKEN_TTL, reason, refuse};

/// Everything a token is bound to besides the caller and expiry (Go's `facts`). Execute
/// compares a fresh derivation with `==`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub action: String,
    pub label: String,
    pub plist: String,
    pub dev: u64,
    pub ino: u64,
    pub size: i64,
    pub mtime_ns: i64,
    pub sha: String,
    pub program: String,
    pub bundle_path: String,
    pub bundle_id: String,
    pub team_id: String,
    pub loaded: bool,
    pub loaded_path: String,
    pub loaded_program: String,
    /// The program file's identity: a program replaced or rewritten in place (new inode, size
    /// or mtime) or re-signed (new code directory hash) between prepare and execute is a
    /// different target.
    pub prog_dev: u64,
    pub prog_ino: u64,
    pub prog_size: i64,
    pub prog_mtime_ns: i64,
    pub cdhash: String,
    pub planned: Vec<Vec<String>>,
}

/// A live token's binding.
#[derive(Clone, Debug)]
pub struct Binding {
    pub uid: u32,
    pub facts: Facts,
    pub created: Timestamp,
    pub expires: Timestamp,
}

impl Verified {
    pub fn facts(&self) -> Facts {
        Facts {
            action: self.action.clone(),
            label: self.label.clone(),
            plist: self.target.plist_path.clone(),
            dev: self.plist_meta.dev,
            ino: self.plist_meta.ino,
            size: self.plist_meta.size,
            mtime_ns: self.plist_meta.mtime_ns,
            sha: self.target.plist_sha256.clone(),
            program: self.target.program.clone(),
            bundle_path: self.target.bundle_path.clone(),
            bundle_id: self.target.bundle_id.clone(),
            team_id: self.target.team_id.clone(),
            loaded: self.state.loaded,
            loaded_path: self.state.path.clone(),
            loaded_program: self.state.program.clone(),
            prog_dev: self.program_meta.dev,
            prog_ino: self.program_meta.ino,
            prog_size: self.program_meta.size,
            prog_mtime_ns: self.program_meta.mtime_ns,
            cdhash: self.cdhash.clone(),
            planned: self.planned.clone(),
        }
    }

    pub fn binding(&self, uid: u32, action: &str, now: Timestamp) -> Binding {
        let mut facts = self.facts();
        facts.action = action.into();
        let ttl = jiff::SignedDuration::try_from(TOKEN_TTL).unwrap_or(jiff::SignedDuration::ZERO);
        Binding { uid, facts, created: now, expires: now.checked_add(ttl).unwrap_or(now) }
    }
}

/// Go's `base64.RawURLEncoding.EncodeToString`.
pub fn encode_token(raw: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

/// The full SHA-256 of the token: the store never keeps the token itself.
pub fn token_key(token: &str) -> String {
    crate::sha256::hex(token.as_bytes())
}

/// The audit log's `token_hash`: the first 8 hex characters of SHA-256(token).
pub fn token_hash_prefix(token: &str) -> String {
    token_key(token)[..8].to_string()
}

/// Go's `checkBinding`: a looked-up token against the caller and method.
pub fn check_binding(b: Option<&Binding>, uid: u32, action: &str, now: Timestamp) -> Check<()> {
    let Some(b) = b else {
        return Err(refuse(reason::TOKEN_INVALID, "the confirmation token is unknown or was already used; run the command again"));
    };
    if b.uid != uid {
        return Err(refuse(reason::TOKEN_INVALID, "the confirmation token belongs to another user; run the command again"));
    }
    if b.facts.action != action {
        return Err(refuse(
            reason::TOKEN_INVALID,
            format!("the confirmation token was prepared for {}, not {action}; run the command again", b.facts.action),
        ));
    }
    if now >= b.expires {
        return Err(refuse(reason::TOKEN_EXPIRED, "the confirmation token expired; run the command again"));
    }
    Ok(())
}

/// What a token store needs from a binding: whose it is and when it was made and expires.
pub trait Bound {
    fn uid(&self) -> u32;
    fn created(&self) -> Timestamp;
    fn expires(&self) -> Timestamp;
}

impl Bound for Binding {
    fn uid(&self) -> u32 {
        self.uid
    }

    fn created(&self) -> Timestamp {
        self.created
    }

    fn expires(&self) -> Timestamp {
        self.expires
    }
}

/// Live tokens, in memory only: a helper restart drops them (Go's `tokenStore`). The launchd
/// methods store [`Binding`]s; the systemd methods their own.
pub struct TokenStore<B = Binding>(Mutex<HashMap<String, B>>);

impl<B> Default for TokenStore<B> {
    fn default() -> Self {
        TokenStore(Mutex::new(HashMap::new()))
    }
}

impl<B: Bound> TokenStore<B> {
    /// Stores `b` under `key`, dropping expired tokens and, when the caller already holds
    /// [`MAX_LIVE_TOKENS`], evicting its oldest.
    pub fn put(&self, key: String, b: B, now: Timestamp) {
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, e| now < e.expires());
        while entries.values().filter(|e| e.uid() == b.uid()).count() >= MAX_LIVE_TOKENS {
            let oldest = entries.iter().filter(|(_, e)| e.uid() == b.uid()).min_by_key(|(_, e)| e.created()).map(|(k, _)| k.clone());
            match oldest {
                Some(k) => entries.remove(&k),
                None => break,
            };
        }
        entries.insert(key, b);
    }

    /// Removes and returns the binding for `key`.
    pub fn take(&self, key: &str) -> Option<B> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).remove(key)
    }

    pub fn len(&self) -> usize {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

/// A per-uid sliding-window rate limit (Go's `slidingLimiter`).
pub struct SlidingLimiter {
    max: usize,
    window: Duration,
    seen: Mutex<HashMap<u32, Vec<Timestamp>>>,
}

impl SlidingLimiter {
    pub fn new(max: usize, window: Duration) -> SlidingLimiter {
        SlidingLimiter { max, window, seen: Mutex::new(HashMap::new()) }
    }

    pub fn allow(&self, uid: u32, now: Timestamp) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let window = i128::try_from(self.window.as_nanos()).unwrap_or(i128::MAX);
        let cutoff = now.as_nanosecond().saturating_sub(window);
        let hits = seen.entry(uid).or_default();
        hits.retain(|t| t.as_nanosecond() > cutoff);
        if hits.len() >= self.max {
            return false;
        }
        hits.push(now);
        true
    }
}
