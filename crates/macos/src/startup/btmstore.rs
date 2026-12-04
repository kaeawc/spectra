//! The Background Task Management store (Go's `startup/btmstore.go`): the world-readable
//! NSKeyedArchiver archive that lists Login Items without root and without sfltool's
//! authorization dialog. Only store versions checked against a real store are decoded.

use crate::gostrings::go_equal_fold;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use ::plist::Value as P;

use super::btm::BtmItem;
use super::{Btm, Env, SOURCE_BTM_STORE, STATUS_OK, SourceStatus};
use crate::detect::gopath;

pub(super) const BTM_STORE_DIR: &str = "/private/var/db/com.apple.backgroundtaskmanagement";
const DSCL: &str = "/usr/bin/dscl";
const MAX_BTM_STORE: u64 = 16 << 20;
/// The store versions whose layout has been checked against a real store.
const BTM_STORE_VERSIONS: &[i64] = &[16];
/// How Open Directory derives the generated UUID of accounts without a random one (root,
/// nobody): this prefix plus the uid as 8 hex digits.
pub const WELL_KNOWN_UUID_PREFIX: &str = "FFFFEEEE-DDDD-CCCC-BBBB-AAAA";

const TYPE_LEGACY: i64 = 0x10000;
const TYPE_CURATED: i64 = 0x80000;
const TYPE_USER: i64 = 0x1;
const DISP_ENABLED: i64 = 0x1;
const DISP_ALLOWED: i64 = 0x2;
const DISP_NOTIFIED: i64 = 0x8;

/// Limits on what reaches the plist decoder.
const MAX_BTM_OBJECTS: u64 = 16384;
const BPLIST_TRAILER: usize = 32;
/// How long the plist decode may take before the listing stops waiting for it (Go's
/// `btmDecodeBudget`).
pub const BTM_DECODE_BUDGET: Duration = Duration::from_secs(10);

/// One read of the store: what the listing reports and merges.
pub(super) struct StoreRead {
    pub status: SourceStatus,
    pub items: Vec<BtmItem>,
}

impl Env<'_> {
    /// BTM items from the newest store file (Go's `readBTMStore`).
    pub(super) fn read_btm_store(&self) -> Result<StoreRead, String> {
        let (path, version) = self.btm_store_path()?;
        let base = gopath::base(&path);
        if !BTM_STORE_VERSIONS.contains(&version) {
            return Err(format!("{base}: unsupported store version {version}"));
        }
        let me = self.user_uuid().map_err(|e| format!("generated uuid of uid {}: {e}", self.uid))?;
        let data = self.read_limited(&path, MAX_BTM_STORE).map_err(|e| format!("read {base}: {e}"))?;
        let budget = self.opts.btm_decode_budget.unwrap_or(BTM_DECODE_BUDGET);
        let items =
            decode_btm_store_within(&data, version, budget, &|key| self.btm_uid(key, &me)).map_err(|e| format!("decode {base}: {e}"))?;
        Ok(StoreRead {
            status: SourceStatus {
                name: SOURCE_BTM_STORE.into(),
                status: STATUS_OK.into(),
                detail: format!("{} items from {base}", items.len()),
            },
            items,
        })
    }

    /// The `BackgroundItems-v<N>.btm` with the highest N; older ones stay after an upgrade.
    fn btm_store_path(&self) -> Result<(String, i64), String> {
        let dir = if self.opts.btm_store_dir.is_empty() { BTM_STORE_DIR } else { self.opts.btm_store_dir.as_str() };
        let entries = self
            .deps
            .fs
            .read_dir(Path::new(dir))
            .map_err(|e| format!("read store directory: {}", spectra_host::goerr::path_error("open", dir, &e)))?;
        let mut best: Option<(String, i64)> = None;
        for ent in entries {
            if ent.file_type == spectra_base::fs::FileType::Dir {
                continue;
            }
            let Some(n) = store_version(&ent.name) else { continue };
            if best.as_ref().is_none_or(|(_, v)| n > *v) {
                best = Some((gopath::join(&[dir, &ent.name]), n));
            }
        }
        best.ok_or_else(|| format!("no BackgroundItems-v<N>.btm in {dir}"))
    }

    /// Maps a store user key (an Open Directory generated UUID) to a uid: the caller's own, or
    /// one derived from a well-known UUID. Other users' random UUIDs are not resolved.
    pub(super) fn btm_uid(&self, key: &str, me: &str) -> Option<i64> {
        btm_uid(self.uid, key, me)
    }

    fn user_uuid(&self) -> Result<String, String> {
        if let Some(fixed) = self.deps.accounts.user_uuid(self.uid) {
            return fixed;
        }
        let name = self.deps.accounts.login_name(self.uid).map_err(|e| format!("lookup uid: {e}"))?;
        let out = self.run(DSCL, &[".", "-read", &format!("/Users/{name}"), "GeneratedUID"])?;
        parse_generated_uid(&out)
    }
}

/// Go's `btmUID` for the caller `uid`.
pub fn btm_uid(uid: i64, key: &str, me: &str) -> Option<i64> {
    if go_equal_fold(key, me) {
        return Some(uid);
    }
    let up = key.to_ascii_uppercase();
    if !is_uuid(key) || !up.starts_with(WELL_KNOWN_UUID_PREFIX) {
        return None;
    }
    let n = u32::from_str_radix(&up[WELL_KNOWN_UUID_PREFIX.len()..], 16).ok()?;
    // uids are 32-bit two's complement: FFFFFFFE is nobody (-2).
    Some(i64::from(n as i32))
}

/// `^BackgroundItems-v(\d+)\.btm$`, with the version as Go's `strconv.Atoi` reads it.
fn store_version(name: &str) -> Option<i64> {
    let digits = name.strip_prefix("BackgroundItems-v")?.strip_suffix(".btm")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// `^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`.
fn is_uuid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5 && parts.iter().zip([8, 4, 4, 4, 12]).all(|(p, n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The UUID on dscl's `GeneratedUID:` line.
pub fn parse_generated_uid(out: &[u8]) -> Result<String, String> {
    for line in String::from_utf8_lossy(out).split('\n') {
        if let Some(v) = line.trim().strip_prefix("GeneratedUID:") {
            let v = v.trim();
            if is_uuid(v) {
                return Ok(v.to_string());
            }
        }
    }
    Err("no GeneratedUID in dscl output".into())
}

/// Reads the store's archive: `$top.store` is a Storage whose `itemsByUserIdentifier` maps a
/// user UUID to an array of ItemRecord, mapped to the rows `sfltool dumpbtm` prints, minus
/// developer group headers.
pub fn decode_btm_store(data: &[u8], version: i64, uid_for: &dyn Fn(&str) -> Option<i64>) -> Result<Vec<BtmItem>, String> {
    decode_btm_store_within(data, version, BTM_DECODE_BUDGET, uid_for)
}

/// [`decode_btm_store`] giving up on the plist decode after `budget`.
pub fn decode_btm_store_within(
    data: &[u8],
    version: i64,
    budget: Duration,
    uid_for: &dyn Fn(&str) -> Option<i64>,
) -> Result<Vec<BtmItem>, String> {
    let (objects, top) = open_archive(data, version, budget)?;
    let a = Archive { objects: &objects };
    let store = a.object(top.get("store"), &["Storage"])?;
    let (keys, vals) = a.dict(store.get("itemsByUserIdentifier")).map_err(|e| format!("itemsByUserIdentifier: {e}"))?;
    let mut items = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        let key = a.str(Some(k)).map_err(|e| format!("user key {i}: {e}"))?;
        let Some(uid) = uid_for(&key) else { continue };
        let recs = a.array(Some(&vals[i])).map_err(|e| format!("user {i} records: {e}"))?;
        for (j, r) in recs.iter().enumerate() {
            let it = a.record(Some(r), uid).map_err(|e| format!("user {i} record {j}: {e}"))?;
            if !it.btm.identifier.is_empty() && it.btm.kind != "developer" {
                items.push(it);
            }
        }
    }
    Ok(items)
}

type Dict = ::plist::Dictionary;

/// The archive's `$objects` and `$top`, checked against the file's version.
fn open_archive(data: &[u8], version: i64, budget: Duration) -> Result<(Vec<P>, Dict), String> {
    let P::Dictionary(mut root) = unmarshal(data, budget)? else { return Err("not an NSKeyedArchiver archive".into()) };
    if root.get("$archiver").and_then(P::as_string) != Some("NSKeyedArchiver") {
        return Err("not an NSKeyedArchiver archive".into());
    }
    let Some(P::Array(objects)) = root.remove("$objects") else { return Err("no $objects".into()) };
    let Some(P::Dictionary(top)) = root.remove("$top") else { return Err("no $top".into()) };
    if int_value(top.get("version")) != Some(version) {
        return Err(format!("$top.version {} does not match file version {version}", go_v(top.get("version"))));
    }
    Ok((objects, top))
}

/// Requires the bplist00 magic and a sane trailer before anything reaches the decoder (Go's
/// `checkBplist`).
pub fn check_bplist(data: &[u8]) -> Result<(), String> {
    if !data.starts_with(b"bplist00") {
        return Err("not a binary plist".into());
    }
    if data.len() < 8 + BPLIST_TRAILER {
        return Err("binary plist trailer is truncated".into());
    }
    let t = &data[data.len() - BPLIST_TRAILER..];
    let be = |r: std::ops::Range<usize>| t[r].iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    let (off_size, ref_size) = (t[6], t[7]);
    let n = be(8..16);
    let top = be(16..24);
    let end = (data.len() - BPLIST_TRAILER) as u64;
    let tab = be(24..32);
    if !(1..=8).contains(&off_size) || !(1..=8).contains(&ref_size) {
        return Err("binary plist trailer has an invalid integer size".into());
    }
    if n == 0 || n > MAX_BTM_OBJECTS {
        return Err(format!("binary plist has {n} objects (limit {MAX_BTM_OBJECTS})"));
    }
    if top >= n {
        return Err("binary plist top object is out of range".into());
    }
    if tab < 8 || tab > end || n * u64::from(off_size) > end - tab {
        return Err("binary plist offset table is out of range".into());
    }
    Ok(())
}

/// Decodes the vetted store; a decoder panic becomes an error, not a crash of the listing.
fn unmarshal(data: &[u8], budget: Duration) -> Result<P, String> {
    check_bplist(data)?;
    unmarshal_with(data, budget, decode_plist)
}

fn decode_plist(data: &[u8]) -> Result<P, String> {
    let decoded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| P::from_reader(std::io::Cursor::new(data))));
    match decoded {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(format!("plist: error parsing binary property list: {e}")),
        Err(_) => Err("decode panicked".into()),
    }
}

/// Runs `decode` on its own thread so a slow decode, which cannot be interrupted, does not hold
/// up the listing (Go's `unmarshalBTM`). After `budget` the thread is abandoned, as Go's
/// goroutine was: it owns a copy of `data` and shares no lock, so it finishes (or not) on its own
/// and its result is dropped.
pub(crate) fn unmarshal_with(
    data: &[u8],
    budget: Duration,
    decode: impl FnOnce(&[u8]) -> Result<P, String> + Send + 'static,
) -> Result<P, String> {
    let (tx, rx) = mpsc::channel();
    let owned = data.to_vec();
    std::thread::Builder::new()
        .name("btm-decode".into())
        .spawn(move || {
            let _ = tx.send(decode(&owned));
        })
        .map_err(|e| format!("decode: {e}"))?;
    match rx.recv_timeout(budget) {
        Ok(r) => r,
        Err(mpsc::RecvTimeoutError::Timeout) => Err("decode abandoned: context deadline exceeded".into()),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err("decode panicked".into()),
    }
}

/// Resolves NSKeyedArchiver UID references into `$objects`.
struct Archive<'a> {
    objects: &'a [P],
}

/// Go's `%T` of the value `howett.net/plist` decodes into `any`.
fn go_type(v: Option<&P>) -> &'static str {
    match v {
        None => "<nil>",
        Some(P::String(_)) => "string",
        Some(P::Integer(i)) => {
            if i.as_signed().is_some_and(|n| n < 0) {
                "int64"
            } else {
                "uint64"
            }
        }
        Some(P::Real(_)) => "float64",
        Some(P::Boolean(_)) => "bool",
        Some(P::Date(_)) => "time.Time",
        Some(P::Data(_)) => "[]uint8",
        Some(P::Array(_)) => "[]interface {}",
        Some(P::Dictionary(_)) => "map[string]interface {}",
        Some(P::Uid(_)) => "plist.UID",
        Some(_) => "interface {}",
    }
}

/// Go's `%v` of a decoded scalar, for messages.
fn go_v(v: Option<&P>) -> String {
    match v {
        None => "<nil>".into(),
        Some(P::String(s)) => s.clone(),
        Some(P::Integer(i)) => i.as_signed().map_or_else(|| i.as_unsigned().unwrap_or(0).to_string(), |n| n.to_string()),
        Some(P::Uid(u)) => u.get().to_string(),
        Some(P::Boolean(b)) => b.to_string(),
        Some(P::Real(f)) => crate::detect::govalue::format_g(*f),
        Some(_) => "?".into(),
    }
}

/// Go's `intValue`: a decoded integer that fits, `uint64` up to 2^62.
fn int_value(v: Option<&P>) -> Option<i64> {
    match v {
        Some(P::Integer(i)) => match (i.as_signed(), i.as_unsigned()) {
            (Some(n), _) if n < 0 => Some(n),
            (_, Some(u)) if u <= 1 << 62 => i64::try_from(u).ok(),
            _ => None,
        },
        _ => None,
    }
}

impl<'a> Archive<'a> {
    /// Follows a UID; `None` is `$null`.
    fn deref(&self, v: Option<&P>) -> Result<Option<&'a P>, String> {
        let Some(P::Uid(u)) = v else { return Err(format!("expected a reference, got {}", go_type(v))) };
        let u = u.get();
        if u == 0 {
            return Ok(None);
        }
        usize::try_from(u).ok().and_then(|i| self.objects.get(i)).map(Some).ok_or_else(|| format!("reference {u} out of range"))
    }

    /// `v` dereferenced to an archived object of one of `classes`.
    fn object(&self, v: Option<&P>, classes: &[&str]) -> Result<&'a Dict, String> {
        let o = self.deref(v)?;
        let Some(P::Dictionary(obj)) = o else { return Err(format!("expected {}, got {}", classes[0], go_type(o))) };
        let c = self.deref(obj.get("$class")).map_err(|e| format!("$class: {e}"))?;
        let name = match c {
            Some(P::Dictionary(cm)) => cm.get("$classname").and_then(P::as_string).unwrap_or(""),
            _ => "",
        };
        if classes.contains(&name) {
            return Ok(obj);
        }
        Err(format!("expected {}, got class {}", classes[0], spectra_host::goerr::quote(name)))
    }

    /// `v` dereferenced to a string; `$null` is "".
    fn str(&self, v: Option<&P>) -> Result<String, String> {
        match self.deref(v)? {
            None => Ok(String::new()),
            Some(P::String(s)) => Ok(s.clone()),
            Some(o) => Err(format!("expected a string, got {}", go_type(Some(o)))),
        }
    }

    fn array(&self, v: Option<&P>) -> Result<Vec<P>, String> {
        if self.deref(v)?.is_none() {
            return Ok(Vec::new());
        }
        let obj = self.object(v, &["NSArray", "NSMutableArray"])?;
        match obj.get("NS.objects") {
            Some(P::Array(refs)) => Ok(refs.clone()),
            _ => Err("array without NS.objects".into()),
        }
    }

    fn dict(&self, v: Option<&P>) -> Result<(Vec<P>, Vec<P>), String> {
        let obj = self.object(v, &["NSDictionary", "NSMutableDictionary"])?;
        match (obj.get("NS.keys"), obj.get("NS.objects")) {
            (Some(P::Array(k)), Some(P::Array(o))) if k.len() == o.len() => Ok((k.clone(), o.clone())),
            _ => Err("malformed dictionary".into()),
        }
    }

    fn str_list(&self, v: Option<&P>) -> Result<Vec<String>, String> {
        self.array(v)?.iter().map(|r| self.str(Some(r))).collect()
    }

    /// An NSURL as sfltool prints it: `NS.relative`, a full file URL or a path relative to the
    /// parent bundle (resolved later).
    fn url(&self, v: Option<&P>) -> Result<String, String> {
        if self.deref(v)?.is_none() {
            return Ok(String::new());
        }
        let obj = self.object(v, &["NSURL"])?;
        self.str(obj.get("NS.relative"))
    }

    fn record(&self, v: Option<&P>, uid: i64) -> Result<BtmItem, String> {
        let obj = self.object(v, &["ItemRecord"])?;
        let (Some(typ), Some(disp)) = (int_value(obj.get("type")), int_value(obj.get("disposition"))) else {
            return Err("record without integer type and disposition".into());
        };
        let s = |key: &str| self.str(obj.get(key)).map_err(|e| format!("{key}: {e}"));
        let name = s("name")?;
        let btm = Btm {
            uid,
            kind: btm_type_name(typ),
            disposition: btm_disposition(disp),
            identifier: s("identifier")?,
            executable_path: s("executablePath")?,
            bundle_id: s("bundleIdentifier")?,
            team_id: s("teamIdentifier")?,
            developer_name: s("developerName")?,
            parent_identifier: s("container")?,
            url: self.url(obj.get("url")).map_err(|e| format!("url: {e}"))?,
            assoc_bundle_ids: self
                .str_list(obj.get("associatedBundleIdentifiers"))
                .map_err(|e| format!("associatedBundleIdentifiers: {e}"))?,
        };
        Ok(BtmItem { btm, name, flags: None })
    }
}

/// The kind bits of a record type as `sfltool dumpbtm` names them; legacy, curated and user
/// bits are modifiers (a curated legacy agent, 0x90008, is still an agent).
pub fn btm_type_name(t: i64) -> String {
    let names: BTreeMap<i64, &str> = [
        (0x2, "app"),
        (0x4, "login item"),
        (0x8, "agent"),
        (0x10, "daemon"),
        (0x20, "developer"),
        (0x40, "spotlight"),
        (0x80, "dock tile"),
        (0x800, "quicklook"),
    ]
    .into_iter()
    .collect();
    let Some(name) = names.get(&(t & !(TYPE_LEGACY | TYPE_CURATED | TYPE_USER))) else {
        return if t < 0 { format!("-0x{:x}", t.unsigned_abs()) } else { format!("0x{t:x}") };
    };
    let mut name = name.to_string();
    if t & TYPE_LEGACY != 0 {
        name = format!("legacy {name}");
    }
    if t & TYPE_CURATED != 0 {
        name = format!("curated {name}");
    }
    name
}

/// The disposition bits spelled as sfltool does: `[enabled, allowed, notified]`.
pub fn btm_disposition(d: i64) -> Vec<String> {
    let pick = |bit: i64, on: &str, off: &str| if d & bit != 0 { on.to_string() } else { off.to_string() };
    vec![
        pick(DISP_ENABLED, "enabled", "disabled"),
        pick(DISP_ALLOWED, "allowed", "disallowed"),
        pick(DISP_NOTIFIED, "notified", "not notified"),
    ]
}
