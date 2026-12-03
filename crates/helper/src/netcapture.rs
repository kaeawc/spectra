//! `helper.net_capture.start` and `.stop` (Go's `netCaptureManager`): a bounded tcpdump capture
//! into an unguessable, pre-created file under a per-uid directory, handed to the caller's uid
//! when it ends.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Map, Value};
use spectra_host::goerr;
use spectra_host::netcap;

use crate::fsusage::millis_to_nanos;
use crate::jsonin::{self, Spec};
use crate::random::Random;
use crate::session::{Done, LockedBuffer, SessionCtx, Starter, Stdout};

/// Where captures go by default; each caller gets `<dir>/<uid>/`.
pub const DEFAULT_DIR: &str = "/var/tmp/spectra-netcap";
const STOP_WAIT: Duration = Duration::from_secs(3);

/// `helper.net_capture.start`'s params (Go's `netCaptureStartParams`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartParams {
    pub interface: String,
    pub duration_ms: i64,
    pub snap_len: i64,
    pub host: String,
    pub port: i64,
    pub proto: String,
}

const START_SPEC: Spec = Spec {
    name: "netCaptureStartParams",
    type_string: "helper.netCaptureStartParams",
    fields: &["interface", "duration_ms", "snap_len", "host", "port", "proto"],
};
const STOP_SPEC: Spec = Spec { name: "netCaptureStopParams", type_string: "helper.netCaptureStopParams", fields: &["handle"] };

/// Go's `json.Unmarshal(params, &p)` into `netCaptureStartParams`.
pub fn decode_start(params: &[u8]) -> Result<StartParams, String> {
    let mut p = StartParams::default();
    jsonin::unmarshal(params, &START_SPEC, &mut |name, raw, f| match name {
        "interface" => p.interface = f.string(raw).unwrap_or_else(|| p.interface.clone()),
        "duration_ms" => p.duration_ms = f.int(raw).unwrap_or(p.duration_ms),
        "snap_len" => p.snap_len = f.int(raw).unwrap_or(p.snap_len),
        "host" => p.host = f.string(raw).unwrap_or_else(|| p.host.clone()),
        "port" => p.port = f.int(raw).unwrap_or(p.port),
        _ => p.proto = f.string(raw).unwrap_or_else(|| p.proto.clone()),
    })?;
    Ok(p)
}

/// `helper.net_capture.stop`'s params.
pub fn decode_stop(params: &[u8]) -> Result<String, String> {
    crate::fsusage::decode_handle(params, &STOP_SPEC)
}

#[derive(Default)]
struct Finished {
    wait_err: Option<String>,
    file_err: Option<String>,
    size: u64,
}

struct Session {
    uid: u32,
    ctx: SessionCtx,
    output: String,
    done: mpsc::Receiver<Finished>,
}

/// The live captures.
pub struct Manager {
    next: AtomicU64,
    starter: Arc<dyn Starter>,
    base_dir: String,
    owner_uid: u32,
    random: Arc<dyn Random>,
    sessions: Arc<Mutex<HashMap<String, Session>>>,
}

/// Go's `errors.Join` text: the non-nil messages, one per line; `None` when all are nil.
fn join(errs: impl IntoIterator<Item = Option<String>>) -> Option<String> {
    let msgs: Vec<String> = errs.into_iter().flatten().collect();
    (!msgs.is_empty()).then(|| msgs.join("\n"))
}

impl Manager {
    /// `owner_uid` is the helper's effective uid (Go's `os.Geteuid`).
    pub fn new(starter: Arc<dyn Starter>, base_dir: &str, owner_uid: u32, random: Arc<dyn Random>) -> Manager {
        let base_dir = if base_dir.is_empty() { DEFAULT_DIR } else { base_dir };
        Manager {
            next: AtomicU64::new(0),
            starter,
            base_dir: base_dir.to_string(),
            owner_uid,
            random,
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Go's `netCaptureManager.start`.
    pub fn start(&self, uid: u32, p: &StartParams) -> Result<Map<String, Value>, String> {
        let mut duration = millis_to_nanos(p.duration_ms);
        if duration == 0 {
            duration = i64::try_from(netcap::DEFAULT_DURATION.as_nanos()).unwrap_or(i64::MAX);
        }
        let handle = format!("netcap-{}", self.next.fetch_add(1, Ordering::SeqCst) + 1);
        let output_dir = format!("{}/{uid}", self.base_dir.trim_end_matches('/'));
        let mut suffix = [0u8; 16];
        self.random.fill(&mut suffix).map_err(|e| format!("generate capture name: {e}"))?;
        let output = format!("{output_dir}/{handle}-{}.pcap", hex(&suffix));
        // A negative duration is refused where Go refuses it, after the interface checks.
        let opt_duration =
            if duration < 0 { netcap::MAX_DURATION + Duration::from_nanos(1) } else { Duration::from_nanos(duration.unsigned_abs()) };
        let opts = netcap::Options {
            interface: p.interface.clone(),
            output: "-".into(),
            duration: opt_duration,
            snap_len: p.snap_len,
            host: p.host.clone(),
            port: p.port,
            proto: p.proto.clone(),
        };
        let args = netcap::build_tcpdump_args(&opts).map_err(|e| format!("helper.net_capture.start: {e}"))?;
        ensure_capture_dir(&self.base_dir, &output_dir, self.owner_uid).map_err(|e| format!("create capture dir: {e}"))?;
        let file = precreate_capture_file(&output).map_err(|e| format!("create capture file: {e}"))?;
        let ctx = SessionCtx::with_timeout(Duration::from_nanos(duration.unsigned_abs()));
        let buf = Arc::new(LockedBuffer::default());
        let stdout = file.try_clone().map_err(|e| format!("create capture file: {}", goerr::errno_text(&e)))?;
        let proc = match self.starter.start(&ctx, Stdout::File(stdout), buf, "tcpdump", &args) {
            Ok(proc) => proc,
            Err(e) => {
                ctx.cancel();
                drop(file);
                let removed = std::fs::remove_file(&output).err().map(|e| goerr::path_error("remove", &output, &e));
                return Err(join([Some(format!("tcpdump start: {e}")), removed]).unwrap_or_default());
            }
        };
        let (tx, rx) = mpsc::channel();
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(handle.clone(), Session { uid, ctx: ctx.clone(), output: output.clone(), done: rx });
        let (sessions, h, owner, path) = (Arc::clone(&self.sessions), handle.clone(), self.owner_uid, output.clone());
        std::thread::spawn(move || {
            let wait_err = proc.wait().err();
            let file_err = make_capture_readable_by_owner(&file, &path, uid, owner).err();
            let (size, stat_err) = match file.metadata() {
                Ok(m) => (m.len(), None),
                Err(e) => (0, Some(goerr::path_error("stat", &path, &e))),
            };
            let _ = tx.send(Finished { wait_err, file_err: join([file_err, stat_err]), size });
            if ctx.err() == Some(Done::DeadlineExceeded) {
                sessions.lock().unwrap_or_else(PoisonError::into_inner).remove(&h);
            }
        });
        let mut out = Map::new();
        out.insert("handle".into(), handle.into());
        out.insert("output_path".into(), output.into());
        out.insert("duration_ms".into(), (duration / 1_000_000).into());
        out.insert("interface".into(), p.interface.clone().into());
        Ok(out)
    }

    /// Go's `netCaptureManager.stop`.
    pub fn stop(&self, uid: u32, handle: &str) -> Result<Map<String, Value>, String> {
        if handle.is_empty() {
            return Err("helper.net_capture.stop requires {\"handle\": \"...\"}".into());
        }
        let quoted = goerr::quote(handle);
        let sess = {
            let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
            match sessions.get(handle) {
                None => return Err(format!("helper.net_capture.stop unknown handle {quoted}")),
                Some(s) if uid != 0 && uid != s.uid => {
                    return Err(format!("helper.net_capture.stop handle {quoted} belongs to another UID"));
                }
                Some(_) => sessions.remove(handle),
            }
        };
        let Some(sess) = sess else { return Err(format!("helper.net_capture.stop unknown handle {quoted}")) };
        sess.ctx.cancel();
        let (finished, timed_out) = match sess.done.recv_timeout(STOP_WAIT) {
            Ok(f) => (f, false),
            Err(_) => (Finished::default(), true),
        };
        let mut out = Map::new();
        out.insert("handle".into(), handle.into());
        out.insert("output_path".into(), sess.output.into());
        out.insert("stopped".into(), true.into());
        out.insert("size_bytes".into(), finished.size.into());
        if timed_out {
            out.insert("wait_error".into(), "timeout waiting for tcpdump to stop".into());
        } else if let Some(e) = finished.wait_err {
            out.insert("wait_error".into(), e.into());
        }
        if let Some(e) = finished.file_err {
            return Err(format!("finalize capture: {e}"));
        }
        Ok(out)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Go's `ensureCaptureDir`: the base and per-uid directories, each owner-controlled.
pub fn ensure_capture_dir(base: &str, path: &str, owner_uid: u32) -> Result<(), String> {
    for dir in [base, path] {
        ensure_single_capture_dir(dir, owner_uid).map_err(|e| format!("capture directory {dir}: {e}"))?;
    }
    Ok(())
}

#[allow(clippy::disallowed_methods)] // reason: needs O_DIRECTORY|O_NOFOLLOW on the capture dir
fn ensure_single_capture_dir(path: &str, owner_uid: u32) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    if let Err(e) = std::fs::DirBuilder::new().mode(0o711).create(path)
        && e.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(format!("create: {}", goerr::path_error("mkdir", path, &e)));
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(spectra_sys::term::O_DIRECTORY | spectra_sys::term::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open: {}", goerr::errno_text(&e)))?;
    let m = f.metadata().map_err(|e| format!("stat: {}", goerr::path_error("stat", path, &e)))?;
    if !m.is_dir() || m.uid() != owner_uid || m.mode() & 0o022 != 0 {
        return Err("unsafe directory ownership or permissions".into());
    }
    f.set_permissions(std::fs::Permissions::from_mode(0o711)).map_err(|e| format!("chmod: {}", goerr::path_error("chmod", path, &e)))?;
    let m = f.metadata().map_err(|e| format!("stat after chmod: {}", goerr::path_error("stat", path, &e)))?;
    verify_capture_dir(&m, owner_uid)
}

/// Go's `verifyCaptureDir`: an owner-controlled, searchable directory nobody else can write.
pub fn verify_capture_dir(m: &std::fs::Metadata, owner_uid: u32) -> Result<(), String> {
    let perm = m.mode() & 0o777;
    if !m.is_dir() || m.uid() != owner_uid || perm & 0o022 != 0 || perm & 0o001 == 0 {
        return Err("must be an owner-controlled searchable directory without group or world write access".into());
    }
    Ok(())
}

/// Go's `precreateCaptureFile`: a new file (never an existing one or a symlink), mode 0600.
#[allow(clippy::disallowed_methods)] // reason: needs O_EXCL|O_NOFOLLOW file creation
pub fn precreate_capture_file(path: &str) -> Result<File, String> {
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(spectra_sys::term::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open capture: {}", goerr::errno_text(&e)))?;
    if let Err(e) = f.set_permissions(std::fs::Permissions::from_mode(0o600)) {
        drop(f);
        let removed = std::fs::remove_file(path).err().map(|e| goerr::path_error("remove", path, &e));
        return Err(join([Some(format!("chmod capture: {}", goerr::path_error("chmod", path, &e))), removed]).unwrap_or_default());
    }
    Ok(f)
}

/// Go's `makeCaptureReadableByOwner`: on the descriptor the helper created, never by path, the
/// capture becomes the caller's, mode 0600. `name` is the path Go's errors name.
pub fn make_capture_readable_by_owner(f: &File, name: &str, uid: u32, owner_uid: u32) -> Result<(), String> {
    let m = f.metadata().map_err(|e| format!("stat capture: {}", goerr::path_error("stat", name, &e)))?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != owner_uid {
        return Err("capture is not a singly-linked regular file owned by the helper".into());
    }
    if m.mode() & 0o7777 & !0o600 != 0 {
        return Err("capture permissions were widened before finalization".into());
    }
    if uid != owner_uid {
        std::os::unix::fs::fchown(f, Some(uid), Some(m.gid()))
            .map_err(|e| format!("chown capture: {}", goerr::path_error("chown", name, &e)))?;
    }
    f.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod capture: {}", goerr::path_error("chmod", name, &e)))
}

#[cfg(test)]
mod tests;
