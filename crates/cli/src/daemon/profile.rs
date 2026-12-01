//! What the daemon's `profile.*` jobs capture (Go's `daemonprofile` defaults): the CLI's own
//! `sample`, `spindump` and `flamegraph` over a clone of the command context with its commands
//! tied to the job's cancel token. A flamegraph's SVG is staged, not written: the daemon
//! publishes it once the job's result is known to fit.

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use spectra_base::fs::Fs;
use spectra_daemon::daemonprofile::{Collectors, FlamegraphFn, FlamegraphOutput, SampleFn, SpindumpFn};
use spectra_daemon::jsonrpc::to_raw;
use spectra_host::process::SampleOptions as CaptureOptions;
use spectra_macos::nativeprofile::{self as np, Files, FlamegraphOptions, Seams, SpindumpOptions};

use super::collectors::bound;
use crate::api::Ctx;

fn encode<T: Serialize>(v: &T) -> Result<Box<serde_json::value::RawValue>, String> {
    to_raw(v).map_err(|e| format!("json: {e}"))
}

/// Reads the regular file at `path`, failing once it passes `limit` bytes (Go's `ReadInputFile`).
/// The positioned read refuses a FIFO or device without blocking.
fn read_input(fs: &dyn Fs, path: &str, limit: i64) -> Result<Vec<u8>, String> {
    const CHUNK: usize = 1 << 20;
    let limit = usize::try_from(limit).unwrap_or(0);
    let mut data = Vec::new();
    loop {
        let want = CHUNK.min(limit + 1 - data.len());
        let mut buf = vec![0u8; want];
        let n = match fs.read_at(Path::new(path), data.len() as u64, &mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::InvalidInput && e.to_string() == spectra_base::fs::not_regular().to_string() => {
                return Err(format!("{path} is not a regular file"));
            }
            Err(e) => return Err(np::read_error(path, &e)),
        };
        data.extend_from_slice(&buf[..n]);
        if data.len() > limit {
            return Err(format!("{path} is over the {limit}-byte input limit"));
        }
        if n < want {
            return Ok(data);
        }
    }
}

/// A file system that serves one already-read report, so the capture code reads exactly the bytes
/// the size and type checks saw.
struct Report(Vec<u8>);

impl Fs for Report {
    fn read(&self, _: &Path) -> io::Result<Vec<u8>> {
        Ok(self.0.clone())
    }
    fn read_dir(&self, _: &Path) -> io::Result<Vec<spectra_base::fs::DirEntry>> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn metadata(&self, _: &Path) -> io::Result<spectra_base::fs::FileInfo> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn symlink_metadata(&self, _: &Path) -> io::Result<spectra_base::fs::FileInfo> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn read_link(&self, _: &Path) -> io::Result<std::path::PathBuf> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// `inner`, except that the one file written is kept in memory.
struct Staging<'a> {
    inner: &'a dyn Files,
    staged: Mutex<Option<(String, Vec<u8>)>>,
}

impl Files for Staging<'_> {
    fn create_temp(&self, pattern: &str) -> Result<String, String> {
        self.inner.create_temp(pattern)
    }
    fn read_report(&self, path: &str) -> Result<Vec<u8>, String> {
        self.inner.read_report(path)
    }
    fn remove(&self, path: &str) -> Result<(), String> {
        self.inner.remove(path)
    }
    fn write_file(&self, path: &str, data: &[u8], _mode: u32) -> Result<(), String> {
        *self.staged.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((path.to_string(), data.to_vec()));
        Ok(())
    }
}

/// The report at `input` when there is one: its bytes, or the error a job reports.
fn input_report(ctx: &Ctx, kind: &str, input: &str, limit: i64) -> Result<Option<Arc<dyn Fs>>, String> {
    if input.is_empty() {
        return Ok(None);
    }
    let data = read_input(ctx.fs.as_ref(), input, limit).map_err(|e| format!("{kind}: read {input}: {e}"))?;
    Ok(Some(Arc::new(Report(data))))
}

/// A minimum for the encoded size of a flamegraph report, cheap to compute (Go's
/// `minFlamegraphJSON`).
fn min_json_len(r: &np::FlamegraphReport) -> usize {
    let mut n = r.svg.len();
    for st in &r.stacks {
        n += r#"{"frames":[],"count":0}"#.len();
        for f in &st.frames {
            n += f.len() + r#"",,"#.len();
        }
        for d in &st.frame_details {
            for v in [&d.image, &d.image_path, &d.image_uuid, &d.arch, &d.image_base, &d.image_offset, &d.address] {
                if !v.is_empty() {
                    n += v.len() + r#""":"","#.len();
                }
            }
        }
    }
    n
}

pub fn profile_collectors(ctx: &Ctx) -> Collectors {
    let c = ctx.clone();
    let sample: SampleFn = Arc::new(move |req, token| {
        let ctx = bound(&c, token);
        let seams = Seams { os: ctx.os.resolve(), runner: ctx.runner.as_ref(), clock: ctx.clock.as_ref(), files: ctx.native.as_ref() };
        let capture = CaptureOptions {
            pid: req.pid,
            duration: spectra_base::gojson::GoDuration::from_std(req.duration),
            interval_ms: req.interval_ms,
            ..CaptureOptions::default()
        };
        let (_, report) = np::sample(&seams, capture)?;
        encode(&report)
    });
    let c = ctx.clone();
    let spindump: SpindumpFn = Arc::new(move |req, token| {
        let ctx = bound(&c, token);
        let preread = input_report(&ctx, "spindump", &req.input, req.max_input_bytes)?;
        let fs: &dyn Fs = preread.as_deref().unwrap_or(ctx.fs.as_ref());
        let opts = SpindumpOptions { input: req.input.clone(), pid: req.pid, duration_sec: req.duration_sec, sudo: false };
        let (_, report) = np::spindump(fs, ctx.runner.as_ref(), &opts)?;
        encode(&report)
    });
    let c = ctx.clone();
    let flamegraph: FlamegraphFn = Arc::new(move |req, token| {
        let ctx = bound(&c, token);
        let preread = input_report(&ctx, "flamegraph", &req.input, req.max_input_bytes)?;
        let fs: &dyn Fs = preread.as_deref().unwrap_or(ctx.fs.as_ref());
        let seams = Seams { os: ctx.os.resolve(), runner: ctx.runner.as_ref(), clock: ctx.clock.as_ref(), files: ctx.native.as_ref() };
        let capture = |pid: i64, secs: i64| np::host_sample_capture(&seams, pid, secs);
        let staging = Staging { inner: ctx.native.as_ref(), staged: Mutex::new(None) };
        let opts = FlamegraphOptions { input: req.input.clone(), pid: req.pid, duration_sec: req.duration_sec, out: req.out.clone() };
        let report = np::flamegraph(fs, &staging, &capture, &opts)?;
        let svg = staging.staged.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(FlamegraphOutput { min_json_len: min_json_len(&report), report: encode(&report)?, svg })
    });
    Collectors { sample: Some(sample), spindump: Some(spindump), flamegraph: Some(flamegraph) }
}

/// 0644 less the process umask, read by creating a probe file rather than with `umask(2)`, which
/// would briefly change it for every thread (Go's `umaskCreatePerm`).
#[allow(clippy::disallowed_methods)] // the one probe file; the daemon's own startup, not a collector
pub fn umask_create_perm(ctx: &Ctx) -> u32 {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    const WANT: u32 = 0o644;
    let fallback = WANT & !0o022;
    let dir = ctx.env.var("TMPDIR").filter(|d| !d.is_empty()).unwrap_or_else(|| "/tmp".into());
    let stamp = ctx.clock.now().as_nanosecond();
    let path = Path::new(&dir).join(format!(".spectra-umask-{}-{stamp}", std::process::id()));
    let Ok(f) = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o777).open(&path) else {
        return fallback;
    };
    let mode = f.metadata().map(|m| m.mode() & 0o777);
    drop(f);
    let _ = std::fs::remove_file(&path);
    mode.map_or(fallback, |m| WANT & !(0o777 & !m))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)] // real files in a temp directory
    use spectra_base::fs::OsFs;
    use spectra_base::proc::CancelToken;
    use spectra_daemon::daemonprofile::FlamegraphRequest;

    use super::*;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("sp-prof-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    // Go: TestReadInputFileEnforcesLimit, TestNonRegularInputFailsJob.
    #[test]
    fn an_input_is_a_regular_file_within_the_limit() {
        let dir = temp_dir("input");
        let file = dir.join("r.txt");
        std::fs::write(&file, "12345").expect("write");
        let path = file.to_string_lossy().into_owned();
        assert_eq!(read_input(&OsFs, &path, 5).expect("fits"), b"12345");
        assert_eq!(read_input(&OsFs, &path, 4), Err(format!("{path} is over the 4-byte input limit")));
        let d = dir.to_string_lossy().into_owned();
        assert_eq!(read_input(&OsFs, &d, 100), Err(format!("{d} is not a regular file")));
        let missing = dir.join("none").to_string_lossy().into_owned();
        assert_eq!(read_input(&OsFs, &missing, 100), Err(format!("open {missing}: no such file or directory")));
        // A report that needs more than one read.
        std::fs::write(&file, vec![b'x'; (1 << 20) + 10]).expect("write");
        assert_eq!(read_input(&OsFs, &path, 2 << 20).expect("big").len(), (1 << 20) + 10);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Go: TestDefaultCreatePermHonoursUmask.
    #[test]
    fn the_create_mode_is_0644_less_the_umask() {
        let perm = umask_create_perm(&Ctx::system("test"));
        assert_eq!(perm & !0o644, 0, "{perm:o}");
        assert_ne!(perm & 0o600, 0, "{perm:o}");
    }

    #[test]
    fn a_flamegraph_with_nothing_to_fold_stages_nothing_and_names_the_input() {
        let dir = temp_dir("fold");
        let input = dir.join("s.txt");
        std::fs::write(&input, "not a call graph").expect("write");
        let ctx = Ctx::system("test");
        let flamegraph = profile_collectors(&ctx).flamegraph.expect("flamegraph");
        let req = FlamegraphRequest {
            pid: 0,
            duration_sec: 0,
            input: input.to_string_lossy().into_owned(),
            out: dir.join("g.svg").to_string_lossy().into_owned(),
            max_input_bytes: 1 << 20,
        };
        let err = flamegraph(&req, &CancelToken::new()).err().expect("nothing to fold");
        assert_eq!(err, "flamegraph: no stacks found in the sample (was it a Call graph report?)");
        assert!(!dir.join("g.svg").exists());
        let missing = FlamegraphRequest { input: dir.join("none").to_string_lossy().into_owned(), ..req };
        let err = flamegraph(&missing, &CancelToken::new()).err().expect("missing");
        assert_eq!(err, format!("flamegraph: read {0}: open {0}: no such file or directory", missing.input));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
