//! `spectra-release`, ported from the Go command `github.com/kaeawc/spectra-protocol/cmd/spectra-release`
//! at v0.3.0: the same subcommands, flags, exit codes, key files, manifest bytes and signatures.
//!
//! ```text
//! spectra-release keygen   --private-out FILE --public-out FILE
//! spectra-release manifest --version vX.Y.Z --public-key ed25519:... --capabilities-schema-version N
//!                          --published-at RFC3339 --out FILE spectra_<version>_<os>_<arch>.tar.gz...
//! spectra-release sign     --manifest FILE --out FILE [--private-key-file FILE]
//! spectra-release verify   --manifest FILE --signature FILE --trusted-key ed25519:... [--artifacts-dir DIR]
//! ```
//!
//! `sign` reads the base64 Ed25519 seed from `--private-key-file` or, without one, from
//! `SPECTRA_RELEASE_ED25519_KEY`. Exit status: 0 on success, 2 for a usage error, 1 otherwise.

pub mod flags;
pub mod keys;

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use flags::{FlagSet, quote};
use spectra_base::env::Env;
use spectra_base::fs::Fs;
use spectra_base::fsutil;
use spectra_protocol::release::{Artifact, MANIFEST_SCHEMA, Manifest, ReleaseError, Timestamp, encode_manifest};

/// Where a run reads and what it draws on.
pub struct Ctx<'a> {
    pub env: &'a dyn Env,
    pub fs: &'a dyn Fs,
    /// Fills a buffer with random bytes (the new key's seed).
    pub random: &'a dyn Fn(&mut [u8]) -> Result<(), String>,
}

/// The environment variable `sign` reads the seed from.
pub const KEY_ENV: &str = "SPECTRA_RELEASE_ED25519_KEY";

/// A failed subcommand: its exit status and message.
struct Failure {
    code: i32,
    message: String,
}

fn usage(message: impl Into<String>) -> Failure {
    Failure { code: 2, message: message.into() }
}

fn failed(message: impl Into<String>) -> Failure {
    Failure { code: 1, message: message.into() }
}

impl From<ReleaseError> for Failure {
    fn from(e: ReleaseError) -> Self {
        failed(e.message)
    }
}

/// Runs `spectra-release <args>` and returns its exit status.
pub fn run(args: &[String], ctx: &Ctx<'_>, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let (name, rest) = args.split_first().map_or(("", &[][..]), |(n, r)| (n.as_str(), r));
    let result = match name {
        "keygen" => keygen(rest, ctx),
        "manifest" => manifest(rest, ctx),
        "sign" => sign(rest, ctx),
        "verify" => verify(rest, ctx),
        "" => {
            let _ = writeln!(stderr, "spectra-release: usage: spectra-release <keygen|manifest|sign|verify> [flags]");
            return 2;
        }
        _ => Err(usage("unknown subcommand")),
    };
    match result {
        Ok(out) => {
            let _ = stdout.write_all(out.as_bytes());
            0
        }
        Err(f) => {
            let _ = writeln!(stderr, "spectra-release {name}: {}", f.message);
            f.code
        }
    }
}

fn parse(mut set: FlagSet, args: &[String]) -> Result<FlagSet, Failure> {
    set.parse(args).map_err(usage)?;
    Ok(set)
}

fn require(values: &[&str]) -> Result<(), Failure> {
    if values.iter().any(|v| v.is_empty()) {
        return Err(usage("required flag value is missing"));
    }
    Ok(())
}

fn no_positionals(f: &FlagSet) -> Result<(), Failure> {
    if !f.args().is_empty() {
        return Err(usage("unexpected positional arguments"));
    }
    Ok(())
}

/// Go's `*PathError` text for `op path`: `open /x: no such file or directory`.
fn path_error(op: &str, path: &str, e: &io::Error) -> String {
    format!("{op} {path}: {}", fsutil::go_errno_text(fsutil::cause(e)))
}

fn read_file(ctx: &Ctx<'_>, path: &str) -> Result<Vec<u8>, String> {
    ctx.fs.read(Path::new(path)).map_err(|e| path_error("open", path, &e))
}

fn keygen(args: &[String], ctx: &Ctx<'_>) -> Result<String, Failure> {
    let f = parse(FlagSet::default().string("private-out").string("public-out"), args)?;
    no_positionals(&f)?;
    let (private_out, public_out) = (f.str("private-out"), f.str("public-out"));
    require(&[private_out, public_out])?;
    let mut seed = [0u8; keys::SEED_SIZE];
    (ctx.random)(&mut seed).map_err(|e| failed(format!("generate key: {e}")))?;
    let key = keys::SigningKey::from_seed(&seed).ok_or_else(|| failed("generate key: invalid seed"))?;
    create_exclusive(private_out, format!("{}\n", keys::encode_base64(&seed)).as_bytes()).map_err(failed)?;
    if let Err(e) = create_exclusive(public_out, format!("{}\n", keys::format_public_key(key.public())).as_bytes()) {
        let _ = std::fs::remove_file(private_out);
        return Err(failed(e));
    }
    Ok(format!("{}\n", keys::key_id(key.public())))
}

/// Creates `path` with mode 0600, failing if it exists (Go's `O_CREATE|O_EXCL`).
///
/// This writes through `std::fs::OpenOptions`, not the `Fs` seam, on purpose: `spectra-release` is
/// a release-signing CLI, not a collector; `Fs` is read-only by design; and exclusive-create key
/// writes are exercised by this crate's tests in temp dirs.
#[allow(clippy::disallowed_methods)] // reason: release key writer needs O_EXCL with mode 0600
fn create_exclusive(path: &str, data: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("create {}: {}", quote(path), path_error("open", path, &e)))?;
    let written = f.write_all(data).map_err(|e| format!("write {}: {}", quote(path), path_error("write", path, &e)));
    let closed = written.and_then(|()| f.sync_all().map_err(|e| format!("close {}: {}", quote(path), path_error("close", path, &e))));
    if closed.is_err() {
        let _ = std::fs::remove_file(path);
    }
    closed
}

fn manifest(args: &[String], ctx: &Ctx<'_>) -> Result<String, Failure> {
    let set =
        FlagSet::default().string("version").string("public-key").int("capabilities-schema-version").string("published-at").string("out");
    let f = parse(set, args)?;
    let (version, public_key, published, out) = (f.str("version"), f.str("public-key"), f.str("published-at"), f.str("out"));
    require(&[version, public_key, published, out])?;
    let capabilities = f.get_int("capabilities-schema-version");
    if capabilities == 0 {
        return Err(usage("--capabilities-schema-version is required and must be non-zero"));
    }
    if f.args().is_empty() {
        return Err(usage("at least one artifact path is required"));
    }
    let when = Timestamp::parse_rfc3339(published).map_err(|e| usage(format!("invalid --published-at: {e}")))?;
    let trusted = keys::parse_public_key(public_key).map_err(|e| usage(format!("invalid --public-key: {e}")))?;
    let mut artifacts = f.args().iter().map(|p| read_artifact(ctx, p, version)).collect::<Result<Vec<_>, _>>().map_err(failed)?;
    artifacts.sort_by(|a, b| (&a.os, &a.arch).cmp(&(&b.os, &b.arch)));
    let m = Manifest {
        schema: MANIFEST_SCHEMA.into(),
        product: "spectra".into(),
        version: version.into(),
        published_at: when,
        key_id: trusted.id,
        capabilities_schema_version: capabilities,
        artifacts,
    };
    m.validate()?;
    let data = encode_manifest(&m)?;
    atomic_write(out, &data).map_err(failed)?;
    Ok(String::new())
}

/// Go's `filepath.Base`.
fn base_name(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return if path.is_empty() { "." } else { "/" };
    }
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

/// An archive named `spectra_<version>_<os>_<arch>.tar.gz`, with its size and SHA-256.
fn read_artifact(ctx: &Ctx<'_>, path: &str, version: &str) -> Result<Artifact, String> {
    let name = base_name(path);
    let parts: Vec<&str> = name.split('_').collect();
    let arch = parts.get(3).and_then(|p| p.strip_suffix(".tar.gz"));
    let (Some(arch), [prefix, file_version, os, _]) = (arch, parts.as_slice()) else {
        return Err(format!("artifact {} filename must match spectra_<version>_<os>_<arch>.tar.gz", quote(name)));
    };
    if *prefix != "spectra" {
        return Err(format!("artifact {} filename must match spectra_<version>_<os>_<arch>.tar.gz", quote(name)));
    }
    if *file_version != version {
        return Err(format!("artifact {} version does not match --version {}", quote(name), quote(version)));
    }
    if *os != "darwin" && *os != "linux" {
        return Err(format!("artifact {} has unsupported OS {}", quote(name), quote(os)));
    }
    if arch != "amd64" && arch != "arm64" {
        return Err(format!("artifact {} has unsupported architecture {}", quote(name), quote(arch)));
    }
    let p = PathBuf::from(path);
    ctx.fs.metadata(&p).map_err(|e| format!("open artifact {}: {}", quote(name), path_error("open", path, &e)))?;
    let mut read_at = |off: u64, buf: &mut [u8]| ctx.fs.read_at(&p, off, buf);
    let (size, digest) = keys::digest_reader(u64::MAX, &mut read_at)
        .map_err(|e| format!("read artifact {}: {}", quote(name), path_error("read", path, &e)))?;
    Ok(Artifact {
        os: (*os).into(),
        arch: arch.into(),
        path: name.into(),
        sha256: keys::hex(&digest),
        size: i64::try_from(size).unwrap_or(i64::MAX),
        format: "tar.gz".into(),
    })
}

/// Replaces `path` atomically with `data`, mode 0600 (Go's `CreateTemp` and `Rename`), naming the
/// stage that failed as Go does.
fn atomic_write(path: &str, data: &[u8]) -> Result<(), String> {
    fsutil::write_file_atomic(Path::new(path), data, 0o600).map_err(|e| atomic_write_error(path, &e))
}

fn atomic_write_error(path: &str, e: &io::Error) -> String {
    let text = fsutil::go_errno_text(fsutil::cause(e));
    match fsutil::stage(e) {
        Some("create tempfile") => format!("create temporary output: {text}"),
        Some("write tempfile" | "sync tempfile") => format!("write temporary output: {text}"),
        _ => format!("replace {}: {text}", quote(path)),
    }
}

fn sign(args: &[String], ctx: &Ctx<'_>) -> Result<String, Failure> {
    let f = parse(FlagSet::default().string("manifest").string("out").string("private-key-file"), args)?;
    no_positionals(&f)?;
    let (manifest_path, out, key_file) = (f.str("manifest"), f.str("out"), f.str("private-key-file"));
    require(&[manifest_path, out])?;
    let raw = read_file(ctx, manifest_path).map_err(|e| failed(format!("read manifest: {e}")))?;
    // A key file takes precedence over the environment variable.
    let key_text = if key_file.is_empty() {
        ctx.env.var(KEY_ENV).unwrap_or_default()
    } else {
        let b = read_file(ctx, key_file).map_err(|e| failed(format!("read private key file: {e}")))?;
        String::from_utf8_lossy(&b).into_owned()
    };
    let key = keys::decode_base64(key_text.trim_matches(|c: char| c.is_whitespace()))
        .filter(|seed| seed.len() == keys::SEED_SIZE)
        .and_then(|seed| keys::SigningKey::from_seed(&seed))
        .ok_or_else(|| failed("no valid private key seed available"))?;
    let sig = keys::sign(&raw, &key)?;
    atomic_write(out, &sig).map_err(failed)?;
    Ok(String::new())
}

fn verify(args: &[String], ctx: &Ctx<'_>) -> Result<String, Failure> {
    let f = parse(FlagSet::default().string("manifest").string("signature").string("artifacts-dir").list("trusted-key"), args)?;
    no_positionals(&f)?;
    let (manifest_path, signature_path, artifacts_dir) = (f.str("manifest"), f.str("signature"), f.str("artifacts-dir"));
    if manifest_path.is_empty() || signature_path.is_empty() || f.get_list("trusted-key").is_empty() {
        return Err(usage("--manifest, --signature, and at least one --trusted-key are required"));
    }
    let trusted = f
        .get_list("trusted-key")
        .iter()
        .map(|k| keys::parse_public_key(k))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| failed(format!("invalid --trusted-key: {e}")))?;
    let manifest_bytes = read_file(ctx, manifest_path).map_err(|e| failed(format!("read manifest: {e}")))?;
    let signature_bytes = read_file(ctx, signature_path).map_err(|e| failed(format!("read signature: {e}")))?;
    let m = keys::verify(&manifest_bytes, &signature_bytes, &trusted)?;
    if !artifacts_dir.is_empty() {
        for a in &m.artifacts {
            check_artifact(ctx, artifacts_dir, a)?;
        }
    }
    Ok(format!("ok {} {}\n", m.version, m.key_id))
}

fn check_artifact(ctx: &Ctx<'_>, dir: &str, a: &Artifact) -> Result<(), Failure> {
    let path = Path::new(dir).join(&a.path);
    let shown = path.to_string_lossy();
    ctx.fs.metadata(&path).map_err(|e| failed(format!("open artifact {}: {}", quote(&a.path), path_error("open", &shown, &e))))?;
    keys::verify_artifact_digest(a, |off, buf| ctx.fs.read_at(&path, off, buf))
        .map_err(|e| failed(format!("artifact {}: {}", quote(&a.path), e.message)))
}

#[cfg(test)]
mod tests;
