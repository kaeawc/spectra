//! The system roots Go's `crypto/x509` trusts on Linux (`loadSystemRoots` → `loadOnDiskRoots`):
//! the first CA bundle that reads, then every file in the certificate directories, with
//! `SSL_CERT_FILE` and `SSL_CERT_DIR` overriding the defaults.

use std::io::ErrorKind;
use std::path::Path;

use spectra_base::env::Env;
use spectra_base::fs::{FileType, Fs};
use spectra_base::goerr::path_error;

use super::x509::{Certificate, pem_pool_certificates};

/// Go's `certFiles` on Linux, in order; the first that reads wins.
pub const CERT_FILES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Go's `certDirectories` on Linux.
pub const CERT_DIRECTORIES: &[&str] = &["/etc/ssl/certs", "/etc/pki/tls/certs"];

/// The system roots (DER) in Go's pool order: the bundle's certificates, then each directory's
/// files by name. As Go does, only parseable `CERTIFICATE` blocks count, and the load fails
/// (with the first error that was not a missing path, as Go's `os.PathError` text) only when
/// nothing loaded; no roots and no such error is an empty pool.
pub fn load(fs: &dyn Fs, env: &dyn Env) -> Result<Vec<Vec<u8>>, String> {
    let file_env = env.var("SSL_CERT_FILE").unwrap_or_default();
    let dir_env = env.var("SSL_CERT_DIR").unwrap_or_default();
    let files: Vec<&str> = if file_env.is_empty() { CERT_FILES.to_vec() } else { vec![file_env.as_str()] };
    let dirs: Vec<&str> = if dir_env.is_empty() { CERT_DIRECTORIES.to_vec() } else { dir_env.split(':').collect() };

    let mut roots = Vec::new();
    let mut first_err: Option<String> = None;
    for file in files {
        match fs.read(Path::new(file)) {
            Ok(data) => {
                append_pem(&mut roots, &data);
                break;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                // `os.ReadFile` opens, then reads: a directory fails at the read.
                let op = if e.kind() == ErrorKind::IsADirectory { "read" } else { "open" };
                first_err.get_or_insert_with(|| path_error(op, file, &e));
            }
        }
    }
    for dir in dirs {
        if let Err(e) = append_dir(fs, &mut roots, dir) {
            first_err.get_or_insert(e);
        }
    }
    match first_err {
        Some(e) if roots.is_empty() => Err(e),
        _ => Ok(roots),
    }
}

/// Every file of the certificate directory `dir` (Go's `readUniqueDirectoryEntries` loop); the
/// error is Go's `os.PathError` text, `None` for a missing directory.
fn append_dir(fs: &dyn Fs, roots: &mut Vec<Vec<u8>>, dir: &str) -> Result<(), String> {
    let entries = match fs.read_dir(Path::new(dir)) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            // `os.ReadDir` opens, then lists: a file opens and fails at getdents.
            let op = if e.kind() == ErrorKind::NotADirectory { "readdirent" } else { "open" };
            return Err(path_error(op, dir, &e));
        }
    };
    for entry in entries {
        let path = Path::new(dir).join(&entry.name);
        if entry.file_type == FileType::Symlink && is_same_dir_symlink(fs, &path) {
            continue;
        }
        if let Ok(data) = fs.read(&path) {
            append_pem(roots, &data);
        }
    }
    Ok(())
}

/// Go's `isSameDirSymlink`: a link whose target has no slash names a file the listing already
/// holds (the hashed `<hash>.0` links `c_rehash` makes), so it is read once.
fn is_same_dir_symlink(fs: &dyn Fs, path: &Path) -> bool {
    fs.read_link(path).is_ok_and(|target| !target.to_string_lossy().contains('/'))
}

/// Go's `CertPool.AppendCertsFromPEM`: blocks with headers and certificates that do not parse
/// are skipped.
fn append_pem(roots: &mut Vec<Vec<u8>>, data: &[u8]) {
    roots.extend(pem_pool_certificates(data).into_iter().filter(|der| Certificate::parse(der).is_ok()));
}
