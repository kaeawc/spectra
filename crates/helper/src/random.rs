//! Randomness for confirmation tokens and capture names (Go's `crypto/rand.Reader`).

use std::io::Read;

/// Fills buffers with random bytes; the error is Go's text.
pub trait Random: Send + Sync {
    fn fill(&self, buf: &mut [u8]) -> Result<(), String>;
}

/// The kernel's CSPRNG through `/dev/urandom`, as Go's `crypto/rand` falls back to it.
pub struct OsRandom;

impl Random for OsRandom {
    #[allow(clippy::disallowed_methods)] // reason: OsRandom is the real /dev/urandom seam
    fn fill(&self, buf: &mut [u8]) -> Result<(), String> {
        let mut f = std::fs::File::open("/dev/urandom").map_err(|e| spectra_host::goerr::path_error("open", "/dev/urandom", &e))?;
        f.read_exact(buf).map_err(|e| spectra_host::goerr::errno_text(&e))
    }
}

/// Distinct deterministic bytes on every fill (the Go tests' `countingRand`): fill `n` writes
/// `n + i` at offset `i`.
#[derive(Default)]
pub struct CountingRandom(std::sync::Mutex<u8>);

impl Random for CountingRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), String> {
        let mut n = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *n = n.wrapping_add(1);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = n.wrapping_add(i as u8);
        }
        Ok(())
    }
}

/// The same bytes on every fill (Go's `bytes.NewReader(make([]byte, 16))` for one read).
pub struct FixedRandom(pub Vec<u8>);

impl Random for FixedRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), String> {
        if self.0.len() < buf.len() {
            return Err("unexpected EOF".into());
        }
        buf.copy_from_slice(&self.0[..buf.len()]);
        Ok(())
    }
}
