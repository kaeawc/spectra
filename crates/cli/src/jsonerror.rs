//! One error shape for `--json` (#1022): a command run with `--json` that fails without writing
//! anything on stdout gets one JSON object there, so a script that parses stdout always has
//! something to parse. Its stderr text is unchanged.

use std::io::{self, Write};

use serde::Serialize;
use spectra_base::gojson::Encoder;

/// The object a failed `--json` command prints (field order is the wire order). `command` and
/// `message` match the macOS-only gate's `unsupported_platform` report.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Report<'a> {
    pub command: &'a str,
    /// `invalid_arguments` for exit 2 (a usage or flag error), else `command_failed`.
    pub error: &'static str,
    /// The first non-empty line the command wrote on stderr.
    pub message: String,
    pub exit_code: i32,
}

impl<'a> Report<'a> {
    pub fn new(command: &'a str, exit_code: i32, stderr: &[u8]) -> Report<'a> {
        let text = String::from_utf8_lossy(stderr);
        let message = text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or_default().to_string();
        let error = if exit_code == 2 { "invalid_arguments" } else { "command_failed" };
        Report { command, error, message, exit_code }
    }

    pub fn write(&self, out: &mut dyn Write) {
        // As with the unsupported report, a failed write has nowhere left to go.
        let _ = Encoder { indent: true, escape_html: false }.encode(out, self);
    }
}

/// Stdout, remembering whether anything was written.
pub struct Tracked<'w> {
    inner: &'w mut dyn Write,
    pub wrote: bool,
}

impl<'w> Tracked<'w> {
    pub fn new(inner: &'w mut dyn Write) -> Tracked<'w> {
        Tracked { inner, wrote: false }
    }

    pub fn inner(&mut self) -> &mut dyn Write {
        self.inner
    }
}

impl Write for Tracked<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(data)?;
        self.wrote |= n > 0;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Stderr, keeping a copy of what was written.
pub struct Teed<'w> {
    inner: &'w mut dyn Write,
    pub copy: Vec<u8>,
}

impl<'w> Teed<'w> {
    pub fn new(inner: &'w mut dyn Write) -> Teed<'w> {
        Teed { inner, copy: Vec::new() }
    }
}

impl Write for Teed<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(data)?;
        self.copy.extend_from_slice(&data[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// What a failed `--json` run of `command` prints on stdout, given its stderr.
#[cfg(test)]
pub fn expected(command: &str, exit_code: i32, stderr: &str) -> String {
    let mut out = Vec::new();
    Report::new(command, exit_code, stderr.as_bytes()).write(&mut out);
    String::from_utf8(out).expect("utf8")
}

#[cfg(test)]
mod tests;
