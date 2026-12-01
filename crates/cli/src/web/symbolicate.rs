//! `spectra web symbolicate <map> <line>:<col>...` (`cmd/spectra/web_symbolicate.go`): minified
//! positions resolved to their original source through `spectra_macos::sourcemap`; the map is
//! read through `ctx.fs`.

use serde::Serialize;
use spectra_base::gojson;
use spectra_macos::sourcemap::{self, SourceMap};

use crate::api::{Cli, Ctx};
use crate::flags::{FlagSet, goconv};

/// One resolved position (Go's `symResult`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SymResult {
    pub input: String,
    pub mapped: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub source: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub line: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub column: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub name: String,
}

/// What [`crate::api::web_symbolicate`] reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub map: String,
    /// `<line>:<col>` positions.
    pub positions: Vec<String>,
}

/// Why symbolication stopped: the line Go prints and its exit code (1 for the map, 2 for a
/// position).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub message: String,
    pub exit: i32,
}

/// Reads and parses the map, then resolves each position.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Vec<SymResult>, Error> {
    let fail = |message: String| Error { message, exit: 1 };
    let data = super::read_file(ctx, &opts.map).map_err(|e| fail(format!("read {}: {e}", opts.map)))?;
    let sm = sourcemap::parse(&data).map_err(fail)?;
    opts.positions.iter().map(|p| symbolicate_one(&sm, p).map_err(|message| Error { message, exit: 2 })).collect()
}

/// Go's `runWebSymbolicate`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("web symbolicate");
    let as_json = fs.bool("json", false, "output JSON");
    fs.set_usage(Box::new(|_, out| {
        let _ = writeln!(out, "usage: spectra web symbolicate [--json] <map.js.map> <line>:<col> [<line>:<col> ...]");
        let _ = writeln!(out, "Resolve minified generated positions to their original source locations.");
    }));
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() < 2 {
        fs.usage(cli.stderr);
        return 2;
    }
    let opts = Options { map: fs.arg(0).to_string(), positions: fs.args()[1..].to_vec() };
    let results = match crate::api::web_symbolicate(cli.ctx, opts) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{}", e.message);
            return e.exit;
        }
    };
    if as_json.get() {
        return super::encode_json(cli, &results);
    }
    for r in &results {
        let _ = writeln!(cli.stdout, "{}", format_sym(r));
    }
    0
}

/// Go's `symbolicateOne`.
pub fn symbolicate_one(sm: &SourceMap, pos: &str) -> Result<SymResult, String> {
    let (line, col) = parse_position(pos)?;
    let mut r = SymResult { input: pos.to_string(), ..SymResult::default() };
    if let Some(p) = sm.lookup(line, col) {
        r.mapped = true;
        (r.source, r.line, r.column, r.name) = (p.source, p.line, p.column, p.name);
    }
    Ok(r)
}

/// Go's `parsePosition`: `line:col`, each a `strconv.Atoi` integer.
pub fn parse_position(s: &str) -> Result<(i64, i64), String> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 2 {
        return Err(format!("bad position {}, want line:col", goconv::quote(s)));
    }
    let atoi = |what: &str, v: &str| {
        spectra_host::goerr::parse_int(v)
            .map_err(|e| format!("bad {what} in {}: {}", goconv::quote(s), spectra_host::goerr::NumError { func: "Atoi", ..e }))
    };
    Ok((atoi("line", parts[0])?, atoi("column", parts[1])?))
}

/// Go's `formatSym`.
pub fn format_sym(r: &SymResult) -> String {
    if !r.mapped {
        return format!("{} -> no mapping", r.input);
    }
    let mut out = format!("{} -> {}:{}:{}", r.input, r.source, r.line, r.column);
    if !r.name.is_empty() {
        out.push_str(&format!(" ({})", r.name));
    }
    out
}
