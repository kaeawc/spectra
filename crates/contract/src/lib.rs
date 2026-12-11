//! Parity cases recorded from the Go build (docs/design/rust-port.md, "Parity proof").
//!
//! A case is a directory `contract/cases/<kind>/<name>/` written by a Go test with
//! `-contract-update` (see `internal/contracttest`):
//!
//! - `case.json`: the inputs that aren't host state (command, flags, OS...).
//! - `calls.json` (optional): recorded subprocess calls, replayed by [`Case::runner`].
//! - `env.json` (optional): the environment, served by [`Case::env`].
//! - `now` (optional): an RFC 3339 instant for [`Case::clock`].
//! - `root/` (optional): a filesystem tree, served by [`Case::fs`] at absolute paths.
//! - `tree.json` (optional): stat values `root/` cannot hold (blocks, links, times, empty and
//!   unreadable directories), layered over `root/` by [`Case::tree_fs`].
//! - `expected.stdout`, `expected.exit`: what the Go build printed and its exit code.
//! - `expected.stderr` (optional): what the Go build wrote on stderr; absent means nothing.
//!
//! One surface, one golden: a case whose `case.json` holds `"stdout_surface_from": "<kind>/<name>"`
//! writes the JSON string `"$surface"` in its `expected.stdout` wherever the full `tools` array
//! goes, and [`Case::expected_stdout`] puts back that array exactly as the named case recorded it
//! (the `result.tools` of the last line of its `expected.stdout` that has one). So
//! `mcp/tools-list` alone pins every tool's schema, the cases that list tools for another reason
//! (session gating, params handling) assert only that, and a schema change re-records one file.
//!
//! One collector, one golden: an aggregate case (a whole snapshot) writes
//! `"$section:<kind>/<name>"` where one top-level value goes, and [`Case::expected_stdout`] puts
//! back that section case's `expected.stdout` (see [`sections`]). So a collector change
//! re-records its own case, not every aggregate that shows it.
//!
//! `SPECTRA_CONTRACT_UPDATE=1` re-records what a run differs from instead of failing (see
//! [`update`]).
//!
//! A Rust test runs the port with these seams and compares through [`Case::check`] (or
//! [`Case::assert_stdout`], [`Case::assert_stderr`], [`Case::assert_exit`]), the one place that
//! applies `contract/known-divergences.json` (see [`divergences`]).

pub mod divergence;

pub mod sections;
pub mod shape;
pub mod treefs;
pub mod update;

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use base64::Engine;
use serde::Deserialize;
use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::fs::{FileType, Fs, OsFs, RootedFs};
use spectra_base::proc::{Cmd, FakeRunner, Output, RunError, Runner, match_exact};

pub use divergence::{Divergence, Layer, Verdict};

/// Stands for the referred case's `tools` array in an `expected.stdout`.
const SURFACE: &str = "\"$surface\"";
const SURFACE_KEY: &[u8] = b"\"stdout_surface_from\"";

/// `contract/cases` at the repository root.
pub fn cases_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/cases")
}

/// `contract/known-divergences.json`: the cases whose Rust replay may still differ from the Go
/// recording, each with its issue.
pub fn divergences_path() -> PathBuf {
    cases_dir().join("../known-divergences.json")
}

/// The known-divergence list, read once. Panics when it doesn't parse, so a broken list can't
/// pass every case silently; [`divergence::validate`] checks the rest.
pub fn divergences() -> &'static [Divergence] {
    static LIST: OnceLock<Vec<Divergence>> = OnceLock::new();
    LIST.get_or_init(|| {
        let path = divergences_path();
        let raw = OsFs.read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        divergence::parse(&raw).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    })
}

/// Every case of `kind`, sorted by name. Panics when there are none, so a misnamed kind can't
/// pass silently.
pub fn cases(kind: &str) -> Vec<Case> {
    let dir = cases_dir().join(kind);
    let entries = OsFs.read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let cases: Vec<Case> = entries
        .into_iter()
        .filter(|e| e.file_type == FileType::Dir)
        .map(|e| Case { name: e.name.clone(), dir: dir.join(&e.name) })
        .collect();
    assert!(!cases.is_empty(), "no cases under {}", dir.display());
    cases
}

/// One recorded case.
#[derive(Clone, Debug)]
pub struct Case {
    pub name: String,
    pub dir: PathBuf,
}

/// One recorded subprocess call (Go's `contracttest.Call`).
#[derive(Deserialize)]
struct Call {
    name: String,
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stdout_b64: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    stderr_b64: String,
    #[serde(default)]
    exit_code: i32,
    #[serde(default)]
    error: String,
}

fn text_or_b64(text: String, b64: &str) -> Vec<u8> {
    if b64.is_empty() {
        return text.into_bytes();
    }
    base64::engine::general_purpose::STANDARD.decode(b64).unwrap_or_else(|e| panic!("calls.json base64: {e}"))
}

impl Case {
    fn read(&self, file: &str) -> Option<Vec<u8>> {
        OsFs.read(&self.dir.join(file)).ok()
    }

    /// `case.json`, decoded into `T`.
    pub fn input<T: for<'de> Deserialize<'de>>(&self) -> T {
        let raw = self.read("case.json").unwrap_or_else(|| panic!("{}: no case.json", self.dir.display()));
        serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("{}/case.json: {e}", self.dir.display()))
    }

    /// The bytes the Go build printed, with the surface and the sections put back for a case
    /// that refers to others for them (see the module docs).
    pub fn expected_stdout(&self) -> Vec<u8> {
        let raw = self.raw_stdout();
        let raw = match self.surface_from() {
            None => raw,
            Some(from) => {
                let surface = self.referred_surface(&from);
                let raw = String::from_utf8(raw).unwrap_or_else(|e| panic!("{}/expected.stdout: {e}", self.dir.display()));
                assert!(raw.contains(SURFACE), "{}: stdout_surface_from without {SURFACE} in expected.stdout", self.dir.display());
                raw.replace(SURFACE, &surface).into_bytes()
            }
        };
        match std::str::from_utf8(&raw) {
            Ok(text) if sections::refers(text) => sections::expand(text, self.cases_root()).into_bytes(),
            _ => raw,
        }
    }

    /// The `contract/cases` this case is under (`<cases>/<kind>/<name>`).
    fn cases_root(&self) -> &Path {
        self.dir.parent().and_then(Path::parent).unwrap_or(&self.dir)
    }

    /// The `tools` array of the case `from` names.
    fn referred_surface(&self, from: &str) -> String {
        let source = Case { name: from.rsplit('/').next().unwrap_or_default().to_string(), dir: self.cases_root().join(from) };
        source.surface().unwrap_or_else(|| panic!("{}: {from} lists no tools", self.dir.display()))
    }

    fn raw_stdout(&self) -> Vec<u8> {
        self.read("expected.stdout").unwrap_or_else(|| panic!("{}: no expected.stdout", self.dir.display()))
    }

    /// `case.json`'s `stdout_surface_from`.
    fn surface_from(&self) -> Option<String> {
        #[derive(Deserialize)]
        struct Refers {
            stdout_surface_from: String,
        }
        let raw = self.read("case.json")?;
        // Most case.json files don't refer; skip decoding them.
        if !raw.windows(SURFACE_KEY.len()).any(|w| w == SURFACE_KEY) {
            return None;
        }
        let refers: Refers = serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("{}/case.json: {e}", self.dir.display()));
        Some(refers.stdout_surface_from)
    }

    /// The `result.tools` text of the last line of this case's own stdout that has one.
    fn surface(&self) -> Option<String> {
        #[derive(Deserialize)]
        struct Line {
            result: Listed,
        }
        #[derive(Deserialize)]
        struct Listed {
            tools: Box<serde_json::value::RawValue>,
        }
        let raw = String::from_utf8(self.raw_stdout()).ok()?;
        assert!(!raw.contains(SURFACE), "{}: a surface source can't refer to another", self.dir.display());
        raw.lines().rev().find_map(|l| serde_json::from_str::<Line>(l).ok()).map(|l| l.result.tools.get().to_string())
    }

    /// The Go build's exit code.
    pub fn expected_exit(&self) -> i32 {
        let raw = self.read("expected.exit").unwrap_or_else(|| panic!("{}: no expected.exit", self.dir.display()));
        String::from_utf8_lossy(&raw).trim().parse().unwrap_or_else(|e| panic!("{}/expected.exit: {e}", self.dir.display()))
    }

    /// `expected.stderr`, when the case recorded one.
    pub fn expected_stderr(&self) -> Option<Vec<u8>> {
        self.read("expected.stderr")
    }

    /// `<kind>/<name>`, the case's path under `contract/cases` and its key in the divergence
    /// list.
    pub fn key(&self) -> String {
        let kind = self.dir.parent().and_then(Path::file_name).map(|k| k.to_string_lossy().into_owned()).unwrap_or_default();
        format!("{kind}/{}", self.name)
    }

    /// Compares one layer of a Rust replay with the Go recording, applying the known-divergence
    /// list: `Err` holds the failure text. A listed case that still differs passes with a note on
    /// stderr; a listed case that now matches fails, so its entry can't outlive the fix.
    pub fn check(&self, layer: Layer, got: &[u8]) -> Result<(), String> {
        self.check_against(divergences(), layer, got)
    }

    /// [`Case::check`] against `list` instead of the checked-in one.
    pub fn check_against(&self, list: &[Divergence], layer: Layer, got: &[u8]) -> Result<(), String> {
        self.compare(list, layer, got, update::enabled())
    }

    /// [`Case::check_against`]; `rerecord` writes a differing layer instead of failing.
    fn compare(&self, list: &[Divergence], layer: Layer, got: &[u8], rerecord: bool) -> Result<(), String> {
        let want = match layer {
            Layer::Stdout => self.expected_stdout(),
            Layer::Stderr => self.expected_stderr().unwrap_or_default(),
            Layer::Exit => self.expected_exit().to_string().into_bytes(),
        };
        let key = self.key();
        match divergence::verdict(list, &key, layer, &want, got) {
            Verdict::Match => Ok(()),
            Verdict::Known(d) => {
                eprintln!("{key}: known divergence #{} ({layer}): {}", d.issue, d.reason);
                Ok(())
            }
            Verdict::Fixed(d) => Err(format!(
                "{}: {key} {layer} now matches Go: remove it from known-divergences.json (fixed, #{})",
                self.dir.display(),
                d.issue
            )),
            Verdict::Differs if rerecord => self.rerecord(layer, &want, got),
            Verdict::Differs => Err(match layer {
                Layer::Exit => format!(
                    "{}: exit code differs from the Go build: go {}, rust {}",
                    self.dir.display(),
                    String::from_utf8_lossy(&want),
                    String::from_utf8_lossy(got)
                ),
                _ => format!("{}: {layer} differs from the Go build\n{}", self.dir.display(), first_difference(&want, got)),
            }),
        }
    }

    /// Writes `got` over the recorded `layer` and prints the change (see [`update`]).
    fn rerecord(&self, layer: Layer, want: &[u8], got: &[u8]) -> Result<(), String> {
        let (file, body) = match layer {
            Layer::Stdout => ("expected.stdout", self.stdout_to_record(got)?),
            Layer::Stderr => ("expected.stderr", got.to_vec()),
            Layer::Exit => ("expected.exit", [got, b"\n"].concat()),
        };
        let path = self.dir.join(file);
        spectra_base::fsutil::write_file_atomic(&path, &body, 0o644).map_err(|e| format!("{}: {e}", path.display()))?;
        // Straight to the stream: libtest captures `eprintln!` from a test that passes.
        let _ = writeln!(std::io::stderr(), "{}: re-recorded {file}\n{}", self.key(), update::diff(want, got));
        Ok(())
    }

    /// `got` as `expected.stdout` records it: with the placeholders this case's recording has
    /// for the surface and the sections.
    fn stdout_to_record(&self, got: &[u8]) -> Result<Vec<u8>, String> {
        let raw = self.raw_stdout();
        let refers_sections = std::str::from_utf8(&raw).is_ok_and(sections::refers);
        let surface_from = self.surface_from();
        if surface_from.is_none() && !refers_sections {
            return Ok(got.to_vec());
        }
        let fail = |e: String| format!("{}: {e}", self.dir.display());
        let mut text = String::from_utf8(got.to_vec()).map_err(|e| fail(e.to_string()))?;
        if let Some(from) = surface_from {
            text = text.replace(&self.referred_surface(&from), SURFACE);
        }
        if refers_sections {
            let old = String::from_utf8(raw).map_err(|e| fail(e.to_string()))?;
            text = sections::tokenize(&text, &old, self.cases_root()).map_err(fail)?;
        }
        Ok(text.into_bytes())
    }

    /// Replays `calls.json`; without it, every command fails as unmatched.
    pub fn runner(&self) -> FakeRunner {
        let fake = FakeRunner::new();
        let Some(raw) = self.read("calls.json") else { return fake };
        // A recording that saw no calls is Go's nil slice, `null`.
        let calls: Option<Vec<Call>> = serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("{}/calls.json: {e}", self.dir.display()));
        for call in calls.into_iter().flatten() {
            let args: Vec<&str> = call.args.iter().flatten().map(String::as_str).collect();
            let matcher = match_exact(&call.name, &args);
            if call.error.is_empty() {
                let out = Output {
                    stdout: text_or_b64(call.stdout, &call.stdout_b64),
                    stderr: text_or_b64(call.stderr, &call.stderr_b64),
                    exit_code: call.exit_code,
                };
                fake.on(matcher, out);
            } else {
                fake.on_error(matcher, call.error);
            }
        }
        fake
    }

    /// Replays `calls.json` in order: the nth call of a command (by name and arguments) gets the
    /// nth recorded answer, and calls past the last recorded one get the last again. For the
    /// commands a Go recording ran more than once with different answers (a process table or CPU
    /// times sampled twice); a command recorded once answers as [`Case::runner`] does.
    pub fn sequenced_runner(&self) -> SequencedRunner {
        let mut runner = SequencedRunner::default();
        let Some(raw) = self.read("calls.json") else { return runner };
        let calls: Option<Vec<Call>> = serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("{}/calls.json: {e}", self.dir.display()));
        for call in calls.into_iter().flatten() {
            let key = (call.name.clone(), call.args.clone().unwrap_or_default());
            let answer = if call.error.is_empty() {
                Ok(Output {
                    stdout: text_or_b64(call.stdout, &call.stdout_b64),
                    stderr: text_or_b64(call.stderr, &call.stderr_b64),
                    exit_code: call.exit_code,
                })
            } else {
                Err(call.error)
            };
            runner.queues.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner).entry(key).or_default().answers.push(answer);
        }
        runner
    }

    /// `env.json`, or an empty environment.
    pub fn env(&self) -> MapEnv {
        let vars: BTreeMap<String, String> =
            self.read("env.json").map(|raw| serde_json::from_slice(&raw).unwrap_or_default()).unwrap_or_default();
        MapEnv(vars)
    }

    /// The instant in `now`, or the Unix epoch.
    pub fn clock(&self) -> FakeClock {
        let now = self
            .read("now")
            .map(|raw| {
                String::from_utf8_lossy(&raw)
                    .trim()
                    .parse::<jiff::Timestamp>()
                    .unwrap_or_else(|e| panic!("{}/now: {e}", self.dir.display()))
            })
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH);
        FakeClock::new(now)
    }

    /// The case's `root/` served at absolute paths.
    pub fn fs(&self) -> RootedFs {
        RootedFs::new(self.dir.join("root"))
    }

    /// The case's `tree.json` over its `root/`.
    pub fn tree_fs(&self) -> treefs::TreeFs {
        treefs::TreeFs::new(self.read("tree.json").as_deref(), self.dir.join("root"))
    }

    /// Panics with the first differing line when `got` isn't byte-identical to the Go build's
    /// stdout (see [`Case::check`]).
    pub fn assert_stdout(&self, got: &[u8]) {
        self.check(Layer::Stdout, got).unwrap_or_else(|e| panic!("{e}"));
    }

    /// Panics when `got` isn't the Go build's stderr; a case with no `expected.stderr` wants none.
    pub fn assert_stderr(&self, got: &[u8]) {
        self.check(Layer::Stderr, got).unwrap_or_else(|e| panic!("{e}"));
    }

    /// Panics when `code` isn't the Go build's exit code.
    pub fn assert_exit(&self, code: i32) {
        self.check(Layer::Exit, code.to_string().as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    }
}

type Answer = Result<Output, String>;

#[derive(Default)]
struct Queue {
    answers: Vec<Answer>,
    next: usize,
}

/// A [`Runner`] that answers each command's calls in recorded order (see
/// [`Case::sequenced_runner`]).
#[derive(Default)]
pub struct SequencedRunner {
    queues: std::sync::Mutex<BTreeMap<(String, Vec<String>), Queue>>,
}

impl Runner for SequencedRunner {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        let mut queues = self.queues.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(q) = queues.get_mut(&(cmd.name.clone(), cmd.args.clone())) else {
            return Err(RunError::Unmatched { cmd: cmd.display() });
        };
        let i = q.next.min(q.answers.len() - 1);
        q.next += 1;
        match &q.answers[i] {
            Ok(out) => Ok(out.clone()),
            Err(msg) => Err(RunError::Spawn { cmd: cmd.display(), source: std::io::Error::other(msg.clone()) }),
        }
    }
}

/// A short description of where two outputs first differ, by line.
pub fn first_difference(want: &[u8], got: &[u8]) -> String {
    let want = String::from_utf8_lossy(want);
    let got = String::from_utf8_lossy(got);
    let (mut w, mut g) = (want.split_inclusive('\n'), got.split_inclusive('\n'));
    for line in 1.. {
        match (w.next(), g.next()) {
            (None, None) => return "outputs differ only in bytes that aren't valid UTF-8".to_string(),
            (a, b) if a == b => continue,
            (a, b) => return format!("line {line}:\n  go:   {:?}\n  rust: {:?}", a.unwrap_or("<end>"), b.unwrap_or("<end>")),
        }
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runner_replays_recorded_calls() {
        use spectra_base::fsutil::write_file_atomic;
        use spectra_base::proc::{Cmd, RunError, Runner};
        let dir = std::env::temp_dir().join(format!("spectra-contract-replay-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let calls = br#"[
          {"name": "sysctl", "args": ["-n", "hw.ncpu"], "stdout": "8\n", "exit_code": 0},
          {"name": "bin", "args": null, "stdout_b64": "/wA=", "exit_code": 3},
          {"name": "gone", "args": [], "exit_code": -1, "error": "exec: not found"}
        ]"#;
        write_file_atomic(&dir.join("calls.json"), calls, 0o644).expect("write");
        let case = Case { name: "replay".into(), dir: dir.clone() };
        let runner = case.runner();
        assert_eq!(runner.run(&Cmd::new("sysctl", ["-n", "hw.ncpu"])).expect("sysctl").stdout, b"8\n");
        let bin = runner.run(&Cmd::new("bin", Vec::<String>::new())).expect("bin");
        assert_eq!((bin.stdout, bin.exit_code), (vec![0xff, 0x00], 3));
        assert!(matches!(runner.run(&Cmd::new("gone", Vec::<String>::new())), Err(RunError::Spawn { .. })));
        assert!(matches!(runner.run(&Cmd::new("sysctl", ["-a"])), Err(RunError::Unmatched { .. })));
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    fn synthetic_case(tag: &str) -> Case {
        use spectra_base::fsutil::write_file_atomic;
        let dir = std::env::temp_dir().join(format!("spectra-contract-check-{tag}-{}", std::process::id())).join("kind").join("name");
        std::fs::create_dir_all(&dir).expect("mkdir");
        write_file_atomic(&dir.join("expected.stdout"), b"go\n", 0o644).expect("write");
        write_file_atomic(&dir.join("expected.exit"), b"1\n", 0o644).expect("write");
        Case { name: "name".into(), dir }
    }

    fn cleanup(case: &Case) {
        std::fs::remove_dir_all(case.dir.parent().and_then(Path::parent).expect("root")).expect("cleanup");
    }

    fn listed(layers: &[Layer]) -> Vec<Divergence> {
        vec![Divergence { case: "kind/name".into(), layers: layers.to_vec(), issue: 881, reason: "Rust-only fix".into() }]
    }

    #[test]
    fn check_applies_the_divergence_list() {
        let case = synthetic_case("outcomes");
        assert_eq!(case.key(), "kind/name");
        // Unlisted: equal passes, different fails as before.
        assert_eq!(case.check_against(&[], Layer::Stdout, b"go\n"), Ok(()));
        let err = case.check_against(&[], Layer::Stdout, b"rust\n").expect_err("differs");
        assert!(err.contains("stdout differs from the Go build") && err.contains("line 1:"), "{err}");
        // Listed and still different: passes.
        assert_eq!(case.check_against(&listed(&[Layer::Stdout]), Layer::Stdout, b"rust\n"), Ok(()));
        // Listed but now equal: fails, naming the entry to remove.
        let err = case.check_against(&listed(&[Layer::Stdout]), Layer::Stdout, b"go\n").expect_err("fixed");
        assert!(err.contains("kind/name stdout now matches Go: remove it from known-divergences.json (fixed, #881)"), "{err}");
        cleanup(&case);
    }

    #[test]
    fn check_compares_exit_and_stderr() {
        let case = synthetic_case("layers");
        assert_eq!(case.check_against(&[], Layer::Exit, b"1"), Ok(()));
        let err = case.check_against(&[], Layer::Exit, b"0").expect_err("exit");
        assert!(err.ends_with("exit code differs from the Go build: go 1, rust 0"), "{err}");
        // No expected.stderr: Go wrote nothing.
        assert_eq!(case.check_against(&[], Layer::Stderr, b""), Ok(()));
        assert!(case.check_against(&[], Layer::Stderr, b"warn\n").is_err());
        // A stdout entry doesn't excuse the exit code.
        assert!(case.check_against(&listed(&[Layer::Stdout]), Layer::Exit, b"0").is_err());
        assert_eq!(case.check_against(&listed(&[Layer::Exit]), Layer::Exit, b"0"), Ok(()));
        cleanup(&case);
    }

    #[test]
    fn expected_stdout_puts_back_the_referred_surface() {
        use spectra_base::fsutil::write_file_atomic;
        let root = std::env::temp_dir().join(format!("spectra-contract-surface-{}", std::process::id()));
        let (list, other) = (root.join("mcp").join("list"), root.join("mcp").join("other"));
        std::fs::create_dir_all(&list).expect("mkdir");
        std::fs::create_dir_all(&other).expect("mkdir");
        let w = |dir: &Path, file: &str, body: &str| write_file_atomic(&dir.join(file), body.as_bytes(), 0o644).expect("write");
        w(&list, "case.json", r#"{"requests":[]}"#);
        w(&list, "expected.stdout", "{\"id\":0,\"result\":{}}\n{\"id\":1,\"result\":{\"tools\":[{\"name\":\"a\"}]}}\n");
        w(&other, "case.json", r#"{"stdout_surface_from":"mcp/list","requests":[]}"#);
        w(&other, "expected.stdout", "{\"id\":2,\"error\":{}}\n{\"id\":3,\"result\":{\"tools\":\"$surface\"}}\n");
        let case = |dir: &PathBuf| Case { name: "x".into(), dir: dir.clone() };
        assert_eq!(
            String::from_utf8(case(&other).expected_stdout()).expect("utf8"),
            "{\"id\":2,\"error\":{}}\n{\"id\":3,\"result\":{\"tools\":[{\"name\":\"a\"}]}}\n"
        );
        // The source itself, and any case that doesn't refer, read as written.
        assert_eq!(case(&list).expected_stdout(), OsFs.read(&list.join("expected.stdout")).expect("read"));
        std::fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn rerecord_writes_the_layer_and_keeps_placeholders() {
        use spectra_base::fsutil::write_file_atomic;
        let root = std::env::temp_dir().join(format!("spectra-contract-rerecord-{}", std::process::id()));
        let (list, sec, agg) = (root.join("mcp/list"), root.join("sec/procs"), root.join("mcp/agg"));
        for d in [&list, &sec, &agg] {
            std::fs::create_dir_all(d).expect("mkdir");
        }
        let w = |dir: &Path, file: &str, body: &str| write_file_atomic(&dir.join(file), body.as_bytes(), 0o644).expect("write");
        w(&list, "expected.stdout", "{\"id\":1,\"result\":{\"tools\":[{\"name\":\"a\"}]}}\n");
        w(&sec, "expected.stdout", "[\n  1\n]\n");
        w(&agg, "case.json", r#"{"stdout_surface_from":"mcp/list"}"#);
        w(&agg, "expected.stdout", "{\"tools\":\"$surface\",\"procs\":\"$section:sec/procs\",\"n\":1}\n");
        w(&agg, "expected.exit", "0\n");
        let case = Case { name: "agg".into(), dir: agg.clone() };
        let got = b"{\"tools\":[{\"name\":\"a\"}],\"procs\":[1],\"n\":2}\n";
        assert!(case.compare(&[], Layer::Stdout, got, false).is_err());
        assert_eq!(case.compare(&[], Layer::Stdout, got, true), Ok(()));
        let read = |file: &str| String::from_utf8(OsFs.read(&agg.join(file)).expect("read")).expect("utf8");
        assert_eq!(read("expected.stdout"), "{\"tools\":\"$surface\",\"procs\":\"$section:sec/procs\",\"n\":2}\n");
        assert_eq!(case.expected_stdout(), got);
        assert_eq!(case.compare(&[], Layer::Exit, b"3", true), Ok(()));
        assert_eq!(read("expected.exit"), "3\n");
        assert_eq!(case.compare(&[], Layer::Stderr, b"warn\n", true), Ok(()));
        assert_eq!(read("expected.stderr"), "warn\n");
        // A known divergence is left as recorded.
        let known = vec![Divergence { case: "mcp/agg".into(), layers: vec![Layer::Exit], issue: 1, reason: "r".into() }];
        assert_eq!(case.compare(&known, Layer::Exit, b"4", true), Ok(()));
        assert_eq!(read("expected.exit"), "3\n");
        std::fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn first_difference_names_the_line() {
        let d = first_difference(b"a\nb\nc\n", b"a\nB\nc\n");
        assert!(d.starts_with("line 2:"), "{d}");
        assert!(first_difference(b"a\n", b"a\nb\n").contains("<end>"));
    }
}
