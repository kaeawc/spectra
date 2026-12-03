//! `spectra runtime [attach] <pid>` (`cmd/spectra/runtime.go`): a live process's language
//! runtime and the diagnostics available for it ([`spectra_jvm::attach`]). It only classifies;
//! it never signals or attaches.

use std::io::{self, Write};
use std::sync::Arc;

use spectra_base::gojson::Encoder;
use spectra_host::classify::{Classifier, Runtime};
use spectra_host::process::CollectOptions;
use spectra_jvm::attach::{self, Classification, HostProbes, Probes, Process};

use crate::api::{Cli, Ctx};
use crate::command::Command;
use crate::flags::{FlagSet, goconv};

/// What [`crate::api::runtime`] reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub pid: i64,
}

/// No running process has the pid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoProcess(pub i64);

impl std::fmt::Display for NoProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no running process with PID {}", self.0)
    }
}

impl std::error::Error for NoProcess {}

/// Go's `defaultProcLookup` and `runtimeattach.Classify`: the pid found in one process snapshot,
/// probed for Go build info and a .NET diagnostic socket through `ctx.fs` and `ctx.env`.
pub fn collect(ctx: &Ctx, opts: &Options) -> Result<Classification, NoProcess> {
    let procs = spectra_host::process::collect_all(&ctx.process_seams(ctx.os.resolve()), &CollectOptions::default());
    let p = procs.into_iter().find(|p| p.pid == opts.pid).ok_or(NoProcess(opts.pid))?;
    let proc = Process { pid: p.pid, command: p.command, executable_path: p.executable_path, command_line: p.full_command_line };
    let os = ctx.os.resolve();
    let probes = CliProbes {
        host: HostProbes { fs: Arc::clone(&ctx.fs), env: Arc::clone(&ctx.env) },
        classifier: crate::process::classifier(ctx, os),
    };
    Ok(attach::classify(&proc, &probes, os))
}

/// [`HostProbes`] plus the process classifier, so a bun compiled executable is the same verdict
/// as `process --classify`.
struct CliProbes {
    host: HostProbes,
    classifier: Classifier,
}

impl Probes for CliProbes {
    fn go_binary(&self, path: &str) -> bool {
        self.host.go_binary(path)
    }

    fn dotnet_socket(&self, pid: i64) -> bool {
        self.host.dotnet_socket(pid)
    }

    fn bun_binary(&self, path: &str) -> bool {
        // Only the executable's bytes: the full classify would also run codesign on Darwin.
        !path.is_empty() && self.classifier.binary_runtime(path) == Runtime::Bun
    }
}

/// The `runtime` command.
pub const COMMAND: Command =
    Command::new("runtime", 570, "Identify a live PID's language runtime and the diagnostics available for it", run);

/// Go's `runRuntimeWithIO`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    // An optional leading verb: `spectra runtime attach <pid>`.
    let args = if args.first().is_some_and(|a| a == "attach") { &args[1..] } else { args };
    let mut fs = FlagSet::new("spectra runtime");
    let as_json = fs.bool("json", false, "Emit JSON instead of a human summary");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    if fs.narg() != 1 {
        let _ = writeln!(cli.stderr, "usage: spectra runtime [attach] [--json] <pid>");
        return 2;
    }
    let raw = fs.arg(0).to_string();
    let pid = match goconv::parse_int(&raw) {
        Ok(p) if p > 0 => p,
        _ => {
            let _ = writeln!(cli.stderr, "invalid PID {}", goconv::quote(&raw));
            return 2;
        }
    };
    let result = match crate::api::runtime(cli.ctx, Options { pid }) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(cli.stderr, "{e}");
            return 1;
        }
    };
    if as_json.get() {
        let _ = Encoder { indent: true, escape_html: true }.encode(&mut *cli.stdout, &result);
        return 0;
    }
    let _ = write_result(cli.stdout, &result);
    0
}

/// Go's `printRuntimeResult`.
pub fn write_result(w: &mut dyn Write, r: &Classification) -> io::Result<()> {
    writeln!(w, "pid {}: {}", r.pid, r.command)?;
    if !r.executable_path.is_empty() {
        writeln!(w, "  exe:      {}", r.executable_path)?;
    }
    writeln!(w, "  runtime:  {} ({})", r.runtime, r.evidence)?;
    writeln!(w, "  you can ask it:")?;
    for c in &r.capabilities {
        writeln!(w, "    - {}\n        {}", c.name, c.how)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use spectra_base::hostos::Kind;
    use spectra_jvm::attach::{FixedProbes, classify};

    use super::*;

    fn text(p: Process) -> String {
        let mut out = Vec::new();
        write_result(&mut out, &classify(&p, &FixedProbes::default(), Kind::Darwin)).expect("write");
        String::from_utf8(out).expect("utf8")
    }

    // Go: TestRunRuntimeClassifiesJVM.
    #[test]
    fn classifies_jvm() {
        let s = text(Process {
            pid: 321,
            command: "java".into(),
            executable_path: "/usr/bin/java".into(),
            command_line: "java -jar app.jar".into(),
        });
        assert!(s.contains("runtime:  jvm") && s.contains("spectra jvm 321"), "{s}");
    }

    // Go: TestRunRuntimeAcceptsAttachVerb (the verb itself is covered by the contract cases).
    #[test]
    fn classifies_node() {
        let s = text(Process { pid: 9, command: "node".into(), executable_path: "/usr/local/bin/node".into(), ..Process::default() });
        assert!(s.contains("runtime:  node"), "{s}");
    }

    // Go: TestRunRuntimeInvalidArgs and TestRunRuntimeMissingProcess.
    #[test]
    fn invalid_args_exit_2_before_collecting() {
        let ctx = Ctx { runner: Arc::new(spectra_base::proc::FakeRunner::new()), ..Ctx::system("test") };
        for args in [&[][..], &["notapid"], &["0"], &["1", "2"]] {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let mut cli = Cli::new(&ctx, false, &mut out, &mut err);
            assert_eq!(run(&mut cli, &args), 2, "{args:?}");
        }
    }

    // Go: TestRunRuntimeJSON.
    #[test]
    fn json_has_runtime_and_capabilities() {
        let r = classify(
            &Process { pid: 5, command: "server".into(), executable_path: "/opt/server".into(), ..Process::default() },
            &FixedProbes::default(),
            Kind::Darwin,
        );
        let json = String::from_utf8(Encoder { indent: true, escape_html: true }.encode_to_vec(&r).expect("json")).expect("utf8");
        assert!(json.contains("\"runtime\": \"native\"") && json.contains("\"capabilities\""), "{json}");
    }
}

#[cfg(test)]
mod bun_tests {
    use std::io;
    use std::path::{Path, PathBuf};

    use spectra_base::fs::{DirEntry, FileInfo, FileType, Fs};
    use spectra_base::hostos::Kind;
    use spectra_base::proc::FakeRunner;

    use super::*;

    /// One regular file.
    struct OneFile(&'static str, Vec<u8>);

    impl Fs for OneFile {
        fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
            if path == Path::new(self.0) { Ok(self.1.clone()) } else { Err(io::Error::from_raw_os_error(2)) }
        }
        fn read_dir(&self, _: &Path) -> io::Result<Vec<DirEntry>> {
            Err(io::Error::from_raw_os_error(2))
        }
        fn metadata(&self, path: &Path) -> io::Result<FileInfo> {
            self.symlink_metadata(path)
        }
        fn symlink_metadata(&self, path: &Path) -> io::Result<FileInfo> {
            if path != Path::new(self.0) {
                return Err(io::Error::from_raw_os_error(2));
            }
            Ok(FileInfo {
                file_type: FileType::File,
                len: self.1.len() as u64,
                mode: 0o755,
                modified: None,
                dev: 0,
                ino: 1,
                ctime: None,
                nlink: 1,
                blocks: 0,
                uid: 0,
            })
        }
        fn read_link(&self, _: &Path) -> io::Result<PathBuf> {
            Err(io::Error::from_raw_os_error(2))
        }
    }

    /// A minimal 64-bit little-endian ELF with one PROGBITS section named `.bun`.
    fn elf_with_bun_section() -> Vec<u8> {
        let shstr = b"\0.bun\0.shstrtab\0";
        let (data_off, shstr_off) = (64usize, 64 + 2);
        let shoff = (shstr_off + shstr.len()).next_multiple_of(8);
        let mut out = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        out.extend_from_slice(&[2, 0, 62, 0]);
        out.extend_from_slice(&1u32.to_le_bytes());
        for v in [0u64, 0, shoff as u64] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        for v in [64u16, 56, 0, 64, 3, 2] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(b"js");
        out.extend_from_slice(shstr);
        out.resize(shoff, 0);
        out.extend_from_slice(&[0u8; 64]);
        for (name, typ, off, size) in [(1u32, 1u32, data_off, 2usize), (6, 3, shstr_off, shstr.len())] {
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&typ.to_le_bytes());
            for v in [2u64, 0, off as u64, size as u64] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            out.extend_from_slice(&[0u8; 8]);
            out.extend_from_slice(&1u64.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
        }
        out
    }

    /// A minimal 64-bit little-endian arm64 Mach-O with one empty `__BUN` segment.
    fn macho_with_bun_segment() -> Vec<u8> {
        let mut out = Vec::new();
        for v in [0xfeed_facfu32, 0x0100_000c, 0, 2, 1, 72, 0, 0] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&0x19u32.to_le_bytes());
        out.extend_from_slice(&72u32.to_le_bytes());
        let mut name = [0u8; 16];
        name[..5].copy_from_slice(b"__BUN");
        out.extend_from_slice(&name);
        out.extend_from_slice(&[0u8; 32]);
        out.extend_from_slice(&[0u8; 16]);
        out
    }

    fn signing_calls(runner: &FakeRunner) -> Vec<String> {
        runner.calls().into_iter().map(|c| c.name).filter(|n| n.ends_with("codesign") || n.ends_with("spctl")).collect()
    }

    // #1060: answering "is this bun" reads only the executable; it never runs codesign, which the
    // full classifier does on Darwin.
    #[test]
    fn bun_binary_runs_no_codesign_on_darwin() {
        let runner = Arc::new(FakeRunner::new());
        let ctx = Ctx {
            os: Kind::Darwin,
            runner: Arc::clone(&runner) as Arc<dyn spectra_base::proc::Runner>,
            fs: Arc::new(OneFile("/opt/app/App", macho_with_bun_segment())),
            ..Ctx::system("test")
        };
        let probes = CliProbes {
            host: HostProbes { fs: Arc::clone(&ctx.fs), env: Arc::clone(&ctx.env) },
            classifier: crate::process::classifier(&ctx, Kind::Darwin),
        };
        assert!(probes.bun_binary("/opt/app/App"));
        assert!(!probes.bun_binary("/nonexistent"));
        assert_eq!(signing_calls(&runner), Vec::<String>::new());
        // The full classifier does sign, so the probe above really skipped that step.
        let input = spectra_host::classify::Input { executable_path: "/opt/app/App".into(), ..Default::default() };
        let _ = probes.classifier.classify(&[input], &|_| Vec::new(), &spectra_base::proc::CancelToken::default());
        assert!(!signing_calls(&runner).is_empty(), "{:?}", runner.calls());
    }

    // #1060: on macOS `runtime` keeps the pre-#1018 rules, which have no bun verdict.
    #[test]
    fn bun_macho_is_native_on_darwin() {
        let runner = Arc::new(FakeRunner::new());
        let ctx = Ctx {
            os: Kind::Darwin,
            runner: Arc::clone(&runner) as Arc<dyn spectra_base::proc::Runner>,
            fs: Arc::new(OneFile("/opt/app/App", macho_with_bun_segment())),
            ..Ctx::system("test")
        };
        let probes = CliProbes {
            host: HostProbes { fs: Arc::clone(&ctx.fs), env: Arc::clone(&ctx.env) },
            classifier: crate::process::classifier(&ctx, Kind::Darwin),
        };
        let p = Process { pid: 811, command: "App".into(), executable_path: "/opt/app/App".into(), command_line: "/opt/app/App".into() };
        assert_eq!(attach::classify(&p, &probes, Kind::Darwin).runtime, "native");
        assert_eq!(signing_calls(&runner), Vec::<String>::new());
    }

    // #1018: `runtime` asks the same classifier as `process --classify`, so an ELF with a `.bun`
    // section is bun, not native.
    #[test]
    fn bun_elf_is_bun_like_process_classify() {
        let ctx = Ctx { os: Kind::Linux, fs: Arc::new(OneFile("/opt/app", elf_with_bun_section())), ..Ctx::system("test") };
        let probes = CliProbes {
            host: HostProbes { fs: Arc::clone(&ctx.fs), env: Arc::clone(&ctx.env) },
            classifier: crate::process::classifier(&ctx, Kind::Linux),
        };
        let p = Process { pid: 810, command: "app".into(), executable_path: "/opt/app".into(), command_line: "/opt/app".into() };
        assert_eq!(attach::classify(&p, &probes, Kind::Linux).runtime, "bun");
        assert!(!probes.bun_binary(""));
        assert!(!probes.bun_binary("/nonexistent"));
    }
}
