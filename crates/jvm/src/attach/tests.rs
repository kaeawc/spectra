//! Go's `runtimeattach_test.go`.

use spectra_base::env::MapEnv;
use spectra_base::hostos::Kind;

use super::*;
use crate::testfs::MapFs;

struct Probe {
    go: bool,
    dotnet: bool,
}

impl Probes for Probe {
    fn go_binary(&self, _: &str) -> bool {
        self.go
    }

    fn dotnet_socket(&self, _: i64) -> bool {
        self.dotnet
    }
}

const NONE: Probe = Probe { go: false, dotnet: false };

fn proc(exe: &str, cmdline: &str) -> Process {
    Process { executable_path: exe.into(), command_line: cmdline.into(), ..Process::default() }
}

#[test]
fn classify_runtimes() {
    let go = Probe { go: true, dotnet: false };
    let dotnet = Probe { go: false, dotnet: true };
    let cases: Vec<(&str, Process, &Probe, &str)> = vec![
        ("java exe + flags", proc("/usr/bin/java", "java -Xmx2g -jar app.jar"), &NONE, RUNTIME_JVM),
        ("jdk path", proc("/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home/bin/java", ""), &NONE, RUNTIME_JVM),
        ("electron renderer", proc("/Applications/Foo.app/Contents/MacOS/Foo", "Foo --type=renderer"), &NONE, RUNTIME_ELECTRON),
        (
            "electron framework",
            proc("/Applications/Foo.app/Contents/Frameworks/Electron Framework.framework/Electron", ""),
            &NONE,
            RUNTIME_ELECTRON,
        ),
        (
            "electron utility child",
            proc(
                "/Applications/Foo.app/Contents/MacOS/Foo Helper",
                "Foo Helper --type=utility --utility-sub-type=network.mojom.NetworkService",
            ),
            &NONE,
            RUNTIME_ELECTRON,
        ),
        ("node exe", proc("/usr/local/bin/node", "node server.js"), &NONE, RUNTIME_NODE),
        ("node inspect", proc("/opt/x", "x --inspect=9229"), &NONE, RUNTIME_NODE),
        ("dotnet exe", proc("/usr/local/share/dotnet/dotnet", "dotnet App.dll"), &NONE, RUNTIME_DOTNET),
        ("dotnet socket", Process { pid: 42, ..proc("/opt/app/App", "") }, &dotnet, RUNTIME_DOTNET),
        ("python", proc("/usr/bin/python3.11", "python3 run.py"), &NONE, RUNTIME_PYTHON),
        ("go binary", proc("/opt/svc/server", ""), &go, RUNTIME_GO),
        ("native", proc("/bin/zsh", "-zsh"), &NONE, RUNTIME_NATIVE),
    ];
    for (name, p, probe, want) in cases {
        let got = classify(&p, probe, Kind::Darwin);
        assert_eq!(got.runtime, want, "{name}: evidence {:?}", got.evidence);
        assert!(!got.evidence.is_empty(), "{name}: expected evidence");
    }
}

#[test]
fn dotnet_socket_wins_over_go_binary() {
    let got = classify(&Process { pid: 7, ..proc("/x", "") }, &Probe { go: true, dotnet: true }, Kind::Darwin);
    assert_eq!(got.runtime, RUNTIME_DOTNET);
}

#[test]
fn capabilities_always_include_sample_last() {
    for r in [RUNTIME_JVM, RUNTIME_NODE, RUNTIME_ELECTRON, RUNTIME_GO, RUNTIME_DOTNET, RUNTIME_PYTHON, RUNTIME_NATIVE] {
        let caps = capabilities(r, 1234, Kind::Darwin);
        assert!(!caps.is_empty(), "{r}: no capabilities");
        assert_eq!(caps.last().map(|c| c.how.as_str()), Some("spectra sample 1234"), "{r}");
    }
}

#[test]
fn capabilities_route_jvm_and_electron() {
    assert!(capabilities(RUNTIME_JVM, 5, Kind::Darwin)[0].how.starts_with("spectra jvm "));
    assert_eq!(capabilities(RUNTIME_ELECTRON, 5, Kind::Darwin)[0].how, "spectra web processes");
}

#[test]
fn host_probes_find_the_dotnet_socket_in_tmpdir() {
    let fs = MapFs::new([
        ("/var/t/dotnet-diagnostic-42-1234-socket", &b""[..]),
        ("/var/t/dotnet-diagnostic-43--socket", b""),
        ("/tmp/dotnet-diagnostic-44-1-socket", b""),
    ]);
    let probes =
        HostProbes { fs: Arc::new(fs), env: Arc::new(MapEnv([("TMPDIR".to_string(), "/var/t/".to_string())].into_iter().collect())) };
    assert!(probes.dotnet_socket(42));
    assert!(probes.dotnet_socket(43), "Go's * matches an empty run");
    assert!(!probes.dotnet_socket(4));
    assert!(!probes.dotnet_socket(44), "TMPDIR replaces /tmp");
    assert!(!probes.go_binary("/var/t/dotnet-diagnostic-42-1234-socket"));
    assert!(!probes.go_binary(""));
    let probes = HostProbes { fs: probes.fs, env: Arc::new(MapEnv::default()) };
    assert!(probes.dotnet_socket(44), "no TMPDIR means /tmp");
}

// #1018: arguments are not evidence. A shell whose script text mentions a runtime is a shell.
#[test]
fn shell_command_line_is_not_a_runtime() {
    for (exe, cmdline) in [
        ("/usr/bin/bash", "bash -c sleep 30; sleep 1 # java -jar x.jar"),
        ("/usr/bin/bash", "bash -c python3 run.py -XX:+Foo --inspect --type=renderer"),
        ("/bin/zsh", "-zsh"),
    ] {
        let got = classify(&proc(exe, cmdline), &NONE, Kind::Linux);
        assert_eq!(got.runtime, RUNTIME_NATIVE, "{cmdline}: {}", got.evidence);
    }
}

#[test]
fn argv0_names_the_runtime_when_exe_is_unknown() {
    let got = classify(&proc("", "java -Xmx1g -jar app.jar"), &NONE, Kind::Linux);
    assert_eq!(got.runtime, RUNTIME_JVM);
}

#[test]
fn bun_compiled_executable_is_bun() {
    struct Bun;
    impl Probes for Bun {
        fn go_binary(&self, _: &str) -> bool {
            true
        }
        fn dotnet_socket(&self, _: i64) -> bool {
            false
        }
        fn bun_binary(&self, p: &str) -> bool {
            p == "/opt/app"
        }
    }
    assert_eq!(classify(&proc("/opt/app", "/opt/app"), &Bun, Kind::Linux).runtime, RUNTIME_BUN);
}

#[test]
fn macos_only_advice_is_gated_to_darwin() {
    let mac = capabilities(RUNTIME_NATIVE, 9, Kind::Darwin);
    assert_eq!(mac[0].how, "lldb -p 9  (or spindump for a whole-system stack)");
    assert_eq!(mac[1].how, "spectra sample 9");
    for c in capabilities(RUNTIME_NATIVE, 9, Kind::Linux) {
        assert!(!c.how.contains("lldb") && !c.how.contains("spindump") && !c.how.contains("spectra sample"), "{}", c.how);
    }
}

// #1060: macOS keeps the pre-#1018 command-line rules; the exe/argv[0] rules are Linux-only.
#[test]
fn darwin_keeps_command_line_rules() {
    let bun = FixedProbes { bun_binaries: vec!["/opt/app/App".into()], ..FixedProbes::default() };
    let cases: Vec<(&str, Process, &dyn Probes, &str, &str)> = vec![
        // A shell whose script mentions a runtime.
        ("shell java", proc("/bin/bash", "bash -c sleep 1 # java -jar x.jar"), &NONE, RUNTIME_JVM, RUNTIME_NATIVE),
        ("shell python", proc("/bin/zsh", "zsh -c python3 run.py"), &NONE, RUNTIME_PYTHON, RUNTIME_NATIVE),
        // A JVM whose exe is not `java` but whose argv carries JVM flags.
        ("jvm flags", proc("/opt/idea/bin/idea", "idea -XX:+UseG1GC -Xmx2g"), &NONE, RUNTIME_JVM, RUNTIME_NATIVE),
        ("jar flag", proc("/opt/tool/launcher", "launcher -jar tool.jar"), &NONE, RUNTIME_JVM, RUNTIME_NATIVE),
        // A bun compiled executable.
        ("bun binary", proc("/opt/app/App", "/opt/app/App"), &bun, RUNTIME_NATIVE, RUNTIME_BUN),
        // "electron" only in argv.
        ("electron argv", proc("/opt/app/App", "App /opt/app/node_modules/electron/cli.js"), &NONE, RUNTIME_ELECTRON, RUNTIME_NATIVE),
    ];
    for (name, p, probe, darwin, linux) in cases {
        assert_eq!(classify(&p, probe, Kind::Darwin).runtime, darwin, "{name} on darwin");
        assert_eq!(classify(&p, probe, Kind::Linux).runtime, linux, "{name} on linux");
    }
}

// #1060: macOS Mono runs as mono-sgen64; the 64/32-bit names count on both OSes, by name only.
#[test]
fn mono_variants_are_dotnet() {
    for os in [Kind::Darwin, Kind::Linux] {
        for exe in ["mono", "mono64", "mono-sgen", "mono-sgen32", "mono-sgen64"] {
            let path = format!("/Library/Frameworks/Mono.framework/Versions/6.12.0/bin/{exe}");
            let got = classify(&Process { command: exe.into(), ..proc(&path, &format!("{exe} App.exe")) }, &NONE, os);
            assert_eq!(got.runtime, RUNTIME_DOTNET, "{exe} on {os:?}");
        }
        let got = classify(
            &Process { command: "monodevelop-helper".into(), ..proc("/opt/bin/monodevelop-helper", "monodevelop-helper") },
            &NONE,
            os,
        );
        assert_eq!(got.runtime, RUNTIME_NATIVE, "monodevelop-helper on {os:?}");
    }
}
