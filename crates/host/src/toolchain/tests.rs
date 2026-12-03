//! Go's `internal/toolchain` tests, on real temporary trees through [`OsFs`].
#![allow(clippy::disallowed_methods)] // fixtures are written with std::fs

use spectra_base::env::MapEnv;
use spectra_base::fs::{OsFs, RootedFs};
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, match_exact};
use std::os::unix::fs::PermissionsExt;

use super::*;

fn mkdir(p: &str) {
    std::fs::create_dir_all(p).expect("mkdir");
}

fn write(p: &str, content: &str, mode: u32) {
    mkdir(&gopath::dir(p));
    std::fs::write(p, content).expect("write");
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

fn tmp(name: &str) -> String {
    crate::process::test_dir(&format!("toolchain-{name}")).to_string_lossy().into_owned()
}

fn make_jdk(dir: &str, name: &str, version: &str, runtime: &str, vendor: &str) -> String {
    let home = gopath::join(&[dir, name]);
    write(
        &gopath::join(&[&home, "release"]),
        &format!("JAVA_VERSION=\"{version}\"\nJAVA_RUNTIME_VERSION=\"{runtime}\"\nIMPLEMENTOR=\"{vendor}\"\n"),
        0o644,
    );
    home
}

/// Resolved seams over the real filesystem with `runner` and `env`, rooted at `home`.
fn with<R>(home: &str, runner: &FakeRunner, env: &MapEnv, cellars: Vec<String>, f: impl FnOnce(&Resolved<'_>) -> R) -> R {
    let s = Seams { os: Kind::Darwin, arch: "arm64", runner, env, fs: &OsFs };
    let opts = CollectOptions {
        home: home.to_string(),
        brew_cellars: if cellars.is_empty() { vec![gopath::join(&[home, "cellar"])] } else { cellars },
        system_jvm_root: gopath::join(&[home, "nope"]),
        user_jvm_root: gopath::join(&[home, "nope2"]),
    };
    f(&resolve(&s, &opts))
}

const BREW_INFO: &str = r#"{"formulae": [
  {"name": "openjdk@21", "full_name": "openjdk@21", "tap": "homebrew/core", "deprecated": false, "pinned": false, "installed": [{"version": "21.0.6", "installed_on_request": true}]},
  {"name": "node", "full_name": "node", "tap": "homebrew/core", "pinned": true, "installed": [{"version": "22.1.0"}]},
  {"name": "old-formula", "full_name": "old-formula", "tap": "homebrew/core", "deprecated": true, "installed": [{"version": "1.0.0"}]}
]}"#;

fn brew_runner(formulae: &str, casks: Option<&str>, taps: Option<&str>) -> FakeRunner {
    let r = FakeRunner::new();
    r.on_stdout(match_exact("brew", &["info", "--json=v2", "--installed"]), formulae);
    if let Some(c) = casks {
        r.on_stdout(match_exact("brew", &["list", "--cask", "--versions"]), c);
    }
    if let Some(t) = taps {
        r.on_stdout(match_exact("brew", &["tap"]), t);
    }
    r
}

// Go: TestDiscoverBrewFormulae, TestDiscoverBrewCasks, TestDiscoverBrewTaps.
#[test]
fn discover_brew() {
    let runner =
        brew_runner(BREW_INFO, Some("slack 4.39.95\nvisual-studio-code 1.89.0\n"), Some("homebrew/core\nhomebrew/cask\nkaeawc/tap\n"));
    let inv = with("/nonexistent", &runner, &MapEnv::default(), vec![], brew::discover);
    assert_eq!(inv.formulae.len(), 3);
    assert_eq!((inv.formulae[0].version.as_str(), inv.formulae[0].installed_via.as_str()), ("21.0.6", "core"));
    assert!(inv.formulae[1].pinned && inv.formulae[2].deprecated);
    assert_eq!(inv.casks[0], BrewCask { name: "slack".into(), version: "4.39.95".into() });
    assert_eq!(inv.casks.len(), 2);
    assert_eq!(inv.taps.len(), 3);
    let inv = with("/nonexistent", &brew_runner(r#"{"formulae":[]}"#, None, None), &MapEnv::default(), vec![], brew::discover);
    assert!(inv.formulae.is_empty() && inv.casks.is_empty() && inv.taps.is_empty());
}

// Go: TestDiscoverBrewCommandFails.
#[test]
fn discover_brew_command_fails() {
    let inv = with("/nonexistent", &FakeRunner::new(), &MapEnv::default(), vec![], brew::discover);
    assert_eq!(inv, BrewInventory::default());
}

#[test]
fn brew_formula_taps_and_bad_json() {
    let f = parse_brew_formulae(br#"{"formulae":[{"name":"a","full_name":"u/t/a","tap":"","installed":[]},{"name":"b","tap":"u/t"}]}"#);
    assert_eq!(f.iter().map(|x| x.installed_via.as_str()).collect::<Vec<_>>(), ["tap", "tap"]);
    assert_eq!(f[0].version, "");
    assert!(parse_brew_formulae(b"not json").is_empty());
    assert_eq!(parse_brew_casks(b"\n firefox \n"), [BrewCask { name: "firefox".into(), version: String::new() }]);
}

// Go: TestWithDefaultsLinux.
#[test]
fn with_defaults_linux() {
    let (runner, env) = (FakeRunner::new(), MapEnv::default());
    let s = Seams { os: Kind::Linux, arch: "amd64", runner: &runner, env: &env, fs: &OsFs };
    let r = resolve(&s, &CollectOptions { home: "/home/u".into(), ..CollectOptions::default() });
    assert_eq!(r.brew_cellars, ["/home/linuxbrew/.linuxbrew/Cellar", "/home/u/.linuxbrew/Cellar"]);
    assert_eq!(r.system_jvm_root, "/usr/lib/jvm");
    assert_eq!(r.user_jvm_root, "");
    let s = Seams { os: Kind::Darwin, ..s };
    let env = MapEnv::new([("HOME", "/Users/u")]);
    let r = resolve(&Seams { env: &env, ..s }, &CollectOptions::default());
    assert_eq!((r.home.as_str(), r.user_jvm_root.as_str()), ("/Users/u", "/Users/u/Library/Java/JavaVirtualMachines"));
    assert_eq!(r.brew_cellars, ["/opt/homebrew/Cellar", "/usr/local/Cellar"]);
}

// Go: TestCollectIntegration.
#[test]
fn collect_integration() {
    let home = tmp("collect");
    make_jdk(&gopath::join(&[&home, ".sdkman", "candidates", "java"]), "21.0.6-tem", "21.0.6", "21.0.6+7-LTS", "Eclipse Adoptium");
    mkdir(&gopath::join(&[&home, ".nvm", "versions", "node", "v22.1.0"]));
    mkdir(&gopath::join(&[&home, ".rustup", "toolchains", "stable-aarch64-apple-darwin"]));
    write(&gopath::join(&[&home, ".jenv", "bin", "jenv"]), "", 0o755);
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("brew", &["info", "--json=v2", "--installed"]), r#"{"formulae":[]}"#);
    runner.on_stdout(match_exact("which", &["java"]), format!("{home}/.jenv/shims/java\n"));
    let (env, fs) = (MapEnv::default(), OsFs);
    let s = Seams { os: Kind::Darwin, arch: "arm64", runner: &runner, env: &env, fs: &fs };
    let opts = CollectOptions {
        home: home.clone(),
        brew_cellars: vec![gopath::join(&[&home, "cellar"])],
        system_jvm_root: gopath::join(&[&home, "nope"]),
        user_jvm_root: gopath::join(&[&home, "nope2"]),
    };
    let tc = collect(&s, &opts);
    assert_eq!((tc.jdks.len(), tc.node.len(), tc.rust.len()), (1, 1, 1));
    assert_eq!(tc.active_jvm_manager, "jenv");
    // Go: TestCollectJDKsOnly.
    let jdks = collect_jdks(&s, &opts);
    assert_eq!(jdks.len(), 1);
    assert_eq!(jdks[0].source, "sdkman");
}

// Go: TestCollectEnv* (shell, PATH, JAVA_HOME, proxies, empty).
#[test]
fn collect_env() {
    let env = MapEnv::new([
        ("SHELL", "/bin/zsh"),
        ("PATH", "/usr/bin:/usr/local/bin:/usr/bin"),
        ("JAVA_HOME", "/usr/local/opt/openjdk@21"),
        ("HTTPS_PROXY", "http://proxy.example.com:8080"),
        ("https_proxy", "http://lower"),
        ("NO_PROXY", "localhost,127.0.0.1"),
        ("all_proxy", ""),
    ]);
    let snap = env::collect(&env);
    assert_eq!(snap.shell, "zsh");
    assert_eq!(snap.path_dirs, ["/usr/bin", "/usr/local/bin"]);
    assert_eq!(snap.java_home, "/usr/local/opt/openjdk@21");
    assert_eq!(snap.proxy_env_vars.get("https_proxy").map(String::as_str), Some("http://proxy.example.com:8080"));
    assert_eq!(snap.proxy_env_vars.get("no_proxy").map(String::as_str), Some("localhost,127.0.0.1"));
    assert_eq!(snap.proxy_env_vars.len(), 2);
    let snap = env::collect(&MapEnv::new([("PATH", ""), ("SHELL", "/bin/bash")]));
    assert!(snap.path_dirs.is_empty() && snap.proxy_env_vars.is_empty());
    assert_eq!(snap.shell, "bash");
    assert_eq!(env::collect(&MapEnv::new([("SHELL", "fish")])).shell, "fish");
}

// Go: TestParseJDKHome, TestParseJDKHomeLegacy, TestParseJDKHomeMalformedVersion.
#[test]
fn parse_jdk_release_versions() {
    let j =
        parse_jdk_release(b"JAVA_VERSION=\"21.0.6\"\nJAVA_RUNTIME_VERSION=\"21.0.6+7-LTS\"\nIMPLEMENTOR=\"Eclipse Adoptium\"\n", "sdkman")
            .expect("jdk");
    assert_eq!((j.version_major, j.version_minor, j.version_patch), (21, 0, 6));
    assert_eq!((j.vendor.as_str(), j.release_string.as_str(), j.source.as_str()), ("Eclipse Adoptium", "21.0.6+7-LTS", "sdkman"));
    let j = parse_jdk_release(b"JAVA_VERSION=\"1.8.0_392\"\n", "brew").expect("jdk8");
    assert_eq!((j.version_major, j.version_minor, j.version_patch), (8, 8, 0));
    assert!(parse_jdk_release(b"JAVA_VERSION=\"---\"\n", "manual").is_none());
    let j = parse_jdk_release(b"JAVA_VERSION=\"21.0._\"\n", "manual").expect("underscore patch");
    assert_eq!((j.version_major, j.version_minor, j.version_patch), (21, 0, 0));
    let j = parse_jdk_release(b"JAVA_RUNTIME_VERSION=\"23.0.1+11\"\r\n", "mise").expect("runtime only");
    assert_eq!((j.version_major, j.release_string.as_str()), (23, "23.0.1+11"));
    let j = parse_jdk_release(b"JAVA_VERSION=\"99999999999999999999.x\"\n", "m").expect("huge");
    assert_eq!((j.version_major, j.version_minor), (i64::MAX, 0));
    assert!(parse_jdk_release(b"", "manual").is_none());
    assert_eq!(sanitize("Azul Systems, Inc."), "Azul-Systems--Inc-");
    assert_eq!(sanitize("Jé"), "J-");
}

// Go: TestParseJDKHomeMissingRelease, TestDiscoverJDKsFromFakeSDKMAN, TestDiscoverJDKsDedup.
#[test]
fn discover_jdks_sdkman() {
    let home = tmp("sdkman");
    mkdir(&gopath::join(&[&home, ".sdkman", "candidates", "java", "empty"]));
    let base = gopath::join(&[&home, ".sdkman", "candidates", "java"]);
    make_jdk(&base, "21.0.6-tem", "21.0.6", "21.0.6+7-LTS", "Eclipse Adoptium");
    make_jdk(&base, "17.0.10-zulu", "17.0.10", "17.0.10+7", "Azul Systems");
    let env = MapEnv::new([("JAVA_HOME", base.as_str())]);
    let jdks = with(&home, &FakeRunner::new(), &env, vec![], jdk::discover);
    assert_eq!(jdks.len(), 2);
    assert_eq!(jdks[0].install_id, "sdkman-Azul-Systems-17.0.10");
    assert!(jdks.iter().all(|j| j.is_active_java_home));
    assert_eq!(with(&home, &FakeRunner::new(), &env, vec![], jdk::discover), jdks);
}

// Go: TestDiscoverJDKsSystemVirtualMachines.
#[test]
fn discover_jdks_system() {
    let sys = tmp("sysjvm");
    write(
        &gopath::join(&[&sys, "temurin-21.jdk", "Contents", "Home", "release"]),
        "JAVA_VERSION=\"21.0.7\"\nIMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_RUNTIME_VERSION=\"21.0.7+6-LTS\"\n",
        0o644,
    );
    let home = tmp("sysjvm-home");
    let (runner, env) = (FakeRunner::new(), MapEnv::default());
    let s = Seams { os: Kind::Darwin, arch: "arm64", runner: &runner, env: &env, fs: &OsFs };
    let opts =
        CollectOptions { home: home.clone(), brew_cellars: vec!["/nonexistent/Cellar".into()], system_jvm_root: sys, user_jvm_root: home };
    let jdks = collect_jdks(&s, &opts);
    assert_eq!(jdks.len(), 1);
    assert_eq!((jdks[0].source.as_str(), jdks[0].version_major), ("system", 21));
    assert!(jdks[0].path.ends_with("/temurin-21.jdk/Contents/Home"));
}

// Go: TestDiscoverNodeFromNVM, TestDiscoverNodeFromMultipleManagers.
#[test]
fn discover_node_managers() {
    let home = tmp("node");
    mkdir(&gopath::join(&[&home, ".nvm", "versions", "node", "v18.20.4"]));
    mkdir(&gopath::join(&[&home, ".nvm", "versions", "node", "v22.1.0"]));
    mkdir(&gopath::join(&[&home, ".fnm", "node-versions", "v20.0.0"]));
    mkdir(&gopath::join(&[&home, ".local", "share", "mise", "installs", "node", "22.1.0"]));
    let installs = with(&home, &FakeRunner::new(), &MapEnv::default(), vec![], runtime::discover_node);
    let sources: Vec<&str> = installs.iter().map(|i| i.source.as_str()).collect();
    assert_eq!(sources, ["nvm", "nvm", "fnm", "mise"]);
}

// Go: TestDiscoverNodeMarksActiveFromInjectedRunner, TestDiscoverNodeUsesExecutableVersionOutput.
#[test]
fn discover_node_active_and_probe() {
    let home = tmp("node-active");
    let active = gopath::join(&[&home, ".nvm", "versions", "node", "v22.1.0", "bin", "node"]);
    mkdir(&gopath::dir(&active));
    let probe = gopath::join(&[&home, ".nvm", "versions", "node", "current", "bin", "node"]);
    write(&probe, "#!/bin/sh\n", 0o755);
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("which", &["node"]), format!("{active}\n"));
    runner.on_stdout(match_exact(&probe, &["--version"]), "v22.1.1\n");
    let installs = with(&home, &runner, &MapEnv::default(), vec![], runtime::discover_node);
    assert_eq!(installs.len(), 2);
    assert_eq!((installs[0].version.as_str(), installs[0].active), ("v22.1.1", false));
    assert_eq!((installs[1].version.as_str(), installs[1].active), ("v22.1.0", true));
}

// Go: TestDiscoverRustToolchains, TestRustChannel.
#[test]
fn discover_rust_toolchains() {
    let home = tmp("rust");
    for t in ["stable-aarch64-apple-darwin", "nightly-2025-03-01-aarch64-apple-darwin", "beta-aarch64-apple-darwin"] {
        mkdir(&gopath::join(&[&home, ".rustup", "toolchains", t]));
    }
    write(&gopath::join(&[&home, ".rustup", "settings.toml"]), "default_toolchain = \"stable-aarch64-apple-darwin\"\n", 0o644);
    let chains = runtime::discover_rust(&OsFs, &home);
    assert_eq!(chains.len(), 3);
    let stable = chains.iter().find(|c| c.channel == "stable").expect("stable");
    assert!(stable.default);
    assert!(chains.iter().any(|c| c.channel == "nightly"));
    for (name, want) in [
        ("stable-aarch64-apple-darwin", "stable"),
        ("nightly-2025-03-01-aarch64-apple-darwin", "nightly"),
        ("beta-aarch64-apple-darwin", "beta"),
        ("1.78.0-aarch64-apple-darwin", "custom"),
    ] {
        assert_eq!(rust_channel(name), want, "{name}");
    }
}

// Go: TestDiscoverPythonFromPyenv, TestDiscoverGoFromGoenv, TestDiscoverRubyFromRbenv.
#[test]
fn discover_python_go_ruby_managers() {
    let home = tmp("pgr");
    for v in ["3.12.3", "3.11.9"] {
        mkdir(&gopath::join(&[&home, ".pyenv", "versions", v]));
    }
    for v in ["1.22.3", "1.23.0"] {
        mkdir(&gopath::join(&[&home, ".goenv", "versions", v]));
    }
    mkdir(&gopath::join(&[&home, ".asdf", "installs", "golang", "1.21.0"]));
    mkdir(&gopath::join(&[&home, ".rbenv", "versions", "3.3.0"]));
    let (runner, env) = (FakeRunner::new(), MapEnv::default());
    let count = |v: &[RuntimeInstall], s: &str| v.iter().filter(|i| i.source == s).count();
    assert_eq!(count(&with(&home, &runner, &env, vec![], runtime::discover_python), "pyenv"), 2);
    let go = with(&home, &runner, &env, vec![], runtime::discover_go);
    assert_eq!(count(&go, "goenv"), 2);
    assert!(go.iter().any(|i| i.path.ends_with("/packages/pkg/tool/darwin_arm64/go")));
    assert_eq!(count(&with(&home, &runner, &env, vec![], runtime::discover_ruby), "rbenv"), 1);
}

// Go: TestDiscoverJVMManagers{None,SDKMan,Mise,Multiple}.
#[test]
fn discover_jvm_managers() {
    let home = tmp("jvm-none");
    assert!(runtime::discover_jvm_managers(&OsFs, &home).is_empty());
    write(&gopath::join(&[&home, ".sdkman", "bin", "sdkman-init.sh"]), "", 0o644);
    assert_eq!(runtime::discover_jvm_managers(&OsFs, &home), ["sdkman"]);
    let home = tmp("jvm-mise");
    mkdir(&gopath::join(&[&home, ".local", "share", "mise"]));
    assert_eq!(runtime::discover_jvm_managers(&OsFs, &home), ["mise"]);
    let home = tmp("jvm-multi");
    write(&gopath::join(&[&home, ".asdf", "bin", "asdf"]), "", 0o755);
    write(&gopath::join(&[&home, ".jenv", "bin", "jenv"]), "", 0o755);
    assert_eq!(runtime::discover_jvm_managers(&OsFs, &home), ["asdf", "jenv"]);
}

// Go: TestDiscoverActiveJVMManagerFromJenvShim, TestDiscoverActiveJVMManagerIgnoresSystemJava.
#[test]
fn discover_active_jvm_manager() {
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("which", &["java"]), "/h/.jenv/shims/java\n");
    assert_eq!(with("/h", &runner, &MapEnv::default(), vec![], runtime::discover_active_jvm_manager), "jenv");
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("which", &["java"]), "/usr/bin/java\n");
    assert_eq!(with("/h", &runner, &MapEnv::default(), vec![], runtime::discover_active_jvm_manager), "");
    assert_eq!(with("/h", &FakeRunner::new(), &MapEnv::default(), vec![], runtime::discover_active_jvm_manager), "");
}

fn tools(home: &str, runner: &FakeRunner, env: &MapEnv) -> Vec<BuildTool> {
    with(home, runner, env, vec![gopath::join(&[home, "Cellar"])], runtime::discover_build_tools)
}

// Go: TestDiscoverBuildTools* (none, maven from brew and from mvn, config paths, gradle, bazel,
// make from brew and from xcrun).
#[test]
fn discover_build_tools() {
    let home = tmp("tools");
    let env = MapEnv::default();
    assert!(tools(&home, &FakeRunner::new(), &env).is_empty());
    mkdir(&gopath::join(&[&home, "Cellar", "maven", "3.9.6"]));
    mkdir(&gopath::join(&[&home, "Cellar", "make", "4.4.1"]));
    let t = tools(&home, &FakeRunner::new(), &env);
    assert_eq!(
        t.iter().map(|b| (b.name.as_str(), b.version.as_str(), b.source.as_str())).collect::<Vec<_>>(),
        [("maven", "3.9.6", "brew"), ("make", "4.4.1", "brew")]
    );

    let home = tmp("tools-cmd");
    write(&gopath::join(&[&home, ".m2", "settings.xml"]), "<settings></settings>\n", 0o644);
    write(&gopath::join(&[&home, ".bazelrc"]), "build --color=yes\n", 0o644);
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("mvn", &["-version"]), "Apache Maven 3.9.6\n");
    runner.on_stdout(match_exact("gradle", &["-version"]), "Gradle 8.5\n...");
    runner.on_stdout(match_exact("bazel", &["version"]), "Build label: 7.2.1\n");
    runner.on_stdout(match_exact("xcrun", &["make", "--version"]), "GNU Make 3.81\n");
    let env = MapEnv::new([("GRADLE_USER_HOME", "/h/.gradle-custom")]);
    let t = tools(&home, &runner, &env);
    let row = |n: &str| t.iter().find(|b| b.name == n).cloned().expect(n);
    assert_eq!(
        (row("maven").version, row("maven").source, row("maven").config_path),
        ("3.9.6".into(), "system".into(), format!("{home}/.m2/settings.xml"))
    );
    assert_eq!((row("gradle").version, row("gradle").user_home), ("8.5".into(), "/h/.gradle-custom".into()));
    assert_eq!((row("bazel").version, row("bazel").config_path), ("7.2.1".into(), format!("{home}/.bazelrc")));
    assert_eq!((row("make").version, row("make").source), ("3.81".into(), "system".into()));
}

#[test]
fn version_from_output_matches_go_regexp() {
    for (out, want) in [
        ("Gradle 8.5\n", "8.5"),
        ("v1.2.3.4-rc", "1.2.3.4"),
        ("x 12. 3.4", "3.4"),
        ("1..2 7.0.", "7.0."),
        ("no version", ""),
        ("abc123.456def", "123.456"),
    ] {
        assert_eq!(version_from_output(out.as_bytes()), want, "{out:?}");
    }
}

#[test]
fn lines_trims_and_skips_blanks() {
    assert_eq!(lines(b"  a \n\n b\n"), ["a", "b"]);
    assert!(lines(b"").is_empty());
}

/// Linux seams over a fixture root: absolute paths such as `/usr/bin/node` resolve under `root`.
fn linux<R>(root: &str, os: Kind, runner: &FakeRunner, path: &str, f: impl FnOnce(&Resolved<'_>) -> R) -> R {
    let (env, fs) = (MapEnv::new([("PATH", path), ("HOME", "/home/u")]), RootedFs::new(root));
    let s = Seams { os, arch: "amd64", runner, env: &env, fs: &fs };
    let opts = CollectOptions { home: "/home/u".into(), brew_cellars: vec!["/nope/Cellar".into()], ..CollectOptions::default() };
    f(&resolve(&s, &opts))
}

fn bin(root: &str, path: &str) {
    write(&gopath::join(&[root, path]), "#!/bin/sh\n", 0o755);
}

// F4 (#1015): a system python reports its own version, not "system".
#[test]
fn system_python_version_on_linux() {
    let root = tmp("linux-python");
    bin(&root, "usr/bin/python3");
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("which", &["python3"]), "/usr/bin/python3\n");
    runner.on_stdout(match_exact("/usr/bin/python3", &["--version"]), "Python 3.10.12\n");
    let py = linux(&root, Kind::Linux, &runner, "/usr/bin", runtime::discover_python);
    assert_eq!(py, [RuntimeInstall { version: "3.10.12".into(), source: "system".into(), path: "/usr/bin/python3".into(), active: true }]);
    // A failing probe keeps the old placeholder.
    let py = linux(&root, Kind::Linux, &FakeRunner::new(), "/usr/bin", runtime::discover_python);
    assert_eq!(py[0].version, "system");
}

// macOS output is unchanged: /usr/bin/python3 is a shim there, so it is never run.
#[test]
fn system_python_on_darwin_is_unchanged() {
    let root = tmp("darwin-python");
    bin(&root, "usr/bin/python3");
    bin(&root, "usr/bin/node");
    bin(&root, "usr/bin/ruby");
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("/usr/bin/python3", &["--version"]), "Python 3.9.6\n");
    runner.on_stdout(match_exact("/usr/bin/node", &["--version"]), "v22.1.0\n");
    let py = linux(&root, Kind::Darwin, &runner, "/usr/bin", runtime::discover_python);
    assert_eq!(py.iter().map(|i| i.version.as_str()).collect::<Vec<_>>(), ["system"]);
    assert!(linux(&root, Kind::Darwin, &runner, "/usr/bin", runtime::discover_node).is_empty());
    assert!(linux(&root, Kind::Darwin, &runner, "/usr/bin", runtime::discover_ruby).is_empty());
}

// F4: node and ruby installed in a PATH directory are found.
#[test]
fn path_fallback_node_and_ruby() {
    let root = tmp("linux-path");
    bin(&root, "usr/bin/node");
    bin(&root, "usr/local/bin/ruby");
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("which", &["node"]), "/usr/bin/node\n");
    runner.on_stdout(match_exact("/usr/bin/node", &["--version"]), "v22.23.2\n");
    runner.on_stdout(match_exact("/usr/local/bin/ruby", &["--version"]), "ruby 3.0.2p107 (2021-07-07) [x86_64-linux]\n");
    let path = "/usr/local/bin:/usr/bin:/usr/bin:relative";
    let node = linux(&root, Kind::Linux, &runner, path, runtime::discover_node);
    assert_eq!(node, [RuntimeInstall { version: "v22.23.2".into(), source: "system".into(), path: "/usr/bin/node".into(), active: true }]);
    let ruby = linux(&root, Kind::Linux, &runner, path, runtime::discover_ruby);
    assert_eq!((ruby.len(), ruby[0].version.as_str(), ruby[0].path.as_str()), (1, "3.0.2", "/usr/local/bin/ruby"));
    assert!(!ruby[0].active);
}

// F4: a manager's node is not listed a second time from PATH.
#[test]
fn path_fallback_skips_known_installs() {
    let root = tmp("linux-dedupe");
    bin(&root, "home/u/.nvm/versions/node/v20.0.0/bin/node");
    let path = "/home/u/.nvm/versions/node/v20.0.0/bin";
    let node = linux(&root, Kind::Linux, &FakeRunner::new(), path, runtime::discover_node);
    assert_eq!(node.len(), 1);
    assert_eq!(node[0].source, "nvm");
}

// F4: java on PATH, through the alternatives symlinks, is found when no JDK root lists it.
#[test]
fn path_fallback_java() {
    let root = tmp("linux-java");
    write(&gopath::join(&[&root, "opt/jdk/release"]), "JAVA_VERSION=\"17.0.9\"\nIMPLEMENTOR=\"Eclipse Adoptium\"\n", 0o644);
    bin(&root, "opt/jdk/bin/java");
    mkdir(&gopath::join(&[&root, "usr/bin"]));
    mkdir(&gopath::join(&[&root, "etc/alternatives"]));
    std::os::unix::fs::symlink("/opt/jdk/bin/java", gopath::join(&[&root, "etc/alternatives/java"])).expect("symlink");
    std::os::unix::fs::symlink("/etc/alternatives/java", gopath::join(&[&root, "usr/bin/java"])).expect("symlink");
    let jdks = linux(&root, Kind::Linux, &FakeRunner::new(), "/usr/bin", jdk::discover);
    assert_eq!((jdks.len(), jdks[0].version_major, jdks[0].path.as_str(), jdks[0].source.as_str()), (1, 17, "/opt/jdk", "system"));
    assert!(linux(&root, Kind::Darwin, &FakeRunner::new(), "/usr/bin", jdk::discover).is_empty());
}

// Review threads on #1030: PATH java edge cases.
#[test]
fn path_java_requires_executable() {
    let root = tmp("linux-java-missing");
    write(&gopath::join(&[&root, "opt/custom/release"]), "JAVA_VERSION=\"17.0.9\"\n", 0o644);
    mkdir(&gopath::join(&[&root, "opt/custom/bin"]));
    assert!(linux(&root, Kind::Linux, &FakeRunner::new(), "/opt/custom/bin", jdk::discover).is_empty());
}

#[test]
fn path_java_dedupes_resolved_manager_home() {
    let root = tmp("linux-java-asdf");
    write(&gopath::join(&[&root, "opt/jdk17/release"]), "JAVA_VERSION=\"17.0.9\"\n", 0o644);
    bin(&root, "opt/jdk17/bin/java");
    mkdir(&gopath::join(&[&root, "home/u/.asdf/installs/java"]));
    std::os::unix::fs::symlink("../../../../../opt/jdk17", gopath::join(&[&root, "home/u/.asdf/installs/java/17"])).expect("symlink");
    let jdks = linux(&root, Kind::Linux, &FakeRunner::new(), "/opt/jdk17/bin", jdk::discover);
    assert_eq!((jdks.len(), jdks[0].source.as_str()), (1, "asdf"));
}

#[test]
fn java_home_matches_whole_components() {
    let root = tmp("linux-java-home");
    for d in ["jdk", "jdk-extra"] {
        write(&gopath::join(&[&root, "opt", d, "release"]), "JAVA_VERSION=\"17.0.9\"\n", 0o644);
        bin(&root, &format!("opt/{d}/bin/java"));
    }
    let env = MapEnv::new([("PATH", "/opt/jdk/bin:/opt/jdk-extra/bin"), ("HOME", "/home/u"), ("JAVA_HOME", "/opt/jdk")]);
    let fs = RootedFs::new(&root);
    let runner = FakeRunner::new();
    let s = Seams { os: Kind::Linux, arch: "amd64", runner: &runner, env: &env, fs: &fs };
    let opts = CollectOptions { home: "/home/u".into(), brew_cellars: vec!["/nope/Cellar".into()], ..CollectOptions::default() };
    let jdks = jdk::discover(&resolve(&s, &opts));
    let active: Vec<_> = jdks.iter().map(|j| (j.path.as_str(), j.is_active_java_home)).collect();
    assert_eq!(active, [("/opt/jdk", true), ("/opt/jdk-extra", false)]);
}

// Darwin keeps the literal-home dedupe and string-prefix JAVA_HOME match.
#[test]
fn darwin_jdk_scan_keeps_literal_identity() {
    let home = tmp("darwin-sdkman-current");
    let base = gopath::join(&[&home, ".sdkman", "candidates", "java"]);
    let real = make_jdk(&base, "17.0.10-zulu", "17.0.10", "17.0.10+7", "Azul Systems");
    std::os::unix::fs::symlink(&real, gopath::join(&[&base, "current"])).expect("symlink");
    let run = |java_home: &str| {
        let env = MapEnv::new([("JAVA_HOME", java_home)]);
        with(&home, &FakeRunner::new(), &env, vec![], |r| {
            jdk::discover(r).iter().map(|j| (j.path.clone(), j.is_active_java_home)).collect::<Vec<_>>()
        })
    };
    let current = gopath::join(&[&base, "current"]);
    // Both the real dir and the `current` link are listed; each is judged by its own string.
    let sorted = |mut v: Vec<(String, bool)>| {
        v.sort();
        v
    };
    let mut want = vec![(current.clone(), false), (real.clone(), false)];
    want.sort();
    // A trailing slash is no string prefix of the home, so nothing is active.
    assert_eq!(sorted(run(&format!("{current}/"))), want);
    let mut want = vec![(current.clone(), true), (real.clone(), false)];
    want.sort();
    assert_eq!(sorted(run(&current)), want);
}

#[test]
fn path_active_is_the_selected_executable() {
    let root = tmp("linux-node-active");
    bin(&root, "opt/bin-extra/node");
    bin(&root, "opt/bin/node");
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("which", &["node"]), "/opt/bin-extra/node\n");
    runner.on_stdout(match_exact("/opt/bin-extra/node", &["--version"]), "v22.1.0\n");
    runner.on_stdout(match_exact("/opt/bin/node", &["--version"]), "v20.1.0\n");
    let node = linux(&root, Kind::Linux, &runner, "/opt/bin-extra:/opt/bin", runtime::discover_node);
    let active: Vec<_> = node.iter().map(|i| (i.path.as_str(), i.active)).collect();
    assert_eq!(active, [("/opt/bin-extra/node", true), ("/opt/bin/node", false)]);
}

// F4: gcc, git and npm join the build tools.
#[test]
fn build_tools_gcc_git_npm() {
    let home = tmp("tools-gcc");
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("gcc", &["--version"]), "gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0\n");
    runner.on_stdout(match_exact("git", &["--version"]), "git version 2.34.1\n");
    runner.on_stdout(match_exact("npm", &["--version"]), "10.9.0\n");
    let linux_tools = |os: Kind| {
        let env = MapEnv::default();
        let s = Seams { os, arch: "amd64", runner: &runner, env: &env, fs: &OsFs };
        let opts = CollectOptions { home: home.clone(), brew_cellars: vec![gopath::join(&[&home, "Cellar"])], ..CollectOptions::default() };
        runtime::discover_build_tools(&resolve(&s, &opts))
    };
    let t = linux_tools(Kind::Linux);
    assert_eq!(
        t.iter().map(|b| (b.name.as_str(), b.version.as_str(), b.source.as_str())).collect::<Vec<_>>(),
        [("gcc", "11.4.0", "system"), ("git", "2.34.1", "system"), ("npm", "10.9.0", "system")]
    );
    // macOS output is unchanged: no gcc/git/npm rows, and none of them run.
    assert!(linux_tools(Kind::Darwin).is_empty());
}

// merged-/usr: /bin is a symlink to usr/bin, so PATH=/usr/bin:/bin lists each binary once.
#[test]
fn path_fallback_dedupes_merged_usr() {
    let root = tmp("linux-merged");
    bin(&root, "usr/bin/node");
    bin(&root, "usr/bin/ruby");
    std::os::unix::fs::symlink("usr/bin", gopath::join(&[&root, "bin"])).expect("symlink");
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("/usr/bin/node", &["--version"]), "v22.1.0\n");
    runner.on_stdout(match_exact("/usr/bin/ruby", &["--version"]), "ruby 3.0.2p107\n");
    let node = linux(&root, Kind::Linux, &runner, "/usr/bin:/bin", runtime::discover_node);
    assert_eq!(node.iter().map(|i| i.path.as_str()).collect::<Vec<_>>(), ["/usr/bin/node"]);
    let ruby = linux(&root, Kind::Linux, &runner, "/usr/bin:/bin", runtime::discover_ruby);
    assert_eq!(ruby.iter().map(|i| i.path.as_str()).collect::<Vec<_>>(), ["/usr/bin/ruby"]);
    // A manager install reached through a symlinked PATH dir is also not repeated.
    bin(&root, "home/u/.nvm/versions/node/v20.0.0/bin/node");
    std::os::unix::fs::symlink("/home/u/.nvm/versions/node/v20.0.0/bin", gopath::join(&[&root, "opt-node"])).expect("symlink");
    let node = linux(&root, Kind::Linux, &FakeRunner::new(), "/opt-node", runtime::discover_node);
    assert_eq!(node.iter().map(|i| i.source.as_str()).collect::<Vec<_>>(), ["nvm"]);
}

// Version-manager shim directories on PATH are not system installs.
#[test]
fn path_fallback_skips_manager_shims() {
    let root = tmp("linux-shims");
    for d in [
        "home/u/.asdf/shims",
        "home/u/.volta/bin",
        "home/u/.local/share/mise/shims",
        "home/u/.local/state/fnm_multishells/123_456/bin",
        "run/user/1000/fnm_multishells/9_9/bin",
    ] {
        bin(&root, &format!("{d}/node"));
        bin(&root, &format!("{d}/ruby"));
    }
    bin(&root, "usr/bin/node");
    let path = "/home/u/.asdf/shims:/home/u/.volta/bin:/home/u/.local/share/mise/shims:/home/u/.local/state/fnm_multishells/123_456/bin:/run/user/1000/fnm_multishells/9_9/bin:/usr/bin";
    let node = linux(&root, Kind::Linux, &FakeRunner::new(), path, runtime::discover_node);
    assert_eq!(node.iter().map(|i| i.path.as_str()).collect::<Vec<_>>(), ["/usr/bin/node"]);
    assert!(linux(&root, Kind::Linux, &FakeRunner::new(), path, runtime::discover_ruby).is_empty());
}

// F4: a system Go is probed with `go version`.
#[test]
fn system_go_version_on_linux() {
    let root = tmp("linux-go");
    bin(&root, "usr/local/go/bin/go");
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("/usr/local/go/bin/go", &["version"]), "go version go1.22.3 linux/amd64\n");
    let go = linux(&root, Kind::Linux, &runner, "", runtime::discover_go);
    assert_eq!(go[0].version, "1.22.3");
}

/// Linux seams over a fixture root with extra variables (`PWD`, manager overrides).
fn linux_env<R>(root: &str, which: &str, vars: &[(&str, &str)], f: impl FnOnce(&Resolved<'_>) -> R) -> R {
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("which", &["node"]), format!("{which}\n"));
    let mut pairs = vec![("PATH", "/usr/bin"), ("HOME", "/home/u")];
    pairs.extend_from_slice(vars);
    let (env, fs) = (MapEnv::new(pairs), RootedFs::new(root));
    let s = Seams { os: Kind::Linux, arch: "amd64", runner: &runner, env: &env, fs: &fs };
    let opts = CollectOptions { home: "/home/u".into(), brew_cellars: vec!["/nope/Cellar".into()], ..CollectOptions::default() };
    f(&resolve(&s, &opts))
}

/// `(source, version)` of each active row.
fn active_rows(rows: &[RuntimeInstall]) -> Vec<(String, String)> {
    rows.iter().filter(|i| i.active).map(|i| (i.source.clone(), i.version.clone())).collect()
}

fn two_node_installs(root: &str, base: &str) {
    for v in ["18.19.0", "20.11.0"] {
        bin(root, &format!("{base}/{v}/bin/node"));
    }
}

fn file(root: &str, path: &str, content: &str) {
    write(&gopath::join(&[root, path]), content, 0o644);
}

// #1039: an fnm multishell link on PATH marks the version it points at.
#[test]
fn fnm_multishell_marks_linked_install() {
    let root = tmp("shim-fnm");
    for v in ["v18.19.0", "v20.11.0"] {
        bin(&root, &format!("home/u/.local/share/fnm/node-versions/{v}/installation/bin/node"));
    }
    mkdir(&gopath::join(&[&root, "run/user/1000/fnm_multishells"]));
    let link = gopath::join(&[&root, "run/user/1000/fnm_multishells/123_456"]);
    std::os::unix::fs::symlink("/home/u/.local/share/fnm/node-versions/v20.11.0/installation", link).expect("symlink");
    let node = linux_env(&root, "/run/user/1000/fnm_multishells/123_456/bin/node", &[], runtime::discover_node);
    assert_eq!(node.len(), 2);
    assert_eq!(active_rows(&node), [("fnm".to_string(), "v20.11.0".to_string())]);
}

// #1039: an asdf shim marks the version the nearest .tool-versions names, else the global one.
#[test]
fn asdf_shim_marks_tool_versions_install() {
    let root = tmp("shim-asdf");
    two_node_installs(&root, "home/u/.asdf/installs/nodejs");
    bin(&root, "home/u/.asdf/shims/node");
    file(&root, "home/u/proj/.tool-versions", "# pinned\nruby 3.3.0\nnodejs 20.11.0 18.19.0\n");
    file(&root, "home/u/.tool-versions", "nodejs 18.19.0\n");
    let shim = "/home/u/.asdf/shims/node";
    let node = linux_env(&root, shim, &[("PWD", "/home/u/proj/src")], runtime::discover_node);
    assert_eq!(active_rows(&node), [("asdf".to_string(), "20.11.0".to_string())]);
    let node = linux_env(&root, shim, &[], runtime::discover_node);
    assert_eq!(active_rows(&node), [("asdf".to_string(), "18.19.0".to_string())]);
    let node = linux_env(&root, shim, &[("PWD", "/home/u/proj"), ("ASDF_NODEJS_VERSION", "18.19.0")], runtime::discover_node);
    assert_eq!(active_rows(&node), [("asdf".to_string(), "18.19.0".to_string())]);
}

// #1039: a mise shim marks the version mise.toml names.
#[test]
fn mise_shim_marks_mise_toml_install() {
    let root = tmp("shim-mise");
    two_node_installs(&root, "home/u/.local/share/mise/installs/node");
    bin(&root, "home/u/.local/share/mise/shims/node");
    file(&root, "home/u/proj/mise.toml", "[env]\nnode = \"18.19.0\"\n\n[tools]\npython = \"3.12\"\nnode = \"20.11.0\" # lts\n");
    file(&root, "home/u/.config/mise/config.toml", "[tools]\nnode = \"18.19.0\"\n");
    let shim = "/home/u/.local/share/mise/shims/node";
    let node = linux_env(&root, shim, &[("PWD", "/home/u/proj")], runtime::discover_node);
    assert_eq!(active_rows(&node), [("mise".to_string(), "20.11.0".to_string())]);
    // Outside the project the global config decides.
    let node = linux_env(&root, shim, &[("PWD", "/tmp")], runtime::discover_node);
    assert_eq!(active_rows(&node), [("mise".to_string(), "18.19.0".to_string())]);
}

// #1039: the volta shim marks the default platform's node, or a project's volta pin.
#[test]
fn volta_shim_marks_platform_install() {
    let root = tmp("shim-volta");
    two_node_installs(&root, "home/u/.volta/tools/image/node");
    bin(&root, "home/u/.volta/bin/node");
    file(&root, "home/u/.volta/tools/user/platform.json", r#"{"node":{"runtime":"20.11.0","npm":null},"pnpm":null,"yarn":null}"#);
    file(&root, "home/u/pinned/package.json", r#"{"name":"p","volta":{"node":"18.19.0"}}"#);
    file(&root, "home/u/plain/package.json", r#"{"name":"q"}"#);
    let shim = "/home/u/.volta/bin/node";
    for (pwd, want) in [("/home/u/plain", "20.11.0"), ("/home/u/pinned/src", "18.19.0"), ("", "20.11.0")] {
        let node = linux_env(&root, shim, &[("PWD", pwd)], runtime::discover_node);
        assert_eq!(active_rows(&node), [("volta".to_string(), want.to_string())], "PWD={pwd}");
    }
}

// #1098: only the install-version directory decides an exact version, not a version-like home.
#[test]
fn fnm_exact_version_checks_install_dir_only() {
    let base = "/home/1.2.3/.local/share/fnm/node-versions";
    assert!(!shim::names_exact_version(&format!("{base}/lts/installation/bin/node")));
    assert!(shim::names_exact_version(&format!("{base}/v20.11.0/installation/bin/node")));
    assert!(!shim::names_exact_version("/home/u/1.2.3/bin/node"));
}

// #1098: a directory directly under node_modules is not a volta project; the enclosing one is.
#[test]
fn volta_skips_dependency_manifests() {
    let root = tmp("shim-volta-deps");
    two_node_installs(&root, "home/u/.volta/tools/image/node");
    bin(&root, "home/u/.volta/bin/node");
    file(&root, "home/u/proj/package.json", r#"{"name":"p","volta":{"node":"18.19.0"}}"#);
    file(&root, "home/u/proj/node_modules/pkg/package.json", r#"{"name":"dep","volta":{"node":"20.11.0"}}"#);
    let node = linux_env(&root, "/home/u/.volta/bin/node", &[("PWD", "/home/u/proj/node_modules/pkg")], runtime::discover_node);
    assert_eq!(active_rows(&node), [("volta".to_string(), "18.19.0".to_string())]);
}

// #1098: a `#` comment inside a mise array is not a value.
#[test]
fn mise_array_comment_is_not_a_value() {
    let names = &["node"][..];
    let some = |v: &str| Some(Some(v.to_string()));
    assert_eq!(shim::mise_toml("[tools]\nnode = [ # previously \"18.19.0\"\n  \"20.11.0\",\n]\n", names), some("20.11.0"));
    assert_eq!(shim::mise_toml("[tools]\nnode = [\"20.11.0\", # not \"18\"\n]\n", names), some("20.11.0"));
    assert_eq!(shim::mise_toml("[tools]\nnode = \"a#b\"\n", names), some("a#b"));
}

// #1039: with no readable selection a shim marks nothing rather than guessing.
#[test]
fn shim_without_selection_marks_nothing() {
    let root = tmp("shim-none");
    two_node_installs(&root, "home/u/.asdf/installs/nodejs");
    two_node_installs(&root, "home/u/.local/share/mise/installs/node");
    two_node_installs(&root, "home/u/.volta/tools/image/node");
    file(&root, "home/u/sys/.tool-versions", "nodejs system\n");
    for shim in ["/home/u/.asdf/shims/node", "/home/u/.local/share/mise/shims/node", "/home/u/.volta/bin/node"] {
        let node = linux_env(&root, shim, &[("PWD", "/home/u/proj")], runtime::discover_node);
        assert_eq!(node.len(), 6);
        assert!(active_rows(&node).is_empty(), "{shim}");
        // `system` (or a version with no install) selects no manager row.
        let node = linux_env(&root, shim, &[("PWD", "/home/u/sys")], runtime::discover_node);
        assert!(active_rows(&node).is_empty(), "{shim}");
    }
}

// #1039 pin: a plain system install on PATH stays active, and no manager row is.
#[test]
fn system_node_on_path_stays_active_beside_managers() {
    let root = tmp("shim-system");
    two_node_installs(&root, "home/u/.asdf/installs/nodejs");
    file(&root, "home/u/.tool-versions", "nodejs 20.11.0\n");
    bin(&root, "usr/bin/node");
    let node = linux_env(&root, "/usr/bin/node", &[("PWD", "/home/u")], runtime::discover_node);
    let active: Vec<_> = node.iter().filter(|i| i.active).map(|i| (i.source.as_str(), i.path.as_str())).collect();
    assert_eq!(active, [("system", "/usr/bin/node")]);
}

#[test]
fn manager_config_parsers() {
    assert_eq!(shim::tool_versions("golang 1.22.3\n", &["golang"]).as_deref(), Some("1.22.3"));
    assert_eq!(shim::tool_versions("nodejs\n", &["nodejs"]), None);
    let names = &["node", "nodejs"][..];
    let some = |v: &str| Some(Some(v.to_string()));
    assert_eq!(shim::mise_toml("[tools]\n\"node\" = ['20', '18']\n", names), some("20"));
    assert_eq!(shim::mise_toml("[tools]\nnodejs = { version = \"22.1.0\", os = [\"linux\"] }\n", names), some("22.1.0"));
    assert_eq!(shim::mise_toml("[tools.node]\nversion = \"20.11.0\"\n", names), some("20.11.0"));
    assert_eq!(shim::mise_toml("[settings]\nnode = \"1\"\n", names), None);
    // #1098: a header with a trailing comment, and a multi-line array's first item.
    assert_eq!(shim::mise_toml("[tools] # pinned\nnode = \"20\"\n", names), some("20"));
    assert_eq!(shim::mise_toml("[tools]\nnode = [ # several\n  # newest first\n  \"22\",\n  \"20\",\n]\n", names), some("22"));
    // Named but unreadable: the file still decides, with no version.
    assert_eq!(shim::mise_toml("[tools]\nnode = [\n  { x = 1 },\n]\n", names), Some(None));
    assert_eq!(shim::mise_toml("[tools]\nnode = [\n", names), Some(None));
    assert_eq!(shim::mise_toml("[tools]\nnode = latest\n", names), Some(None));
}

// #1098: an unreadable mise config selects nothing instead of falling through to the global file.
#[test]
fn unreadable_mise_config_marks_nothing() {
    let root = tmp("shim-mise-unreadable");
    two_node_installs(&root, "home/u/.local/share/mise/installs/node");
    bin(&root, "home/u/.local/share/mise/shims/node");
    file(&root, "home/u/proj/mise.toml", "[tools]\nnode = [\n  { version = 1 },\n]\n");
    file(&root, "home/u/.config/mise/config.toml", "[tools]\nnode = \"18.19.0\"\n");
    let node = linux_env(&root, "/home/u/.local/share/mise/shims/node", &[("PWD", "/home/u/proj")], runtime::discover_node);
    assert!(active_rows(&node).is_empty());
}

// #1098: mise's other per-directory files, in its precedence order, and MISE_ENV variants.
#[test]
fn mise_shim_reads_every_project_config() {
    let root = tmp("shim-mise-files");
    for v in ["18.19.0", "20.11.0", "22.1.0"] {
        bin(&root, &format!("home/u/.local/share/mise/installs/node/{v}/bin/node"));
    }
    bin(&root, "home/u/.local/share/mise/shims/node");
    file(&root, "home/u/.config/mise/config.toml", "[tools]\nnode = \"20.11.0\"\n");
    file(&root, "home/u/a/.config/mise.toml", "[tools]\nnode = \"22.1.0\"\n");
    file(&root, "home/u/b/.config/mise/conf.d/10-base.toml", "[tools]\nnode = \"18.19.0\"\n");
    file(&root, "home/u/b/.config/mise/conf.d/20-node.toml", "[tools]\nnode = \"22.1.0\"\n");
    file(&root, "home/u/c/.mise/config.toml", "[tools]\nnode = \"22.1.0\"\n");
    file(&root, "home/u/c/mise.toml", "[tools]\nnode = \"18.19.0\"\n");
    file(&root, "home/u/d/mise/config.toml", "[tools]\nnode = \"18.19.0\"\n");
    file(&root, "home/u/d/mise.ci.toml", "[tools]\nnode = \"22.1.0\"\n");
    let shim = "/home/u/.local/share/mise/shims/node";
    for (vars, want) in [
        (&[("PWD", "/home/u/a")][..], "22.1.0"),
        (&[("PWD", "/home/u/b")][..], "22.1.0"),
        (&[("PWD", "/home/u/c")][..], "18.19.0"),
        (&[("PWD", "/home/u/d")][..], "18.19.0"),
        (&[("PWD", "/home/u/d"), ("MISE_ENV", "ci")][..], "22.1.0"),
        (&[("PWD", "/tmp")][..], "20.11.0"),
    ] {
        let node = linux_env(&root, shim, vars, runtime::discover_node);
        assert_eq!(active_rows(&node), [("mise".to_string(), want.to_string())], "{vars:?}");
    }
}

// #1098: `mise activate` puts an install's own bin on PATH; its alias links stay inactive.
#[test]
fn mise_activate_marks_one_row_beside_alias_links() {
    let root = tmp("shim-mise-alias");
    two_node_installs(&root, "home/u/.local/share/mise/installs/node");
    for alias in ["20", "latest"] {
        let link = gopath::join(&[&root, "home/u/.local/share/mise/installs/node", alias]);
        std::os::unix::fs::symlink("20.11.0", link).expect("symlink");
    }
    let node = linux_env(&root, "/home/u/.local/share/mise/installs/node/20.11.0/bin/node", &[("PWD", "/home/u")], runtime::discover_node);
    assert_eq!(node.len(), 4);
    let active: Vec<_> = node.iter().filter(|i| i.active).map(|i| i.path.as_str()).collect();
    assert_eq!(active, ["/home/u/.local/share/mise/installs/node/20.11.0/bin/node"]);
}

// #1098: an fnm multishell link marks one row even when an alias resolves to the same binary.
#[test]
fn fnm_multishell_prefers_the_exact_version_row() {
    let root = tmp("shim-fnm-alias");
    bin(&root, "home/u/.local/share/fnm/node-versions/v20.11.0/installation/bin/node");
    let base = gopath::join(&[&root, "home/u/.local/share/fnm/node-versions"]);
    std::os::unix::fs::symlink("v20.11.0", gopath::join(&[&base, "lts"])).expect("symlink");
    mkdir(&gopath::join(&[&root, "run/user/1000/fnm_multishells"]));
    let link = gopath::join(&[&root, "run/user/1000/fnm_multishells/1_2"]);
    std::os::unix::fs::symlink("/home/u/.local/share/fnm/node-versions/lts/installation", link).expect("symlink");
    let node = linux_env(&root, "/run/user/1000/fnm_multishells/1_2/bin/node", &[], runtime::discover_node);
    assert_eq!(node.len(), 2);
    let active: Vec<_> = node.iter().filter(|i| i.active).map(|i| i.path.as_str()).collect();
    assert_eq!(active, ["/home/u/.local/share/fnm/node-versions/v20.11.0/installation/bin/node"]);
}

// #1098: volta follows `volta.extends`; one it cannot follow selects nothing.
#[test]
fn volta_follows_extends() {
    let root = tmp("shim-volta-extends");
    two_node_installs(&root, "home/u/.volta/tools/image/node");
    bin(&root, "home/u/.volta/bin/node");
    file(&root, "home/u/.volta/tools/user/platform.json", r#"{"node":{"runtime":"20.11.0"}}"#);
    file(&root, "home/u/mono/package.json", r#"{"volta":{"node":"18.19.0"}}"#);
    file(&root, "home/u/mono/pkg/a/package.json", r#"{"volta":{"extends":"../b/package.json"}}"#);
    file(&root, "home/u/mono/pkg/b/package.json", r#"{"volta":{"extends":"../../package.json"}}"#);
    file(&root, "home/u/broken/package.json", r#"{"volta":{"extends":"./missing.json"}}"#);
    file(&root, "home/u/loop/package.json", r#"{"volta":{"extends":"./other.json"}}"#);
    file(&root, "home/u/loop/other.json", r#"{"volta":{"extends":"./package.json"}}"#);
    let shim = "/home/u/.volta/bin/node";
    let node = linux_env(&root, shim, &[("PWD", "/home/u/mono/pkg/a")], runtime::discover_node);
    assert_eq!(active_rows(&node), [("volta".to_string(), "18.19.0".to_string())]);
    for pwd in ["/home/u/broken", "/home/u/loop"] {
        let node = linux_env(&root, shim, &[("PWD", pwd)], runtime::discover_node);
        assert!(active_rows(&node).is_empty(), "PWD={pwd}");
    }
}
