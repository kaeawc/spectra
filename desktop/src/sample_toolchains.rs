//! Sample data for the Toolchains page's headless scenes and tests, invented in the shape the
//! command layer's `toolchain` answers, with paths under `/Users/user`: a Mac with three JDKs
//! (two of them Java 17), runtimes and Homebrew, a search, a Mac with nothing found, a failed
//! read and a read on its way.

use rune::TextEdit;
use spectra_host::toolchain::{
    BrewCask, BrewFormula, BrewInventory, BrewTap, BuildTool, EnvSnapshot, JdkInstall,
    RuntimeInstall, RustToolchain, Toolchains,
};

use crate::app::App;
use crate::groups::Nav;
use crate::sample::sample_scene;
use crate::toolchains::inventory;

fn formula(name: &str, version: &str, via: &str) -> BrewFormula {
    BrewFormula {
        name: name.into(),
        version: version.into(),
        installed_via: via.into(),
        ..BrewFormula::default()
    }
}

fn temurin(id: &str, path: &str, source: &str, v: (i64, i64, i64), release: &str) -> JdkInstall {
    JdkInstall {
        install_id: id.into(),
        path: path.into(),
        source: source.into(),
        version_major: v.0,
        version_minor: v.1,
        version_patch: v.2,
        vendor: "Eclipse Adoptium".into(),
        release_string: release.into(),
        is_active_java_home: false,
    }
}

fn install(version: &str, source: &str, path: &str, active: bool) -> RuntimeInstall {
    RuntimeInstall {
        version: version.into(),
        source: source.into(),
        path: path.into(),
        active,
    }
}

fn tool(name: &str, version: &str, source: &str) -> BuildTool {
    BuildTool {
        name: name.into(),
        version: version.into(),
        source: source.into(),
        ..BuildTool::default()
    }
}

/// Three JDKs (two of them Java 17, the Java 21 one at JAVA_HOME), two each of Node and Python,
/// Go, Ruby, two Rust toolchains, three build tools, and Homebrew with a pinned and a deprecated
/// formula.
pub fn full() -> Toolchains {
    const JVMS: &str = "/Library/Java/JavaVirtualMachines";
    const MINE: &str = "/Users/user/Library/Java/JavaVirtualMachines";
    Toolchains {
        brew: BrewInventory {
            formulae: vec![
                formula("cmake", "3.31.2", "core"),
                formula("gradle", "8.12", "core"),
                formula("jq", "1.7.1", "core"),
                formula("openjdk@21", "21.0.5", "core"),
                BrewFormula {
                    pinned: true,
                    ..formula("python@3.12", "3.12.8", "core")
                },
                formula("ripgrep", "14.1.1", "core"),
                formula("tool-from-tap", "0.4.0", "tap"),
                BrewFormula {
                    deprecated: true,
                    ..formula("old-formula", "1.2", "core")
                },
            ],
            casks: vec![
                BrewCask {
                    name: "example-editor".into(),
                    version: "1.90.2".into(),
                },
                BrewCask {
                    name: "example-terminal".into(),
                    version: "2.3".into(),
                },
            ],
            taps: vec![
                BrewTap {
                    name: "example/tools".into(),
                },
                BrewTap {
                    name: "example/extras".into(),
                },
            ],
        },
        jdks: vec![
            temurin(
                "temurin-17-system",
                &format!("{JVMS}/temurin-17.jdk/Contents/Home"),
                "system",
                (17, 0, 13),
                "17.0.13+11",
            ),
            temurin(
                "asdf-temurin-17",
                "/Users/user/.asdf/installs/java/temurin-17.0.9+9/Contents/Home",
                "asdf",
                (17, 0, 9),
                "17.0.9+9",
            ),
            JdkInstall {
                is_active_java_home: true,
                ..temurin(
                    "temurin-21-manual",
                    &format!("{MINE}/temurin-21.jdk/Contents/Home"),
                    "manual",
                    (21, 0, 5),
                    "21.0.5+11",
                )
            },
        ],
        node: vec![
            install(
                "22.11.0",
                "nvm",
                "/Users/user/.nvm/versions/node/v22.11.0/bin/node",
                true,
            ),
            install(
                "18.20.4",
                "nvm",
                "/Users/user/.nvm/versions/node/v18.20.4/bin/node",
                false,
            ),
        ],
        python: vec![
            install("3.12.8", "brew", "/opt/homebrew/bin/python3.12", true),
            install("3.9.6", "system", "/usr/bin/python3", false),
        ],
        go: vec![install("1.23.4", "brew", "/opt/homebrew/bin/go", true)],
        ruby: vec![install("2.6.10", "system", "/usr/bin/ruby", false)],
        rust: vec![
            RustToolchain {
                toolchain: "stable-aarch64-apple-darwin".into(),
                channel: "stable".into(),
                default: true,
            },
            RustToolchain {
                toolchain: "nightly-aarch64-apple-darwin".into(),
                channel: "nightly".into(),
                default: false,
            },
        ],
        jvm_managers: vec!["asdf".into()],
        active_jvm_manager: "asdf".into(),
        build_tools: vec![
            tool("gradle", "8.12", "brew"),
            tool("maven", "3.9.9", "brew"),
            tool("make", "3.81", "system"),
        ],
        env: EnvSnapshot {
            shell: "zsh".into(),
            path_dirs: ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"]
                .map(String::from)
                .to_vec(),
            java_home: format!("{MINE}/temurin-21.jdk/Contents/Home"),
            go_path: "/Users/user/go".into(),
            ..EnvSnapshot::default()
        },
    }
}

/// Little found: a JDK with only a path, one with only a major version, a Node with no version,
/// and a JAVA_HOME no JDK is listed for.
#[cfg(test)]
pub fn sparse() -> Toolchains {
    Toolchains {
        jdks: vec![
            JdkInstall {
                path: "/Users/user/jdks/jdk-11".into(),
                ..JdkInstall::default()
            },
            JdkInstall {
                version_major: 8,
                source: "manual".into(),
                ..JdkInstall::default()
            },
        ],
        node: vec![
            RuntimeInstall {
                version: "20.1.0".into(),
                ..RuntimeInstall::default()
            },
            RuntimeInstall::default(),
        ],
        env: EnvSnapshot {
            java_home: "/Users/user/gone/jdk-17".into(),
            ..EnvSnapshot::default()
        },
        ..Toolchains::default()
    }
}

fn page(s: &mut App) {
    sample_scene(s);
    s.select(None);
    s.nav = Nav::Toolchains;
    // The sample's JAVA_HOME is there; no scene reads the disk.
    s.toolchains.exists = |_| true;
}

fn read(s: &mut App, found: &Toolchains) {
    let mut inv = inventory(found);
    inv.check_java_home(|_| true);
    s.toolchains.data = Some((inv, s.now - 45.0));
}

/// Everything found: Java first with the Java 17 flag, then the runtimes; Homebrew closed.
pub fn toolchains_scene(s: &mut App) {
    page(s);
    read(s, &full());
}

/// A search for "17": the sections with a match open, the rest are out.
pub fn toolchains_filtered_scene(s: &mut App) {
    page(s);
    read(s, &full());
    s.toolchains.query = TextEdit::new("17");
}

/// Spectra found nothing at all.
pub fn toolchains_empty_scene(s: &mut App) {
    page(s);
    read(s, &Toolchains::default());
}

/// The read failed, with nothing read before it.
pub fn toolchains_failed_scene(s: &mut App) {
    page(s);
    s.toolchains.error = Some("spectra took longer than 120 s and was stopped".into());
}

/// The first read on its way.
pub fn toolchains_reading_scene(s: &mut App) {
    page(s);
    s.toolchains.sample_reading();
}
