//! Ports of `internal/detect/python_app_test.go` and `python_app_markers_test.go`.

use std::collections::HashMap;

use super::*;
use crate::detect::tests::{Host, MemFs, bundle_plist, make_bundle};
use crate::detect::{Options, Result};

#[derive(Default)]
struct FakeCmds {
    outputs: HashMap<String, Vec<String>>,
    calls: std::sync::Mutex<Vec<String>>,
}

impl PythonCommands for FakeCmds {
    fn otool_l(&self, path: &str) -> Option<Vec<String>> {
        self.calls.lock().expect("lock").push(path.to_string());
        Some(self.outputs.get(path).cloned().unwrap_or_default())
    }
}

// Go: TestPythonAppScannerPy2AppPackagesAndBundledFramework.
#[test]
fn py2app_packages_and_bundled_framework() {
    let fs = MemFs::default();
    let app = make_bundle(&fs, "FakePy2App");
    fs.file(&format!("{app}/Contents/Resources/__boot__.py"), "");
    fs.file(&format!("{app}/Contents/Frameworks/Python.framework/Python"), "");
    fs.file(
        &format!("{app}/Contents/Frameworks/Python.framework/Resources/Info.plist"),
        "<plist><dict><key>CFBundleShortVersionString</key><string>3.12.4</string></dict></plist>",
    );
    fs.file(
        &format!("{app}/Contents/Resources/lib/python3.12/site-packages/requests-2.32.3.dist-info/METADATA"),
        "Name: requests\nVersion: 2.32.3\n",
    );
    let got = scan(&fs, &FakeCmds::default(), &app).expect("python");
    assert_eq!((got.packaging.as_str(), got.runtime_source.as_str()), ("py2app", "bundled-framework"));
    assert_eq!((got.runtime_path.as_str(), got.version.as_str()), ("Contents/Frameworks/Python.framework", "3.12.4"));
    assert_eq!(got.packages.iter().map(|p| (p.name.as_str(), p.version.as_str())).collect::<Vec<_>>(), [("requests", "2.32.3")]);
}

// Go: TestPythonAppScannerPyInstallerNativeExtensionHints.
#[test]
fn pyinstaller_native_extension_hints() {
    let fs = MemFs::default();
    let app = make_bundle(&fs, "FakePyInstaller");
    fs.file(&format!("{app}/Contents/Resources/base_library.zip"), "");
    let ext = format!("{app}/Contents/Resources/lib/python3.11/site-packages/capture/_capture.so");
    fs.file(&ext, "native extension");
    let libs = vec![
        "/System/Library/Frameworks/ScreenCaptureKit.framework/Versions/A/ScreenCaptureKit".to_string(),
        "/usr/lib/libc++.1.dylib".to_string(),
    ];
    let cmds = FakeCmds { outputs: HashMap::from([(ext.clone(), libs)]), ..FakeCmds::default() };
    let got = scan(&fs, &cmds, &app).expect("python");
    assert_eq!(got.packaging, "pyinstaller");
    assert_eq!(got.native_extensions.len(), 1);
    let e = &got.native_extensions[0];
    assert_eq!(e.hints, ["links libc++", "uses ScreenCaptureKit"]);
    assert_eq!(e.risk_hints, ["screen capture capability"]);
    assert_eq!(cmds.calls.lock().expect("lock").len(), 1, "one otool call");
    assert_eq!(python_otool_libraries(b"x:\n\t/a (c)\n\n  /b (c)\n"), ["/a", "/b"]);
}

// Go: TestPythonAppScannerExternalInterpreterAndEnvironmentRisk.
#[test]
fn external_interpreter_and_environment_risk() {
    let fs = MemFs::default();
    let app = make_bundle(&fs, "FakeCustomPython");
    fs.file(&format!("{app}/Contents/MacOS/main"), "#!/bin/sh\nPYTHONPATH=\"$HOME/dev/pkg\" exec /opt/homebrew/bin/python3 \"$@\"\n");
    let got = scan(&fs, &FakeCmds::default(), &app).expect("python");
    assert_eq!(got.packaging, "custom");
    assert_eq!((got.runtime_source.as_str(), got.runtime_path.as_str()), ("brew", "/opt/homebrew/bin/python3"));
    assert_eq!(got.risk_hints, ["environment-sensitive launcher", "external interpreter path"]);
}

// Go: TestDetectPopulatesPythonAppWithoutOverridingQt.
#[test]
fn detect_populates_python_app_without_overriding_qt() {
    let h = Host::new();
    let app = make_bundle(&h.fs, "FakeQtPython");
    bundle_plist(&h.runner, &app, "");
    h.fs.dir(&format!("{app}/Contents/Frameworks/QtCore.framework"));
    h.fs.dir(&format!("{app}/Contents/Resources/app_packages"));
    h.fs.file(&format!("{app}/Contents/Resources/app/main.py"), "print('hello')\n");
    h.fs.file(&format!("{app}/Contents/Resources/app_packages/numpy-2.0.0.dist-info/METADATA"), "Name: numpy\nVersion: 2.0.0\n");
    let r: Result = h.detect(&app, Options::default()).expect("detect");
    assert_eq!(r.ui, "Qt");
    let py = r.python_app.expect("python");
    assert_eq!(py.packaging, "briefcase");
    assert_eq!(py.packages.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["numpy"]);
    assert_eq!(py.module_roots, ["Contents/Resources/app", "Contents/Resources/app_packages"]);
}

// Go: TestPythonRuntimeSourceForPath.
#[test]
fn runtime_source_for_path_table() {
    for (path, want) in [
        ("/usr/bin/python3", "system"),
        ("/opt/homebrew/bin/python3", "brew"),
        ("/Users/me/.pyenv/versions/3.12.1/bin/python", "pyenv"),
        ("/Users/me/.local/share/uv/python/3.12.1/bin/python3", "uv"),
        ("/Users/me/.local/share/mise/installs/python/3.12/bin/python3", "mise"),
        ("/Users/me/.asdf/installs/python/3.11.9/bin/python3", "asdf"),
        ("/srv/python3", "unknown"),
    ] {
        assert_eq!(runtime_source_for_path(path), want, "{path}");
    }
}

/// A backtracking evaluation of Go's `externalPythonInterpreterRE`, leftmost first with greedy
/// quantifiers, to check the streaming matcher against.
fn reference_interpreter(data: &[u8]) -> String {
    let ok = |c: u8| !token_delim(c);
    let python_at = |j: usize| data.get(j..j + 6) == Some(b"python".as_slice());
    // `/[^\s"']*python[0-9.]*` from `slash`, greedy: the last "python" reachable.
    let tail = |slash: usize| -> Option<usize> {
        if data.get(slash) != Some(&b'/') {
            return None;
        }
        let run_end = slash + 1 + data[slash + 1..].iter().take_while(|c| ok(**c)).count();
        (slash + 1..run_end).rev().find(|j| python_at(*j) && *j + 6 <= run_end).map(|j| {
            let mut end = j + 6;
            while data.get(end).is_some_and(|c| c.is_ascii_digit() || *c == b'.') {
                end += 1;
            }
            end
        })
    };
    for s in 0..data.len() {
        if data[s] != b'/' {
            continue;
        }
        let rest = &data[s + 1..];
        let homebrew = if rest.starts_with(b"opt/homebrew") { tail(s + 13) } else { None };
        let end = homebrew
            .or_else(|| if rest.starts_with(b"usr/local") { tail(s + 10) } else { None })
            .or_else(|| if rest.starts_with(b"usr") { tail(s + 4) } else { None })
            .or_else(|| {
                if !rest.starts_with(b"Users/") {
                    return None;
                }
                let from = s + 7;
                let run_end = from + data[from..].iter().take_while(|c| ok(**c)).count();
                (from + 1..run_end).rev().find_map(tail)
            });
        if let Some(end) = end {
            return String::from_utf8_lossy(&data[s..end]).into_owned();
        }
    }
    String::new()
}

fn reference_markers(data: &[u8]) -> FileMarkers {
    FileMarkers {
        launcher_python: LAUNCHER_NEEDLES.iter().any(|n| markers::contains(data, n)),
        env_sensitive: ENV_NEEDLES.iter().any(|n| markers::contains(data, n)),
        nuitka: markers::contains(&lower_for_nuitka(data), b"nuitka"),
        interpreter: reference_interpreter(data),
    }
}

/// A small deterministic generator (xorshift), so the cases are the same on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

// Go: TestPythonMarkerSearchMatchesWholeFileRegex.
#[test]
fn marker_search_matches_whole_file_regex() {
    let frags: [&[u8]; 29] = [
        b"/usr/",
        b"/opt/homebrew/",
        b"/Users/",
        b"/Users/me/",
        b"python",
        b"Python.framework",
        b"lib",
        b"3",
        b".",
        b"1",
        b" ",
        b"\"",
        b"'",
        b"\n",
        b"x",
        b"/",
        b"\x00",
        b"local/",
        b"bin/",
        b"PYTHONPATH=",
        b"DYLD_INSERT_LIBRARIES=",
        b"nuit",
        b"NUI",
        b"ka",
        "\u{130}".as_bytes(),
        "\u{212a}".as_bytes(),
        b"tk",
        b"\xe2",
        b"\xc4",
    ];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut matches = 0;
    for _ in 0..8000 {
        let mut data = Vec::new();
        for _ in 0..rng.next(60) {
            data.extend_from_slice(frags[rng.next(frags.len())]);
        }
        let fs = MemFs::default();
        fs.file("/f", data.clone());
        let chunk = 1 + rng.next(48);
        let got = search_markers_chunked(&fs, "/f", true, true, chunk).expect("markers");
        let want = reference_markers(&data);
        assert_eq!(got, want, "chunk={chunk} data={:?}", String::from_utf8_lossy(&data));
        if !want.interpreter.is_empty() {
            matches += 1;
        }
    }
    assert!(matches >= 500, "only {matches} inputs matched the interpreter regex; generator too weak");
    assert_eq!(interpreter_in(b"x /Users/me/.pyenv/bin/python3.12.1 y"), "/Users/me/.pyenv/bin/python3.12.1");
    assert_eq!(interpreter_in(b"/Users/python/"), "");
}

// Go: TestPythonMarkerSearchFindsMarkersStraddlingChunkBoundary.
#[test]
fn marker_search_finds_markers_straddling_chunk_boundary() {
    let mut launcher = vec![0u8; SCAN_CHUNK - 5];
    launcher.extend_from_slice(b"PYTHONPATH=x /opt/homebrew/bin/python3.12\n");
    let fs = MemFs::default();
    fs.file("/l", launcher);
    let want =
        FileMarkers { launcher_python: true, env_sensitive: true, nuitka: false, interpreter: "/opt/homebrew/bin/python3.12".into() };
    assert_eq!(search_markers(&fs, "/l", true, false), Some(want));
    let mut so = vec![0u8; SCAN_CHUNK - 3];
    so.extend_from_slice(b"NuItKa");
    fs.file("/s", so);
    assert_eq!(search_markers(&fs, "/s", false, true), Some(FileMarkers { nuitka: true, ..FileMarkers::default() }));
}

// Go: TestPythonScanOpensEachFileAtMostOnce (its result; the memos are the same).
#[test]
fn scan_custom_launcher_with_venv() {
    let fs = MemFs::default();
    let app = make_bundle(&fs, "FakeOnce");
    fs.file(&format!("{app}/Contents/MacOS/main"), "\x00\x00/usr/lib/libSystem.B.dylib\x00 nothing to see\n");
    fs.file(&format!("{app}/Contents/MacOS/run.sh"), "#!/bin/sh\nexec /usr/local/bin/python3.12 \"$@\"\n");
    fs.file(&format!("{app}/Contents/MacOS/empty"), "");
    fs.file(&format!("{app}/Contents/Resources/lib/a.so"), "plain native code");
    fs.file(&format!("{app}/Contents/Resources/venv/pyvenv.cfg"), "version = 3.12.1\n");
    fs.file(&format!("{app}/Contents/Resources/lib/x-1.0.dist-info/METADATA"), "Name: x\nVersion: 1.0\n");
    let got = scan(&fs, &FakeCmds::default(), &app).expect("python");
    assert_eq!(
        (got.packaging.as_str(), got.runtime_path.as_str(), got.runtime_source.as_str()),
        ("custom", "/usr/local/bin/python3.12", "brew")
    );
    assert_eq!(got.version, "3.12.1", "from the venv's pyvenv.cfg");
    assert_eq!(got.risk_hints, ["external interpreter path"]);
}

#[test]
fn version_helpers_match_go_regexps() {
    assert_eq!(layout_version("libpython3.11.dylib").as_deref(), Some("3.11"));
    assert_eq!(layout_version("python3"), None);
    assert_eq!(layout_version("python3x python3.9").as_deref(), Some("3.9"));
    assert_eq!(version_file(b"home = /x\nversion = \"3.11.4\"\n"), "3.11.4");
    assert_eq!(version_file(b"CFBundleShortVersionString = '3.10'"), "3.10");
    assert_eq!(version_file(b"<?xml version=\"1.0\"?> 3.12.4"), "1.0");
    assert_eq!(version_file(b"a12.5.6.7 b"), "12.5.6");
    assert_eq!(version_file(b"none"), "");
    assert!(glob_match("PYZ-*", "PYZ-00.pyz") && !glob_match("PYZ-*", "xPYZ-") && glob_match("libpython*.dylib", "libpython3.12.dylib"));
}
