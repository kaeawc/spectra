//! Process kinds (Go's `classify.go`): the families `kinds` in a [`Sample`](super::Sample) group by.

use spectra_host::pressure::gopath;

/// The kind of the process whose command is `comm` and (for `java`) whose arguments are `args`.
pub fn classify(comm: &str, args: &str) -> &'static str {
    if comm.is_empty() {
        return "other";
    }
    let name = gopath::base(comm).to_lowercase();
    if name == "java" {
        let s = args.to_lowercase();
        if s.contains("kotlin-daemon") || s.contains("kotlincompilerdaemon") || s.contains("kotlincompiledaemon") {
            return "kotlin-daemon";
        }
        if s.contains("gradledaemon") || s.contains("gradlewrappermain") || s.contains("gradle-launcher") {
            return "gradle";
        }
    }
    if let Some(kind) = direct_kind(&name) {
        return kind;
    }
    if name.starts_with("qemu-system") {
        return "qemu";
    }
    if name.starts_with("mdworker") {
        return "spotlight";
    }
    "other"
}

fn direct_kind(name: &str) -> Option<&'static str> {
    Some(match name {
        "java" => "java",
        "xcodebuild" => "xcodebuild",
        "swift-frontend" => "swift-frontend",
        "clang" | "clang++" => "clang",
        "go" | "compile" | "link" | "gopls" => "go",
        "node" => "node",
        "bun" => "bun",
        "codex" => "codex",
        "claude" => "claude",
        "emulator" => "qemu",
        "launchd_sim" => "simulator",
        "bsdtar" => "bsdtar",
        "git" => "git",
        "mds_stores" => "spotlight",
        "gradle" => "gradle",
        _ => return None,
    })
}
