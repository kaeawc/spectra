//! A JVM whose JDK vanished from disk after it started (Go's `jdk_gone.go`): a `brew upgrade`
//! removing the Cellar path, a sandbox, a deleted install.

use std::path::Path;

use spectra_base::fs::Fs;
use spectra_base::hostos::Kind;
use spectra_host::pressure::gopath;

use super::Info;

/// Go's `BuildDaemonKind`: "Gradle daemon" or "Kotlin daemon" for those long-lived build daemons
/// (reused across builds, so they keep the JDK they were started on), else "".
pub fn build_daemon_kind(main_class: &str) -> &'static str {
    if main_class.ends_with("GradleDaemon") {
        "Gradle daemon"
    } else if main_class.ends_with("KotlinCompileDaemon") {
        "Kotlin daemon"
    } else {
        ""
    }
}

/// Go's `detectJDKGone`: two path probes. `java.home` without `bin/java` sets
/// `java_home_missing`; on Linux a `/proc/<pid>/exe` link ending in ` (deleted)` sets
/// `executable_deleted`.
pub fn detect_jdk_gone(info: &mut Info, os: Kind, fs: &dyn Fs) {
    if !info.java_home.is_empty() && fs.metadata(Path::new(&gopath::join(&[&info.java_home, "bin", "java"]))).is_err() {
        info.java_home_missing = true;
    }
    if os.resolve() == Kind::Linux
        && let Ok(target) = fs.read_link(Path::new(&format!("/proc/{}/exe", info.pid)))
        && target.to_string_lossy().ends_with(" (deleted)")
    {
        info.executable_deleted = true;
    }
}
