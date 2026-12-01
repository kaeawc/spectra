//! `spectra-helper`: the Spectra privileged helper, run as root by launchd or systemd with no
//! arguments. See [`spectra_helper`] and docs/design/privileged-helper.md.

use std::process::ExitCode;

fn main() -> ExitCode {
    // Release builds stamp the version at compile time (`SPECTRA_VERSION=vX.Y.Z cargo build`), as
    // Go's release builds do with `-ldflags -X main.version`; source builds report "dev+<rev>"
    // from the checkout build.rs read, as Go's report the revision the toolchain embeds; a packaged
    // build reports its crate version, as `go install module@vX.Y.Z` reports the module's.
    let version = spectra_helper::version::resolve(
        option_env!("SPECTRA_VERSION"),
        option_env!("SPECTRA_GIT_REVISION"),
        option_env!("SPECTRA_GIT_DIRTY") == Some("true"),
        option_env!("CARGO_PKG_VERSION"),
    );
    let version = version.as_str();
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let (mut stdout, mut stderr) = (std::io::stdout(), std::io::stderr());
    let code = spectra_helper::serve::dispatch_args(&args, version, &mut stdout, &mut std::io::stderr(), || {
        spectra_helper::serve::run(version, spectra_helper::serve::SOCK_PATH, &mut stderr)
    });
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
