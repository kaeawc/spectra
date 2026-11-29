//! `spectra-helper`: the Spectra privileged helper, run as root by launchd or systemd with no
//! arguments. See [`spectra_helper`] and docs/design/privileged-helper.md.

use std::process::ExitCode;

/// Release builds stamp the version at compile time (`SPECTRA_VERSION=vX.Y.Z cargo build`), as
/// Go's release builds do with `-ldflags -X main.version`; source builds report "dev".
const VERSION: &str = match option_env!("SPECTRA_VERSION") {
    Some(v) => v,
    None => "dev",
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let (mut stdout, mut stderr) = (std::io::stdout(), std::io::stderr());
    let code = spectra_helper::serve::dispatch_args(&args, VERSION, &mut stdout, &mut std::io::stderr(), || {
        spectra_helper::serve::run(VERSION, spectra_helper::serve::SOCK_PATH, &mut stderr)
    });
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
