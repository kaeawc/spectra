//! `spectra-release`: creates and verifies Spectra's signed release metadata. See
//! [`spectra_release`] and docs/operations/releasing.md.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let ctx = spectra_release::Ctx {
        env: &spectra_base::env::SystemEnv,
        fs: &spectra_base::fs::OsFs,
        random: &spectra_release::keys::system_random,
    };
    let code = spectra_release::run(&args, &ctx, &mut std::io::stdout(), &mut std::io::stderr());
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
