//! - `toolchain/` and `devices/`: `spectra toolchain` and `spectra devices` on recorded answers.

use std::sync::Arc;

use spectra_cli::Ctx;
use spectra_contract::Case;

use super::{EnvInput, ProcessInput, ctx, kind_of, process_ctx, replay_cases};

/// A toolchain case: its machine's environment and architecture, `root/` tree and command answers.
fn toolchain_ctx(case: &Case) -> (Ctx, Vec<String>) {
    let input: EnvInput = case.input();
    let ctx = Ctx { arch: input.arch, env: Arc::new(spectra_base::env::MapEnv(input.env)), ..ctx(case, kind_of(&input.os), "test") };
    (ctx, input.args)
}

/// `spectra toolchain`, `toolchain brew` and `toolchain jdks`, JSON and text, on a macOS and a
/// Linux machine (JDK release files, version-manager trees, brew Cellars, version probes and
/// `which` answers) and an empty one, and their flag errors.
#[test]
fn toolchain_matches_go_through_dispatch() {
    replay_cases("toolchain", 29, &toolchain_ctx);
}

/// A process-table case plus the environment it recorded.
fn devices_ctx(case: &Case) -> (Ctx, Vec<String>) {
    let input: ProcessInput = case.input();
    let env: EnvInput = case.input();
    let base = process_ctx(case, &input);
    (Ctx { env: Arc::new(spectra_base::env::MapEnv(env.env)), ..base }, input.args)
}

/// `spectra devices`, JSON and text, on macOS `adb`, `simctl`, `ps` and `lsof` answers and a Linux
/// `/proc` tree: emulators named by console port or by asking the console, remote and USB
/// devices, booted and all simulators, devices by `--root`, adb without a server, missing and
/// failing tools, and its flag errors.
#[test]
fn devices_matches_go_through_dispatch() {
    replay_cases("devices", 43, &devices_ctx);
}
