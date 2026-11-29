//! `spectra network firewall` (`cmd/spectra/network.go`): the pf rules, read by the privileged
//! helper (`helper.firewall.rules`) through `ctx.helper`.

use spectra_host::helperclient::{HelperError, ResultMap};

use crate::api::{Cli, Ctx};
use crate::flags::FlagSet;

/// The pf rules the helper reports (Go's `helperclient.FirewallRules`).
pub fn collect(ctx: &Ctx) -> Result<Option<ResultMap>, HelperError> {
    ctx.helper.firewall_rules()
}

/// Go's `runNetworkFirewall`.
pub fn run(cli: &mut Cli<'_>, args: &[String]) -> i32 {
    let mut fs = FlagSet::new("spectra network firewall");
    let as_json = fs.bool("json", false, "Emit JSON instead of raw pf rules");
    if fs.parse(args, cli.stderr).is_err() {
        return 2;
    }
    let result = match crate::api::network_firewall(cli.ctx) {
        Ok(r) => r,
        Err(e) if e.is_unavailable() => {
            let _ = writeln!(cli.stderr, "{}", super::HELPER_NOT_RUNNING);
            return 1;
        }
        Err(e) => {
            let _ = writeln!(cli.stderr, "firewall rules: {e}");
            return 1;
        }
    };
    if as_json.get() {
        super::encode(cli.stdout, &super::go_map(result.as_ref()));
        return 0;
    }
    match result.as_ref().and_then(|m| m.get("raw_rules")).and_then(serde_json::Value::as_str) {
        Some(raw) if !raw.is_empty() => {
            let _ = cli.stdout.write_all(raw.as_bytes());
            if !raw.ends_with('\n') {
                let _ = writeln!(cli.stdout);
            }
        }
        _ => {
            let _ = writeln!(cli.stdout, "no firewall rules");
        }
    }
    0
}
