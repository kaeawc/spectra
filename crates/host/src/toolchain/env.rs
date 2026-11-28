//! The environment snapshot (Go's `env.go`).

use std::collections::BTreeMap;

use spectra_base::env::Env;

use super::EnvSnapshot;

const PROXY_KEYS: &[&str] = &["http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY", "all_proxy", "ALL_PROXY"];

/// Go's `collectEnv`: named keys only; the shell's base name, PATH in order without repeats, and
/// the proxy variables under lower-case names (an upper-case spelling set too wins).
pub(super) fn collect(env: &dyn Env) -> EnvSnapshot {
    let get = |k: &str| env.var(k).unwrap_or_default();
    let mut snap = EnvSnapshot {
        java_home: get("JAVA_HOME"),
        go_path: get("GOPATH"),
        go_root: get("GOROOT"),
        npm_prefix: get("NPM_CONFIG_PREFIX"),
        pnpm_home: get("PNPM_HOME"),
        ..EnvSnapshot::default()
    };
    let shell = get("SHELL");
    snap.shell = shell.rsplit_once('/').map_or(shell.as_str(), |(_, b)| b).to_string();
    let path = get("PATH");
    for d in path.split(':') {
        if !d.is_empty() && !snap.path_dirs.iter().any(|s| s == d) {
            snap.path_dirs.push(d.to_string());
        }
    }
    let mut proxies = BTreeMap::new();
    for k in PROXY_KEYS {
        let v = get(k);
        if !v.is_empty() {
            proxies.insert(k.to_lowercase(), v);
        }
    }
    snap.proxy_env_vars = proxies;
    snap
}
