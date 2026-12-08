//! Go's `resolveBisectHost` cases from `cmd/spectra/bisect_test.go`.

use super::*;

#[test]
fn host_is_resolved_like_go() {
    let rows = [
        HostRow { hostname: "laptop".into(), machine_uuid: "A".into(), ..Default::default() },
        HostRow { hostname: "work-mac".into(), machine_uuid: "B".into(), ..Default::default() },
    ];
    assert_eq!(resolve_host(&rows, "work-mac").expect("host").machine_uuid, "B");
    assert_eq!(resolve_host(&rows, "nope"), Err("no stored host named \"nope\"".into()));
    assert_eq!(resolve_host(&rows, ""), Err("multiple hosts stored \u{2014} specify --host <hostname>".into()));
    assert_eq!(resolve_host(&rows[..1], "").expect("host").machine_uuid, "A");
    assert_eq!(resolve_host(&[], ""), Err("no hosts in the store \u{2014} run `spectra snapshot` first".into()));
}
