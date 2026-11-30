use spectra_base::env::MapEnv;

use super::*;

/// A command layer whose daemon directory holds no socket.
fn ctx(dir: &str) -> Ctx {
    Ctx { env: Arc::new(MapEnv::new([("HOME", "/home/user"), ("SPECTRA_DAEMON_DIR", dir)])), ..Ctx::system("dev") }
}

#[test]
fn a_host_without_a_daemon_answers_as_go_does() {
    let deps = Deps::new(ctx("/nonexistent/spectra-daemon"));
    let proto = Protocol::new(&deps).with_warm(false);
    let read = proto.read(&Cancel::new(), FIRING_ALERTS_URI).expect("alerts");
    assert_eq!(
        read.contents[0].text.as_deref(),
        Some(
            r#"{"alerts":[],"daemon":"not running","message":"start it with `spectra daemon start` or install it with `spectra daemon install`"}"#
        )
    );
    // Its health is the host's own sample, with no daemon section.
    let health = proto.read(&Cancel::new(), HOST_HEALTH_URI).expect("health");
    let text = health.contents[0].text.clone().unwrap_or_default();
    assert!(text.starts_with(r#"{"daemon":"not running","at":""#) && !text.contains("active_alerts"), "{text}");
}

#[test]
fn reads_route_by_uri() {
    let deps = Deps::new(ctx("/nonexistent/spectra-daemon"));
    let proto = Protocol::new(&deps).with_warm(false).with_snapshots(Arc::new(artifacts::NoSnapshots));
    let cancel = Cancel::new();
    assert!(proto.read(&cancel, resources::CAPABILITIES_URI).is_ok_and(|r| r.contents[0].mime_type == "text/markdown"));
    for uri in ["spectra://nope", "", "spectra://artifact/sample/x.txt", "spectra://artifact/snapshot/s1", "spectra://artifact/bad/x"] {
        let e = proto.read(&cancel, uri).err().expect(uri);
        assert_eq!((e.code, e.message.as_str()), (-32602, "Resource not found"), "{uri}");
    }
    assert!(Protocol::read_takes_slot(FIRING_ALERTS_URI) && Protocol::read_takes_slot("spectra://artifact/x"));
    assert!(!Protocol::read_takes_slot(resources::CAPABILITIES_URI) && !Protocol::read_takes_slot("spectra://nope"));
}
