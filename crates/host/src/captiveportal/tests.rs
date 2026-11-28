//! Ported from `internal/captiveportal/captiveportal_test.go`.

use std::time::Duration;

use spectra_base::clock::FakeClock;

use super::*;

const SUCCESS_BODY: &str = "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>\n";

fn run(resp: Result<Response, &str>) -> ProbeResult {
    let clock = FakeClock::new(jiff::Timestamp::UNIX_EPOCH);
    probe(&FixedFetcher(resp.map_err(str::to_string)), Duration::from_secs(5), &clock)
}

fn ok(status: i64) -> Response {
    Response { status_code: status, ..Response::default() }
}

#[test]
fn clear() {
    let r = run(Ok(Response { body: SUCCESS_BODY.into(), elapsed_ms: 12, ..ok(200) }));
    assert!(!r.portal && !r.proxied);
    assert_eq!((r.status_code, r.elapsed_ms), (200, 12));
    assert_eq!(r.reason, "clear — Apple success page returned, no captive portal");
}

#[test]
fn redirect_is_a_portal() {
    let r = run(Ok(Response { location: "https://portal.hotel.example/login".into(), ..ok(302) }));
    assert!(r.portal);
    assert_eq!(r.location, "https://portal.hotel.example/login");
    assert_eq!(run(Ok(ok(301))).reason, "redirected to a portal login page: (no Location header)");
}

#[test]
fn login_body_and_marker_fragment_are_portals() {
    assert!(run(Ok(Response { body: "<html><body>Please sign in to WiFi</body></html>".into(), ..ok(200) })).portal);
    let body = "<html><head><TITLE>Success</TITLE></head><body>Please log in to continue</body></html>";
    assert!(run(Ok(Response { body: body.into(), ..ok(200) })).portal);
}

#[test]
fn proxy_server_header_marks_proxied() {
    let r = run(Ok(Response { body: SUCCESS_BODY.into(), server: "ZScaler/1.0".into(), ..ok(200) }));
    assert!(!r.portal && r.proxied);
    assert_eq!(r.reason, "clear, but the response passed through a proxy (Server: ZScaler/1.0)");
}

#[test]
fn status_511_is_a_portal() {
    assert!(run(Ok(ok(511))).portal);
}

#[test]
fn proxied_but_clear() {
    let r = run(Ok(Response { body: SUCCESS_BODY.into(), via: "1.1 proxy.corp".into(), ..ok(200) }));
    assert!(!r.portal && r.proxied);
    assert_eq!(r.via, "1.1 proxy.corp");
}

#[test]
fn fetch_error_is_not_a_portal() {
    let r = run(Err("dial tcp: no route to host"));
    assert_eq!(r.error, "dial tcp: no route to host");
    assert!(!r.portal);
}

#[test]
fn unexpected_status_is_captive() {
    assert!(run(Ok(ok(403))).portal);
}
