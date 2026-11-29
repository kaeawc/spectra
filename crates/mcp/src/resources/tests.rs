use super::*;
use crate::artifacts::ReadContents;

#[test]
fn listed_resources_are_in_uri_order() {
    let uris: Vec<&str> = RESOURCES.iter().map(|r| r.uri).collect();
    let mut sorted = uris.clone();
    sorted.sort_unstable();
    assert_eq!(uris, sorted);
    assert!(known(CAPABILITIES_URI) && known(FIRING_ALERTS_URI) && !known("spectra://nope") && !known(""));
    assert!(live(HOST_HEALTH_URI) && !live(CAPABILITIES_URI));
    assert!(static_text(WORKFLOWS_URI).is_some_and(|t| t.starts_with("# Debug Workflows\n")) && static_text(FIRING_ALERTS_URI).is_none());
}

#[test]
fn paging_resumes_after_the_cursors_key() {
    let keys = ["a", "b", "c"];
    assert_eq!(page(&keys, |k| k, "").expect("first"), &keys[..]);
    let token = |uid: &str| crate::params::base64_url_encode_gob(uid);
    assert_eq!(page(&keys, |k| k, &token("a")).expect("after a"), &keys[1..]);
    assert_eq!(page(&keys, |k| k, &token("b")).expect("after b"), &keys[2..]);
    assert_eq!(page(&keys, |k| k, &token("bb")).expect("after bb"), &keys[2..]);
    assert!(page(&keys, |k| k, &token("c")).expect("after c").is_empty());
    assert_eq!(page(&keys, |k| k, "!!").expect_err("bad").message, "invalid params");
}

#[test]
fn a_read_is_the_sdks_read_result() {
    let text = Read::of(ReadContents::new("u://a", "text/markdown", b"hi <b>".to_vec()));
    assert_eq!(
        encode_read(&text, false).expect("encode").get(),
        r#"{"ttlMs":0,"cacheScope":"public","contents":[{"uri":"u://a","mimeType":"text/markdown","text":"hi \u003cb\u003e"}]}"#
    );
    assert!(encode_read(&text, true).expect("encode").get().ends_with(r#"}],"resultType":"complete"}"#));
    let blob = Read::of(ReadContents::new("u://b", "application/octet-stream", vec![0, 1, 2, 255]));
    assert!(encode_read(&blob, false).expect("encode").get().contains(r#""blob":"AAEC/w==""#));
    // Empty text is left out; an empty blob is not.
    let empty = Read::of(ReadContents::new("u://c", "text/plain", Vec::new()));
    assert_eq!(
        encode_read(&empty, false).expect("encode").get(),
        r#"{"ttlMs":0,"cacheScope":"public","contents":[{"uri":"u://c","mimeType":"text/plain"}]}"#
    );
    let none = Read::of(ReadContents::new("u://d", "application/octet-stream", Vec::new()));
    assert!(encode_read(&none, false).expect("encode").get().contains(r#""blob":"""#));
    let live = Read::json("u://e", b"{}", 5000);
    assert!(encode_read(&live, false).expect("encode").get().starts_with(r#"{"ttlMs":5000,"cacheScope":"private","#));
}

#[test]
fn base64_pads_like_go() {
    for (raw, want) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg==")] {
        assert_eq!(base64_std(raw.as_bytes()), want);
    }
    assert_eq!(base64_std(&[0xfb, 0xff]), "+/8=");
}

#[test]
fn not_found_names_the_uri() {
    let e = not_found("a\"b\u{2028}");
    assert_eq!((e.code, e.message.as_str()), (-32602, "Resource not found"));
    assert_eq!(e.data.as_deref(), Some(r#"{"uri":"a\"b\u2028"}"#));
}
