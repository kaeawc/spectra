//! owner: query-target parsing and directory normalisation.
use spectra_host::owner::{TargetKind, abs_dirs, parse_target};
use tear_pbt::prelude::*;

#[tear_pbt::test]
fn port_targets_round_trip() {
    let proto = gens::constant_from(vec!["", "tcp", "udp", "TCP", "Udp"]);
    property(gens::tuple((proto, gens::i64_range(-5..=70000))), |cx, (proto, port)| {
        let t = parse_target(&format!(" {proto}:{port} "), "/w");
        cx.collect(if (1..=65535).contains(&port) { "valid" } else { "out of range" });
        match t {
            Ok(t) => {
                prop_assert!((1..=65535).contains(&port));
                prop_assert_eq!(t.kind, TargetKind::Port);
                prop_assert_eq!((t.port, t.proto), (port, proto.to_lowercase()));
            }
            Err(e) => {
                prop_assert!(!(1..=65535).contains(&port));
                prop_assert!(e.0.contains("invalid port"), "{e}");
            }
        }
    })
    .check();
}

#[tear_pbt::test]
fn pid_targets() {
    property(gens::i64_range(-10..=i64::MAX), |_cx, n| match parse_target(&n.to_string(), "/w") {
        Ok(t) => {
            prop_assert_eq!((t.kind, t.pid), (TargetKind::Pid, n));
            prop_assert!(n > 0);
        }
        Err(e) => prop_assert!(n <= 0 && e.0.starts_with("invalid pid")),
    })
    .check();
}

fn seg() -> Gen<String> {
    gens::constant_from(vec!["a", "b", "..", ".", "", "x y"]).map(String::from)
}

/// Every path target is absolute and clean, and cleaning twice changes nothing.
#[tear_pbt::test]
fn path_targets_are_absolute_and_clean() {
    property(gens::tuple((gens::vec(seg(), 1..=5), gens::bool(), gens::bool())), |_cx, (segs, abs, dot)| {
        let raw = format!(
            "{}{}{}",
            if abs {
                "/"
            } else if dot {
                "./"
            } else {
                ""
            },
            segs.join("/"),
            if dot { "/" } else { "" }
        );
        let Ok(t) = parse_target(&raw, "/work/dir") else { return };
        if t.kind != TargetKind::Path {
            return;
        }
        prop_assert!(t.path.starts_with('/'), "{raw:?} -> {:?}", t.path);
        prop_assert!(!t.path.contains("//") && !t.path.split('/').any(|s| s == "." || s == ".."));
        prop_assert!(t.path == "/" || !t.path.ends_with('/'));
        let again = parse_target(&t.path, "/elsewhere").expect("an absolute path parses");
        prop_assert_eq!(again.path, t.path.clone());
    })
    .check();
}

#[tear_pbt::test]
fn abs_dirs_are_absolute_clean_and_idempotent() {
    property(gens::vec(gens::vec(seg(), 0..=4).map(|v| v.join("/")), 0..=4), |_cx, args| {
        let once = abs_dirs(&args, "/work/./dir/");
        prop_assert_eq!(once.len(), args.len());
        prop_assert!(once.iter().all(|d| d.starts_with('/') && !d.contains("//")));
        prop_assert_eq!(abs_dirs(&once, "/other"), once.clone());
    })
    .check();
}

#[tear_pbt::test]
fn parse_target_never_panics() {
    const V: &[&str] = &[":", "tcp", "udp", "/", ".", "..", "8080", "-1", "0", " ", "99999999999999999999", "é", "\n", "a"];
    let g = gens::vec(gens::constant_from(V.to_vec()), 0..=8).map(|v| v.concat());
    property(g, |_cx, s| {
        let _ = parse_target(&s, "/w");
        let _ = abs_dirs(&[s], "");
    })
    .check();
}
