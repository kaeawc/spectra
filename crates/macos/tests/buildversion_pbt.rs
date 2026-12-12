//! buildversion: a stamped version wins; a source build reports dev, dev+<rev> or
//! dev+<rev>.dirty, and every dev form is recognized by is_dev.

use spectra_macos::buildversion::{self, BuildInfo, DEV};
use tear_pbt::prelude::*;

fn stamped() -> Gen<String> {
    gens::frequency([
        (2, gens::constant_from(["", "dev", "v1.2.3", "dev+abc", "(devel)", "1.0"]).map(String::from)),
        (1, gens::string_of(gens::constant_from(['v', '1', '.', '+', 'd', ' ']), 0..=6)),
    ])
}

fn hex() -> Gen<String> {
    gens::string_of(gens::constant_from(['0', '9', 'a', 'f']), 0..=20)
}

fn info() -> Gen<Option<BuildInfo>> {
    let main = gens::constant_from(["", "(devel)", "v0.9.1", "v0.0.0-2024-abc"]).map(String::from);
    gens::option(gens::tuple((main, hex(), gens::option(gens::bool()), gens::bool())).map(|(main_version, rev, modified, junk)| {
        let mut settings = Vec::new();
        if junk {
            settings.push(("vcs".to_string(), "git".to_string()));
        }
        settings.push(("vcs.revision".to_string(), rev));
        if let Some(m) = modified {
            settings.push(("vcs.modified".to_string(), m.to_string()));
        }
        BuildInfo { main_version, settings }
    }))
}

#[tear_pbt::test]
fn stamped_release_versions_are_kept_verbatim() {
    property((stamped(), info()), |_cx, (s, info)| {
        if !s.is_empty() && s != DEV {
            prop_assert_eq!(buildversion::resolve(&s, info.as_ref()), s);
        }
    })
    .check();
}

#[tear_pbt::test]
fn source_builds_name_their_revision() {
    property((gens::constant_from(["", DEV]), info()), |cx, (s, info)| {
        let got = buildversion::resolve(s, info.as_ref());
        let Some(info) = info else {
            prop_assert_eq!(got, DEV);
            return;
        };
        let rev = &info.settings.iter().find(|(k, _)| k == "vcs.revision").expect("generated").1;
        let dirty = info.settings.iter().any(|(k, v)| k == "vcs.modified" && v == "true");
        cx.collect(if rev.is_empty() { "no revision" } else { "revision" });
        if rev.is_empty() {
            let tagged = !info.main_version.is_empty() && info.main_version != "(devel)";
            prop_assert_eq!(got, if tagged { info.main_version.clone() } else { DEV.to_string() });
            return;
        }
        let short: String = rev.chars().take(12).collect();
        prop_assert_eq!(got.clone(), format!("{DEV}+{short}{}", if dirty { ".dirty" } else { "" }));
        prop_assert!(buildversion::is_dev(&got));
    })
    .check();
}

#[tear_pbt::test]
fn is_dev_is_exactly_dev_or_dev_plus() {
    property(stamped(), |_cx, s| {
        prop_assert_eq!(buildversion::is_dev(&s), s == "dev" || s.starts_with("dev+"));
    })
    .check();
}
