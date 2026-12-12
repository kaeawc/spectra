//! codesignout::only_detritus: true exactly when every non-header line ends with the detritus
//! complaint and at least one such line exists.

use spectra_macos::codesignout::{DETRITUS_COMPLAINT, only_detritus};
use tear_pbt::prelude::*;

fn line() -> Gen<String> {
    gens::frequency([
        (3, gens::constant_from(["", "In subcomponent: /x.app", "In architecture: arm64", "  \t "]).map(String::from)),
        (3, gens::constant_from(["", "a.app: ", "/x/y: "]).map(|p| format!("{p}{DETRITUS_COMPLAINT}"))),
        (
            1,
            gens::constant_from([
                "a.app: code object is not signed at all",
                "a.app: a sealed resource is missing or invalid",
                DETRITUS_COMPLAINT,
            ])
            .map(String::from),
        ),
    ])
}

#[tear_pbt::test]
fn only_detritus_matches_a_line_model() {
    property(
        (gens::vec(line(), 0..=6), gens::constant_from(["\n", "\r\n", "\n\n"]), gens::constant_from(["", " ", "\n", "\u{a0}"])),
        |cx, (lines, sep, pad)| {
            let text = format!("{pad}{}{pad}", lines.join(sep));
            let mut want = false;
            let mut ok = true;
            for l in text.trim().split('\n').map(str::trim) {
                if l.is_empty() || l.starts_with("In subcomponent:") || l.starts_with("In architecture:") {
                    continue;
                }
                ok &= l.ends_with(DETRITUS_COMPLAINT);
                want = true;
            }
            cx.collect(if want && ok { "detritus only" } else { "other" });
            prop_assert_eq!(only_detritus(&text), want && ok, "{text:?}");
        },
    )
    .check();
}

#[tear_pbt::test]
fn adding_another_complaint_clears_it() {
    property(gens::vec(line(), 0..=5), |_cx, lines| {
        let mut text = lines.join("\n");
        text.push_str("\nx: code object is not signed at all");
        prop_assert!(!only_detritus(&text));
    })
    .check();
}
