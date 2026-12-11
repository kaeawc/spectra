use super::*;

use spectra_base::env::MapEnv;

#[test]
fn requested_reads_the_variable_and_refuses_ci() {
    assert!(!requested(&MapEnv::default()));
    assert!(!requested(&MapEnv::new([(VAR, "0")])));
    assert!(requested(&MapEnv::new([(VAR, "1")])));
    assert!(!requested(&MapEnv::new([("CI", "true")])));
    let ci = std::panic::catch_unwind(|| requested(&MapEnv::new([(VAR, "1"), ("CI", "true")])));
    assert!(ci.is_err(), "update mode must refuse CI");
}

#[test]
fn diff_shows_changed_lines_under_their_line_numbers() {
    let d = diff(b"a\nb\nc\nd\n", b"a\nB\nc\nd\ne\n");
    assert_eq!(d, "@@ -2 +2\n-b\n+B\n@@ -5 +5\n+e\n");
    assert_eq!(diff(b"same\n", b"same\n"), "");
}

#[test]
fn diff_caps_what_it_prints() {
    let want: String = (0..300).map(|i| format!("{i}\n")).collect();
    let got: String = (0..300).map(|i| format!("x{i}\n")).collect();
    let d = diff(want.as_bytes(), got.as_bytes());
    assert_eq!(d.lines().filter(|l| l.starts_with(['-', '+'])).count(), SHOWN);
    assert!(d.ends_with("... 400 more changed lines\n"), "{}", &d[d.len() - 60..]);
}
