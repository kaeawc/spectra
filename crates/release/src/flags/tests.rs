use super::*;

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn parses_go_flag_forms() {
    let mut f = FlagSet::default().string("out").int("n").list("key");
    f.parse(&args(&["-out", "a", "--n=0x10", "--key", "k1", "-key=k2", "--out=b", "pos", "--n", "3"])).expect("parse");
    assert_eq!(f.str("out"), "b");
    assert_eq!(f.get_int("n"), 16);
    assert_eq!(f.get_list("key"), ["k1", "k2"]);
    assert_eq!(f.args(), ["pos", "--n", "3"]);

    let mut f = FlagSet::default().string("out");
    f.parse(&args(&["--", "-out"])).expect("terminator");
    assert_eq!(f.args(), ["-out"]);
    let mut f = FlagSet::default().string("out");
    f.parse(&args(&["-", "x"])).expect("lone dash");
    assert_eq!(f.args(), ["-", "x"]);
    let mut f = FlagSet::default().string("out");
    f.parse(&args(&["--out", "--flag-looking-value"])).expect("value");
    assert_eq!(f.str("out"), "--flag-looking-value");
}

#[test]
fn errors_carry_go_text() {
    let cases: [(&[&str], &str); 6] = [
        (&["--nope"], "flag provided but not defined: -nope"),
        (&["-h"], "flag: help requested"),
        (&["--help"], "flag: help requested"),
        (&["--out"], "flag needs an argument: -out"),
        (&["-=x"], "bad flag syntax: -=x"),
        (&["--n", "x"], "invalid value \"x\" for flag -n: parse error"),
    ];
    for (a, want) in cases {
        let mut f = FlagSet::default().string("out").int("n");
        assert_eq!(f.parse(&args(a)).expect_err(want), want);
    }
}

#[test]
fn parse_int_is_strconv_base_zero() {
    let ok = [("0", 0), ("-1", -1), ("+2", 2), ("010", 8), ("0o17", 15), ("0b11", 3), ("0x1_0", 16), ("1_000", 1000), ("0_7", 7)];
    for (s, want) in ok {
        assert_eq!(parse_int(s), Ok(want), "{s}");
    }
    assert_eq!(parse_int("9223372036854775807"), Ok(i64::MAX));
    assert_eq!(parse_int("-9223372036854775808"), Ok(i64::MIN));
    for s in ["", "-", "x", "08", "0x", "0b2", "1e3", "_1", "1__0", "1_", "--1"] {
        assert_eq!(parse_int(s), Err("parse error"), "{s}");
    }
    for s in ["9223372036854775808", "-9223372036854775809", "99999999999999999999"] {
        assert_eq!(parse_int(s), Err("value out of range"), "{s}");
    }
}
