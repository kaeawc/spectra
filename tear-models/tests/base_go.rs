//! Go-compat helpers: goduration, goquote, gopath, goscan, units, gosort.

use spectra_base::gojson::GoDuration;
use spectra_base::{goduration, gopath, goquote, goscan, units};
use spectra_host::gosort;
use tear_pbt::prelude::*;

const US: i64 = 1_000;
const MS: i64 = 1_000_000;
const S: i64 = 1_000_000_000;
const M: i64 = 60 * S;
const H: i64 = 60 * M;

fn dur() -> Gen<i64> {
    gen::frequency([
        (3, gen::i64_range(i64::MIN..=i64::MAX)),
        (2, gen::i64_range(-2_000..=2_000)),
        (2, gen::i64_range(-3 * S..=3 * S)),
        (
            2,
            gen::tuple((gen::i64_range(-200..=200), gen::constant_from([1, US, MS, S, M, H]), gen::i64_range(-2..=2)))
                .map(|(k, u, d)| k * u + d),
        ),
        (1, gen::constant_from([0, 1, -1, i64::MIN, i64::MAX, i64::MIN + 1, i64::MAX - 1, US - 1, MS - 1, S - 1, H, -H])),
    ])
}

// ---------- goduration ----------

#[tear_pbt::test]
fn duration_format_parse_round_trips() {
    property(dur(), |_cx, d| {
        let s = goduration::format_duration(GoDuration(d));
        prop_assert_eq!(goduration::parse_duration(&s), Ok(GoDuration(d)), "via {s:?}");
    })
    .runs(2000)
    .check();
}

#[tear_pbt::test]
fn duration_format_shape_matches_go_string_rules() {
    property(dur(), |_cx, d| {
        let s = goduration::format_duration(GoDuration(d));
        prop_assert_eq!(s.starts_with('-'), d < 0, "{s}");
        let a = d.unsigned_abs();
        if d == 0 {
            prop_assert_eq!(s.as_str(), "0s");
        } else if a < 1_000 {
            prop_assert!(s.ends_with("ns") && !s.contains('.'), "{s}");
        } else if a < 1_000_000 {
            prop_assert!(s.ends_with("\u{b5}s"), "{s}");
        } else if a < 1_000_000_000 {
            prop_assert!(s.ends_with("ms"), "{s}");
        } else {
            let has_h = a >= H as u64;
            let has_m = a >= M as u64;
            prop_assert_eq!(s.contains('h'), has_h, "{s}");
            prop_assert_eq!(s.contains('m'), has_m, "{s}");
            prop_assert!(s.ends_with('s') && !s.ends_with("ms") && !s.ends_with("ns"), "{s}");
        }
        // No trailing zeros in a fraction, never a bare '.'.
        if let Some(dot) = s.find('.') {
            let frac: String = s[dot + 1..].chars().take_while(|c| c.is_ascii_digit()).collect();
            prop_assert!(!frac.is_empty() && !frac.ends_with('0'), "{s}");
        }
    })
    .runs(2000)
    .check();
}

fn dur_text() -> Gen<String> {
    gen::string_of(
        gen::constant_from(['0', '1', '9', '.', '-', '+', 'h', 'm', 's', 'n', 'u', '\u{b5}', '\u{3bc}', 'e', ' ']),
        0..=12,
    )
}

#[tear_pbt::test]
fn duration_parse_never_panics_and_sign_is_symmetric() {
    property(dur_text(), |_cx, s| {
        let plain = goduration::parse_duration(&s);
        if s.starts_with(['-', '+']) {
            return;
        }
        let plus = goduration::parse_duration(&format!("+{s}"));
        prop_assert_eq!(plus.is_ok(), plain.is_ok(), "{s:?}");
        if let (Ok(p), Ok(q)) = (&plain, &plus) {
            prop_assert_eq!(p, q);
        }
        if let (Ok(p), Ok(n)) = (plain, goduration::parse_duration(&format!("-{s}"))) {
            prop_assert_eq!(n.0, p.0.wrapping_neg(), "{s:?}");
        }
    })
    .runs(3000)
    .check();
}

#[tear_pbt::test]
fn duration_parse_then_format_is_canonical() {
    property(dur_text(), |_cx, s| {
        if let Ok(d) = goduration::parse_duration(&s) {
            let f = goduration::format_duration(d);
            prop_assert_eq!(goduration::parse_duration(&f), Ok(d), "{s:?} -> {f:?}");
        }
    })
    .runs(3000)
    .check();
}

fn check_round(d: i64, m: i64) {
    let r = goduration::round(GoDuration(d), GoDuration(m)).0;
    if m <= 0 {
        prop_assert_eq!(r, d);
        return;
    }
    let saturated = r == i64::MAX || r == i64::MIN;
    if !saturated {
        prop_assert_eq!(r % m, 0, "round({d},{m})={r}");
    }
    let diff = (i128::from(r) - i128::from(d)).abs();
    prop_assert!(saturated || 2 * diff <= i128::from(m), "round({d},{m})={r}");
    // Halves away from zero: same sign as d (or zero).
    prop_assert!(r == 0 || (r < 0) == (d < 0), "round({d},{m})={r}");
}

#[tear_pbt::test]
fn duration_round_is_nearest_multiple() {
    let m = gen::frequency([
        (3, gen::constant_from([1, 2, 3, 7, 10, US, MS, S, M, H])),
        (1, gen::i64_range(-5..=(1 << 62))),
    ]);
    property((dur(), m), |_cx, (d, m)| check_round(d, m)).runs(2000).check();
}

// BUG: goduration::round computes `r + r < m` in i64; with m > 2^62 and |r| >= 2^62 the sum
// overflows (debug: panic "attempt to add with overflow"; release: wraps negative and rounds
// the wrong way, e.g. round(2^62, 2^62+1) = 0 where Go returns 2^62+1). Go's lessThanHalf adds
// as uint64 precisely to avoid this. Today's callers pass m = 1s/1m/1h, so it is latent.
#[tear_pbt::test]
#[should_panic(expected = "Minimal counterexample")]
fn duration_round_huge_multiple() {
    property((dur(), gen::i64_range((1 << 62)..=i64::MAX)), |_cx, (d, m)| check_round(d, m))
        .runs(2000)
        .failure_dir("none")
        .check();
}

// ---------- goquote ----------

/// Go's strconv.Unquote for a double-quoted literal (test-side inverse).
fn unquote(q: &str, delim: char) -> Option<String> {
    let inner = q.strip_prefix(delim)?.strip_suffix(delim)?;
    let mut out = String::new();
    let mut it = inner.chars();
    while let Some(c) = it.next() {
        if c == delim {
            return None;
        }
        if c != '\\' {
            out.push(c);
            continue;
        }
        let e = it.next()?;
        let hex = |it: &mut std::str::Chars<'_>, n: usize| -> Option<u32> {
            let s: String = it.by_ref().take(n).collect();
            if s.len() != n || s.chars().any(|c| c.is_ascii_uppercase()) {
                return None;
            }
            u32::from_str_radix(&s, 16).ok()
        };
        out.push(match e {
            'a' => '\u{7}',
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'v' => '\u{b}',
            '\\' => '\\',
            '"' | '\'' if e == delim => e,
            'x' => char::from_u32(hex(&mut it, 2)?)?,
            'u' => char::from_u32(hex(&mut it, 4)?)?,
            'U' => char::from_u32(hex(&mut it, 8)?)?,
            _ => return None,
        });
    }
    Some(out)
}

fn tricky_string() -> Gen<String> {
    gen::frequency([
        (2, gen::string().max_len(12)),
        (
            3,
            gen::string_of(
                gen::constant_from([
                    'a', '"', '\'', '\\', '\n', '\t', '\0', '\u{7}', '\u{7f}', '\u{80}', '\u{85}', '\u{a0}', '\u{ad}', '\u{e9}',
                    '\u{378}', '\u{2028}', '\u{feff}', '\u{fffd}', '\u{ffff}', '\u{10000}', '\u{1f600}', '\u{e0001}', '\u{10ffff}',
                ]),
                0..=8,
            ),
        ),
    ])
}

#[tear_pbt::test]
fn quote_unquote_round_trips() {
    property(tricky_string(), |_cx, s| {
        let q = goquote::quote(&s);
        prop_assert_eq!(unquote(&q, '"'), Some(s.clone()), "{q}");
        // Every raw (unescaped) rune in the output is printable.
        prop_assert!(q.chars().all(goquote::is_print), "{q:?}");
    })
    .runs(3000)
    .check();
}

#[tear_pbt::test]
fn quote_rune_agrees_with_quote() {
    property(gen::frequency([(1, gen::char()), (1, gen::char_range('\0'..='\u{ff}'))]), |_cx, c| {
        let r = goquote::quote_rune(c);
        prop_assert_eq!(unquote(&r, '\''), Some(c.to_string()), "{r}");
        if c != '"' && c != '\'' {
            let q = goquote::quote(&c.to_string());
            prop_assert_eq!(&r[1..r.len() - 1], &q[1..q.len() - 1]);
        }
    })
    .runs(3000)
    .check();
}

// ---------- gopath ----------

fn path() -> Gen<String> {
    gen::frequency([
        (4, gen::string_of(gen::constant_from(['a', 'b', '/', '.']), 0..=10)),
        (
            1,
            gen::vec(gen::constant_from(["", ".", "..", "a", "b.c", "...", ".x"]), 0..=5).map(|v| v.join("/")),
        ),
    ])
}

#[tear_pbt::test]
fn clean_is_idempotent_and_canonical() {
    property(path(), |_cx, p| {
        let c = gopath::clean(&p);
        prop_assert_eq!(gopath::clean(&c), c.clone(), "{p:?}");
        prop_assert!(!c.is_empty());
        prop_assert!(!c.contains("//"), "{p:?} -> {c:?}");
        prop_assert!(c == "/" || !c.ends_with('/'), "{c:?}");
        prop_assert_eq!(c.starts_with('/'), p.starts_with('/'));
        let elems: Vec<&str> = c.split('/').filter(|e| !e.is_empty()).collect();
        prop_assert!(c == "." || !elems.contains(&"."), "{c:?}");
        // ".." only as a leading run, and never after a root.
        let first_non = elems.iter().position(|e| *e != "..").unwrap_or(elems.len());
        prop_assert!(!elems[first_non..].contains(&".."), "{c:?}");
        prop_assert!(!c.starts_with('/') || first_non == 0, "{c:?}");
    })
    .runs(3000)
    .check();
}

#[tear_pbt::test]
fn join_of_dir_and_base_rebuilds_clean_path() {
    property(path(), |_cx, p| {
        let c = gopath::clean(&p);
        let d = gopath::dir(&c);
        let b = gopath::base(&c);
        prop_assert_eq!(gopath::dir(&p), gopath::clean(&gopath::dir(&p)));
        if c == "/" {
            prop_assert_eq!((d.as_str(), b.as_str()), ("/", "/"));
        } else {
            prop_assert_eq!(gopath::join(&[&d, &b]), c.clone(), "dir={d:?} base={b:?}");
        }
        prop_assert!(gopath::base(&p).ends_with(gopath::ext(&p)), "{p:?}");
    })
    .runs(3000)
    .check();
}

#[tear_pbt::test]
fn join_cleans_the_concatenation() {
    property((path(), path()), |_cx, (a, b)| {
        let j = gopath::join(&[&a, &b]);
        let want = match (a.is_empty(), b.is_empty()) {
            (true, true) => String::new(),
            (true, false) => gopath::clean(&b),
            (false, true) => gopath::clean(&a),
            (false, false) => gopath::clean(&format!("{a}/{b}")),
        };
        prop_assert_eq!(j, want);
    })
    .runs(2000)
    .check();
}

#[tear_pbt::test]
fn rel_then_join_reaches_target() {
    property((path(), path()), |_cx, (b, t)| {
        if let Some(r) = gopath::rel(&b, &t) {
            prop_assert!(!gopath::is_abs(&r), "rel({b:?},{t:?})={r:?}");
            prop_assert_eq!(gopath::join(&[&b, &r]), gopath::clean(&t), "rel({b:?},{t:?})={r:?}");
        } else {
            // Go errors only when abs-ness differs or base has a '..' past the common prefix.
            prop_assert!(
                gopath::is_abs(&gopath::clean(&b)) != gopath::is_abs(&gopath::clean(&t)) || gopath::clean(&b).contains(".."),
                "rel({b:?},{t:?}) = None"
            );
        }
    })
    .runs(3000)
    .check();
}

// ---------- goscan ----------

fn scan_data() -> Gen<Vec<u8>> {
    gen::frequency([
        (6, gen::vec(gen::constant_from([b'a', b'\n', b'\r', b'x']), 0..=12)),
        (
            1,
            gen::tuple((
                gen::vec(gen::constant_from([b'a', b'\n', b'\r']), 0..=4),
                gen::constant_from([65_534usize, 65_535, 65_536, 65_537]),
                gen::vec(gen::constant_from([b'a', b'\n', b'\r']), 0..=4),
            ))
            .map(|(a, n, c)| {
                let mut v = a;
                v.extend(std::iter::repeat_n(b'x', n));
                v.extend(c);
                v
            }),
        ),
    ])
}

#[tear_pbt::test]
fn scan_lines_agrees_with_split_model() {
    property(scan_data(), |_cx, data| {
        let got: Vec<&[u8]> = goscan::lines(&data).collect();
        let mut raw: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
        if data.is_empty() || data.ends_with(b"\n") {
            raw.pop();
        }
        let mut want = Vec::new();
        for l in raw {
            if l.len() >= goscan::MAX_SCAN_TOKEN_SIZE {
                break;
            }
            want.push(l.strip_suffix(b"\r").unwrap_or(l));
        }
        prop_assert_eq!(got, want);
    })
    .runs(1000)
    .check();
}

// ---------- units ----------

const K: u64 = 1024;

fn size() -> Gen<u64> {
    gen::frequency([
        (2, gen::u64_range(0..=u64::MAX)),
        (2, gen::u64_range(0..=5 * K * K * K)),
        (
            3,
            gen::tuple((gen::constant_from([K, K * K, K * K * K, K * K * K * K]), gen::u64_range(0..=1100), gen::i64_range(-600..=600)))
                .map(|(u, k, d)| (u * k).saturating_add_signed(d)),
        ),
    ])
}

fn value(s: &str) -> f64 {
    let (num, unit) = s.split_once(' ').expect("space");
    let mult = match unit {
        "B" => 1,
        "KiB" => K,
        "MiB" => K * K,
        "GiB" => K * K * K,
        "TiB" => K * K * K * K,
        u => panic!("unit {u}"),
    };
    num.parse::<f64>().expect("num") * mult as f64
}

#[tear_pbt::test]
fn iec_is_monotonic_and_close() {
    property((size(), gen::u64_range(0..=K * K)), |_cx, (n, step)| {
        let m = n.saturating_add(step);
        for f in [units::iec_u64 as fn(u64) -> String, units::iec_tib] {
            let (a, b) = (f(n), f(m));
            prop_assert!(value(&a) <= value(&b), "{n}:{a} > {m}:{b}");
            let tol = match a.rsplit(' ').next() {
                Some("TiB") => (K * K * K * K) as f64 * 0.05,
                Some("GiB") => (K * K * K) as f64 * 0.05,
                Some("MiB") => (K * K) as f64 * 0.5,
                Some("KiB") => K as f64 * 0.5,
                _ => 0.0,
            };
            prop_assert!((value(&a) - n as f64).abs() <= tol * 1.0000001, "{n} -> {a}");
        }
        prop_assert_eq!(units::iec_compact(n), units::iec_u64(n).replace(' ', ""));
        if let Ok(i) = i64::try_from(n) {
            prop_assert_eq!(units::iec(i), units::iec_u64(n));
        }
    })
    .runs(3000)
    .check();
}

// ---------- gosort ----------

fn keys() -> Gen<Vec<u8>> {
    gen::frequency([
        (2, gen::vec(gen::u8_range(0..=3), 0..=80)),
        (2, gen::vec(gen::u8_range(0..=255), 0..=200)),
        (1, gen::tuple((gen::usize_range(0..=200), gen::bool())).map(|(n, desc)| {
            (0..n).map(|i| if desc { (n - i) as u8 } else { (i / 3) as u8 }).collect()
        })),
    ])
}

#[tear_pbt::test]
fn gosort_sorts_and_permutes() {
    property(keys(), |_cx, ks| {
        let mut v: Vec<(u8, usize)> = ks.iter().copied().enumerate().map(|(i, k)| (k, i)).collect();
        gosort::slice(&mut v, |a, b| a.0 < b.0);
        prop_assert!(v.windows(2).all(|w| w[0].0 <= w[1].0), "not sorted");
        let mut ids: Vec<usize> = v.iter().map(|x| x.1).collect();
        ids.sort_unstable();
        prop_assert_eq!(ids, (0..ks.len()).collect::<Vec<_>>());
        // With a total order (ties broken by index), it agrees with std's stable sort.
        let mut a: Vec<(u8, usize)> = ks.iter().copied().enumerate().map(|(i, k)| (k, i)).collect();
        let mut b = a.clone();
        gosort::slice(&mut a, |x, y| x > y);
        b.sort_by(|x, y| y.cmp(x));
        prop_assert_eq!(a, b);
    })
    .runs(2000)
    .check();
}

#[tear_pbt::test]
fn gosort_inconsistent_comparator_does_not_panic() {
    property((keys(), gen::vec(gen::bool(), 1..=64)), |_cx, (ks, bits)| {
        let mut v = ks.clone();
        let mut i = 0usize;
        gosort::slice(&mut v, |_, _| {
            i += 1;
            bits[i % bits.len()]
        });
        let (mut x, mut y) = (v, ks);
        x.sort_unstable();
        y.sort_unstable();
        prop_assert_eq!(x, y);
    })
    .runs(2000)
    .check();
}
