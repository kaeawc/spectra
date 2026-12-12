//! plist::decode: XML plists written from a model decode back to it; lookup follows nested
//! dicts; the decoder never panics on arbitrary or semi-structured binary/XML bytes (Info.plist
//! files come from app bundles, which anyone can ship).

use spectra_base::plist::{self, Value};
use tear_pbt::prelude::*;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn xml(v: &Value, out: &mut String) {
    match v {
        Value::String(s) => out.push_str(&format!("<string>{}</string>", esc(s))),
        Value::Int(i) => out.push_str(&format!("<integer>{i}</integer>")),
        Value::Float(f) => out.push_str(&format!("<real>{f}</real>")),
        Value::Bool(true) => out.push_str("<true/>"),
        Value::Bool(false) => out.push_str("<false/>"),
        Value::Data(d) => out.push_str(&format!("<data>{}</data>", b64(d))),
        Value::Date(t) => out.push_str(&format!("<date>{}</date>", spectra_base::gojson::GoTime::utc(*t))),
        Value::Array(a) => {
            out.push_str("<array>");
            a.iter().for_each(|x| xml(x, out));
            out.push_str("</array>");
        }
        Value::Dict(d) => {
            out.push_str("<dict>");
            for (k, x) in d {
                out.push_str(&format!("<key>{}</key>", esc(k)));
                xml(x, out);
            }
            out.push_str("</dict>");
        }
    }
}

fn document(v: &Value) -> Vec<u8> {
    let mut s = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">",
    );
    xml(v, &mut s);
    s.push_str("</plist>");
    s.into_bytes()
}

fn text() -> Gen<String> {
    gens::string_of(
        gens::frequency([
            (3, gens::constant_from(['a', '<', '&', '>', '"', '\'', '.', '\u{e9}', '\u{1f600}'])),
            (1, gens::char_range('\u{20}'..='\u{d7ff}')),
        ]),
        0..=6,
    )
}

fn value() -> Gen<Value> {
    let leaf = gens::one_of([
        text().map(Value::String),
        gens::i64_range(i64::MIN..=i64::MAX).map(Value::Int),
        gens::f64_range(-1e300..=1e300).map(Value::Float),
        gens::bool().map(Value::Bool),
        gens::bytes_len(0..=7).map(Value::Data),
        gens::tuple((
            gens::i64_range(1900..=2200),
            gens::u8_range(1..=12),
            gens::u8_range(1..=28),
            gens::u8_range(0..=23),
            gens::u8_range(0..=59),
        ))
        .map(|(y, mo, d, h, mi)| {
            Value::Date(
                spectra_base::gojson::GoTime::parse_rfc3339(&format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:07Z")).expect("ok").instant,
            )
        }),
    ]);
    gens::recursive(leaf, |g| {
        gens::one_of([gens::vec(g.clone(), 0..=3).map(Value::Array), gens::btree_map(text(), g, 0..=3).map(Value::Dict)])
    })
}

#[tear_pbt::test]
fn xml_plist_decodes_to_the_model() {
    property(value(), |cx, v| {
        cx.collect(&format!("{:?}", v.kind()));
        let got = plist::decode(&document(&v));
        prop_assert_eq!(got.as_ref().ok(), Some(&v), "{:?}\n{}", got, String::from_utf8_lossy(&document(&v)));
    })
    .check();
}

#[tear_pbt::test]
fn lookup_follows_nested_dicts() {
    let key = gens::string_of(gens::constant_from(['a', 'b']), 1..=2);
    let leaf = gens::i64_range(0..=9).map(Value::Int);
    let tree = gens::recursive(leaf, move |g| gens::btree_map(key.clone(), g, 1..=3).map(Value::Dict));
    property(tree, |_cx, root| {
        fn walk(v: &Value, path: &mut Vec<String>, root: &Value) -> Result<(), String> {
            let p = path.join(".");
            if root.lookup(&p) != Some(v) {
                return Err(format!("lookup({p:?})"));
            }
            if let Value::Dict(d) = v {
                for (k, c) in d {
                    path.push(k.clone());
                    walk(c, path, root)?;
                    path.pop();
                }
            }
            Ok(())
        }
        let r = walk(&root, &mut Vec::new(), &root);
        prop_assert!(r.is_ok(), "{r:?}");
        prop_assert_eq!(root.lookup("a..b"), None);
    })
    .check();
}

fn be(n: u64, size: usize) -> Vec<u8> {
    n.to_be_bytes()[8 - size.min(8)..].to_vec()
}

/// A binary plist with a well-formed header and trailer but arbitrary object bytes, offsets and
/// sizes, so the parser goes past its first checks.
fn binary_plist() -> Gen<Vec<u8>> {
    let marker = gens::frequency([
        (
            4,
            gens::constant_from([
                0x00u8, 0x08, 0x09, 0x10, 0x11, 0x13, 0x14, 0x23, 0x33, 0x41, 0x4f, 0x51, 0x5f, 0x61, 0x80, 0x81, 0xa1, 0xa2, 0xaf, 0xd1,
                0xdf, 0x01, 0x02, 0x10, 0xff,
            ]),
        ),
        (1, gens::u8_range(0..=255)),
    ]);
    let size = gens::frequency([(4, gens::usize_range(1..=2)), (1, gens::constant_from([0usize, 3, 4, 8, 9]))]);
    let big = gens::frequency([(6, gens::u64_range(0..=8)), (1, gens::constant_from([u64::MAX, 1 << 32, 1 << 62, 255, 65535]))]);
    gens::tuple((
        gens::vec(marker, 0..=16),
        gens::vec(gens::u64_range(0..=24), 0..=6),
        size.clone(),
        size,
        big.clone(),
        big.clone(),
        gens::option(big),
    ))
    .map(|(objects, offsets, off_size, ref_size, num, top, table_at)| {
        let mut out = b"bplist00".to_vec();
        out.extend(objects);
        let table = out.len() as u64;
        for o in &offsets {
            out.extend(be(*o + 8, off_size));
        }
        out.extend([0u8; 6]);
        out.push(off_size as u8);
        out.push(ref_size as u8);
        out.extend(num.to_be_bytes());
        out.extend(top.to_be_bytes());
        out.extend(table_at.unwrap_or(table).to_be_bytes());
        out
    })
}

fn xml_soup() -> Gen<Vec<u8>> {
    let tok = gens::constant_from([
        "<plist>",
        "</plist>",
        "<dict>",
        "</dict>",
        "<array>",
        "</array>",
        "<key>k</key>",
        "<string>s</string>",
        "<integer>9223372036854775808</integer>",
        "<integer>-1</integer>",
        "<integer>0x10</integer>",
        "<real>nan</real>",
        "<real>1e999</real>",
        "<date>0000-01-01T00:00:00Z</date>",
        "<date>99999-01-01T00:00:00Z</date>",
        "<data>@@</data>",
        "<data>AA</data>",
        "<true/>",
        "<uid>",
        "&amp;",
        "&#0;",
        "&#xFFFFFFFF;",
        "<",
        ">",
    ]);
    gens::vec(tok, 0..=12).map(|v| format!("<?xml version=\"1.0\"?>{}", v.concat()).into_bytes())
}

#[tear_pbt::test]
fn decode_never_panics() {
    let g = gens::frequency([(4, binary_plist()), (2, xml_soup()), (1, gens::bytes_len(0..=48))]);
    property(g, |cx, data| {
        let r = plist::decode(&data);
        cx.collect(if r.is_ok() { "ok" } else { "err" });
        if let Ok(v) = r {
            let _ = plist::prefs::time_machine_prefs_from_value(&v);
            let _ = plist::prefs::software_update_prefs_from_value(&v);
            let _ = plist::prefs::spotlight_prefs_from_value(&v);
        }
    })
    .check();
}
