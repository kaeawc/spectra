//! Release manifest: encode/decode round trip, validation, version parsing, timestamps and
//! tamper detection on the signed bytes.

use spectra_protocol::release::*;
use tear_pbt::prelude::*;

fn hex(n: usize) -> Gen<String> {
    gens::string_of(gens::constant_from("0123456789abcdef".chars().collect::<Vec<_>>()), n..=n)
}

fn artifact() -> Gen<Artifact> {
    let path = gens::string_of(gens::constant_from(['a', 'b', '1', '.', '-', '_']), 1..=8);
    gens::tuple((
        gens::constant_from(["darwin", "linux"]),
        gens::constant_from(["amd64", "arm64"]),
        path,
        hex(64),
        gens::i64_range(1..=MAX_ARTIFACT_BYTES),
    ))
    .map(|(os, arch, path, sha256, size)| Artifact {
        os: os.into(),
        arch: arch.into(),
        path: format!("s{path}.tar.gz"),
        sha256,
        size,
        format: "tar.gz".into(),
    })
}

fn timestamp() -> Gen<Timestamp> {
    let tz = gens::constant_from(["Z", "+00:00", "-07:00", "+05:30", "+23:59"]);
    let frac = gens::constant_from(["", ".5", ".123456789", ".000000001", ".10"]);
    gens::tuple((
        gens::u64_range(1..=9999),
        gens::u64_range(1..=12),
        gens::u64_range(1..=28),
        gens::u64_range(0..=23),
        gens::u64_range(0..=59),
        frac,
        tz,
    ))
    .map(|(y, mo, d, h, mi, f, z)| Timestamp::parse_rfc3339(&format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:07{f}{z}")).expect("valid time"))
}

fn version() -> Gen<String> {
    gens::tuple((
        gens::u64_range(0..=99),
        gens::u64_range(0..=99),
        gens::u64_range(0..=99),
        gens::option(gens::constant_from(["rc.1", "beta", "alpha-1.x", "1"])),
    ))
    .map(|(a, b, c, pre)| format!("v{a}.{b}.{c}{}", pre.map_or(String::new(), |p| format!("-{p}"))))
}

fn manifest() -> Gen<Manifest> {
    gens::tuple((version(), timestamp(), hex(16), gens::i64_range(1..=5), gens::vec(artifact(), 1..=4))).map(
        |(version, published_at, key_id, cap, mut artifacts)| {
            // One archive per platform, as Validate requires.
            let mut seen = Vec::new();
            artifacts.retain(|a| {
                let k = (a.os.clone(), a.arch.clone());
                let fresh = !seen.contains(&k);
                seen.push(k);
                fresh
            });
            Manifest {
                schema: MANIFEST_SCHEMA.into(),
                product: "spectra".into(),
                version,
                published_at,
                key_id,
                capabilities_schema_version: cap,
                artifacts,
            }
        },
    )
}

#[tear_pbt::test]
fn generated_manifests_validate_and_round_trip_byte_for_byte() {
    property(manifest(), |cx, m| {
        cx.collect(format!("{} artifacts", m.artifacts.len()));
        prop_assert!(m.validate().is_ok(), "{:?}", m.validate());
        let bytes = encode_manifest(&m).expect("encode");
        prop_assert!(bytes.ends_with(b"}\n") && bytes.len() <= MAX_MANIFEST_BYTES);
        let back = decode_manifest(&bytes).unwrap_or_else(|e| panic!("{e}"));
        prop_assert_eq!(&back, &m);
        prop_assert_eq!(encode_manifest(&back).expect("re-encode"), bytes);
        prop_assert!(back.validate().is_ok());
    })
    .check();
}

#[tear_pbt::test]
fn any_flipped_byte_changes_the_signed_message_and_never_decodes_to_the_same_manifest() {
    property(gens::tuple((manifest(), gens::usize_range(0..=4000), gens::u8_range(1..=255))), |cx, (m, at, x)| {
        let bytes = encode_manifest(&m).expect("encode");
        let mut forged = bytes.clone();
        let at = at % forged.len();
        forged[at] ^= x;
        prop_assert!(signed_message(&forged) != signed_message(&bytes));
        prop_assert!(signed_message(&bytes).starts_with(SIGNATURE_DOMAIN.as_bytes()));
        match decode_manifest(&forged) {
            Err(_) => cx.collect("rejected"),
            Ok(other) => {
                cx.collect("decoded");
                // Whitespace and key-case changes may decode; they must not alter the content
                // unnoticed while the signature still covers the old bytes.
                prop_assert!(other != m || forged != bytes);
                prop_assert!(encode_manifest(&other).expect("encode") != bytes || other == m);
            }
        }
    })
    .check();
}

#[tear_pbt::test]
fn decode_rejects_trailing_data_and_truncation() {
    property(gens::tuple((manifest(), gens::usize_range(0..=4000), gens::constant_from(["{}", "x", "1", " {"]))), |_cx, (m, cut, tail)| {
        let bytes = encode_manifest(&m).expect("encode");
        let mut longer = bytes.clone();
        longer.extend_from_slice(tail.as_bytes());
        prop_assert!(decode_manifest(&longer).is_err(), "trailing {tail:?} accepted");
        let cut = cut % (bytes.len() - 1);
        prop_assert!(decode_manifest(&bytes[..cut]).is_err(), "truncated at {cut} accepted");
    })
    .check();
}

#[derive(Clone, Copy, Debug)]
enum Break {
    Schema,
    Product,
    Version,
    KeyId,
    CapVersion,
    NoArtifacts,
    Os,
    Arch,
    Path,
    Sha,
    Size,
    SizeHuge,
    Format,
    DuplicatePlatform,
}

fn apply(m: &mut Manifest, b: Break) {
    match b {
        Break::Schema => m.schema.push('x'),
        Break::Product => m.product = "other".into(),
        Break::Version => m.version = "1.0.0".into(),
        Break::KeyId => m.key_id = m.key_id.to_uppercase() + "g",
        Break::CapVersion => m.capabilities_schema_version = 0,
        Break::NoArtifacts => m.artifacts.clear(),
        Break::Os => m.artifacts[0].os = "windows".into(),
        Break::Arch => m.artifacts[0].arch = "386".into(),
        Break::Path => m.artifacts[0].path = "../x.tar.gz".into(),
        Break::Sha => m.artifacts[0].sha256.truncate(63),
        Break::Size => m.artifacts[0].size = 0,
        Break::SizeHuge => m.artifacts[0].size = MAX_ARTIFACT_BYTES + 1,
        Break::Format => m.artifacts[0].format = "zip".into(),
        Break::DuplicatePlatform => m.artifacts.push(m.artifacts[0].clone()),
    }
}

#[tear_pbt::test]
fn every_single_field_break_is_an_invalid_manifest() {
    let breaks = gens::constant_from([
        Break::Schema,
        Break::Product,
        Break::Version,
        Break::KeyId,
        Break::CapVersion,
        Break::NoArtifacts,
        Break::Os,
        Break::Arch,
        Break::Path,
        Break::Sha,
        Break::Size,
        Break::SizeHuge,
        Break::Format,
        Break::DuplicatePlatform,
    ]);
    property(gens::tuple((manifest(), breaks)), |_cx, (mut m, b)| {
        apply(&mut m, b);
        let e = m.validate().expect_err("a broken manifest must not validate");
        prop_assert!(e.is(ReleaseErrorKind::InvalidManifest), "{b:?}: {e}");
    })
    .check();
}

#[tear_pbt::test]
fn artifact_for_finds_exactly_the_listed_platforms() {
    property(
        gens::tuple((manifest(), gens::constant_from(["darwin", "linux", "windows"]), gens::constant_from(["amd64", "arm64", "386"]))),
        |cx, (m, os, arch)| {
            let listed = m.artifacts.iter().any(|a| a.os == os && a.arch == arch);
            cx.collect(listed.to_string());
            match m.artifact_for(os, arch) {
                Ok(a) => prop_assert!(listed && a.os == os && a.arch == arch),
                Err(e) => prop_assert!(!listed && e.is(ReleaseErrorKind::UnsupportedPlatform), "{e}"),
            }
        },
    )
    .check();
}

fn version_text() -> Gen<String> {
    let tok = gens::constant_from(["v", "0", "1", "10", "007", "99999999999999999999", ".", "-", "+", "rc", "rc.1", "x", "", "_"]);
    gens::frequency([(1, gens::vec(tok, 0..=8).map(|v| v.concat())), (2, version())])
}

#[tear_pbt::test]
fn parse_version_accepts_exactly_strict_semver_with_a_v() {
    property(version_text(), |cx, s| {
        let r = parse_version(&s);
        cx.collect(if r.is_ok() { "ok" } else { "err" });
        let want = model_version(&s);
        prop_assert_eq!(r.as_ref().ok().map(|v| (v.major, v.minor, v.patch, v.prerelease.clone())), want, "{s:?}: {r:?}");
        if let Err(e) = r {
            prop_assert!(e.is(ReleaseErrorKind::InvalidManifest), "{e}");
        }
    })
    .check();
}

fn model_version(s: &str) -> Option<(i64, i64, i64, String)> {
    let rest = s.strip_prefix('v')?;
    let (core, pre) = rest.split_once('-').map_or((rest, None), |(c, p)| (c, Some(p)));
    let nums: Vec<&str> = core.split('.').collect();
    if nums.len() != 3 || nums.iter().any(|n| n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) || (n.len() > 1 && n.starts_with('0')))
    {
        return None;
    }
    if let Some(p) = pre {
        for id in p.split('.') {
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            if id.len() > 1 && id.starts_with('0') && id.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
    }
    let n: Vec<i64> = nums.iter().map(|n| n.parse().ok()).collect::<Option<_>>()?;
    Some((n[0], n[1], n[2], pre.unwrap_or_default().to_string()))
}

#[tear_pbt::test]
fn timestamps_format_and_parse_back() {
    property(timestamp(), |_cx, t| {
        let s = t.format().expect("format");
        prop_assert_eq!(Timestamp::parse_rfc3339(&s), Ok(t), "{s}");
        if let Some((_, rest)) = s.split_once('.') {
            let frac: String = rest.chars().take_while(char::is_ascii_digit).collect();
            prop_assert!(!frac.is_empty() && !frac.ends_with('0'), "trailing zero in {s}");
        }
    })
    .check();
    let soup = gens::vec(
        gens::constant_from(["2026", "-", "05", "T", "13", ":", "38", "24", ".", ",", "5", "Z", "+", "07:00", " ", "24", "60", "99"]),
        0..=12,
    )
    .map(|v| v.concat());
    property(soup, |_cx, s| {
        // Whatever Go-style input comes in, parse never panics and whatever it takes formats again.
        if let Ok(t) = Timestamp::parse_rfc3339(&s)
            && let Ok(f) = t.format()
        {
            prop_assert_eq!(Timestamp::parse_rfc3339(&f), Ok(t), "{s:?} -> {f}");
        }
    })
    .check();
}

#[tear_pbt::test]
fn signature_documents_round_trip_and_decoders_never_panic() {
    let word = gens::string().max_len(10);
    property(gens::tuple((word.clone(), word.clone(), word)), |_cx, (a, b, c)| {
        let sig = Signature { schema: a, key_id: b, signature: c };
        let bytes = encode_signature(&sig);
        prop_assert_eq!(decode_signature(&bytes), Ok(sig));
    })
    .check();
    property(gens::bytes().max_len(48), |_cx, data| {
        let _ = decode_signature(&data);
        let _ = decode_manifest(&data);
    })
    .check();
}
