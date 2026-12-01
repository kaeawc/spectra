use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::time::Duration;

use jiff::Timestamp;
use spectra_base::clock::FakeClock;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, Output, match_exact};

use super::super::analyze::Root;
use super::super::source::RootSize;
use super::super::spotlight::*;

const EXCLUSIONS_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Exclusions</key><array>
<string>/System/Volumes/Data/Users/tester/excluded</string>
<string>/Volumes/Scratch</string>
</array>
</dict></plist>"#;

fn root(path: &str) -> Root {
    Root { path: path.to_string(), resolved: String::new() }
}

#[derive(Default)]
struct Fake {
    markers: Vec<&'static str>,
    /// "" means the privacy list is unreadable.
    plist: &'static str,
    status: SpotlightStatus,
    vol_err: Option<&'static str>,
}

impl Fake {
    fn probe<'a>(&'a self, clock: &'a FakeClock) -> SpotlightProbe<'a> {
        let markers: HashSet<&str> = self.markers.iter().copied().collect();
        SpotlightProbe {
            os: Kind::Darwin,
            clock,
            exists: Some(Box::new(move |p| markers.contains(p))),
            read_file: Some(Box::new(|p| {
                (!self.plist.is_empty() && p == "/System/Volumes/Data/.Spotlight-V100/VolumeConfiguration.plist")
                    .then(|| self.plist.as_bytes().to_vec())
            })),
            volume: Some(Box::new(|_| match self.vol_err {
                Some(e) => Err(e.to_string()),
                None => Ok(SpotlightVolume {
                    mount_point: "/System/Volumes/Data".into(),
                    status: self.status,
                    detail: "Indexing enabled.".into(),
                }),
            })),
            volume_key: None,
            size: Some(Box::new(|_| Ok(RootSize { files: 120_000, bytes: 3 << 30, partial: false }))),
            timeout: None,
        }
    }
}

fn clock() -> FakeClock {
    FakeClock::new(Timestamp::from_second(1000).expect("time"))
}

type Case = (&'static str, Fake, &'static str, Option<bool>, &'static str, &'static str, &'static str);

// Go: TestSpotlightRootStates.
#[test]
fn root_states() {
    let enabled = SpotlightStatus::Enabled;
    let cases: Vec<Case> = vec![
        (
            "unreadable list, no marker",
            Fake { status: enabled, ..Fake::default() },
            "/Users/tester/wt",
            None,
            PRIVACY_UNREADABLE,
            "",
            "not readable without root",
        ),
        (
            "marker in an ancestor",
            Fake { status: enabled, markers: vec!["/Users/tester/.metadata_never_index"], ..Fake::default() },
            "/Users/tester/wt",
            Some(true),
            PRIVACY_UNREADABLE,
            "/Users/tester/.metadata_never_index",
            "already excluded from Spotlight; shrink it (120000 files, 3.0 GiB)",
        ),
        (
            "privacy list names it",
            Fake { status: enabled, plist: EXCLUSIONS_PLIST, ..Fake::default() },
            "/Users/tester/excluded/wt",
            Some(true),
            PRIVACY_LISTED,
            "",
            "already excluded",
        ),
        (
            "privacy list readable, not listed",
            Fake { status: enabled, plist: EXCLUSIONS_PLIST, ..Fake::default() },
            "/Users/tester/wt",
            Some(false),
            PRIVACY_NOT_LISTED,
            "",
            "is not excluded from Spotlight; exclude it",
        ),
        (
            "volume indexing disabled",
            Fake { status: SpotlightStatus::Disabled, plist: EXCLUSIONS_PLIST, ..Fake::default() },
            "/Users/tester/wt",
            Some(false),
            PRIVACY_NOT_LISTED,
            "",
            "indexing is disabled on /System/Volumes/Data",
        ),
    ];
    let c = clock();
    for (name, fake, path, excluded, privacy, marker, hint) in cases {
        let got = fake.probe(&c).inspect(&[root(path)]);
        assert_eq!(got.len(), 1, "{name}");
        let rs = &got[0];
        assert_eq!(rs.excluded, excluded, "{name}");
        assert!(rs.privacy_list == privacy && rs.marker == marker && rs.volume.is_some() && rs.size.is_some(), "{name}: {rs:?}");
        assert!(rs.hint.contains(hint), "{name}: hint {:?} lacks {hint:?}", rs.hint);
    }
}

// Go: TestSpotlightNoIndexSuffixExcludes.
#[test]
fn a_noindex_directory_excludes() {
    let f = Fake { status: SpotlightStatus::Enabled, plist: EXCLUSIONS_PLIST, ..Fake::default() };
    let c = clock();
    for (path, want) in [("/Users/tester/build.noindex/wt", true), ("/Users/tester/wt.noindex", true), ("/Users/tester/wt", false)] {
        let rs = f.probe(&c).inspect(&[root(path)]).remove(0);
        assert_eq!(rs.excluded, Some(want), "{path}");
    }
}

// Go: TestSpotlightVolumeOncePerMount.
#[test]
fn the_volume_is_read_once_per_mount() {
    let f = Fake { status: SpotlightStatus::Enabled, ..Fake::default() };
    let c = clock();
    let calls = Cell::new(0);
    let mut p = f.probe(&c);
    p.volume = Some(Box::new(|_| {
        calls.set(calls.get() + 1);
        Ok(SpotlightVolume { mount_point: "/System/Volumes/Data".into(), status: SpotlightStatus::Enabled, detail: String::new() })
    }));
    p.volume_key = Some(Box::new(|_| Ok("/System/Volumes/Data".to_string())));
    let got = p.inspect(&[root("/Users/tester/a"), root("/Users/tester/b"), root("/Users/tester/c")]);
    assert!(calls.get() == 1 && got.len() == 3 && got[2].volume.is_some(), "volume calls = {}, entries = {got:?}", calls.get());
}

// Go: TestSpotlightOverallDeadline.
#[test]
fn the_overall_deadline_skips_the_rest() {
    let f = Fake { status: SpotlightStatus::Enabled, ..Fake::default() };
    let c = clock();
    let sizes = Cell::new(0);
    let mut p = f.probe(&c);
    p.timeout = Some(Duration::from_millis(20));
    // The first volume read outlasts the deadline.
    p.volume = Some(Box::new(|_| {
        c.advance(Duration::from_millis(30));
        Err("context deadline exceeded".to_string())
    }));
    p.size = Some(Box::new(|_| {
        sizes.set(sizes.get() + 1);
        Ok(RootSize::default())
    }));
    let got = p.inspect(&[root("/Users/tester/a"), root("/Users/tester/b")]);
    assert_eq!(got.len(), 2);
    assert_eq!(got[1].volume_error, "spotlight inspection deadline exceeded");
    assert_eq!(got[1].size_error, "spotlight inspection deadline exceeded");
    assert_eq!(sizes.get(), 0, "no size is read once the deadline passed");
}

// Go: TestSpotlightVolumeError.
#[test]
fn a_volume_error_is_reported_with_a_hint() {
    let f = Fake { vol_err: Some("df failed"), ..Fake::default() };
    let c = clock();
    let rs = f.probe(&c).inspect(&[root("/Users/tester/wt")]).remove(0);
    assert!(rs.volume.is_none() && rs.volume_error == "df failed" && !rs.hint.is_empty(), "{rs:?}");
}

// Go: TestSpotlightUnsupportedOnLinux.
#[test]
fn spotlight_is_unsupported_off_macos() {
    let f = Fake::default();
    let c = clock();
    let mut p = f.probe(&c);
    p.os = Kind::Linux;
    let rs = p.inspect(&[root("/home/tester/wt")]).remove(0);
    assert!(!rs.unsupported.is_empty() && rs.volume.is_none() && rs.excluded.is_none() && rs.size.is_none(), "{rs:?}");
    assert_eq!(rs.unsupported, "spotlight root state: unsupported on host OS (linux)");
    // An unknown OS follows the host the caller names.
    p.os = Kind::Unknown;
    assert!(p.inspect_for(&[root("/x")], Kind::Linux)[0].unsupported.contains("(linux)"));
    assert!(p.inspect_for(&[root("/x")], Kind::Darwin)[0].unsupported.is_empty());
}

// Go: TestMatchExclusion.
#[test]
fn match_exclusion_strips_the_data_volume() {
    let entries = vec!["/System/Volumes/Data/Users/tester/a".to_string(), "/Users/tester/b/".to_string()];
    for (dir, want) in [
        ("/Users/tester/a/wt", Some(&entries[0])),
        ("/System/Volumes/Data/Users/tester/b/sub", Some(&entries[1])),
        ("/Users/tester/ab", None),
        ("/Users/tester", None),
    ] {
        assert_eq!(match_exclusion(dir, &entries).as_ref(), want, "{dir}");
    }
}

#[test]
fn exclusions_come_from_the_plist() {
    assert_eq!(
        spotlight_exclusions(EXCLUSIONS_PLIST.as_bytes()),
        Ok(vec!["/System/Volumes/Data/Users/tester/excluded".to_string(), "/Volumes/Scratch".to_string()])
    );
    assert!(spotlight_exclusions(b"not a plist").expect_err("an error").starts_with("decode spotlight volume configuration: "));
}

#[test]
fn mdutil_output_is_classified() {
    let v = parse_mdutil_status(
        "/System/Volumes/Data:\n\tIndexing enabled. \n/Volumes/X:\n\tIndexing disabled.\n/Volumes/Y:\n\tError: unknown\n\tstray\n",
    );
    let got: Vec<(&str, SpotlightStatus)> = v.iter().map(|v| (v.mount_point.as_str(), v.status)).collect();
    assert_eq!(
        got,
        [
            ("/System/Volumes/Data", SpotlightStatus::Enabled),
            ("/Volumes/X", SpotlightStatus::Disabled),
            ("/Volumes/Y", SpotlightStatus::Error)
        ]
    );
    assert_eq!(v[0].detail, "Indexing enabled.");
}

/// The default probe asks `df` then `mdutil -s` through the runner.
#[test]
fn the_host_probe_reads_the_volume_through_the_runner() {
    let r = FakeRunner::new();
    r.on_stdout(
        match_exact("df", &["-Pk", "/Users/tester/wt"]),
        "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/disk3s5 1 2 3 4% /System/Volumes/Data\n",
    );
    r.on_stdout(match_exact("/usr/bin/mdutil", &["-s", "/System/Volumes/Data"]), "/System/Volumes/Data:\n\tIndexing enabled.\n");
    let c = clock();
    let seen = RefCell::new(Vec::new());
    let p = SpotlightProbe::for_host(
        Kind::Darwin,
        &r,
        &c,
        Box::new(|_| false),
        Box::new(|_| None),
        Box::new(|p| {
            seen.borrow_mut().push(p.to_string());
            Ok(RootSize::default())
        }),
    );
    let rs = p.inspect(&[root("/Users/tester/wt")]).remove(0);
    assert_eq!(
        rs.volume,
        Some(SpotlightVolume {
            mount_point: "/System/Volumes/Data".into(),
            status: SpotlightStatus::Enabled,
            detail: "Indexing enabled.".into()
        })
    );
    assert_eq!(seen.borrow().as_slice(), ["/Users/tester/wt"]);

    // df failing is a volume error with Go's text.
    let r = FakeRunner::new();
    r.on(match_exact("df", &["-Pk", "/x"]), Output { stdout: Vec::new(), stderr: b"df: /x: No such file\n".to_vec(), exit_code: 1 });
    let p = SpotlightProbe::for_host(Kind::Darwin, &r, &c, Box::new(|_| false), Box::new(|_| None), Box::new(|_| Ok(RootSize::default())));
    assert_eq!(p.inspect(&[root("/x")])[0].volume_error, "df /x: df -Pk /x exited 1: df: /x: No such file");
}
