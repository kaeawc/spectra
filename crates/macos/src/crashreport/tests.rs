use std::sync::Mutex;
use std::time::Duration;

use spectra_base::hostos::Kind;
use spectra_base::proc::{Cmd, Output, RunError, Runner};

use super::*;
use crate::testfs::MemFs;

// Synthetic .ips: a JSON header line + JSON body. No real user data.
const SAMPLE_IPS: &str = r#"{"app_name":"MyApp","app_version":"2.1","bundleID":"com.example.myapp","timestamp":"2026-08-05 10:15:00.00 -0500","os_version":"macOS 15.6.1 (24G90)","bug_type":"309","incident_id":"ABC-123","name":"MyApp"}
{"procName":"MyApp","procPath":"/Applications/MyApp.app/Contents/MacOS/MyApp","pid":4012,"exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV","codes":"0x1, 0x0"},"termination":{"namespace":"SIGNAL","indicator":"Segmentation fault: 11","code":11},"faultingThread":1,"threads":[{"id":100,"queue":"com.apple.main-thread","frames":[{"imageIndex":0,"imageOffset":1000,"symbol":"main","symbolLocation":42}]},{"id":101,"queue":"sync.queue","triggered":true,"frames":[{"imageIndex":0,"imageOffset":171856,"symbol":"-[SyncEngine flush]","symbolLocation":214},{"imageIndex":1,"imageOffset":5000}]}],"usedImages":[{"name":"MyApp","base":4294967296,"arch":"arm64","path":"/Applications/MyApp.app/Contents/MacOS/MyApp"},{"name":"libdispatch.dylib","base":1,"arch":"arm64"}]}"#;

/// Go's `testdata/frames.ips`, shared with the Go tests.
const FRAMES_IPS: &str = include_str!("../../../../internal/crashreport/testdata/frames.ips");

const APP_PATH: &str = "/Applications/MyApp.app/Contents/MacOS/MyApp";
const UPDATED_PATH: &str = "/Applications/MyApp.app/Contents/Frameworks/Updated.framework/Versions/A/Updated";
const KERNEL_PATH: &str = "/usr/lib/system/libsystem_kernel.dylib";

fn fixture() -> Report {
    parse(FRAMES_IPS.as_bytes()).expect("frames.ips")
}

// Go: TestParseHeaderAndException.
#[test]
fn parse_header_and_exception() {
    let r = parse(SAMPLE_IPS.as_bytes()).expect("parse");
    assert_eq!(r.process, "MyApp");
    assert_eq!(r.kind, "crash");
    assert_eq!(r.exception, "EXC_BAD_ACCESS (SIGSEGV)");
    assert!(r.exception_detail.contains("segmentation"));
    assert_eq!(r.termination, "Segmentation fault: 11");
    assert_eq!((r.faulting_thread, r.pid), (1, 4012));
}

// Go: TestParseFrameResolution.
#[test]
fn parse_frame_resolution() {
    let r = parse(SAMPLE_IPS.as_bytes()).expect("parse");
    let faulting = &r.threads[1];
    assert!(faulting.triggered);
    assert_eq!(faulting.frames[0], "MyApp`-[SyncEngine flush] + 214");
    assert_eq!(faulting.frames[1], "libdispatch.dylib + 0x1388");
}

// Go: TestParseLegacyFormat, TestParseEmpty, TestParseNoBody.
#[test]
fn parse_refusals() {
    assert_eq!(parse(b"Process:         Foo [123]\nIdentifier:      com.example.foo\n"), Err(Error::Legacy));
    assert_eq!(parse(b"   "), Err(Error::Other("empty crash report".into())));
    assert_eq!(parse(br#"{"app_name":"X"}"#), Err(Error::Other("malformed .ips: header line has no body".into())));
    assert_eq!(Error::Legacy.to_string(), "legacy plain-text crash report (not .ips JSON)");
}

#[test]
fn parse_errors_carry_go_json_text() {
    // Each text is what Go 1.26.6's crashreport.Parse returned for the input.
    let cases: [(&[u8], &str); 13] = [
        (b"{nope\n{}", "parse header: invalid character 'n' looking for beginning of object key string"),
        (b"\n{}", "parse header: unexpected end of JSON input"),
        (b"{}\n[1]", "parse body: json: cannot unmarshal array into Go value of type crashreport.ipsBody"),
        (
            b"{}\n{\"threads\":[1]}",
            "parse body: json: cannot unmarshal number into Go struct field ipsBody.threads of type crashreport.ipsThread",
        ),
        (
            b"{}\n{\"threads\":{}}",
            "parse body: json: cannot unmarshal object into Go struct field ipsBody.threads of type []crashreport.ipsThread",
        ),
        (
            b"{}\n{\"exception\":\"x\"}",
            "parse body: json: cannot unmarshal string into Go struct field ipsBody.exception of type crashreport.ipsException",
        ),
        (
            b"{}\n{\"sharedCache\":{\"size\":1e3}}",
            "parse body: json: cannot unmarshal number 1e3 into Go struct field ipsCache.sharedCache.size of type uint64",
        ),
        (b"{\"bug_type\":309}\n{}", "parse header: json: cannot unmarshal number into Go struct field ipsHeader.bug_type of type string"),
        (b"{}\n{\"pid\":\"x\"}", "parse body: json: cannot unmarshal string into Go struct field ipsBody.pid of type int"),
        (b"{}\n{\"pid\":1.5}", "parse body: json: cannot unmarshal number 1.5 into Go struct field ipsBody.pid of type int"),
        (
            b"{}\n{\"threads\":[{\"frames\":[{\"imageOffset\":\"x\"}]}]}",
            "parse body: json: cannot unmarshal string into Go struct field ipsFrame.threads.frames.imageOffset of type int64",
        ),
        (
            b"{}\n{\"usedImages\":[{\"base\":-1}]}",
            "parse body: json: cannot unmarshal number -1 into Go struct field ipsImage.usedImages.base of type uint64",
        ),
        (b"{}\n{} trailing", "parse body: invalid character 't' after top-level value"),
    ];
    for (input, want) in cases {
        assert_eq!(parse(input), Err(Error::Other(want.into())), "{}", String::from_utf8_lossy(input));
    }
    // Keys match case-insensitively, as Go's decoder does; a null body is an empty one.
    let r = parse(b"{\"APP_NAME\":\"Shout\"}\n{\"PROCPATH\":\"/x\",\"threads\":null}").expect("parse");
    assert_eq!((r.process.as_str(), r.path.as_str()), ("Shout", "/x"));
    assert!(parse(b"{}\nnull").is_ok());
}

// Go: TestCrashKind.
#[test]
fn crash_kinds() {
    for (input, want) in [("309", "crash"), ("288", "hang"), ("", "crash report"), ("999", "crash report (bug_type 999)")] {
        assert_eq!(crash_kind(input), want);
    }
}

// Go: TestExplainException.
#[test]
fn exception_explanations() {
    assert!(!explain_exception("EXC_BAD_ACCESS").is_empty());
    assert!(explain_exception("EXC_TOTALLY_UNKNOWN").is_empty());
}

fn resource_ips(subtype: &str, indicator: &str) -> String {
    format!(
        "{{\"app_name\":\"Helper\",\"bug_type\":\"309\",\"name\":\"Helper\"}}\n{{\"procName\":\"Helper\",\"pid\":900,\"exception\":{{\"type\":\"EXC_RESOURCE\",\"subtype\":\"{subtype}\",\"codes\":\"0x0\"}},\"termination\":{{\"namespace\":\"RESOURCE\",\"indicator\":\"{indicator}\"}},\"faultingThread\":0,\"threads\":[{{\"queue\":\"busy\",\"triggered\":true,\"frames\":[{{\"imageIndex\":0,\"imageOffset\":10,\"symbol\":\"loop\",\"symbolLocation\":5}}]}}],\"usedImages\":[{{\"name\":\"Helper\"}}]}}"
    )
}

// Go: TestResourceCPUFatal, TestResourceWakeups, TestResourceUnknownFlavor,
// TestResourceFlavorFallbackToIndicator, TestNonResourceHasNoResource.
#[test]
fn resource_kills() {
    let r = parse(resource_ips("CPU (Limit 80% Was 91% over 180s)", "").as_bytes()).expect("parse");
    let res = r.resource.expect("resource");
    assert_eq!((res.flavor.as_str(), res.limit.as_str(), res.observed.as_str(), res.window.as_str()), ("CPU", "80%", "91%", "180s"));
    assert!(res.explanation.contains("CPU"));
    let r = parse(resource_ips("WAKEUPS", "").as_bytes()).expect("parse");
    let res = r.resource.expect("resource");
    assert_eq!(res.flavor, "WAKEUPS");
    assert!(res.explanation.contains("wakeups"));
    let res = parse(resource_ips("", "").as_bytes()).expect("parse").resource.expect("resource");
    assert_eq!(res.flavor, "UNKNOWN");
    assert!(!res.explanation.is_empty());
    let res = parse(resource_ips("", "CPU").as_bytes()).expect("parse").resource.expect("resource");
    assert_eq!((res.flavor.as_str(), res.detail.as_str()), ("CPU", "CPU"));
    assert!(parse(SAMPLE_IPS.as_bytes()).expect("parse").resource.is_none());
    // A Unicode digit is not Go's \d; `ſ` folds to `s` in both.
    let res = parse(resource_ips("io (limit ٣ uſed 7)", "").as_bytes()).expect("parse").resource.expect("resource");
    assert_eq!((res.flavor.as_str(), res.limit.as_str(), res.observed.as_str()), ("IO", "", "7"));
}

// Go: TestFixtureFramesUnchanged.
#[test]
fn fixture_frames_unchanged() {
    let r = fixture();
    let want: [&[&str]; 2] = [
        &["MyApp`main + 0"],
        &[
            "libsystem_kernel.dylib`__pthread_kill + 8",
            "Updated`UpdatedThing.run() + 120",
            "Gone + 0x1234",
            "MyApp + 0x29f50",
            "??? + 0x75bcd15",
            "??? + 0x1000",
        ],
    ];
    assert_eq!(r.threads.len(), want.len());
    for (th, want) in r.threads.iter().zip(want) {
        assert_eq!(th.frames, want);
        assert_eq!(th.frame_details.len(), th.frames.len());
    }
}

fn fd(image: &str, path: &str, uuid: &str, arch: &str, base: &str, offset: &str, address: &str) -> FrameDetail {
    FrameDetail {
        image: image.into(),
        image_path: path.into(),
        image_uuid: uuid.into(),
        arch: arch.into(),
        image_base: base.into(),
        image_offset: offset.into(),
        address: address.into(),
        ..FrameDetail::default()
    }
}

// Go: TestFixtureFrameDetails.
#[test]
fn fixture_frame_details() {
    let got = fixture().threads[1].frame_details.clone();
    let want = vec![
        FrameDetail {
            symbol: "__pthread_kill".into(),
            symbol_offset: Some(8),
            ..fd(
                "libsystem_kernel.dylib",
                KERNEL_PATH,
                "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "arm64e",
                "0x18e0a4000",
                "0x92cc",
                "0x18e0ad2cc",
            )
        },
        FrameDetail {
            symbol: "UpdatedThing.run()".into(),
            symbol_offset: Some(120),
            ..fd("Updated", UPDATED_PATH, "33333333-4444-5555-6666-777777777777", "arm64", "0x101100000", "0x12110", "0x101112110")
        },
        fd(
            "Gone",
            "/Applications/MyApp.app/Contents/PlugIns/Gone.bundle/Contents/MacOS/Gone",
            "22222222-3333-4444-5555-666666666666",
            "arm64",
            "0x101000000",
            "0x1234",
            "0x101001234",
        ),
        fd("MyApp", APP_PATH, "11111111-2222-3333-4444-555555555555", "arm64", "0x100000000", "0x29f50", "0x100029f50"),
        FrameDetail { image_offset: "0x75bcd15".into(), ..FrameDetail::default() },
        FrameDetail { image_offset: "0x1000".into(), ..FrameDetail::default() },
    ];
    assert_eq!(got, want);
    assert_eq!(fixture().threads[0].frame_details[0].symbol_offset, Some(0), "symbol_offset at +0 must be present");
}

// Go: TestFrameDetailsJSONOmitsAbsentFields.
#[test]
fn frame_details_json_omits_absent_fields() {
    let b = gojson::to_vec(&fixture().threads[1].frame_details[4]).expect("json");
    assert_eq!(String::from_utf8(b).expect("utf8"), r#"{"image_offset":"0x75bcd15"}"#);
}

#[test]
fn negative_offsets_print_as_go_does() {
    let r =
        parse(b"{}\n{\"threads\":[{\"frames\":[{\"imageIndex\":0,\"imageOffset\":-31}]}],\"usedImages\":[{\"name\":\"A\",\"base\":4096}]}")
            .expect("parse");
    assert_eq!(r.threads[0].frames[0], "A + 0x-1f");
    assert_eq!((r.threads[0].frame_details[0].image_offset.as_str(), r.threads[0].frame_details[0].address.as_str()), ("0x-1f", ""));
    let json = String::from_utf8(gojson::to_vec(&parse(b"{}\n{}").expect("parse")).expect("json")).expect("utf8");
    assert_eq!(json, r#"{"process":"","kind":"crash report","faulting_thread":0,"threads":null}"#);
}

const MH_MAGIC_64: u32 = 0xfeed_facf;
const CPU_ARM64: u32 = 12 | 0x0100_0000;
const CPU_AMD64: u32 = 7 | 0x0100_0000;

fn uuid_bytes(uuid: &str) -> Vec<u8> {
    let hex = uuid.replace('-', "");
    (0..16).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex")).collect()
}

/// A minimal 64-bit Mach-O whose only load command is LC_UUID (Go's `thinMachO`).
pub(crate) fn thin_macho(cpu: u32, sub: u32, uuid: &str) -> Vec<u8> {
    let mut b = Vec::new();
    for v in [MH_MAGIC_64, cpu, sub, 6, 1, 24, 0, 0, 0x1b, 24] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend(uuid_bytes(uuid));
    b
}

/// [`thin_macho`] plus an empty `__DWARF` segment (Go's `dwarfMachO`).
fn dwarf_macho(uuid: &str) -> Vec<u8> {
    let mut b = thin_macho(CPU_ARM64, 0, uuid);
    b[16..20].copy_from_slice(&2u32.to_le_bytes());
    b[20..24].copy_from_slice(&(24u32 + 72).to_le_bytes());
    b.extend_from_slice(&0x19u32.to_le_bytes());
    b.extend_from_slice(&72u32.to_le_bytes());
    let mut name = [0u8; 16];
    name[..7].copy_from_slice(b"__DWARF");
    b.extend_from_slice(&name);
    b.extend(std::iter::repeat_n(0u8, 72 - 8 - 16));
    b
}

/// A universal binary over `slices` (Go's `fatMachO`).
pub(crate) fn fat_macho(slices: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
    b.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    let mut off = 4096u32;
    for (cpu, sub, data) in slices {
        for v in [*cpu, *sub, off, data.len() as u32, 12] {
            b.extend_from_slice(&v.to_be_bytes());
        }
        off += 4096;
    }
    for (_, _, data) in slices {
        b.resize(b.len() + (4096 - b.len() % 4096), 0);
        b.extend_from_slice(data);
    }
    b
}

// Go: TestCheckImagesOnDisk.
#[test]
fn check_images_on_disk() {
    let mut r = fixture();
    let fs = MemFs::new();
    fs.file(APP_PATH, thin_macho(CPU_ARM64, 0, "11111111-2222-3333-4444-555555555555"));
    fs.file(
        UPDATED_PATH,
        fat_macho(&[
            (CPU_AMD64, 3, thin_macho(CPU_AMD64, 3, "33333333-4444-5555-6666-777777777777")),
            (CPU_ARM64, 0, thin_macho(CPU_ARM64, 0, "99999999-4444-5555-6666-777777777777")),
        ]),
    );
    r.check_images_on_disk(&fs);
    let got: Vec<(&str, &str)> = r.images.iter().map(|im| (im.name.as_str(), im.on_disk.as_str())).collect();
    assert_eq!(
        got,
        [
            ("MyApp", ON_DISK_MATCH),
            ("libsystem_kernel.dylib", ON_DISK_SHARED_CACHE),
            ("Gone", ON_DISK_MISSING),
            ("Updated", ON_DISK_CHANGED)
        ]
    );
    assert_eq!((r.images[0].base.as_str(), r.images[0].uuid.as_str()), ("0x100000000", "11111111-2222-3333-4444-555555555555"));
}

fn image(path: &str, uuid: &str, arch: &str) -> Image {
    Image { path: path.into(), uuid: uuid.into(), arch: arch.into(), ..Image::default() }
}

// Go: TestImageOnDiskSystemPathAbsent.
#[test]
fn image_on_disk_system_path_absent() {
    let mut im = image("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", "44444444-0000-0000-0000-000000000000", "");
    assert_eq!(images::image_on_disk(&im, &MemFs::new()), ON_DISK_SHARED_CACHE);
    im.path = KERNEL_PATH.into();
    let fs = MemFs::new();
    fs.file(KERNEL_PATH, thin_macho(CPU_ARM64, 2, &im.uuid));
    assert_eq!(images::image_on_disk(&im, &fs), ON_DISK_MATCH);
}

// Go: TestImageOnDiskUnknown.
#[test]
fn image_on_disk_unknown() {
    let mut im = image(APP_PATH, "11111111-2222-3333-4444-555555555555", "arm64");
    let denied = MemFs::new();
    denied.denied(APP_PATH);
    assert_eq!(images::image_on_disk(&im, &denied), "", "a directory that cannot be read");
    let not_macho = MemFs::new();
    not_macho.file(APP_PATH, b"\x7fELF not a mach-o binary at all....".to_vec());
    assert_eq!(images::image_on_disk(&im, &not_macho), "");
    im.uuid.clear();
    assert_eq!(images::image_on_disk(&im, &MemFs::new()), "");
}

// Go: TestMachOUUIDFatPicksSubtype and TestMachOUUIDNoLoadCommand.
#[test]
fn macho_uuid_slices() {
    let fat = fat_macho(&[
        (CPU_ARM64, 0, thin_macho(CPU_ARM64, 0, "aaaaaaaa-0000-0000-0000-000000000000")),
        (CPU_ARM64, 2, thin_macho(CPU_ARM64, 2, "bbbbbbbb-0000-0000-0000-000000000000")),
    ]);
    assert_eq!(macho_uuid(&fat, "arm64").as_deref(), Ok("aaaaaaaa-0000-0000-0000-000000000000"));
    assert_eq!(macho_uuid(&fat, "arm64e").as_deref(), Ok("bbbbbbbb-0000-0000-0000-000000000000"));
    assert_eq!(macho_uuid(&fat, "x86_64"), Err("no slice for arch \"x86_64\"".into()));
    let mut bare = Vec::new();
    for v in [MH_MAGIC_64, CPU_ARM64, 0, 2, 0, 0, 0, 0] {
        bare.extend_from_slice(&v.to_le_bytes());
    }
    assert_eq!(macho_uuid(&bare, "arm64"), Err(images::NO_UUID.into()));
    // A big-endian thin header is not Go's ErrNotFat: the fat reader rejects it.
    let mut be = thin_macho(CPU_ARM64, 0, "aaaaaaaa-0000-0000-0000-000000000000");
    be[0..4].copy_from_slice(&MH_MAGIC_64.to_be_bytes());
    assert_eq!(macho_uuid(&be, "arm64"), Err("read universal header: invalid magic number in record at byte 0x0".into()));
    let (a, b) = ("aaaaaaaa-0000-0000-0000-000000000000", "bbbbbbbb-0000-0000-0000-000000000000");
    let dup = fat_macho(&[(CPU_ARM64, 0, thin_macho(CPU_ARM64, 0, a)), (CPU_ARM64, 0, thin_macho(CPU_ARM64, 0, b))]);
    assert!(macho_uuid(&dup, "arm64").expect_err("duplicate").contains("duplicate architecture cpu=CpuArm64, subcpu=0x0"));
}

// Go: TestSharedCacheSourceFlag.
#[test]
fn shared_cache_source_flag() {
    let r = parse(b"{}\n{\"usedImages\":[{\"name\":\"Foundation\",\"path\":\"/System/Library/Frameworks/Foundation.framework/Foundation\",\"source\":\"S\",\"base\":1}]}").expect("parse");
    assert_eq!(r.images.len(), 1);
    assert_eq!(images::image_on_disk(&r.images[0], &MemFs::new()), ON_DISK_SHARED_CACHE);
}

// ---- source lines ----------------------------------------------------------------------------

const APP_UUID: &str = "11111111-2222-3333-4444-555555555555";
const LIB_PATH: &str = "/Applications/MyApp.app/Contents/Frameworks/Lib.framework/Versions/A/Lib";
const LIB_UUID: &str = "66666666-7777-8888-9999-aaaaaaaaaaaa";
const HOME: &str = "/Users/me";
const MAIN_SRC: &str = "/Users/me/src/MyApp/main.swift";
const APP_DSYM: &str = "/Applications/MyApp.app.dSYM/Contents/Resources/DWARF/MyApp";
const ATOS_MAIN: &str = "main (in MyApp) (/Users/me/src/MyApp/main.swift:42)";

type AtosFn = Box<dyn Fn(&Cmd) -> Result<Output, RunError> + Send + Sync>;
type MdfindFn = Box<dyn Fn(&str) -> String + Send + Sync>;

/// Answers atos and mdfind through closures and records every call (Go's `fakeRunner`).
#[derive(Default)]
struct Scripted {
    calls: Mutex<Vec<Cmd>>,
    atos: Option<AtosFn>,
    mdfind: Option<MdfindFn>,
}

impl Runner for Scripted {
    fn run(&self, cmd: &Cmd) -> Result<Output, RunError> {
        self.calls.lock().expect("calls").push(cmd.clone());
        match (cmd.name.as_str(), &self.atos, &self.mdfind) {
            ("atos", Some(f), _) => f(cmd),
            ("mdfind", _, Some(f)) => Ok(Output { stdout: f(&cmd.args[0]).into_bytes(), ..Output::default() }),
            _ => Ok(Output::default()),
        }
    }
}

impl Scripted {
    fn atos_returning(lines: &[&str]) -> Scripted {
        let out = format!("{}\n", lines.join("\n"));
        Scripted {
            atos: Some(Box::new(move |_| Ok(Output { stdout: out.clone().into_bytes(), ..Output::default() }))),
            ..Scripted::default()
        }
    }

    fn named(&self, name: &str) -> Vec<Cmd> {
        self.calls.lock().expect("calls").iter().filter(|c| c.name == name).cloned().collect()
    }
}

fn detail(img: &Image, offset: u64) -> FrameDetail {
    let base = u64::from_str_radix(img.base.trim_start_matches("0x"), 16).expect("base");
    FrameDetail {
        image: img.name.clone(),
        image_path: img.path.clone(),
        image_uuid: img.uuid.clone(),
        arch: img.arch.clone(),
        image_base: img.base.clone(),
        image_offset: hex_addr(offset),
        address: hex_addr(base + offset),
        ..FrameDetail::default()
    }
}

fn img(name: &str, path: &str, uuid: &str, arch: &str, base: &str, shared: bool) -> Image {
    Image {
        name: name.into(),
        path: path.into(),
        uuid: uuid.into(),
        arch: arch.into(),
        base: base.into(),
        in_shared_cache: shared,
        ..Image::default()
    }
}

/// MyApp (two distinct offsets, one repeated across threads), a shared-cache libsystem_kernel
/// frame and a /System AppKit frame (Go's `sourceReport`).
fn source_report() -> Report {
    let app = img("MyApp", APP_PATH, APP_UUID, "arm64", "0x100000000", false);
    let kernel = img("libsystem_kernel.dylib", KERNEL_PATH, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "arm64e", "0x18e0b0000", true);
    let app_kit = img(
        "AppKit",
        "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
        "44444444-0000-0000-0000-000000000000",
        "arm64e",
        "0x190000000",
        false,
    );
    Report {
        threads: vec![
            Thread { frame_details: vec![detail(&app, 0x4000)], ..Thread::default() },
            Thread {
                frame_details: vec![
                    detail(&kernel, 0x92cc),
                    detail(&app_kit, 0x10),
                    detail(&app, 0x29f50),
                    detail(&app, 0x4000),
                    FrameDetail { image_offset: "0x75bcd15".into(), ..FrameDetail::default() },
                ],
                ..Thread::default()
            },
        ],
        images: vec![app, kernel, app_kit],
        ..Report::default()
    }
}

fn darwin_opts<'a>(fs: &'a MemFs, r: &'a Scripted) -> SourceLineOptions<'a> {
    SourceLineOptions { os: Kind::Darwin, runner: r, fs, home: HOME.into(), timeout: Duration::from_secs(1) }
}

// Go: TestParseLocation.
#[test]
fn parse_location_table() {
    for (input, file, line, col) in [
        ("/src/File.swift:42", "/src/File.swift", 42, 0),
        ("/src/File.swift:42:7", "/src/File.swift", 42, 7),
        ("File.swift:42", "File.swift", 42, 0),
        ("", "", 0, 0),
        ("File.swift", "", 0, 0),
        ("F.swift:+3", "F.swift", 3, 0),
        ("F.swift:0", "", 0, 0),
    ] {
        assert_eq!(parse_location(input), (file.to_string(), line, col), "{input}");
    }
}

// Go: TestResolveSourceLinesFromBinary.
#[test]
fn resolve_from_binary() {
    let fs = MemFs::new();
    fs.file(APP_PATH, dwarf_macho(APP_UUID)).file(MAIN_SRC, b"// main".to_vec());
    let run = Scripted::atos_returning(&[ATOS_MAIN, "helper() (in MyApp) (/Users/me/src/MyApp/Gone.swift:10:7)"]);
    let mut r = source_report();
    r.resolve_source_lines(&darwin_opts(&fs, &run));
    let atos = run.named("atos");
    assert_eq!(atos.len(), 1, "one atos call, for MyApp only");
    assert_eq!(atos[0].args.join(" "), format!("-o {APP_PATH} -l 0x100000000 -arch arm64 -fullPath 0x100004000 0x100029f50"));
    assert!(atos[0].timeout.is_some(), "atos runs with a deadline");
    assert!(run.named("mdfind").is_empty(), "no mdfind when the binary has debug info");
    let main = &r.threads[0].frame_details[0];
    assert_eq!((main.file.as_str(), main.line, main.column, main.resolved_by.as_str()), (MAIN_SRC, 42, 0, RESOLVED_BY_BINARY));
    let dup = &r.threads[1].frame_details[3];
    assert_eq!((dup.file.as_str(), dup.resolved_by.as_str()), (MAIN_SRC, RESOLVED_BY_BINARY));
    let gone = &r.threads[1].frame_details[2];
    assert_eq!((gone.file.as_str(), gone.line, gone.column, gone.resolved_by.as_str()), ("", 10, 7, RESOLVED_BY_BINARY));
    for i in [0, 1, 4] {
        let d = &r.threads[1].frame_details[i];
        assert_eq!((d.resolved_by.as_str(), d.file.as_str(), d.line), (RESOLVED_BY_NONE, "", 0), "frame {i}");
    }
}

// Go: TestResolveSourceLinesNoLocation.
#[test]
fn resolve_without_location() {
    let fs = MemFs::new();
    fs.file(APP_PATH, dwarf_macho(APP_UUID));
    let run = Scripted::atos_returning(&["main (in MyApp) + 12", "0x100029f50"]);
    let mut r = source_report();
    r.resolve_source_lines(&darwin_opts(&fs, &run));
    for d in [&r.threads[0].frame_details[0], &r.threads[1].frame_details[2]] {
        assert_eq!((d.resolved_by.as_str(), d.line, d.file.as_str()), (RESOLVED_BY_NONE, 0, ""));
    }
}

// Go: TestResolveSourceLinesDSYMByMdfind.
#[test]
fn resolve_dsym_by_mdfind() {
    const FOUND: &str = "/Users/me/Builds/MyApp.app.dSYM";
    let dwarf = format!("{FOUND}/Contents/Resources/DWARF/MyApp");
    let fs = MemFs::new();
    fs.file(APP_PATH, thin_macho(CPU_ARM64, 0, APP_UUID))
        .file(&dwarf, dwarf_macho(APP_UUID))
        .file(MAIN_SRC, Vec::new())
        .file(APP_DSYM, dwarf_macho("99999999-0000-0000-0000-000000000000"));
    let query = std::sync::Arc::new(Mutex::new(String::new()));
    let seen = std::sync::Arc::clone(&query);
    let run = Scripted {
        mdfind: Some(Box::new(move |q| {
            *seen.lock().expect("query") = q.to_string();
            format!("{FOUND}\n")
        })),
        ..Scripted::atos_returning(&[ATOS_MAIN, ""])
    };
    let mut r = source_report();
    r.resolve_source_lines(&darwin_opts(&fs, &run));
    assert_eq!(*query.lock().expect("query"), format!("com_apple_xcode_dsym_uuids == {}", APP_UUID.to_uppercase()));
    let atos = run.named("atos");
    assert_eq!(atos.len(), 1);
    assert_eq!(atos[0].args[1], dwarf);
    let d = &r.threads[0].frame_details[0];
    assert_eq!((d.resolved_by.as_str(), d.file.as_str(), d.line), (RESOLVED_BY_DSYM, MAIN_SRC, 42));
}

// Go: TestResolveSourceLinesSiblingDSYM.
#[test]
fn resolve_sibling_dsym() {
    let fs = MemFs::new();
    fs.file(APP_DSYM, dwarf_macho(APP_UUID)).file(MAIN_SRC, Vec::new());
    let run = Scripted::atos_returning(&[ATOS_MAIN, ""]);
    let mut r = source_report();
    r.resolve_source_lines(&darwin_opts(&fs, &run));
    let atos = run.named("atos");
    assert_eq!(atos.len(), 1);
    assert_eq!(atos[0].args[1], APP_DSYM);
    assert!(run.named("mdfind").is_empty(), "no mdfind after a sibling dSYM matched");
}

// Go: TestResolveSourceLinesXcodeArchive.
#[test]
fn resolve_xcode_archive() {
    let dwarf = format!(
        "{HOME}/Library/Developer/Xcode/Archives/2026-11-20/MyApp 11-20-26.xcarchive/dSYMs/MyApp.app.dSYM/Contents/Resources/DWARF/MyApp"
    );
    let other =
        format!("{HOME}/Library/Developer/Xcode/Archives/2026-11-21/Other.xcarchive/dSYMs/Other.app.dSYM/Contents/Resources/DWARF/Other");
    let fs = MemFs::new();
    fs.file(&dwarf, dwarf_macho(APP_UUID)).file(&other, dwarf_macho(APP_UUID));
    let run = Scripted::atos_returning(&[ATOS_MAIN, ""]);
    let mut r = source_report();
    r.resolve_source_lines(&darwin_opts(&fs, &run));
    let atos = run.named("atos");
    assert_eq!(atos.len(), 1);
    assert_eq!(atos[0].args[1], dwarf);
    let d = &r.threads[0].frame_details[0];
    assert_eq!((d.resolved_by.as_str(), d.file.as_str(), d.line), (RESOLVED_BY_DSYM, "", 42), "source file absent, so no file");
}

// Go: TestResolveSourceLinesDerivedDataAndNothing.
#[test]
fn resolve_derived_data_and_nothing() {
    let dwarf =
        format!("{HOME}/Library/Developer/Xcode/DerivedData/MyApp-abc/Build/Products/Debug/MyApp.app.dSYM/Contents/Resources/DWARF/MyApp");
    let fs = MemFs::new();
    fs.file(&dwarf, dwarf_macho(APP_UUID));
    let run = Scripted::atos_returning(&[ATOS_MAIN, ""]);
    let mut r = source_report();
    r.resolve_source_lines(&darwin_opts(&fs, &run));
    let atos = run.named("atos");
    assert_eq!(atos.len(), 1);
    assert_eq!(atos[0].args[1], dwarf);

    let empty = MemFs::new();
    let run = Scripted::atos_returning(&[ATOS_MAIN, ""]);
    let mut r = source_report();
    r.resolve_source_lines(&darwin_opts(&empty, &run));
    assert!(run.named("atos").is_empty(), "no atos without debug info");
    assert_eq!(r.threads[0].frame_details[0].resolved_by, RESOLVED_BY_NONE);
}

// Go: TestResolveSourceLinesOneCallPerImage.
#[test]
fn resolve_one_call_per_image() {
    let mut r = source_report();
    let lib = img("Lib", LIB_PATH, LIB_UUID, "arm64", "0x101000000", false);
    r.threads[0].frame_details.extend([detail(&lib, 0x10), detail(&lib, 0x20)]);
    r.images.push(lib);
    let fs = MemFs::new();
    fs.file(APP_PATH, dwarf_macho(APP_UUID)).file(LIB_PATH, dwarf_macho(LIB_UUID));
    let run = Scripted::atos_returning(&["a", "b"]);
    r.resolve_source_lines(&darwin_opts(&fs, &run));
    let atos = run.named("atos");
    assert_eq!(atos.len(), 2, "one call per image");
    assert!(atos[1].args.join(" ").ends_with("-fullPath 0x101000010 0x101000020"), "{:?}", atos[1].args);
}

// Go: TestResolveSourceLinesDeadline: a timed-out atos leaves the frames unresolved.
#[test]
fn resolve_deadline() {
    let fs = MemFs::new();
    fs.file(APP_PATH, dwarf_macho(APP_UUID));
    let run = Scripted {
        atos: Some(Box::new(|cmd: &Cmd| {
            assert_eq!(cmd.timeout, Some(Duration::from_millis(20)), "atos ran without the deadline");
            Err(RunError::TimedOut { cmd: cmd.display(), after: Duration::from_millis(20) })
        })),
        ..Scripted::default()
    };
    let mut opts = darwin_opts(&fs, &run);
    opts.timeout = Duration::from_millis(20);
    let mut r = source_report();
    r.resolve_source_lines(&opts);
    assert_eq!(run.named("atos").len(), 1);
    assert_eq!(r.threads[0].frame_details[0].resolved_by, RESOLVED_BY_NONE);
}

// Go: TestResolveSourceLinesUnsupportedOffDarwin.
#[test]
fn resolve_unsupported_off_darwin() {
    let run = Scripted::default();
    let fs = MemFs::new();
    let mut r = source_report();
    r.resolve_source_lines(&SourceLineOptions { os: Kind::Linux, runner: &run, fs: &fs, home: String::new(), timeout: Duration::ZERO });
    assert!(run.calls.lock().expect("calls").is_empty());
    let u = r.source_lines_unsupported.clone().expect("unsupported");
    assert_eq!((u.error, u.os.as_str(), u.feature.as_str()), ("unsupported_platform", "linux", "crash source lines (atos, dSYM lookup)"));
    assert_eq!(u.message, "crash source lines (atos, dSYM lookup): unsupported on host OS (linux)");
    assert!(r.threads.iter().flat_map(|t| &t.frame_details).all(|d| d.resolved_by == RESOLVED_BY_NONE));
}

// Go: TestSourceLineFieldsAbsentByDefault.
#[test]
fn source_line_fields_absent_by_default() {
    let out = String::from_utf8(gojson::to_vec(&fixture()).expect("json")).expect("utf8");
    for k in [r#""resolved_by""#, r#""file""#, r#""line""#, r#""column""#, r#""source_lines_unsupported""#] {
        assert!(!out.contains(k), "default JSON contains {k}");
    }
}

// Go: TestDSYMNamedFor.
#[test]
fn dsym_named_for_table() {
    for (bundle, image, want) in [
        ("MyApp.app.dSYM", "MyApp", true),
        ("MyApp.dSYM", "MyApp", true),
        ("libfoo.dylib.dSYM", "libfoo.dylib", true),
        ("Lib.framework.dSYM", "Lib", true),
        ("MyAppKit.app.dSYM", "MyApp", false),
        ("MyApp.app", "MyApp", false),
    ] {
        assert_eq!(sourcelines::dsym_named_for(bundle, image), want, "{bundle} {image}");
    }
}

#[test]
fn trim_space_is_go_bytes_trim_space() {
    assert_eq!(trim_space(b" \t\x0b{x}\xc2\xa0\n"), b"{x}");
    assert_eq!(trim_space("\u{2003}{".as_bytes()), b"{");
    assert_eq!(trim_space(b"\xff "), b"\xff");
}
