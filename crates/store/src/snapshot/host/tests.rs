//! Go's `host_test.go`. The live-machine test (`TestCollectHostMinimallyPopulated`) runs the
//! collector over the real host only through the CLI; here every source is faked.

use jiff::tz::{Offset, TimeZone};
use spectra_base::clock::FakeClock;
use spectra_base::proc::{FakeRunner, match_exact};
use spectra_host::memstate::MemoryState;
use spectra_macos::timemachine::TimeMachineState;

use super::*;
use crate::snapshot::testfs::MapFs;

const HARDWARE_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<array>
  <dict>
    <key>_items</key>
    <array>
      <dict>
        <key>machine_name</key><string>MacBook Pro</string>
        <key>machine_model</key><string>Mac99,1</string>
        <key>chip_type</key><string>Apple M99</string>
        <key>number_processors</key><string>proc 12:8:4</string>
        <key>physical_memory</key><string>64 GB</string>
        <key>platform_UUID</key><string>ABCDEF12-3456-7890-ABCD-EF1234567890</string>
        <key>serial_number</key><string>SERIAL123</string>
      </dict>
    </array>
  </dict>
</array>
</plist>"#;

fn unix(secs: i64) -> jiff::Timestamp {
    jiff::Timestamp::from_second(secs).expect("ts")
}

fn fixed(hostname: &str, boot: Option<i64>) -> FixedHost {
    FixedHost {
        hostname: Ok(hostname.to_string()),
        boot_time: boot.map_or(Err("no boot".to_string()), |b| Ok(GoTime::utc(unix(b)))),
        load_averages: Ok(LoadAverages { one_minute: 1.25, five_minute: 2.5, fifteen_minute: 3.75, at: GoTime::zero() }),
    }
}

struct Env<'a> {
    runner: FakeRunner,
    fs: MapFs,
    clock: FakeClock,
    tz: TimeZone,
    host: FixedHost,
    memory: &'a (dyn Fn() -> Result<MemoryState, String> + Sync),
    tm: &'a (dyn Fn() -> Result<TimeMachineState, String> + Sync),
}

impl Env<'_> {
    fn seams(&self, os: Kind) -> HostSeams<'_> {
        HostSeams {
            os,
            arch: "arm64",
            runner: &self.runner,
            fs: &self.fs,
            clock: &self.clock,
            tz: &self.tz,
            host: &self.host,
            memory: self.memory,
            time_machine: self.tm,
        }
    }
}

fn no_memory() -> Result<MemoryState, String> {
    Err("absent".to_string())
}

fn no_tm() -> Result<TimeMachineState, String> {
    Err("absent".to_string())
}

#[test]
fn host_info_string() {
    let h = HostInfo {
        hostname: "test.local".into(),
        os_name: "macOS".into(),
        os_version: "15.6.1".into(),
        os_build: "24G90".into(),
        cpu_brand: "Apple M99".into(),
        cpu_cores: 12,
        ram_bytes: 64 * 1024 * 1024 * 1024,
        architecture: "arm64".into(),
        uptime_seconds: 3661,
        spectra_version: "v0.1.0".into(),
        ..HostInfo::default()
    };
    let s = h.summary();
    for want in ["test.local", "macOS 15.6.1", "24G90", "Apple M99", "12 cores", "arm64", "64.0 GiB", "1h 1m", "v0.1.0"] {
        assert!(s.contains(want), "summary missing {want:?}:\n{s}");
    }
    assert_eq!(
        s,
        "host:           test.local\nos:             macOS 15.6.1 (24G90)\ncpu:            Apple M99 (12 cores, arm64)\nram:            64.0 GiB\nuptime:         1h 1m\nspectra:        v0.1.0\n"
    );
}

/// The host-fact tools of a Mac, answered.
fn facts_runner() -> FakeRunner {
    let runner = FakeRunner::new();
    for (name, args, out) in [
        ("uname", vec!["-v"], "Darwin Kernel Version 24.6.0"),
        ("uname", vec!["-m"], "arm64"),
        ("sw_vers", vec!["-productName"], "macOS"),
        ("sw_vers", vec!["-productVersion"], "15.6.1"),
        ("sw_vers", vec!["-buildVersion"], "24G90"),
        ("system_profiler", vec!["-xml", "SPHardwareDataType"], HARDWARE_XML),
        (
            "log",
            vec!["show", "--predicate", r#"eventMessage CONTAINS "=== system boot""#, "--last", "7d", "--style", "ndjson"],
            r#"{"eventMessage":"=== system boot: abcdef12-3456-7890-abcd-ef1234567890"}"#,
        ),
        ("last", vec!["reboot"], "reboot time                                Sun May 17 08:34\n"),
    ] {
        runner.on_stdout(match_exact(name, &args), out);
    }
    runner
}

#[test]
fn live_host_collector_uses_injected_runner() {
    let runner = facts_runner();
    let memory = || Ok(MemoryState { physical_bytes: 99, ..MemoryState::default() });
    let tm = || Ok(TimeMachineState { scheduler_loaded: true, ..TimeMachineState::default() });
    let env = Env {
        runner,
        fs: MapFs::default(),
        clock: FakeClock::new(unix(4600)),
        tz: TimeZone::UTC,
        host: fixed("test-host", Some(1000)),
        memory: &memory,
        tm: &tm,
    };
    let got = collect_host(&env.seams(Kind::Darwin), "test-version");
    assert_eq!(got.hostname, "test-host");
    assert_eq!(got.machine_uuid, "ABCDEF12-3456-7890-ABCD-EF1234567890");
    assert_eq!((got.os_version.as_str(), got.os_build.as_str()), ("15.6.1", "24G90"));
    assert_eq!((got.cpu_brand.as_str(), got.cpu_cores), ("Apple M99", 12));
    assert_eq!(got.ram_bytes, 68_719_476_736);
    assert_eq!(got.uptime_seconds, 3600);
    assert_eq!(got.spectra_version, "test-version");
    assert_eq!(got.memory.physical_bytes, 99);
    assert!(got.time_machine.as_ref().is_some_and(|tm| tm.scheduler_loaded));
    assert_eq!(got.facts.boot_uuid, "ABCDEF12-3456-7890-ABCD-EF1234567890");
    assert_eq!((got.facts.hardware.performance_cores, got.facts.hardware.efficiency_cores), (8, 4));
    assert!((got.facts.load_averages.one_minute - 1.25).abs() < f64::EPSILON);
    assert_eq!(got.facts.load_averages.at, GoTime::utc(unix(4600)));
    assert_eq!(got.facts.recent_reboots.len(), 1);
}

#[test]
fn live_host_collector_tolerates_missing_machine_uuid() {
    let runner = FakeRunner::new();
    runner.on_stdout(match_exact("sw_vers", &["-productVersion"]), "15.6.1");
    let env = Env {
        runner,
        fs: MapFs::default(),
        clock: FakeClock::new(unix(4600)),
        tz: TimeZone::UTC,
        host: fixed("fallback-host", None),
        memory: &no_memory,
        tm: &no_tm,
    };
    let got = collect_host(&env.seams(Kind::Darwin), "test-version");
    assert_eq!(got.hostname, "fallback-host");
    assert_eq!(got.machine_uuid, "");
    assert_eq!(got.os_name, "macOS");
}

#[test]
fn boot_and_load_times_carry_the_local_zone() {
    let tz = TimeZone::fixed(Offset::from_seconds(-21600).expect("offset"));
    let env = Env {
        runner: FakeRunner::new(),
        fs: MapFs::default(),
        clock: FakeClock::new(unix(4600)),
        tz,
        host: fixed("h", Some(1000)),
        memory: &no_memory,
        tm: &no_tm,
    };
    let got = collect_host(&env.seams(Kind::Darwin), "v");
    assert_eq!(got.facts.boot_time.to_string(), "1969-12-31T18:16:40-06:00");
    assert_eq!(got.facts.load_averages.at.to_string(), "1969-12-31T19:16:40-06:00");
    assert_eq!(got.facts.uptime, GoDuration(3_600_000_000_000));
}

#[test]
fn host_facts_parsers() {
    assert_eq!(parse_processor_counts("proc 16:12:4"), (16, 12, 4));
    assert_eq!(parse_memory_bytes("128 GB"), 128 * 1024 * 1024 * 1024);
    assert_eq!(
        parse_boot_uuid(r#"{"eventMessage":"=== system boot: abcdef12-3456-7890-abcd-ef1234567890"}"#),
        "ABCDEF12-3456-7890-ABCD-EF1234567890"
    );
    let now = GoTime::parse_rfc3339("2026-06-01T12:00:00Z").expect("now");
    let events = parse_recent_reboots(
        "reboot time                                Sun May 17 08:34\nshutdown time Sun May 17 08:34\n",
        now,
        &TimeZone::UTC,
    );
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].at.to_string(), "2026-05-17T08:34:00Z");
}

#[test]
fn reboot_after_now_is_last_year() {
    let now = GoTime::parse_rfc3339("2026-01-02T12:00:00Z").expect("now");
    let events = parse_recent_reboots("reboot time Tue Dec 30 23:10\n", now, &TimeZone::UTC);
    assert_eq!(events[0].at.to_string(), "2025-12-30T23:10:00Z");
}

#[test]
fn human_bytes_and_duration() {
    for (n, want) in [(512, "512 B"), (2048, "2 KiB"), (2 << 20, "2 MiB"), (3 << 30, "3.0 GiB"), (2 << 40, "2.0 TiB")] {
        assert_eq!(human_bytes(n), want);
    }
    for (s, want) in [(60, "1m"), (120, "2m"), (3600, "1h 0m"), (3 * 3600, "3h 0m"), (3 * 3600 + 25 * 60, "3h 25m"), (90000, "1d 1h 0m")] {
        assert_eq!(human_duration(s), want);
    }
}

#[test]
fn collect_host_linux_from_proc() {
    let fs = MapFs::new([
        ("/etc/os-release", "NAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nPRETTY_NAME=\"Ubuntu 22.04.3 LTS\"\nBUILD_ID=\"rolling\"\n"),
        ("/proc/cpuinfo", "processor\t: 0\nmodel name\t: Intel(R) Xeon(R) CPU\n\nprocessor\t: 1\nmodel name\t: Intel(R) Xeon(R) CPU\n"),
        ("/proc/meminfo", "MemTotal:       16384000 kB\n"),
        ("/proc/uptime", "3600.50 1234.00\n"),
        ("/etc/machine-id", "0123456789abcdef0123456789abcdef\n"),
    ]);
    let memory = || Ok(MemoryState { os: "linux".into(), ..MemoryState::default() });
    let env = Env {
        runner: FakeRunner::new(),
        fs,
        clock: FakeClock::new(unix(0)),
        tz: TimeZone::UTC,
        host: fixed("linux-host", None),
        memory: &memory,
        tm: &no_tm,
    };
    let got = collect_host(&env.seams(Kind::Linux), "v1");
    assert_eq!((got.os_name.as_str(), got.os_version.as_str(), got.os_build.as_str()), ("Ubuntu", "22.04", "rolling"));
    assert_eq!((got.cpu_brand.as_str(), got.cpu_cores), ("Intel(R) Xeon(R) CPU", 2));
    assert_eq!(got.ram_bytes, 16_384_000 * 1024);
    assert_eq!(got.uptime_seconds, 3600);
    assert_eq!(got.machine_uuid, "0123456789abcdef0123456789abcdef");
    assert_eq!(got.hostname, "linux-host");
    assert_eq!(got.facts.os_product_name, "Ubuntu");
    assert_eq!(got.memory.os, "linux");
    assert_eq!(got.facts.uptime, GoDuration(3_600_000_000_000));
}

#[test]
fn linux_host_tolerates_missing_sources() {
    let env = Env {
        runner: FakeRunner::new(),
        fs: MapFs::default(),
        clock: FakeClock::new(unix(0)),
        tz: TimeZone::UTC,
        host: fixed("bare", None),
        memory: &no_memory,
        tm: &no_tm,
    };
    let got = collect_host(&env.seams(Kind::Linux), "v");
    assert_eq!(got.os_name, "Linux");
    assert_eq!((got.cpu_cores, got.ram_bytes, got.machine_uuid.as_str()), (0, 0, ""));
}

#[test]
fn parse_os_release_pretty_fallback() {
    let (name, _, build) = parse_os_release(b"PRETTY_NAME='Arch Linux'\nBUILD_ID=rolling\n");
    assert_eq!((name.as_str(), build.as_str()), ("Arch Linux", "rolling"));
}

#[test]
fn parse_proc_uptime_snapshot() {
    assert_eq!(parse_proc_uptime(b"12345.67 9999.00"), 12345);
}

#[test]
fn sysctl_boot_and_ioreg_parsers() {
    assert_eq!(parse::sysctl_boot_seconds("{ sec = 1700000000, usec = 12 } Tue Nov 14"), Some(1_700_000_000));
    assert_eq!(parse::ioreg_platform_uuid(r#"  "IOPlatformUUID" = "ABCD-1234""#), Some("ABCD-1234".to_string()));
    assert_eq!(parse::ioreg_platform_uuid(r#""IOPlatformUUID" = "abcd""#), None);
}
