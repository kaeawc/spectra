//! Sample machine-wide readings for the System page's headless scenes and tests: a healthy Mac,
//! one under critical memory pressure and throttled, one whose readings are failing, and a Linux
//! machine where Spectra reads no memory pressure and there's no battery.

use crate::app::App;
use crate::groups::Nav;
use crate::sample::sample_scene;
use spectra_host::memstate::{MemoryState, PressureLevel, SwapUsage};
use spectra_host::netstate::ListeningPort;
use spectra_host::powerreport::BatteryInfo;
use spectra_host::thermal::{Limits, Verdict};

use crate::system::{Fail, Load, Network, Power, Reading, Storage, Thermal, Volume};

const GB: f64 = 1024.0 * 1024.0 * 1024.0;
const MB: f64 = 1024.0 * 1024.0;
/// Fast readings landed per sample: four minutes at one every 5 s.
pub const READINGS: usize = 48;

/// A wobble in 0..1 that repeats, so charts have a shape without randomness.
fn wave(i: usize) -> f64 {
    const W: [f64; 12] = [
        0.2, 0.35, 0.3, 0.55, 0.5, 0.7, 0.45, 0.6, 0.4, 0.25, 0.5, 0.65,
    ];
    W[i % W.len()]
}

/// A figure as the whole number a reading holds (bytes or a count).
fn whole(n: f64) -> u64 {
    n as u64
}

fn memory(i: usize, pressed: bool) -> MemoryState {
    let (pressure, free, swap, compressed) = if pressed {
        let free = (18.0 - i as f64 * 0.3).max(4.0);
        (
            PressureLevel::Critical,
            free,
            GB + i as f64 * 24.0 * MB,
            5.2 * GB + i as f64 * 40.0 * MB,
        )
    } else {
        (
            PressureLevel::Normal,
            38.0 + wave(i) * 8.0,
            0.0,
            1.3 * GB + wave(i) * 0.3 * GB,
        )
    };
    let step = if pressed { 9000.0 } else { 600.0 };
    MemoryState {
        physical_bytes: whole(32.0 * GB),
        wired: whole(3.4 * GB),
        free: whole(1.1 * GB),
        file_backed: whole(if pressed { 2.1 * GB } else { 9.8 * GB }),
        anonymous: whole(if pressed { 21.5 * GB } else { 14.2 * GB }),
        purgeable: whole(0.4 * GB),
        compressor_occupied: whole(compressed),
        compressor_stored: whole(compressed * 2.4),
        compressor_ratio: 2.4,
        swap: SwapUsage {
            total_bytes: whole(if pressed { 3.0 * GB } else { 0.0 }),
            used_bytes: whole(swap),
            ..SwapUsage::default()
        },
        pressure_level: pressure,
        pressure_free_percent: free,
        compressions: whole(410_000.0 + (0..i).map(|j| step * (0.5 + wave(j))).sum::<f64>()),
        decompressions: 200_000,
        swap_ins: if pressed { 1200 + i as u64 * 140 } else { 0 },
        swap_outs: if pressed { 3400 + i as u64 * 310 } else { 0 },
        ..MemoryState::default()
    }
}

fn volume(mount: &str, fs_type: &str, used: f64, avail: f64) -> Volume {
    Volume {
        mount_point: mount.into(),
        fs_type: fs_type.into(),
        total_bytes: (used + avail) as i64,
        used_bytes: used as i64,
        avail_bytes: avail as i64,
        ..Volume::default()
    }
}

fn volumes(volumes: Vec<Volume>) -> Storage {
    Storage {
        volumes,
        ..Storage::default()
    }
}

fn mac_volumes(data_used: f64) -> Storage {
    let tb = 1024.0 * GB;
    volumes(vec![
        Volume {
            read_only: true,
            ..volume("/", "apfs", 11.0 * GB, tb - data_used)
        },
        volume(
            "/System/Volumes/Data",
            "apfs",
            data_used,
            tb - data_used - 11.0 * GB,
        ),
        Volume {
            read_only: true,
            ..volume(
                "/Library/Developer/CoreSimulator/Volumes/iOS_23F77",
                "apfs",
                21.9 * GB,
                0.5 * GB,
            )
        },
        volume("/Volumes/Backup", "apfs", 1.1 * tb, 2.5 * tb),
    ])
}

/// One listening socket per address, as `spectra network` lists them.
fn port(port: i64, addrs: &[&str], pid: i64, command: &str) -> Vec<ListeningPort> {
    addrs
        .iter()
        .map(|a| ListeningPort {
            port,
            proto: "tcp".into(),
            local_addr: (*a).to_owned(),
            pid,
            command: command.into(),
            user: "user".into(),
            ..ListeningPort::default()
        })
        .collect()
}

fn network(iface: &str) -> Network {
    Network {
        default_route_iface: iface.into(),
        default_route_gw: "192.168.1.1".into(),
        dns_servers: vec!["192.168.1.1".into(), "1.1.1.1".into()],
        established_connections_count: 87,
        // Pids from the sample's process list, and two of a system service the feed doesn't list.
        listening_ports: [
            port(3000, &["127.0.0.1"], 1320, "node"),
            port(5000, &["*"], 683, "ControlCe"),
            port(5173, &["127.0.0.1", "[::1]"], 1321, "bun"),
            port(7000, &["*"], 683, "ControlCe"),
            port(8000, &["127.0.0.1"], 1340, "python3"),
            port(8080, &["*"], 4101, "java"),
            port(11434, &["127.0.0.1"], 1370, "ollama"),
        ]
        .concat(),
        ..Network::default()
    }
}

fn load(load1: f64) -> Load {
    Load {
        load1,
        cpus: 10,
        ..Load::default()
    }
}

/// A thermal reading: its verdict, Spectra's words for it, and any CPU speed limit.
fn thermal(verdict: Verdict, evidence: &str, speed_limit: Option<i64>) -> Thermal {
    let mut t = Thermal {
        samples: 1,
        ..Thermal::default()
    };
    t.report.verdict = verdict;
    t.report.evidence = evidence.into();
    t.report.limits = speed_limit.map(|pct| Limits {
        speed_limit: Some(pct),
        ..Limits::default()
    });
    t
}

/// Lands `READINGS` fast readings every 5 s ending `end` seconds from now, and the slow ones
/// along the way; `pressed` makes it a machine in trouble.
fn land_mac(s: &mut App, pressed: bool, end: f64) {
    let cpu = s.stats.cpu;
    for i in 0..READINGS {
        s.now = end - (READINGS - 1 - i) as f64 * 5.0;
        // The last reading matches the CPU the page shows now.
        s.stats.cpu = if i + 1 == READINGS {
            cpu
        } else {
            cpu * (0.7 + wave(i) * 0.6)
        };
        s.land_reading(Reading::Memory(Ok(memory(i, pressed))));
        s.land_reading(Reading::Load(Ok(load(
            if pressed { 14.0 } else { 3.2 } + wave(i) * 3.0,
        ))));
        let thermal = if pressed {
            thermal(Verdict::Throttled, "CPU speed limit is 62%", Some(62))
        } else {
            thermal(
                Verdict::Nominal,
                "no CPU speed limit or thermal warning recorded",
                None,
            )
        };
        s.land_reading(Reading::Thermal(Ok(thermal)));
        if i % 6 == 0 {
            let battery = BatteryInfo {
                pct: if pressed { 18 } else { 82 },
                on_battery: pressed,
                present: Some(true),
            };
            s.land_reading(Reading::Power(Ok(Power {
                battery: Some(battery),
                ..Power::default()
            })));
            let used = if pressed { 932.0 * GB } else { 612.0 * GB };
            s.land_reading(Reading::Storage(Ok(mac_volumes(used))));
            s.land_reading(Reading::Network(Ok(network("en0"))));
        }
    }
    s.stats.cpu = cpu;
    s.now = 0.0;
}

fn system_page(s: &mut App) {
    s.show(Nav::System);
    s.expanded = None;
}

/// A healthy Mac's System page.
pub fn system_scene(s: &mut App) {
    sample_scene(s);
    land_mac(s, false, 0.0);
    system_page(s);
}

/// Critical memory pressure with swap growing, a throttled CPU and a disk 92% full.
pub fn system_pressure_scene(s: &mut App) {
    sample_scene(s);
    land_mac(s, true, 0.0);
    system_page(s);
}

/// Memory readings failing since 40 s ago, disks never read, the network failing, and an older
/// Spectra without `thermal`.
pub fn system_failed_scene(s: &mut App) {
    sample_scene(s);
    land_mac(s, false, -40.0);
    s.system.storage = crate::system::System::new().storage;
    s.system.network = crate::system::System::new().network;
    s.system.thermal = crate::system::System::new().thermal;
    s.land_reading(Reading::Memory(Err(Fail::Failed(
        "spectra memory failed: host_statistics64 returned 5".into(),
    ))));
    s.land_reading(Reading::Storage(Err(Fail::Failed(
        "spectra took longer than 60 s and was stopped".into(),
    ))));
    s.land_reading(Reading::Network(Err(Fail::Failed(
        "spectra network failed: netstat: exit status 1".into(),
    ))));
    s.land_reading(Reading::Thermal(Err(Fail::Unsupported(
        "This Spectra has no `spectra thermal`.".into(),
    ))));
    system_page(s);
}

/// A Linux machine: no memory pressure reading, no battery, ext4 disks, a thermal verdict.
pub fn system_linux_scene(s: &mut App) {
    sample_scene(s);
    let cpu = s.stats.cpu;
    for i in 0..READINGS {
        s.now = -((READINGS - 1 - i) as f64) * 5.0;
        // The last reading matches the CPU the page shows now.
        s.stats.cpu = if i + 1 == READINGS {
            cpu
        } else {
            cpu * (0.7 + wave(i) * 0.6)
        };
        s.land_reading(Reading::Memory(Err(Fail::Unsupported(
            "Spectra can't read memory on this system.".into(),
        ))));
        s.land_reading(Reading::Load(Ok(load(2.1 + wave(i) * 2.0))));
        s.land_reading(Reading::Thermal(Ok(thermal(
            Verdict::Nominal,
            "no thermal zone at a trip point",
            None,
        ))));
        if i % 6 == 0 {
            s.land_reading(Reading::Power(Ok(Power::default())));
            s.land_reading(Reading::Storage(Ok(volumes(vec![
                volume("/", "ext4", 88.0 * GB, 140.0 * GB),
                volume("/home", "ext4", 410.0 * GB, 520.0 * GB),
                volume("/dev/shm", "tmpfs", 0.1 * GB, 15.0 * GB),
                volume("/run/user/1000", "tmpfs", 0.0, 3.1 * GB),
            ]))));
            s.land_reading(Reading::Network(Ok(network("eth0"))));
        }
    }
    s.stats.cpu = cpu;
    s.now = 0.0;
    system_page(s);
}
