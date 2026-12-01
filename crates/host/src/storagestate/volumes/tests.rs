use std::collections::BTreeMap;

use spectra_sys::kernel::{FixedKernel, FsStat, NoKernel};

use super::{collect_volumes, statvfs_volumes, unescape_mount};
use crate::testfs::MapFs;
use spectra_base::hostos::Kind;

const PROC_MOUNTS: &str = "/dev/nvme0n1p2 / ext4 rw,relatime 0 0
proc /proc proc rw 0 0
sysfs /sys sysfs rw 0 0
systemd-1 /proc/sys/fs/binfmt_misc autofs rw 0 0
tmpfs /dev/shm tmpfs rw,nosuid 0 0
/dev/loop3 /snap/core squashfs ro 0 0
/dev/vdb /opt/rclone squashfs ro 0 0
/dev/nvme0n1p1 /boot/efi vfat rw 0 0
/dev/nvme0n1p2 /var/lib/docker ext4 rw 0 0
overlay /var/lib/docker/overlay2/x/merged overlay rw 0 0
/dev/sdb1 /mnt/my\\040disk xfs rw 0 0
/dev/sdc1 /mnt/old ext4 rw 0 0
/dev/sdd1 /mnt/old ext4 rw 0 0
gone:/export /mnt/nfs nfs4 rw 0 0
fuse.portal /run/user/1000/doc fuse rw 0 0
";

fn kib(blocks: u64, used: u64, avail: u64) -> FsStat {
    FsStat { blocks, bfree: blocks - used, bavail: avail, frsize: 1024 }
}

fn kernel() -> FixedKernel {
    let statvfs: BTreeMap<String, FsStat> = [
        ("/", kib(488_384_032, 200_000_000, 263_000_000)),
        ("/boot/efi", kib(523_248, 12_000, 511_248)),
        ("/opt/rclone", kib(9728, 9728, 0)),
        ("/var/lib/docker", kib(488_384_032, 200_000_000, 263_000_000)),
        ("/var/lib/docker/overlay2/x/merged", FsStat { blocks: 0, ..FsStat::default() }),
        ("/mnt/my disk", FsStat { blocks: 250_000, bfree: 187_500, bavail: 187_000, frsize: 4096 }),
        ("/mnt/old", kib(10, 1, 9)),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    FixedKernel { sockets: None, statvfs: Some(statvfs) }
}

#[test]
fn statvfs_lists_what_df_would() {
    let fs = MapFs::new([("/proc/mounts", PROC_MOUNTS)]);
    let vols = statvfs_volumes(&fs, &kernel()).expect("native");
    let rows: Vec<(&str, &str, &str)> = vols.iter().map(|v| (v.device.as_str(), v.mount_point.as_str(), v.fs_type.as_str())).collect();
    assert_eq!(
        rows,
        [
            ("/dev/nvme0n1p2", "/", "ext4"),
            ("/dev/nvme0n1p1", "/boot/efi", "vfat"),
            ("/dev/sdb1", "/mnt/my disk", "xfs"),
            ("/dev/sdd1", "/mnt/old", "ext4"),
        ],
        "pseudo, squashfs, loop and zero-block filesystems hidden; a bind of / listed once; the over-mount wins; an unstattable NFS skipped"
    );
    let my = &vols[2];
    assert_eq!((my.total_bytes, my.used_bytes, my.avail_bytes), (1_024_000_000, 256_000_000, 765_952_000), "sizes in fragment units");
    assert!(!my.read_only);
}

#[test]
fn an_unavailable_statvfs_or_mount_table_falls_back_to_df() {
    let fs = MapFs::new([("/proc/mounts", PROC_MOUNTS)]);
    assert!(statvfs_volumes(&fs, &NoKernel).is_none());
    assert!(statvfs_volumes(&MapFs::default(), &kernel()).is_none());

    let df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/nvme0n1p2 488384032 200000000 263000000 44% /\n";
    let calls = std::sync::Mutex::new(Vec::new());
    let run = |name: &str, args: &[&str]| -> Result<Vec<u8>, String> {
        calls.lock().expect("calls").push(format!("{name} {}", args.join(" ")));
        Ok(df.as_bytes().to_vec())
    };
    let vols = collect_volumes(&fs, &NoKernel, &run, Kind::Linux);
    assert_eq!(calls.lock().expect("calls").as_slice(), ["df -Pk"]);
    assert_eq!((vols.len(), vols[0].fs_type.as_str()), (1, "ext4"));

    calls.lock().expect("calls").clear();
    assert_eq!(collect_volumes(&fs, &kernel(), &run, Kind::Linux).len(), 4);
    assert!(calls.lock().expect("calls").is_empty(), "no df when statvfs answers");
}

/// The recorded `contract/cases/storage/json-linux` `df -Pk` rows and the statvfs answers its
/// case replays agree to the byte for every mount point `df` printed intact.
#[test]
fn statvfs_matches_the_recorded_df_within_a_kib() {
    let df = super::parse_df(
        "Filesystem     1024-blocks      Used Available Capacity Mounted on
/dev/nvme0n1p2   488384032 200000000 263000000      44% /
/dev/nvme0n1p1      523248     12000    511248       3% /boot/efi
",
        Kind::Linux,
    );
    let fs = MapFs::new([("/proc/mounts", PROC_MOUNTS)]);
    let native = statvfs_volumes(&fs, &kernel()).expect("native");
    for d in &df {
        let n = native.iter().find(|v| v.mount_point == d.mount_point).expect("same mount");
        for (a, b) in [(d.total_bytes, n.total_bytes), (d.used_bytes, n.used_bytes), (d.avail_bytes, n.avail_bytes)] {
            assert!((a - b).abs() < 1024, "{}: df {a} vs statvfs {b}", d.mount_point);
        }
    }
}

#[test]
fn mount_fields_unescape_the_kernel_octal_escapes() {
    assert_eq!(unescape_mount("/mnt/my\\040disk"), "/mnt/my disk");
    assert_eq!(unescape_mount("/a\\011b\\134c"), "/a\tb\\c");
    assert_eq!(unescape_mount("/odd\\9xy\\04"), "/odd\\9xy\\04", "not an escape");
}
