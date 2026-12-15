use spectra_base::fsutil::write_file_atomic;

use super::super::source::{FixedLoad, LoadSource, SizeAnswer};

#[test]
fn a_walk_counts_files_and_allocated_bytes() {
    let dir = std::env::temp_dir().join(format!("spectra-hostload-size-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("a/b")).expect("mkdir");
    write_file_atomic(&dir.join("a/one"), b"1234", 0o644).expect("write");
    write_file_atomic(&dir.join("a/b/two"), &vec![7u8; 10_000], 0o644).expect("write");
    let got = super::super::size::walk(dir.to_str().expect("utf8")).expect("walk");
    assert_eq!(got.files, 2);
    assert!(got.bytes >= 10_000 && !got.partial, "{got:?}");
    // The same walk, named through a file, counts that file once.
    let one = super::super::size::walk(dir.join("a/one").to_str().expect("utf8")).expect("walk file");
    assert_eq!(one.files, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_missing_root_fails_with_gos_text() {
    let err = super::super::size::walk("/nonexistent-spectra-root").expect_err("an error");
    // hostload's "size %s: %w" over diskusage's "stat %s: %w" over the os.Stat PathError.
    assert_eq!(
        err,
        "size /nonexistent-spectra-root: stat /nonexistent-spectra-root: stat /nonexistent-spectra-root: no such file or directory"
    );
}

#[test]
fn the_live_source_reports_cpus_a_working_directory_and_free_disk_space() {
    use super::super::source::HostLoad;
    assert!(HostLoad.cpus() >= 1);
    assert!(HostLoad.cwd().is_some_and(|c| c.starts_with('/')));
    let free = LoadSource::disk_free_bytes(&HostLoad, "/").expect("statvfs /");
    assert!(free > 0, "free bytes: {free}");
}

#[test]
fn a_recorded_source_answers_from_its_table() {
    let src = FixedLoad {
        cpus: 8,
        cwd: "/w".into(),
        sizes: [
            ("/a".to_string(), SizeAnswer { files: 3, bytes: 9, ..SizeAnswer::default() }),
            ("/b".to_string(), SizeAnswer { error: "boom".into(), ..SizeAnswer::default() }),
        ]
        .into(),
        disk_free: [("/a".to_string(), super::super::source::DiskAnswer { bytes: 42, error: String::new() })].into(),
        host_cpu_ticks: vec![[1, 2, 3, 4], [5, 6, 7, 8]],
        ..FixedLoad::default()
    };
    assert_eq!((src.cpus(), src.cwd().as_deref()), (8, Some("/w")));
    assert_eq!(src.root_size("/a").map(|s| (s.files, s.bytes)), Ok((3, 9)));
    assert_eq!(src.root_size("/b"), Err("boom".to_string()));
    assert!(src.root_size("/c").is_err());
    assert_eq!(src.disk_free_bytes("/a"), Ok(42));
    assert_eq!(src.disk_free_bytes("/b"), Err("statvfs /b: no such file or directory".to_string()));
    let t = LoadSource::cpu_ticks(&src).expect("before ticks");
    assert_eq!(t.user, 1);
    let t = LoadSource::cpu_ticks(&src).expect("after ticks");
    assert_eq!(t.user, 5);
    assert_eq!(LoadSource::cpu_ticks(&src).map(|t| t.user), Some(5), "the last sample repeats");
    assert_eq!(FixedLoad::default().cwd(), None);
}
