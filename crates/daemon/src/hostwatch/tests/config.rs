use std::path::Path;
use std::time::Duration;

use spectra_base::fs::{DirEntry, FileInfo, Fs};
use spectra_base::gojson::GoDuration;

use crate::hostwatch::{Config, load_config};

/// One file (or its absence, or a failing read) answering every path.
struct One(Result<&'static str, std::io::ErrorKind>);

impl Fs for One {
    fn read(&self, _: &Path) -> std::io::Result<Vec<u8>> {
        self.0.map(|s| s.as_bytes().to_vec()).map_err(std::io::Error::from)
    }
    fn read_dir(&self, _: &Path) -> std::io::Result<Vec<DirEntry>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn metadata(&self, _: &Path) -> std::io::Result<FileInfo> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn symlink_metadata(&self, _: &Path) -> std::io::Result<FileInfo> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    fn read_link(&self, _: &Path) -> std::io::Result<std::path::PathBuf> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

fn load(yaml: &'static str) -> (Config, Option<String>) {
    load_config(&One(Ok(yaml)), "watch.yml")
}

// Go: TestLoadConfig.
#[test]
fn load_config_overlays_the_defaults() {
    let (c, err) = load("load:\n  warn_multiple: 2\n");
    assert!(err.is_none(), "{err:?}");
    assert_eq!((c.load.warn_multiple, c.load.critical_multiple), (2.0, 3.0));
    let (c, err) = load("unexpected: true");
    assert!(err.is_some(), "an unknown key is an error");
    assert_eq!(c, Config::default(), "and the defaults stand");
    let (c, err) = load_config(&One(Err(std::io::ErrorKind::PermissionDenied)), "watch.yml");
    assert!(err.expect("read error").starts_with("watch config: "), "read error lost");
    assert_eq!(c, Config::default());
    assert_eq!(load_config(&One(Err(std::io::ErrorKind::NotFound)), "watch.yml"), (Config::default(), None));
}

// Go: TestLoadConfigInvalidFieldKeepsOtherSettings.
#[test]
fn an_invalid_value_resets_only_itself() {
    let (c, err) = load("load:\n  warn_multiple: 0\nmemory:\n  swap_growth_mb: 256\n");
    assert_eq!(err.as_deref(), Some("load.warn_multiple must be positive"));
    assert_eq!((c.load.warn_multiple, c.memory.swap_growth_mb), (1.5, 256.0));
}

// Go: TestLoadConfigSustained.
#[test]
fn sustained_section() {
    let (c, err) = load("sustained:\n  cpu_pct: 70\n  window: 30m\n  allowlist: [\"Backupd*\", mds_stores]\n");
    assert!(err.is_none(), "{err:?}");
    assert_eq!(c.sustained.cpu_pct, 70.0);
    assert_eq!(c.sustained.window, GoDuration(30 * 60_000_000_000));
    assert_eq!(c.sustained.min_fraction, 0.9);
    assert_eq!(c.sustained.allowlist, ["Backupd*", "mds_stores"]);
    let (c, err) = load("sustained:\n  cpu_pct: 0\n  window: 5s\n  min_fraction: 0.2\n");
    assert!(err.is_some());
    assert_eq!((c.sustained.cpu_pct, c.sustained.window, c.sustained.min_fraction), (50.0, GoDuration(15 * 60_000_000_000), 0.9));
}

// Go: TestLoadConfigJVMHistory.
#[test]
fn jvm_history_section_and_clamping() {
    let d = Config::default().jvm_history;
    assert!(!d.enabled && d.interval == GoDuration(300_000_000_000) && d.timeout == GoDuration(30_000_000_000), "{d:?}");
    let (c, err) = load("jvm_history:\n  enabled: true\n  interval: 10m\n  timeout: 1m\n");
    assert!(err.is_none(), "{err:?}");
    assert!(c.jvm_history.enabled);
    assert_eq!((c.jvm_history.interval, c.jvm_history.timeout), (GoDuration(600_000_000_000), GoDuration(60_000_000_000)));
    for yml in [
        "jvm_history:\n  enabled: true\n  interval: 10s\n",
        "jvm_history:\n  enabled: true\n  interval: 3h\n",
        "jvm_history:\n  enabled: true\n  timeout: 100ms\n",
        "jvm_history:\n  enabled: true\n  interval: 2m\n  timeout: 5m\n",
    ] {
        let (c, err) = load(yml);
        let j = c.jvm_history;
        assert!(err.is_some(), "{yml}");
        assert!(
            j.enabled
                && (60_000_000_000..=3_600_000_000_000).contains(&j.interval.0)
                && j.timeout.0 >= 1_000_000_000
                && j.timeout.0 <= j.interval.0,
            "{yml}: not clamped: {j:?}"
        );
    }
}

#[test]
fn spawn_details_default_on_and_can_be_turned_off() {
    assert!(Config::default().spawn.details);
    let (c, err) = load("spawn:\n  details: false\n  rate_warn: 50\n");
    assert!(err.is_none(), "{err:?}");
    assert!(!c.spawn.details);
    assert_eq!(c.spawn.rate_warn, 50.0, "other spawn keys still load");
    let (c, err) = load("spawn:\n  details: maybe\n");
    assert!(err.is_some(), "a non-boolean is an error");
    assert_eq!(c, Config::default());
}

#[test]
fn yaml_one_one_booleans_and_float_ints_decode_like_yaml_v3() {
    let (c, err) = load("jvm_history:\n  enabled: yes\nload:\n  sustain: 3.0\n");
    assert!(err.is_none(), "{err:?}");
    assert!(c.jvm_history.enabled);
    assert_eq!(c.load.sustain, 3);
}

#[test]
fn an_empty_file_is_an_eof_error_and_a_non_mapping_is_a_type_error() {
    let (c, err) = load("");
    assert_eq!((c, err.as_deref()), (Config::default(), Some("watch config: EOF")));
    let (c, err) = load("- a\n- b\n");
    assert!(err.expect("error").contains("cannot unmarshal"), "a list is not a config");
    assert_eq!(c, Config::default());
    let (_, err) = load("load:\n  sustain: x\n");
    assert!(err.as_deref().expect("error").starts_with("watch config: yaml: unmarshal errors:"), "{err:?}");
}

#[test]
fn a_repeated_key_is_an_error() {
    let (c, err) = load("load:\n  sustain: 3\n  sustain: 4\n");
    assert!(err.is_some());
    assert_eq!(c, Config::default());
}

// Go: ValidateWatchInterval.
#[test]
fn the_sustained_window_widens_to_sixteen_intervals() {
    let mut c = Config::default();
    assert!(c.validate_watch_interval(Duration::from_secs(15)).is_ok(), "15m holds 16 samples at 15s");
    let err = c.validate_watch_interval(Duration::from_secs(120)).expect_err("too narrow");
    assert_eq!(err, "sustained.window 15m0s must be at least 16 times the watch interval (2m0s); using 32m0s");
    assert_eq!(c.sustained.window, GoDuration(32 * 60_000_000_000));
}

#[test]
fn spawn_critical_thresholds_never_sit_below_warnings() {
    let (c, err) = load("spawn:\n  rate_warn: 50\n  rate_critical: 10\n");
    assert_eq!(err.as_deref(), Some("spawn.rate critical threshold must be at least warning"));
    assert_eq!((c.spawn.rate_warn, c.spawn.rate_critical), (50.0, 50.0));
}
