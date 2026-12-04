//! Go's `internal/cache` tests.
#![allow(clippy::disallowed_methods)] // reason: tests create fixture files in temp dirs

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use jiff::Timestamp;
use spectra_base::clock::FakeClock;
use spectra_base::env::MapEnv;
use spectra_base::fs::{Fs, OsFs};
use spectra_base::hostos::Kind;

use super::*;

static DIRS: AtomicUsize = AtomicUsize::new(0);

/// A fresh, empty directory under the system temp dir (Go's `t.TempDir`).
fn temp_dir() -> PathBuf {
    let n = DIRS.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("spectra-cache-test-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn os_fs() -> Arc<dyn Fs> {
    Arc::new(OsFs)
}

fn store(kind: &str) -> ShardedStore {
    ShardedStore::new(&temp_dir(), kind, os_fs())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn set_mtime(path: &Path, t: Timestamp) {
    let when = SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(t.as_second()).expect("after 1970"));
    std::fs::File::options().write(true).open(path).and_then(|f| f.set_modified(when)).expect("set mtime");
}

fn date(s: &str) -> Timestamp {
    s.parse().expect("timestamp")
}

// Go: TestPutGet.
#[test]
fn put_get() {
    let s = store("detect");
    let k = key(&[b"test-app-v1"]);
    s.put(&k, br#"{"ui":"Electron"}"#).expect("put");
    assert_eq!(s.get(&k).expect("get").as_deref(), Some(&br#"{"ui":"Electron"}"#[..]));
}

// Go: TestGetMiss.
#[test]
fn get_miss() {
    assert_eq!(store("detect").get(&key(&[b"not-there"])).expect("get"), None);
}

// Go: TestHas.
#[test]
fn has() {
    let s = store("detect");
    let k = key(&[b"has-test"]);
    assert!(!s.has(&k));
    s.put(&k, b"x").expect("put");
    assert!(s.has(&k));
}

// Go: TestPutIdempotent.
#[test]
fn put_idempotent() {
    let s = store("detect");
    let k = key(&[b"idempotent"]);
    s.put(&k, b"payload").expect("put");
    s.put(&k, b"payload").expect("second put");
}

// Go: TestStats.
#[test]
fn stats() {
    let s = store("detect");
    assert_eq!(s.stats().expect("stats").entries, 0);
    for i in 0..5u8 {
        s.put(&key(&[&[i]]), b"payload").expect("put");
    }
    let st = s.stats().expect("stats");
    assert_eq!(st.kind, "detect");
    assert_eq!(st.entries, 5);
    assert_eq!(st.bytes_on_disk, 35);
    assert!(!st.last_write.is_zero());
}

// Go: TestClear.
#[test]
fn clear() {
    let s = store("detect");
    for i in 0..3u8 {
        s.put(&key(&[&[i]]), b"x").expect("put");
    }
    s.clear().expect("clear");
    assert_eq!(s.stats().expect("stats").entries, 0);
    assert!(OsFs.metadata(s.root()).is_ok(), "the root is kept");
}

// Go: TestClearEmptyStore.
#[test]
fn clear_empty_store() {
    store("detect").clear().expect("clear on a missing root");
}

// Go: TestTwoLevelSharding.
#[test]
fn two_level_sharding() {
    let root = temp_dir();
    let s = ShardedStore::new(&root, "detect", os_fs());
    s.put(&key(&[b"sharding-test"]), b"payload").expect("put");
    let h = hex(&sha256::sum(b"sharding-test"));
    assert!(OsFs.metadata(&root.join("detect").join(&h[..2]).join(&h[2..])).is_ok());
}

// Go: TestKeyFunction.
#[test]
fn key_concatenates_chunks() {
    assert_eq!(key(&[b"hello world"]), key(&[b"hello", b" world"]));
    assert_eq!(hex(&key(&[b"abc"])), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

#[test]
fn temp_files_are_cleaned_up_and_entries_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let s = store("detect");
    let k = key(&[b"mode"]);
    s.put(&k, b"x").expect("put");
    let mode = std::fs::File::open(s.path(&k)).and_then(|f| f.metadata()).expect("stat").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let shard = s.path(&k).parent().map(Path::to_path_buf).expect("shard");
    let names: Vec<String> = OsFs.read_dir(&shard).expect("ls").into_iter().map(|e| e.name).collect();
    assert_eq!(names.len(), 1, "{names:?}");
}

// Go: TestTTLStore_HitWithinTTL.
#[test]
fn ttl_hit_within_ttl() {
    let ts = TtlStore::new(Arc::new(store("ttl-test")), None);
    ts.set_clock(Arc::new(FakeClock::new(date("2026-05-08T12:00:00Z"))));
    let k = key(&[b"k"]);
    ts.put(&k, b"hello", Duration::from_secs(60)).expect("put");
    assert_eq!(ts.get(&k).as_deref(), Some(&b"hello"[..]));
}

// Go: TestTTLStore_MissAfterTTL.
#[test]
fn ttl_miss_after_ttl() {
    let ts = TtlStore::new(Arc::new(store("ttl-test")), None);
    let clock = Arc::new(FakeClock::new(date("2026-05-08T12:00:00Z")));
    ts.set_clock(clock.clone());
    let k = key(&[b"k"]);
    ts.put(&k, b"hello", Duration::from_secs(30)).expect("put");
    clock.advance(Duration::from_secs(31));
    assert_eq!(ts.get(&k), None);
}

#[test]
fn ttl_blob_layout_is_go_s() {
    let s = Arc::new(store("ttl-test"));
    let ts = TtlStore::new(Arc::clone(&s), None);
    let now = date("2026-05-08T12:00:00Z");
    ts.set_clock(Arc::new(FakeClock::new(now)));
    let k = key(&[b"k"]);
    ts.put(&k, b"hi", Duration::from_secs(1)).expect("put");
    let blob = s.get(&k).expect("get").expect("hit");
    let want = i64::try_from(now.as_nanosecond() + 1_000_000_000).expect("fits");
    assert_eq!(&blob[..8], &want.to_be_bytes());
    assert_eq!(&blob[8..], b"hi");
}

// Go: TestTTLStore_MissOnUnknownKey.
#[test]
fn ttl_miss_on_unknown_key() {
    assert_eq!(TtlStore::new(Arc::new(store("ttl-test")), None).get(&key(&[b"nonexistent"])), None);
}

// Go: TestTTLStore_AsyncWriterPath.
#[test]
fn ttl_async_writer_path() {
    let s = Arc::new(store("ttl-test"));
    let w = Arc::new(AsyncWriter::new(Arc::clone(&s), 4, 1));
    let ts = TtlStore::new(s, Some(Arc::clone(&w)));
    ts.set_clock(Arc::new(FakeClock::new(date("2026-05-08T12:00:00Z"))));
    let k = key(&[b"async"]);
    ts.put(&k, b"payload", Duration::from_secs(60)).expect("put");
    w.close();
    assert_eq!(ts.get(&k).as_deref(), Some(&b"payload"[..]));
}

// Go: TestTTLStore_NilSafeGet.
#[test]
fn ttl_nil_safe() {
    let ts = TtlStore::none();
    assert_eq!(ts.get(&key(&[b"k"])), None);
    assert_eq!(ts.put(&key(&[b"k"]), b"x", Duration::from_secs(1)), Err("ttl store: nil backing store".to_string()));
}

// Go: TestRegistryRegisterAndStats.
#[test]
fn registry_register_and_stats() {
    let reg = Registry::new();
    let s = Arc::new(store("detect"));
    reg.register_store(&s);
    s.put(&key(&[b"x"]), b"data").expect("put");
    let stats = reg.stats().expect("stats");
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].entries, 1);
}

// Go: TestRegistryClearByName.
#[test]
fn registry_clear_by_name() {
    let reg = Registry::new();
    let s = Arc::new(store("detect"));
    reg.register_store(&s);
    s.put(&key(&[b"y"]), b"data").expect("put");
    reg.clear("detect").expect("clear");
    assert_eq!(s.stats().expect("stats").entries, 0);
}

// Go: TestRegistryClearAll.
#[test]
fn registry_clear_all() {
    let reg = Registry::new();
    let (s1, s2) = (Arc::new(store("detect")), Arc::new(store("hprof")));
    reg.register_store(&s1);
    reg.register_store(&s2);
    s1.put(&key(&[b"1"]), b"x").expect("put");
    s2.put(&key(&[b"2"]), b"y").expect("put");
    reg.clear("").expect("clear all");
    for s in [&s1, &s2] {
        assert_eq!(s.stats().expect("stats").entries, 0);
    }
}

// Go: TestRegistryClearUnknown.
#[test]
fn registry_clear_unknown() {
    assert_eq!(Registry::new().clear("no-such-kind"), Err(r#"cache: unknown kind "no-such-kind""#.to_string()));
}

// Go: TestRegistryNames.
#[test]
fn registry_names() {
    let reg = Registry::new();
    reg.register("bravo", || Ok(()), || Ok(StoreStats::default()));
    reg.register("alpha", || Ok(()), || Ok(StoreStats::default()));
    assert_eq!(reg.names(), ["alpha", "bravo"]);
}

// Go: TestRegistryStatsPropagatesError.
#[test]
fn registry_stats_propagates_error() {
    let reg = Registry::new();
    reg.register("bad", || Ok(()), || Err("stats failed".to_string()));
    assert_eq!(reg.stats(), Err(r#"cache stats "bad": stats failed"#.to_string()));
}

/// Go's `keyInShard`: a key whose hash lands in `shard`.
fn key_in_shard(shard: &str, n: u32) -> Vec<u8> {
    (0..1u32 << 20).map(|i| key(&[format!("{n}-{i}").as_bytes()])).find(|k| hex(k).starts_with(shard)).expect("a key for the shard")
}

// Go: TestPutPrunesAgedEntriesInItsShard.
#[test]
fn put_prunes_aged_entries_in_its_shard() {
    let now = date("2026-11-01T00:00:00Z");
    let s = store(KIND_CLASSIFY).with_max_age(Duration::from_secs(30 * 86400));
    s.set_clock(Arc::new(FakeClock::new(now)));
    let (old, fresh, other) = (key_in_shard("ab", 1), key_in_shard("ab", 2), key_in_shard("cd", 3));
    for k in [&old, &fresh, &other] {
        s.put(k, b"x").expect("put");
    }
    let days = |d: i64| now.checked_sub(jiff::SignedDuration::from_hours(24 * d)).expect("in range");
    set_mtime(&s.path(&old), days(31));
    set_mtime(&s.path(&fresh), days(29));
    set_mtime(&s.path(&other), days(90));
    let leftover = s.root().join("ab/.tmp-crashed");
    std::fs::File::create(&leftover).expect("leftover");
    set_mtime(&leftover, days(40));

    s.put(&key_in_shard("ab", 4), b"y").expect("put");
    assert!(!s.has(&old), "entry older than maxAge survived a put to its shard");
    assert!(OsFs.metadata(&leftover).is_err(), "aged temp file survived a put to its shard");
    assert!(s.has(&fresh), "entry younger than maxAge was pruned");
    assert!(s.has(&other), "a put swept a shard it did not write to");
}

// Go: TestPutWithoutMaxAgeNeverPrunes.
#[test]
fn put_without_max_age_never_prunes() {
    let s = store(KIND_DETECT);
    let k = key_in_shard("ab", 1);
    s.put(&k, b"x").expect("put");
    set_mtime(&s.path(&k), date("2016-01-01T00:00:00Z"));
    s.put(&key_in_shard("ab", 2), b"y").expect("put");
    assert!(s.has(&k));
}

// Go: TestClassifyStorePrunes.
#[test]
fn classify_store_prunes() {
    let stores = Stores::new(&temp_dir(), &os_fs(), &Registry::new());
    assert_eq!(stores.classify.max_age(), Some(CLASSIFY_MAX_AGE));
    assert_eq!(stores.seal.max_age(), Some(SEAL_MAX_AGE));
    assert_eq!(stores.detect.max_age(), None);
}

#[test]
fn stores_register_every_kind() {
    let reg = Registry::new();
    let _ = Stores::new(&temp_dir(), &os_fs(), &reg);
    assert_eq!(reg.names(), ["classify", "detect", "hprof", "jfr", "netcap", "samples", "seal", "storage", "threads", "toolchain"]);
}

// Go: TestPruneReachesEntriesBeyondFirstBatch.
#[test]
fn prune_reaches_entries_beyond_first_batch() {
    let now = date("2026-11-01T00:00:00Z");
    let s = store(KIND_CLASSIFY).with_max_age(Duration::from_secs(30 * 86400));
    s.set_clock(Arc::new(FakeClock::new(now)));
    let dir = s.root().join("ab");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let old = date("2026-09-22T00:00:00Z");
    for i in 0..700 {
        let p = dir.join(format!("old-{i:04}"));
        std::fs::File::create(&p).expect("create");
        set_mtime(&p, old);
    }
    s.put(&key_in_shard("ab", 1), b"y").expect("put");
    assert_eq!(OsFs.read_dir(&dir).expect("ls").len(), 1, "only the entry just written is left");
}

// Go: TestAsyncWriterBasic.
#[test]
fn async_writer_basic() {
    let s = Arc::new(store("detect"));
    let w = AsyncWriter::new(Arc::clone(&s), 16, 2);
    let k = key(&[b"async-basic"]);
    w.write(&k, b"hello async");
    w.close();
    assert_eq!(s.get(&k).expect("get").as_deref(), Some(&b"hello async"[..]));
}

// Go: TestAsyncWriterMultiple and TestAsyncWriterCounters.
#[test]
fn async_writer_multiple_and_counters() {
    let s = Arc::new(store("detect"));
    let w = AsyncWriter::new(Arc::clone(&s), 32, 4);
    let keys: Vec<Vec<u8>> = (0..20u8).map(|i| key(&[&[i, 0xAA]])).collect();
    for k in &keys {
        w.write(k, b"payload");
    }
    w.close();
    for k in &keys {
        assert!(s.get(k).expect("get").is_some());
    }
    let c = w.counters();
    assert_eq!(c.completed.load(Ordering::Relaxed) + c.failed.load(Ordering::Relaxed), 20);
    assert_eq!(c.bytes.load(Ordering::Relaxed), 140);
}

// Go: TestAsyncWriterQueueFull.
#[test]
fn async_writer_queue_size_zero_writes_synchronously() {
    let s = Arc::new(store("detect"));
    let w = AsyncWriter::new(Arc::clone(&s), 0, 1);
    let k = key(&[b"sync-fallback"]);
    assert!(w.write(&k, b"x"));
    assert!(s.get(&k).expect("get").is_some());
    w.close();
    assert!(w.write(&key(&[b"after-close"]), b"y"), "a closed writer writes synchronously");
    assert!(s.get(&key(&[b"after-close"])).expect("get").is_some());
}

#[test]
fn user_cache_dir_matches_go() {
    let env = |pairs: &[(&str, &str)]| MapEnv::new(pairs.iter().copied());
    let darwin = |e: &MapEnv| user_cache_dir(Kind::Darwin, e);
    let linux = |e: &MapEnv| user_cache_dir(Kind::Linux, e);
    assert_eq!(darwin(&env(&[("HOME", "/Users/u")])), Ok(PathBuf::from("/Users/u/Library/Caches")));
    assert_eq!(darwin(&env(&[("XDG_CACHE_HOME", "/x")])), Err("$HOME is not defined".to_string()));
    assert_eq!(linux(&env(&[("HOME", "/home/u")])), Ok(PathBuf::from("/home/u/.cache")));
    assert_eq!(linux(&env(&[("HOME", "/home/u"), ("XDG_CACHE_HOME", "/xdg")])), Ok(PathBuf::from("/xdg")));
    assert_eq!(linux(&env(&[("XDG_CACHE_HOME", "rel")])), Err("path in $XDG_CACHE_HOME is relative".to_string()));
    assert_eq!(linux(&env(&[])), Err("neither $XDG_CACHE_HOME nor $HOME are defined".to_string()));
    assert_eq!(default_root(Kind::Linux, &env(&[("HOME", "/h")])), Ok(PathBuf::from("/h/.cache/spectra/v1")));
}

#[test]
fn sharded_store_is_a_classify_store() {
    let s: Arc<dyn spectra_host::classify::Store> = Arc::new(store("classify"));
    let k = key(&[b"k"]);
    s.put(&k, b"v").expect("put");
    assert_eq!(s.get(&k).expect("get").as_deref(), Some(&b"v"[..]));
}

// Go: sealCache() is a TTLStore over the seal kind, addressed by `cache.Key(schema, path, 0,
// cdHash, 0, fingerprint)`: the detector's preimage lands at its SHA-256 and expires with its TTL.
#[test]
fn seal_store_hashes_the_detectors_key_and_expires_entries() {
    use spectra_macos::detect::{SEAL_CACHE_TTL, SealCache, seal_cache_key};
    let sharded = Arc::new(ShardedStore::new(&temp_dir(), KIND_SEAL, os_fs()).with_max_age(SEAL_MAX_AGE));
    let clock = Arc::new(FakeClock::new(Timestamp::from_second(1_700_000_000).expect("ts")));
    let ttl = TtlStore::new(Arc::clone(&sharded), None);
    ttl.set_clock(clock.clone());
    let seal = SealStore(ttl);
    let k = seal_cache_key("/Applications/Zed.app", "abc", "f1");
    seal.put(&k, br#"{"ok":true}"#, SEAL_CACHE_TTL).expect("put");
    assert!(sharded.path(&key(&[b"seal-v2\0", b"/Applications/Zed.app", b"\0", b"abc", b"\0", b"f1"])).exists(), "Go's cache.Key path");
    assert_eq!(seal.get(&k).as_deref(), Some(&br#"{"ok":true}"#[..]));
    clock.advance(SEAL_CACHE_TTL - Duration::from_secs(1));
    assert!(seal.get(&k).is_some());
    clock.advance(Duration::from_secs(1));
    assert_eq!(seal.get(&k), None, "a 30-day-old seal is checked again");
}
