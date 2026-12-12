//! cache: content keys, shard paths and the cache-root lookup. The blob read and write paths
//! touch the real disk and stay with the unit tests.

use std::path::Path;
use std::sync::Arc;

use spectra_base::env::MapEnv;
use spectra_base::fs::OsFs;
use spectra_base::hostos::Kind;
use spectra_store::cache::{ShardedStore, default_root, key, user_cache_dir};
use tear_pbt::prelude::*;

fn chunks() -> Gen<Vec<Vec<u8>>> {
    let sizes = gens::frequency([(3, gens::usize_range(0..=8)), (2, gens::constant_from([54, 55, 56, 57, 63, 64, 65, 119, 120, 128]))]);
    gens::vec(sizes.map(|n| n).flat_map(|n| gens::vec(gens::u8_range(0..=255), n..=n)), 0..=4)
}

#[tear_pbt::test]
fn key_is_the_digest_of_the_concatenation() {
    property(chunks(), |_cx, cs| {
        let refs: Vec<&[u8]> = cs.iter().map(Vec::as_slice).collect();
        let k = key(&refs);
        prop_assert_eq!(k.len(), 32);
        prop_assert_eq!(key(&[&cs.concat()]), k.clone());
        prop_assert_eq!(key(&refs), k);
    })
    .check();
}

#[cfg(feature = "db")]
#[tear_pbt::test]
fn key_matches_sha256_from_the_sha2_crate() {
    use sha2::{Digest, Sha256};
    property(chunks(), |_cx, cs| {
        let refs: Vec<&[u8]> = cs.iter().map(Vec::as_slice).collect();
        let want = Sha256::digest(cs.concat());
        prop_assert_eq!(key(&refs), want.to_vec());
    })
    .check();
}

#[tear_pbt::test]
fn different_chunk_content_gives_a_different_key() {
    property(gens::tuple((chunks(), gens::usize_range(0..=64), gens::u8_range(1..=255))), |_cx, (cs, at, x)| {
        let all = cs.concat();
        if all.is_empty() {
            return;
        }
        let mut other = all.clone();
        let at = at % other.len();
        other[at] ^= x;
        prop_assert!(key(&[&all]) != key(&[&other]));
    })
    .check();
}

#[tear_pbt::test]
fn entries_live_two_levels_under_their_kind() {
    let kind = gens::constant_from(["detect", "threads", "seal", "x"]);
    property(gens::tuple((kind, gens::vec(gens::u8_range(0..=255), 1..=32))), |_cx, (kind, k)| {
        let s = ShardedStore::new(Path::new("/cache/v1"), kind, Arc::new(OsFs));
        let hex: String = k.iter().map(|b| format!("{b:02x}")).collect();
        let want = format!("/cache/v1/{kind}/{}/{}", &hex[..2], &hex[2..]);
        prop_assert_eq!(s.path(&k).to_string_lossy().into_owned(), want);
        prop_assert_eq!(s.kind().as_str(), kind);
        prop_assert!(s.path(&k).starts_with(s.root()));
    })
    .check();
}

fn env() -> Gen<Vec<(String, String)>> {
    let val = gens::constant_from(["", "/h", "/home/u", "rel/x", "/x/y"]);
    gens::vec(gens::tuple((gens::constant_from(["HOME", "XDG_CACHE_HOME"]).map(String::from), val.map(String::from))), 0..=3)
}

#[tear_pbt::test]
fn cache_root_follows_go_os_user_cache_dir() {
    property(gens::tuple((env(), gens::constant_from([Kind::Darwin, Kind::Linux]))), |cx, (pairs, os)| {
        let e = MapEnv::new(pairs.clone());
        let get = |k: &str| e.0.get(k).cloned().unwrap_or_default();
        let (home, xdg) = (get("HOME"), get("XDG_CACHE_HOME"));
        let got = user_cache_dir(os, &e);
        cx.collect(if got.is_ok() { "ok" } else { "err" });
        let want: Result<String, ()> = match os {
            Kind::Darwin if home.is_empty() => Err(()),
            Kind::Darwin => Ok(format!("{home}/Library/Caches")),
            _ if !xdg.is_empty() && xdg.starts_with('/') => Ok(xdg),
            _ if !xdg.is_empty() => Err(()),
            _ if home.is_empty() => Err(()),
            _ => Ok(format!("{home}/.cache")),
        };
        match (&got, &want) {
            (Ok(p), Ok(w)) => prop_assert_eq!(p.to_string_lossy().into_owned(), w.clone()),
            (Err(_), Err(())) => {}
            _ => prop_assert!(false, "{pairs:?} {os}: {got:?} vs {want:?}"),
        }
        prop_assert_eq!(default_root(os, &e).ok(), got.ok().map(|d| d.join("spectra").join("v1")));
    })
    .check();
}
