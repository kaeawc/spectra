//! `jvm.CollectAllStatus` replayed from the Go build's recorded cases
//! (`internal/jvm/contract_collect_test.go`, `jvm-collect/`): five JVMs over scripted `jps`, `ps`,
//! `jcmd` and `jstat` answers. With `sample_nmt` (what `spectra rules`, the live rules of the MCP
//! server and the daemon's JVM history set) one `jcmd VM.native_memory summary` runs per JVM
//! started with `-XX:NativeMemoryTracking=summary|detail`, and the committed KiB per category
//! land in `nmt_committed_kib`; without it none does.

use std::time::Duration;

use serde::Deserialize;
use spectra_base::fs::RootedFs;
use spectra_base::gojson;
use spectra_base::hostos::Kind;
use spectra_jvm::jvm::StaticCache;
use spectra_jvm::jvm::{CollectOptions, Seams, collect_all_status};

#[derive(Deserialize)]
struct Input {
    sample_nmt: bool,
}

#[test]
fn jvm_collect_matches_go() {
    let cases = spectra_contract::cases("jvm-collect");
    assert_eq!(cases.len(), 2, "jvm-collect cases");
    for case in &cases {
        let input: Input = case.input();
        // Go's recorder answered the java.home probe with "exists".
        let root = std::env::temp_dir().join(format!("spectra-jvm-collect-{}-{}", std::process::id(), case.name));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("opt/jdk-21/bin")).expect("jdk dir");
        spectra_base::fsutil::write_file_atomic(&root.join("opt/jdk-21/bin/java"), b"#!/bin/sh\n", 0o755).expect("java");
        let runner = case.runner();
        let fs = RootedFs::new(&root);
        let cache = StaticCache::new();
        let env = spectra_base::env::MapEnv::default();
        let seams = Seams { os: Kind::Darwin, runner: &runner, fs: &fs, env: &env };
        let opts = CollectOptions {
            static_cache: Some(&cache),
            sample_nmt: input.sample_nmt,
            nmt_timeout: Some(Duration::from_secs(60)),
            ..CollectOptions::default()
        };
        let (infos, available) = collect_all_status(&seams, &opts);
        assert!(available, "{}: jps was not available", case.name);
        let mut out = gojson::to_vec_indent(&infos).expect("json");
        out.push(b'\n');
        case.assert_stdout(&out);
        case.assert_exit(0);

        // Only the JVMs that started with NMT on were probed, and only when sampling was asked for.
        let mut probed: Vec<String> = runner
            .calls()
            .into_iter()
            .filter(|c| c.args.get(1).is_some_and(|a| a == "VM.native_memory"))
            .map(|c| c.args[0].clone())
            .collect();
        probed.sort();
        let want: &[&str] = if input.sample_nmt { &["4101", "4103", "4104"] } else { &[] };
        assert_eq!(probed, want, "{}: JVMs probed for NMT", case.name);
        let _ = std::fs::remove_dir_all(&root);
    }
}
