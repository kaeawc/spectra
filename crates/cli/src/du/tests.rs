#![allow(clippy::disallowed_methods)]

use std::path::{Path, PathBuf};

use crate::api::Ctx;

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("spectra-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn du(args: &[&str]) -> (i32, String, String) {
    let ctx = Ctx::system("test");
    let args: Vec<String> = std::iter::once("du").chain(args.iter().copied()).map(String::from).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run(&args, &ctx, &mut out, &mut err);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

fn s(p: &Path) -> &str {
    p.to_str().expect("utf8")
}

// Go: TestRunDU.
#[test]
fn run_du_reports_text_json_and_errors() {
    let root = temp("du");
    std::fs::create_dir_all(root.join("sub")).expect("mkdir");
    std::fs::write(root.join("sub/big.bin"), vec![0u8; 256 * 1024]).expect("write");

    let (code, out, err) = du(&["--top", "3", s(&root)]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("big.bin") && out.contains("Top directories"), "{out}");

    let (code, out, _) = du(&["--json", "--min-size", "100K", s(&root)]);
    assert_eq!(code, 0);
    assert!(out.contains("\"top_files\"") && out.contains("\"partial\": false"), "{out}");

    let (code, _, err) = du(&[s(&root.join("nope"))]);
    assert_eq!(code, 1);
    assert!(err.starts_with("du: stat "), "{err}");
    assert_eq!(du(&[]).0, 2, "no arguments");
    std::fs::remove_dir_all(root).expect("cleanup");
}

#[test]
fn flag_values_are_validated_before_the_walk() {
    for args in [&["--top", "0", "/"][..], &["--depth", "-1", "/"], &["/", "/"]] {
        let (code, out, err) = du(args);
        assert_eq!((code, out.as_str()), (2, ""), "{args:?}");
        assert!(err.starts_with("usage: spectra du "), "{err}");
    }
    let (code, _, err) = du(&["--min-size", "12x", "/"]);
    assert_eq!(code, 2);
    assert_eq!(err, "du: invalid --min-size \"12x\": expected non-negative size\n");
}
