//! Writes `schemas.rs` into `OUT_DIR`: one `include_str!` per `schemas/<name>.json`, sorted by
//! file name, which is the `tools/list` order. A new tool adds its schema file and nothing here
//! or in `src/surface.rs` (#1085).

#![allow(clippy::disallowed_methods)] // a build script has no seams to inject

use std::path::{Path, PathBuf};

fn main() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas");
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("schemas entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    let mut out = format!(
        "/// Every tool's definition, one file per tool, sorted by name: the `tools/list` order.\nconst SCHEMAS: [&str; {}] = [\n",
        files.len()
    );
    for file in &files {
        println!("cargo:rerun-if-changed={}", file.display());
        let path = file.to_str().unwrap_or_else(|| panic!("{}: not UTF-8", file.display()));
        out.push_str(&format!("    include_str!({path:?}),\n"));
    }
    out.push_str("];\n");
    let dest = Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("schemas.rs");
    std::fs::write(&dest, out).unwrap_or_else(|e| panic!("{}: {e}", dest.display()));
}
