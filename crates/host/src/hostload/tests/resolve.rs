use super::super::resolve::*;
use crate::testfs::MapFs;

#[test]
fn abs_joins_relative_paths_onto_the_cwd() {
    assert_eq!(abs("/a/../b/", Some("/cwd")), Some("/b".to_string()));
    assert_eq!(abs("wts", Some("/Users/u/proj")), Some("/Users/u/proj/wts".to_string()));
    assert_eq!(abs("../wts", Some("/Users/u/proj")), Some("/Users/u/wts".to_string()));
    assert_eq!(abs("wts", None), None, "a relative path needs a working directory");
    assert_eq!(abs("/abs", None), Some("/abs".to_string()));
}

#[test]
fn eval_symlinks_resolves_absolute_and_relative_links() {
    let fs = MapFs::new([("/private/tmp/wts/.keep", ""), ("/data/real/file", ""), ("/a/b/c/.keep", ""), ("/a/data/x", "")]).with_links([
        ("/tmp/wts", "/private/tmp/wts"),
        ("/data/alias", "real"),
        ("/a/b/up", "../data"),
        ("/loop", "/loop"),
    ]);
    // The parent directory of a link exists because the link is in it.
    assert_eq!(eval_symlinks(&fs, "/tmp/wts"), Ok("/private/tmp/wts".to_string()));
    assert_eq!(eval_symlinks(&fs, "/tmp/wts/"), Ok("/private/tmp/wts".to_string()));
    assert_eq!(eval_symlinks(&fs, "/data/alias/file"), Ok("/data/real/file".to_string()));
    assert_eq!(eval_symlinks(&fs, "/a/b/./c/../c"), Ok("/a/b/c".to_string()));
    // A ".." after a relative link applies to the resolved prefix.
    assert_eq!(eval_symlinks(&fs, "/a/b/up/x"), Ok("/a/data/x".to_string()));
    assert_eq!(eval_symlinks(&fs, "/"), Ok("/".to_string()));
}

#[test]
fn eval_symlinks_fails_on_a_missing_component_a_file_parent_and_a_loop() {
    let fs = MapFs::new([("/d/file", "x")]).with_links([("/loop", "/loop")]);
    assert!(eval_symlinks(&fs, "/d/missing").expect_err("an error").starts_with("lstat /d/missing: "));
    assert!(eval_symlinks(&fs, "/d/file/more").expect_err("an error").ends_with("not a directory"));
    assert_eq!(eval_symlinks(&fs, "/loop").expect_err("an error"), "EvalSymlinks: too many links");
    assert!(eval_symlinks(&fs, "/nowhere").is_err());
}
