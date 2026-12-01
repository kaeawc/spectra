use super::*;

#[test]
fn base_name_is_go_filepath_base() {
    for (path, want) in [
        ("", "."),
        ("/", "/"),
        ("///", "/"),
        ("a/b", "b"),
        ("a/b/", "b"),
        ("b", "b"),
        ("/x/spectra_v1_linux_amd64.tar.gz", "spectra_v1_linux_amd64.tar.gz"),
    ] {
        assert_eq!(base_name(path), want, "{path:?}");
    }
}
