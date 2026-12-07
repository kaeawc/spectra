//! UniFFI's `uniffi-bindgen` CLI at the workspace's `uniffi` version, so the generated bindings
//! match the scaffolding compiled into `kae-spectra-mobile-core`. Run by
//! `scripts/mobile-bindings.sh`.

fn main() {
    uniffi::uniffi_bindgen_main()
}
