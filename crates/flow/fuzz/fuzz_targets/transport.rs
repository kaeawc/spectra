//! TCP and UDP header decoding.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(t) = spectra_flow::parse_tcp(data) {
        assert!(t.payload.len() + 20 <= data.len());
    }
    if let Ok(u) = spectra_flow::parse_udp(data) {
        assert!(u.payload.len() + 8 <= data.len());
    }
});
