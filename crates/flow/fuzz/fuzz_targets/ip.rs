//! IPv4/IPv6 packet decoding, extension headers included.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(p) = spectra_flow::decode_ip(data) {
        assert!(p.ip_len <= data.len());
    }
});
