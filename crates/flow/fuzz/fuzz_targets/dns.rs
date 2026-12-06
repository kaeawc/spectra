//! DNS messages over UDP and TCP, name compression included.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = spectra_flow::parse_dns(data) {
        let mut names = spectra_flow::NameCache::new(4);
        names.record(&m);
        assert!(names.len() <= 4);
    }
    let _ = spectra_flow::parse_dns_tcp(data);
});
