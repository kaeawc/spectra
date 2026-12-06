//! TLS ClientHello parsing (as a record and as a bare handshake message) and JA4.
#![no_main]

use libfuzzer_sys::fuzz_target;
use spectra_flow::{Ja4Transport, ja4, parse_client_hello, parse_client_hello_record};

fuzz_target!(|data: &[u8]| {
    for hello in [parse_client_hello_record(data), parse_client_hello(data)].into_iter().flatten() {
        let fp = ja4(&hello, Ja4Transport::Tcp);
        assert_eq!(fp.len(), 36, "{fp}");
    }
});
