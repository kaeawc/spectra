//! The committed captures under `testdata/` are exactly what the synthetic builder in
//! `tests/support` writes. To regenerate them after changing the builder:
//!
//! ```sh
//! cargo test -p kae-spectra-flow --test fixtures -- --ignored regenerate
//! ```

mod support;

const COMMITTED: [(&str, &[u8]); 4] = [
    ("tls_tcp_le.pcap", include_bytes!("../testdata/tls_tcp_le.pcap")),
    ("dns_ethernet_be.pcap", include_bytes!("../testdata/dns_ethernet_be.pcap")),
    ("ipv6_ext_null_le.pcap", include_bytes!("../testdata/ipv6_ext_null_le.pcap")),
    ("ech_loop_be.pcap", include_bytes!("../testdata/ech_loop_be.pcap")),
];

#[test]
fn committed_fixtures_match_the_generator() {
    let generated = support::fixtures();
    assert_eq!(generated.len(), COMMITTED.len());
    for ((name, bytes), (committed_name, committed)) in generated.iter().zip(COMMITTED) {
        assert_eq!(*name, committed_name);
        assert!(bytes.as_slice() == committed, "testdata/{name} differs from the generator: regenerate it (see this file's doc)");
    }
}

#[test]
#[ignore = "writes testdata/; run on purpose after changing the builder"]
#[allow(clippy::disallowed_methods)] // A test-only writer of the crate's own fixtures.
fn regenerate() {
    for (name, bytes) in support::fixtures() {
        let path = format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::write(&path, bytes).expect("write fixture");
    }
}
