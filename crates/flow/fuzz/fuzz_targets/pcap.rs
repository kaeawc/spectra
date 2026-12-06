//! The pcap reader and link-layer stripping, feeding each packet to the IP decoder.
#![no_main]

use libfuzzer_sys::fuzz_target;
use spectra_flow::{PcapReader, decode_ip, ip_payload};

fuzz_target!(|data: &[u8]| {
    let Ok(reader) = PcapReader::new(data) else { return };
    let link = reader.link_type();
    for record in reader.flatten() {
        if let Ok(ip) = ip_payload(link, record.data) {
            let _ = decode_ip(ip);
        }
    }
});
