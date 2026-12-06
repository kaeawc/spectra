//! The whole flow table: a stream of length-prefixed packets with advancing timestamps, a small
//! table so eviction runs, and periodic expiry.
#![no_main]

use libfuzzer_sys::fuzz_target;
use spectra_flow::{FlowConfig, FlowTable};

fuzz_target!(|data: &[u8]| {
    let mut table = FlowTable::new(FlowConfig { max_flows: 8, max_names: 8, max_hello_bytes: 2048 });
    let mut rest = data;
    let mut now = 0u64;
    while let [hi, lo, tail @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*hi, *lo]) % 2048).min(tail.len());
        let (packet, next) = tail.split_at(len);
        now += u64::from(*lo);
        let _ = table.ingest(packet, now);
        if *hi & 0x80 != 0 {
            table.expire(now, 100);
        }
        assert!(table.len() <= 8);
        rest = next;
    }
    let _ = table.drain();
});
