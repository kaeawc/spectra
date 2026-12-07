//! QUIC client Initial packets: the long header, header protection, decryption under keys from
//! the packet's own connection ID and a fixed one, and the frame walk over raw plaintext.
#![no_main]

use libfuzzer_sys::fuzz_target;
use spectra_flow::{crypto_frames, decrypt_initials};

fuzz_target!(|data: &[u8]| {
    for key_dcid in [None, Some(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08][..])] {
        if let Ok(initials) = decrypt_initials(data, key_dcid) {
            assert!(initials.iter().map(|i| i.len).sum::<usize>() <= data.len());
        }
    }
    let _ = crypto_frames(data);
});
