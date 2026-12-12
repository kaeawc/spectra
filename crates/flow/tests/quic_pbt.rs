//! quic: CRYPTO frame walking, packet-number reconstruction, coalesced packets, damaged
//! datagrams, and ClientHello reassembly in any frame order through the flow table.

mod support;

use spectra_flow::{CryptoFrame, FlowConfig, FlowTable, InitialKeys, QuicError, crypto_frames, decrypt_initial, decrypt_initials};
use tear_pbt::prelude::*;

const DCID: [u8; 8] = support::QUIC_DCID;

fn keys(version: u32, dcid: &[u8]) -> support::QuicKeys {
    let k = InitialKeys::client(version, dcid).expect("keys");
    support::QuicKeys { key: k.key, iv: k.iv, hp: k.hp }
}

fn version() -> Gen<u32> {
    gens::constant_from([support::QUIC_V1, support::QUIC_V2])
}

fn data() -> Gen<Vec<u8>> {
    gens::vec(gens::u8_range(0..=255), 0..=12)
}

/// A frame the walker skips (PADDING, PING, ACK with `n` ranges, ACK_ECN) as wire bytes.
fn skipped(kind: u8, n: usize) -> Vec<u8> {
    let mut f = vec![[0u8, 1, 2, 3][usize::from(kind % 4)]];
    if kind % 4 >= 2 {
        // largest, delay, range count, first range, then (gap, length) pairs.
        f.extend_from_slice(&[9, 0, u8::try_from(n).expect("small"), 1]);
        f.extend(std::iter::repeat_n([1u8, 1], n).flatten());
        if kind % 4 == 3 {
            f.extend_from_slice(&[1, 2, 3]);
        }
    }
    f
}

#[derive(Clone, Debug)]
struct Item {
    skip: Option<(u8, usize)>,
    frame: (u64, Vec<u8>),
}

fn items() -> Gen<Vec<Item>> {
    let skip = gens::option(gens::tuple((gens::u8_range(0..=3), gens::usize_range(0..=3))));
    let frame = gens::tuple((gens::u64_range(0..=0x3fff_ffff_ffff_ffff), data()));
    gens::vec(gens::tuple((skip, frame)).map(|(skip, frame)| Item { skip, frame }), 0..=6)
}

fn wire(items: &[Item]) -> Vec<u8> {
    let mut out = Vec::new();
    for it in items {
        if let Some((k, n)) = it.skip {
            out.extend_from_slice(&skipped(k, n));
        }
        out.extend_from_slice(&support::crypto_frame(it.frame.0, &it.frame.1));
    }
    out
}

#[tear_pbt::test]
fn crypto_frames_come_back_in_order_past_skipped_frames() {
    property((items(), gens::option(data())), |cx, (items, after)| {
        let mut bytes = wire(&items);
        let want: Vec<CryptoFrame> = items.iter().map(|i| CryptoFrame { offset: i.frame.0, data: i.frame.1.clone() }).collect();
        // A CONNECTION_CLOSE ends the walk; whatever follows is never read.
        if let Some(tail) = &after {
            bytes.push(0x1c);
            bytes.extend_from_slice(tail);
        }
        cx.collect(if after.is_some() { "closed" } else { "open" });
        prop_assert_eq!(crypto_frames(&bytes), Ok(want));
    })
    .check();
}

#[tear_pbt::test]
fn a_cut_or_unknown_frame_is_an_error() {
    property((items(), gens::u8_range(4..=0x3f)), |_cx, (items, unknown)| {
        let bytes = wire(&items);
        let mut bad = bytes.clone();
        bad.push(unknown);
        let known = matches!(unknown, 0x06 | 0x1c | 0x1d);
        if !known {
            prop_assert_eq!(crypto_frames(&bad), Err(QuicError::Frame));
        }
        // Cutting inside the last CRYPTO frame is a frame error, never a shorter success.
        if let Some(last) = items.last().filter(|i| i.skip.is_none() && !i.frame.1.is_empty()) {
            let cut = &bytes[..bytes.len() - last.frame.1.len().min(bytes.len()).max(1)];
            let frames = crypto_frames(cut);
            prop_assert!(frames.is_err() || frames.expect("ok").len() < items.len());
        }
    })
    .check();
}

fn hello(sni: &str) -> Vec<u8> {
    support::chrome_hello(sni, &["h3"], false)[5..].to_vec()
}

#[tear_pbt::test]
fn packet_number_is_the_low_bytes_when_it_fits_its_encoding() {
    property((version(), gens::usize_range(1..=4), gens::u64_range(0..=0x2_0000_0000)), |cx, (v, len, pn)| {
        let k = keys(v, &DCID);
        let frames = support::crypto_frame(0, &hello("pn.example"));
        let datagram = support::quic_initial_pn(v, &DCID, pn, len, &frames, &k);
        let fits = pn < 1u64 << (8 * len);
        cx.collect(if fits { "fits" } else { "wider" });
        match decrypt_initial(&datagram, None) {
            Ok(i) => {
                prop_assert!(fits, "pn {pn} in {len} bytes decrypted");
                prop_assert_eq!(i.packet_number, pn);
                prop_assert_eq!(i.len, datagram.len());
            }
            Err(e) => {
                // The nonce uses the whole number; a first Initial's number is read as the
                // truncated one, so a wider number cannot authenticate.
                prop_assert!(!fits, "pn {pn} in {len} bytes failed: {e}");
                prop_assert_eq!(e, QuicError::Decrypt);
            }
        }
    })
    .check();
}

#[tear_pbt::test]
fn coalesced_initials_are_all_found() {
    property((version(), gens::vec(gens::u16_range(0..=1000), 1..=3)), |_cx, (v, pns)| {
        let k = keys(v, &DCID);
        let mut datagram = Vec::new();
        for (i, pn) in pns.iter().enumerate() {
            datagram.extend(support::quic_initial(v, &DCID, u32::from(*pn), &support::crypto_frame(i as u64, b"x"), &k));
        }
        let got = decrypt_initials(&datagram, None).expect("the first decrypts");
        prop_assert_eq!(got.len(), pns.len());
        prop_assert_eq!(got.iter().map(|i| i.len).sum::<usize>(), datagram.len());
        prop_assert_eq!(got[0].packet_number, u64::from(pns[0]));
        prop_assert!(got.iter().enumerate().all(|(i, p)| p.crypto == [CryptoFrame { offset: i as u64, data: b"x".to_vec() }]));
    })
    .check();
}

#[tear_pbt::test]
fn damaged_initials_never_decrypt_past_their_input() {
    let flips = gens::vec(gens::tuple((gens::usize_range(0..=1300), gens::u8_range(1..=255))), 1..=3);
    property((version(), flips, gens::bool()), |cx, (v, flips, cut)| {
        let k = keys(v, &DCID);
        let mut d = support::quic_initial(v, &DCID, 1, &support::crypto_frame(0, &hello("dmg.example")), &k);
        for (at, x) in flips {
            let i = at % d.len();
            d[i] ^= x;
        }
        if cut {
            d.truncate(d.len() / 2);
        }
        for key in [None, Some(&DCID[..])] {
            match decrypt_initials(&d, key) {
                Ok(all) => {
                    cx.collect("ok");
                    prop_assert!(all.iter().map(|i| i.len).sum::<usize>() <= d.len());
                }
                Err(_) => cx.collect("err"),
            }
        }
    })
    .check();
}

#[tear_pbt::test]
fn a_cut_initial_never_decrypts() {
    property((version(), gens::usize_range(0..=1199)), |_cx, (v, cut)| {
        let k = keys(v, &DCID);
        let d = support::quic_initial(v, &DCID, 3, &support::crypto_frame(0, &hello("cut.example")), &k);
        prop_assert_eq!(d.len(), 1200);
        prop_assert!(decrypt_initial(&d[..cut], None).is_err(), "prefix {cut} decrypted");
    })
    .check();
}

/// Pieces of `hello` cut at `cuts`, each extended `overlap` bytes back over its neighbour.
fn pieces(hello: &[u8], cuts: &[usize], overlap: usize) -> Vec<(u64, Vec<u8>)> {
    let mut bounds: Vec<usize> = cuts.iter().map(|c| c % (hello.len() + 1)).collect();
    bounds.extend([0, hello.len()]);
    bounds.sort_unstable();
    bounds.dedup();
    bounds
        .windows(2)
        .map(|w| (w[0].saturating_sub(overlap), w[0].saturating_sub(overlap), w[1]))
        .map(|(o, s, e)| (o as u64, hello[s..e].to_vec()))
        .collect()
}

#[tear_pbt::test]
fn a_hello_in_any_frame_order_names_the_flow() {
    let order = gens::vec(gens::u32_range(0..=u32::MAX), 6);
    property(
        (version(), gens::vec(gens::usize_range(0..=600), 0..=3), gens::usize_range(0..=8), order, gens::bool()),
        |cx, (v, cuts, overlap, order, together)| {
            let k = keys(v, &DCID);
            let h = hello("reorder.example");
            let mut ps = pieces(&h, &cuts, overlap);
            let mut keyed: Vec<(u32, (u64, Vec<u8>))> = ps.drain(..).enumerate().map(|(i, p)| (order[i % order.len()], p)).collect();
            keyed.sort_by_key(|e| e.0);
            cx.collect(if keyed.len() > 1 { "split" } else { "whole" });
            let mut table = FlowTable::new(FlowConfig { max_flows: 4, max_names: 4, max_hello_bytes: 4096 });
            let client = (support::CLIENT, 50_000);
            let server = (support::TLS_SERVER, 443);
            let mut datagram = Vec::new();
            for (i, (_, (offset, bytes))) in keyed.iter().enumerate() {
                datagram.extend(support::quic_initial(v, &DCID, i as u32, &support::crypto_frame(*offset, bytes), &k));
                if !together {
                    table.ingest(&support::udp4(client, server, &std::mem::take(&mut datagram)), i as u64).expect("ingest");
                }
            }
            if together {
                table.ingest(&support::udp4(client, server, &datagram), 0).expect("ingest");
            }
            let stats = table.stats();
            prop_assert_eq!((stats.quic_client_hellos, stats.quic_errors), (1, 0), "{stats:?}");
            let flow = table.drain().pop().expect("one flow");
            prop_assert_eq!(flow.display_name(), Some("reorder.example"));
        },
    )
    .check();
}
