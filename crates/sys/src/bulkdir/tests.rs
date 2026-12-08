use super::*;

/// One packed record as the kernel lays it out under FSOPT_PACK_INVAL_ATTRS.
fn record(name: &[u8], ret_common: u32, ret_file: u32, typ: u32, file_attrs: bool) -> Vec<u8> {
    let fixed = if file_attrs { MIN_FILE_LEN } else { MIN_COMMON_LEN };
    let mut r = vec![0u8; fixed];
    r[OFF_RETURNED..OFF_RETURNED + 4].copy_from_slice(&ret_common.to_ne_bytes());
    r[OFF_RETURNED + 12..OFF_RETURNED + 16].copy_from_slice(&ret_file.to_ne_bytes());
    let rel = i32::try_from(fixed - OFF_NAME_REF).expect("offset");
    r[OFF_NAME_REF..OFF_NAME_REF + 4].copy_from_slice(&rel.to_ne_bytes());
    let len = u32::try_from(name.len() + 1).expect("len");
    r[OFF_NAME_REF + 4..OFF_NAME_REF + 8].copy_from_slice(&len.to_ne_bytes());
    r[OFF_DEVID..OFF_DEVID + 4].copy_from_slice(&(-2i32).to_ne_bytes());
    r[OFF_OBJTYPE..OFF_OBJTYPE + 4].copy_from_slice(&typ.to_ne_bytes());
    r[OFF_FILEID..OFF_FILEID + 8].copy_from_slice(&77u64.to_ne_bytes());
    if file_attrs {
        r[OFF_LINKCOUNT..OFF_LINKCOUNT + 4].copy_from_slice(&2u32.to_ne_bytes());
        r[OFF_ALLOCSIZE..OFF_ALLOCSIZE + 8].copy_from_slice(&4097i64.to_ne_bytes());
    }
    r.extend_from_slice(name);
    r.push(0);
    while r.len() % 4 != 0 {
        r.push(0);
    }
    let total = u32::try_from(r.len()).expect("total");
    r[0..4].copy_from_slice(&total.to_ne_bytes());
    r
}

const ALL_COMMON: u32 = COMMON_ATTRS;

#[test]
fn decodes_a_file_and_a_directory() {
    let mut buf = record(b"a.txt", ALL_COMMON, FILE_ATTRS, VREG, true);
    buf.extend(record(b"sub", ALL_COMMON, 0, VDIR, false));
    let mut out = Vec::new();
    decode_records(&buf, 2, &mut out).expect("decode");
    assert_eq!(
        out[0],
        BulkEntry { name: b"a.txt".to_vec(), obj_type: Some(ObjType::File), errno: 0, blocks: Some(9), link: Some((u64::MAX - 1, 77, 2)) }
    );
    assert!(out[0].complete());
    assert_eq!(out[1].name, b"sub");
    assert_eq!(out[1].obj_type, Some(ObjType::Dir));
    assert!(out[1].complete());
}

#[test]
fn missing_attributes_leave_an_entry_incomplete() {
    let mut buf = record(b"nosize", ALL_COMMON, ATTR_FILE_LINKCOUNT, VLNK, true);
    buf.extend(record(b"notype", ALL_COMMON & !ATTR_CMN_OBJTYPE, FILE_ATTRS, VREG, true));
    let mut out = Vec::new();
    decode_records(&buf, 2, &mut out).expect("decode");
    assert_eq!(out[0].obj_type, Some(ObjType::Symlink));
    assert_eq!(out[0].blocks, None);
    assert!(!out[0].complete());
    assert_eq!(out[1].obj_type, None);
    assert!(!out[1].complete());
}

#[test]
fn rejects_records_that_overrun_or_lack_a_name() {
    let good = record(b"x", ALL_COMMON, FILE_ATTRS, VREG, true);
    let mut out = Vec::new();
    assert!(decode_records(&good[..good.len() - 1], 1, &mut out).is_err(), "declared length past the buffer");
    assert!(decode_records(&good, 2, &mut Vec::new()).is_err(), "more records than the buffer holds");

    let mut short = good.clone();
    short[0..4].copy_from_slice(&8u32.to_ne_bytes());
    assert!(decode_records(&short, 1, &mut out).is_err(), "record shorter than the fixed part");

    let mut far = good.clone();
    far[OFF_NAME_REF..OFF_NAME_REF + 4].copy_from_slice(&4096i32.to_ne_bytes());
    assert!(decode_records(&far, 1, &mut out).is_err(), "name outside the record");

    let mut back = good.clone();
    back[OFF_NAME_REF..OFF_NAME_REF + 4].copy_from_slice(&(-1000i32).to_ne_bytes());
    assert!(decode_records(&back, 1, &mut out).is_err(), "name before the record");

    let nameless = record(b"x", ALL_COMMON & !ATTR_CMN_NAME, FILE_ATTRS, VREG, true);
    assert!(decode_records(&nameless, 1, &mut out).is_err(), "no name returned");
    assert!(out.is_empty());
}

#[cfg(target_os = "macos")]
#[test]
#[allow(clippy::disallowed_methods)]
fn matches_lstat_on_a_real_directory() {
    use std::os::unix::fs::MetadataExt;
    let dir = std::env::temp_dir().join(format!("spectra-bulkdir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).expect("mkdir");
    std::fs::File::create(dir.join("small")).expect("create");
    let big = vec![7u8; 100_000];
    std::fs::write(dir.join("big"), &big).expect("write");
    std::fs::hard_link(dir.join("big"), dir.join("big-link")).expect("link");
    std::os::unix::fs::symlink("big", dir.join("sym")).expect("symlink");
    let sparse = std::fs::File::create(dir.join("sparse")).expect("sparse");
    sparse.set_len(1 << 30).expect("set_len");

    let mut entries = BulkReader::new().read_dir(&dir).expect("bulk");
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let names: Vec<&[u8]> = entries.iter().map(|e| e.name.as_slice()).collect();
    assert_eq!(names, [&b"big"[..], b"big-link", b"small", b"sparse", b"sub", b"sym"]);
    for e in &entries {
        assert!(e.complete(), "{e:?}");
        let m = std::fs::symlink_metadata(dir.join(std::str::from_utf8(&e.name).expect("utf8"))).expect("lstat");
        if e.obj_type == Some(ObjType::Dir) {
            assert!(m.is_dir());
            continue;
        }
        assert_eq!(e.blocks, Some(m.blocks()), "{e:?}");
        assert_eq!(e.link, Some((m.dev(), m.ino(), m.nlink())), "{e:?}");
    }
    assert!(BulkReader::new().read_dir(&dir.join("sym")).is_err(), "a symlink is not followed");
    assert!(BulkReader::new().read_dir(&dir.join("missing")).is_err());
    std::fs::remove_dir_all(&dir).expect("cleanup");
}
