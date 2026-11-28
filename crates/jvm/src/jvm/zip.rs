//! The part of Go's `archive/zip` reader a jar index needs: the central directory's entry names
//! (zip64 included) and one entry's bytes, stored or deflated. Read through [`Fs::read_at`], so
//! only the directory and the one entry are read.

use std::io::Read;
use std::path::Path;

use spectra_base::fs::Fs;

const END_SIG: u32 = 0x0605_4b50;
const END64_LOCATOR_SIG: u32 = 0x0706_4b50;
const END64_SIG: u32 = 0x0606_4b50;
const DIR_HEADER_SIG: u32 = 0x0201_4b50;
const FILE_HEADER_SIG: u32 = 0x0403_4b50;
const END_LEN: u64 = 22;
const DIR_HEADER_LEN: usize = 46;
const FILE_HEADER_LEN: usize = 30;

/// One central-directory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    method: u16,
    compressed: u64,
    header_offset: u64,
}

/// An opened archive: its entries, in directory order.
pub struct Archive<'a> {
    fs: &'a dyn Fs,
    path: &'a Path,
    pub entries: Vec<Entry>,
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn u64_at(b: &[u8], i: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(a)
}

fn read_exact(fs: &dyn Fs, path: &Path, off: u64, len: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; len];
    let n = fs.read_at(path, off, &mut buf).map_err(|e| e.to_string())?;
    if n < len {
        return Err("zip: not a valid zip file".into());
    }
    Ok(buf)
}

impl<'a> Archive<'a> {
    /// Go's `zip.NewReader(r, size)`: the end-of-directory record (searched in the last 64 KiB),
    /// its zip64 form when the counts overflow, then every directory entry. `Err` means the file
    /// is not a usable archive.
    pub fn open(fs: &'a dyn Fs, path: &'a Path, size: u64) -> Result<Archive<'a>, String> {
        let (end_off, end) = find_end(fs, path, size)?;
        let mut records = u64::from(u16_at(&end, 10));
        let mut dir_size = u64::from(u32_at(&end, 12));
        let mut dir_off = u64::from(u32_at(&end, 16));
        if records == 0xffff || dir_size == 0xffff_ffff || dir_off == 0xffff_ffff {
            (records, dir_size, dir_off) = zip64_end(fs, path, end_off).unwrap_or((records, dir_size, dir_off));
        }
        // Data prepended to the archive (a self-extracting stub) shifts every offset.
        let base = end_off.checked_sub(dir_size).and_then(|d| d.checked_sub(dir_off)).unwrap_or(0);
        let start = base + dir_off;
        if start >= size || dir_size > size {
            return Err("zip: not a valid zip file".into());
        }
        let dir = read_exact(fs, path, start, usize::try_from(dir_size).map_err(|e| e.to_string())?)?;
        let entries = parse_dir(&dir, base, records)?;
        Ok(Archive { fs, path, entries })
    }

    /// The entry named `name`, decompressed, at most `limit` bytes of it.
    pub fn read_entry(&self, name: &str, limit: u64) -> Result<Vec<u8>, String> {
        let e = self.entries.iter().find(|e| e.name == name).ok_or_else(|| format!("open {name}: file does not exist"))?;
        let head = read_exact(self.fs, self.path, e.header_offset, FILE_HEADER_LEN)?;
        if u32_at(&head, 0) != FILE_HEADER_SIG {
            return Err("zip: not a valid zip file".into());
        }
        let data_off = e.header_offset + FILE_HEADER_LEN as u64 + u64::from(u16_at(&head, 26)) + u64::from(u16_at(&head, 28));
        let raw = read_exact(self.fs, self.path, data_off, usize::try_from(e.compressed).map_err(|x| x.to_string())?)?;
        let mut out = Vec::new();
        match e.method {
            0 => out = raw.into_iter().take(usize::try_from(limit).unwrap_or(usize::MAX)).collect(),
            8 => {
                let _ = flate2::read::DeflateDecoder::new(raw.as_slice()).take(limit).read_to_end(&mut out);
            }
            m => return Err(format!("zip: unsupported compression algorithm {m}")),
        }
        Ok(out)
    }
}

/// The end-of-central-directory record: its offset and its fixed 22 bytes.
fn find_end(fs: &dyn Fs, path: &Path, size: u64) -> Result<(u64, Vec<u8>), String> {
    for window in [1024u64, 65 * 1024] {
        let window = window.min(size);
        let off = size - window;
        let buf = read_exact(fs, path, off, usize::try_from(window).map_err(|e| e.to_string())?)?;
        let mut i = buf.len().saturating_sub(END_LEN as usize);
        loop {
            if buf.len() >= END_LEN as usize && u32_at(&buf, i) == END_SIG {
                // The comment length must fit in what follows, as Go's findSignatureInBlock checks.
                let comment = usize::from(u16_at(&buf, i + 20));
                if i + END_LEN as usize + comment <= buf.len() {
                    return Ok((off + i as u64, buf[i..i + END_LEN as usize].to_vec()));
                }
            }
            if i == 0 {
                break;
            }
            i -= 1;
        }
        if window == size {
            break;
        }
    }
    Err("zip: not a valid zip file".into())
}

/// The zip64 end record's entry count, directory size and offset.
fn zip64_end(fs: &dyn Fs, path: &Path, end_off: u64) -> Option<(u64, u64, u64)> {
    let loc = read_exact(fs, path, end_off.checked_sub(20)?, 20).ok()?;
    if u32_at(&loc, 0) != END64_LOCATOR_SIG {
        return None;
    }
    let rec = read_exact(fs, path, u64_at(&loc, 8), 56).ok()?;
    if u32_at(&rec, 0) != END64_SIG {
        return None;
    }
    Some((u64_at(&rec, 32), u64_at(&rec, 40), u64_at(&rec, 48)))
}

fn parse_dir(dir: &[u8], base: u64, records: u64) -> Result<Vec<Entry>, String> {
    let mut entries = Vec::new();
    let mut i = 0usize;
    while i + DIR_HEADER_LEN <= dir.len() && u32_at(dir, i) == DIR_HEADER_SIG {
        let h = &dir[i..];
        let method = u16_at(h, 10);
        let mut compressed = u64::from(u32_at(h, 20));
        let mut uncompressed = u64::from(u32_at(h, 24));
        let (name_len, extra_len, comment_len) = (usize::from(u16_at(h, 28)), usize::from(u16_at(h, 30)), usize::from(u16_at(h, 32)));
        let mut header_offset = u64::from(u32_at(h, 42));
        let end = DIR_HEADER_LEN + name_len + extra_len + comment_len;
        if end > h.len() {
            return Err("zip: not a valid zip file".into());
        }
        let name = String::from_utf8_lossy(&h[DIR_HEADER_LEN..DIR_HEADER_LEN + name_len]).into_owned();
        zip64_extra(
            &h[DIR_HEADER_LEN + name_len..DIR_HEADER_LEN + name_len + extra_len],
            &mut uncompressed,
            &mut compressed,
            &mut header_offset,
        );
        entries.push(Entry { name, method, compressed, header_offset: base + header_offset });
        i += end;
    }
    // Go's check: the directory must hold as many entries as the end record says (mod 2^16).
    if (entries.len() as u64) & 0xffff != records & 0xffff {
        return Err("zip: not a valid zip file".into());
    }
    Ok(entries)
}

/// Applies the zip64 extended-information extra field (tag 1) to the fields that overflowed.
fn zip64_extra(mut extra: &[u8], uncompressed: &mut u64, compressed: &mut u64, offset: &mut u64) {
    while extra.len() >= 4 {
        let (tag, size) = (u16_at(extra, 0), usize::from(u16_at(extra, 2)));
        if 4 + size > extra.len() {
            return;
        }
        let mut field = &extra[4..4 + size];
        if tag == 1 {
            for v in [uncompressed, compressed, offset] {
                if *v == 0xffff_ffff && field.len() >= 8 {
                    *v = u64_at(field, 0);
                    field = &field[8..];
                }
            }
            return;
        }
        extra = &extra[4 + size..];
    }
}
