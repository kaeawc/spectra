//! Each image of a report checked against the binary on disk today (Go's `images.go`): the
//! LC_UUID of the slice that matches the report's architecture, so a binary rebuilt since the
//! crash is not mistaken for the one that crashed.

use std::io;
use std::path::Path;

use spectra_base::fs::Fs;
use spectra_host::classify::macho::{self, FatError};
use spectra_host::classify::reader::{FileReader, ReadAt};

use super::{Image, Report};

pub const ON_DISK_MATCH: &str = "match";
pub const ON_DISK_CHANGED: &str = "changed";
pub const ON_DISK_MISSING: &str = "missing";
pub const ON_DISK_SHARED_CACHE: &str = "shared_cache";

/// Go's `errNoUUID` text.
pub const NO_UUID: &str = "mach-o has no LC_UUID";

/// Opens the binary at `path` the way Go's `os.Open` answers: `Err` with the error when it
/// cannot be opened (a missing file is [`io::ErrorKind::NotFound`]).
pub fn open<'a>(fs: &'a dyn Fs, path: &str) -> io::Result<FileReader<'a>> {
    fs.read_at(Path::new(path), 0, &mut [])?;
    Ok(FileReader { fs, path: path.to_string() })
}

impl Report {
    /// Go's `CheckImagesOnDisk`: sets each image's `on_disk`, left empty when the report has no
    /// path or UUID for it or the file is not a readable Mach-O.
    pub fn check_images_on_disk(&mut self, fs: &dyn Fs) {
        for im in &mut self.images {
            im.on_disk = image_on_disk(im, fs).to_string();
        }
    }
}

pub(crate) fn image_on_disk(im: &Image, fs: &dyn Fs) -> &'static str {
    if im.in_shared_cache {
        return ON_DISK_SHARED_CACHE;
    }
    if im.path.is_empty() || im.uuid.is_empty() {
        return "";
    }
    let f = match open(fs, &im.path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // Since macOS 11 system dylibs live only in the dyld shared cache.
            if im.path.starts_with("/System/Library/") || im.path.starts_with("/usr/lib/") {
                return ON_DISK_SHARED_CACHE;
            }
            return ON_DISK_MISSING;
        }
        Err(_) => return "",
    };
    let Ok(got) = macho_uuid(&f, &im.arch) else { return "" };
    if normalize_uuid(&got) == normalize_uuid(&im.uuid) { ON_DISK_MATCH } else { ON_DISK_CHANGED }
}

/// Go's `MachOUUID`: the LC_UUID of a thin Mach-O, or of the universal binary's slice that matches
/// `arch` (a crash-report arch such as `arm64e`).
pub fn macho_uuid(r: &dyn ReadAt, arch: &str) -> Result<String, String> {
    load_uuid(&macho_slice(r, arch)?)
}

/// Go's `machoSlice`.
pub(crate) fn macho_slice(r: &dyn ReadAt, arch: &str) -> Result<macho::File, String> {
    match macho::new_fat_file(r) {
        Ok(arches) => fat_slice(arches, arch),
        Err(FatError::NotFat) => macho::parse(r).map_err(|e| format!("read mach-o: {e}")),
        Err(FatError::Format(e)) => Err(format!("read universal header: {e}")),
    }
}

/// Go's `archSpecs`: a report arch's CPU type and subtype.
fn arch_spec(arch: &str) -> Option<(u32, u32)> {
    Some(match arch {
        "arm64" => (macho::CPU_ARM64, 0),
        "arm64e" => (macho::CPU_ARM64, 2),
        "x86_64" => (macho::CPU_AMD64, 3),
        "x86_64h" => (macho::CPU_AMD64, 8),
        "i386" => (7, 3),
        _ => return None,
    })
}

/// Go's `fatSlice`: an exact CPU and subtype match, then any slice of the CPU, then the only
/// slice when there is just one.
fn fat_slice(mut arches: Vec<macho::FatArch>, arch: &str) -> Result<macho::File, String> {
    if let Some((cpu, sub)) = arch_spec(arch) {
        let pick =
            arches.iter().position(|a| a.cpu == cpu && a.sub_cpu & 0x00ff_ffff == sub).or_else(|| arches.iter().position(|a| a.cpu == cpu));
        if let Some(i) = pick {
            return Ok(arches.swap_remove(i).file);
        }
    }
    if arches.len() == 1 {
        return Ok(arches.remove(0).file);
    }
    Err(format!("no slice for arch {}", spectra_host::goerr::quote(arch)))
}

/// Go's `loadUUID`: the first LC_UUID as `8-4-4-4-12` lowercase hex.
pub(crate) fn load_uuid(f: &macho::File) -> Result<String, String> {
    let Some(u) = f.uuid else { return Err(NO_UUID.into()) };
    let h: String = u.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32]))
}

/// Go's `normalizeUUID`.
pub(crate) fn normalize_uuid(u: &str) -> String {
    crate::gostrings::go_to_lower(&u.replace('-', ""))
}
