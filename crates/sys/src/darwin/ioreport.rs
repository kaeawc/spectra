//! The Apple Silicon SoC energy sampler (Go's `power_ioreport_darwin_arm64.go`): two IOReport
//! "Energy Model" samples an interval apart, and the nanojoules each subsystem consumed between
//! them.
//!
//! IOReport is a private framework (no SDK headers), so it is opened with `dlopen` at run time:
//! a renamed symbol on a future macOS degrades to [`Error::Unsupported`] instead of failing to
//! link. CoreFoundation is public and linked normally. Intel Macs have no such counters.
//! [`classify_and_add`] and [`unit_to_nj`] are pure and run on every Mac.

use std::fmt;
use std::time::Duration;

/// Nanojoules per subsystem over `actual_interval_us` microseconds (Go's `spectra_soc_power_t`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    pub cpu_p_nj: i64,
    pub cpu_e_nj: i64,
    pub gpu_nj: i64,
    pub ane_nj: i64,
    pub dram_nj: i64,
    pub package_nj: i64,
    pub actual_interval_us: i64,
}

/// Why no sample was taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The framework or one of its symbols is missing, or this is not Apple Silicon (Go's
    /// `ErrUnsupportedHardware`).
    Unsupported,
    /// IOReport failed at a step: 3 channels, 4 subscription, 5 sample.
    Failed(i32),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unsupported => f.write_str("SoC power sampling not supported on this hardware"),
            Error::Failed(code) => write!(f, "IOReport sampling failed (code={code})"),
        }
    }
}

impl std::error::Error for Error {}

/// Go's `unit_to_nj`: the multiplier from an IOReport unit label to nanojoules, 0 for a unit that
/// is not energy (milliwatts, unit-less counters), so those are dropped rather than summed.
pub fn unit_to_nj(unit: &str) -> i64 {
    match unit {
        "nJ" => 1,
        "uJ" => 1_000,
        "mJ" => 1_000_000,
        "J" => 1_000_000_000,
        _ => 0,
    }
}

/// Go's `classify_and_add`: adds an energy delta, already in nanojoules, to its subsystem by exact
/// channel name.
///
/// "Energy Model" exposes rollup channels and fine-grained per-core and SRAM detail channels
/// (`PCPUDTL*`, `*_SRAM`, `EACC_CPU0`...); summing everything would double-count, so only the
/// canonical rollups count: "CPU Energy" feeds the package total, `EACC_CPU` is the E split,
/// `PACC<N>_CPU` (or `PACC_CPU` on a single P cluster) the P split, "GPU Energy", `ANE0` and
/// `DRAM0` their own.
pub fn classify_and_add(out: &mut Sample, name: &str, nj: i64) {
    if nj <= 0 {
        return;
    }
    match name {
        "CPU Energy" => out.package_nj += nj,
        "GPU Energy" => {
            out.gpu_nj += nj;
            out.package_nj += nj;
        }
        "ANE0" => {
            out.ane_nj += nj;
            out.package_nj += nj;
        }
        "DRAM0" => {
            out.dram_nj += nj;
            out.package_nj += nj;
        }
        "EACC_CPU" => out.cpu_e_nj += nj,
        _ if is_p_cluster(name) => out.cpu_p_nj += nj,
        _ => {}
    }
}

/// `PACC` + digits + `_CPU`, with at least 8 characters so `PACC_CPU` itself (M1's single
/// cluster) counts; `PACC*_CPM`, `PACC*_CPU<n>` and the SRAM channels do not.
fn is_p_cluster(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() >= 8 && name.starts_with("PACC") && name.ends_with("_CPU") && b[4..b.len() - 4].iter().all(u8::is_ascii_digit)
}

/// Takes two IOReport "Energy Model" samples `interval` apart and returns the energy each
/// subsystem consumed between them. Needs no privileges.
#[cfg(target_arch = "aarch64")]
pub fn sample(interval: Duration) -> Result<Sample, Error> {
    imp::sample(interval)
}

/// Intel Macs have no IOReport energy counters.
#[cfg(not(target_arch = "aarch64"))]
pub fn sample(_interval: Duration) -> Result<Sample, Error> {
    Err(Error::Unsupported)
}

#[cfg(target_arch = "aarch64")]
mod imp {
    use std::ffi::{CStr, c_char, c_int, c_void};
    use std::sync::OnceLock;
    use std::time::Duration;

    use super::{Error, Sample, classify_and_add, unit_to_nj};

    type CFTypeRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFMutableDictionaryRef = *mut c_void;
    type CFIndex = isize;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithCString(alloc: CFTypeRef, c_str: *const c_char, encoding: u32) -> CFStringRef;
        fn CFStringGetCString(s: CFStringRef, buffer: *mut c_char, size: CFIndex, encoding: u32) -> u8;
        fn CFDictionaryGetValue(d: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
        fn CFGetTypeID(cf: CFTypeRef) -> usize;
        fn CFArrayGetTypeID() -> usize;
        fn CFArrayGetCount(a: CFArrayRef) -> CFIndex;
        fn CFArrayGetValueAtIndex(a: CFArrayRef, i: CFIndex) -> CFTypeRef;
        fn CFRelease(cf: CFTypeRef);
    }

    type CopyChannelsInGroup = unsafe extern "C" fn(CFStringRef, CFStringRef, u64, u64, u64) -> CFMutableDictionaryRef;
    type CreateSubscription =
        unsafe extern "C" fn(*mut c_void, CFMutableDictionaryRef, *mut CFMutableDictionaryRef, u64, CFTypeRef) -> *mut c_void;
    type CreateSamples = unsafe extern "C" fn(*mut c_void, CFMutableDictionaryRef, CFTypeRef) -> CFDictionaryRef;
    type CreateSamplesDelta = unsafe extern "C" fn(CFDictionaryRef, CFDictionaryRef, CFTypeRef) -> CFDictionaryRef;
    type SimpleGetIntegerValue = unsafe extern "C" fn(CFDictionaryRef, c_int) -> i64;
    type ChannelGetString = unsafe extern "C" fn(CFDictionaryRef) -> CFStringRef;

    /// The IOReport entry points, resolved once.
    #[derive(Clone, Copy)]
    struct Api {
        copy_channels: CopyChannelsInGroup,
        create_subscription: CreateSubscription,
        create_samples: CreateSamples,
        create_delta: CreateSamplesDelta,
        get_int: SimpleGetIntegerValue,
        get_group: ChannelGetString,
        get_name: ChannelGetString,
        get_unit: ChannelGetString,
    }

    // macOS 15+ serves IOReport as /usr/lib/libIOReport.dylib (resolved through the dyld shared
    // cache); older macOS keeps it as a PrivateFrameworks bundle. Trying both lets one binary
    // serve both.
    const PATHS: [&CStr; 3] =
        [c"libIOReport.dylib", c"/usr/lib/libIOReport.dylib", c"/System/Library/PrivateFrameworks/IOReport.framework/IOReport"];

    fn load() -> Result<Api, Error> {
        static API: OnceLock<Result<Api, Error>> = OnceLock::new();
        *API.get_or_init(resolve)
    }

    fn resolve() -> Result<Api, Error> {
        let handle = PATHS
            .iter()
            // SAFETY: each path is a valid NUL-terminated string; dlopen has no other preconditions.
            .map(|p| unsafe { libc::dlopen(p.as_ptr(), libc::RTLD_LAZY) })
            .find(|h| !h.is_null())
            .ok_or(Error::Unsupported)?;
        let sym = |name: &CStr| -> Result<*mut c_void, Error> {
            // SAFETY: `handle` is a live handle from dlopen (never closed) and `name` is a valid
            // C string.
            let p = unsafe { libc::dlsym(handle, name.as_ptr()) };
            if p.is_null() { Err(Error::Unsupported) } else { Ok(p) }
        };
        // SAFETY: each transmute below turns a non-null dlsym result for a documented IOReport
        // symbol into a C function pointer with the signature of the matching type alias above;
        // both have the size of a pointer.
        unsafe {
            Ok(Api {
                copy_channels: std::mem::transmute::<*mut c_void, CopyChannelsInGroup>(sym(c"IOReportCopyChannelsInGroup")?),
                create_subscription: std::mem::transmute::<*mut c_void, CreateSubscription>(sym(c"IOReportCreateSubscription")?),
                create_samples: std::mem::transmute::<*mut c_void, CreateSamples>(sym(c"IOReportCreateSamples")?),
                create_delta: std::mem::transmute::<*mut c_void, CreateSamplesDelta>(sym(c"IOReportCreateSamplesDelta")?),
                get_int: std::mem::transmute::<*mut c_void, SimpleGetIntegerValue>(sym(c"IOReportSimpleGetIntegerValue")?),
                get_group: std::mem::transmute::<*mut c_void, ChannelGetString>(sym(c"IOReportChannelGetGroup")?),
                get_name: std::mem::transmute::<*mut c_void, ChannelGetString>(sym(c"IOReportChannelGetChannelName")?),
                get_unit: std::mem::transmute::<*mut c_void, ChannelGetString>(sym(c"IOReportChannelGetUnitLabel")?),
            })
        }
    }

    /// An owned CoreFoundation object, released on drop.
    struct Owned(CFTypeRef);

    impl Owned {
        fn new(p: CFTypeRef) -> Option<Owned> {
            (!p.is_null()).then_some(Owned(p))
        }
    }

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the pointer is a non-null CF object this wrapper owns one reference to.
            unsafe { CFRelease(self.0) };
        }
    }

    fn cf_string(s: &CStr) -> Option<Owned> {
        // SAFETY: a null allocator selects the default one; `s` is a valid C string.
        Owned::new(unsafe { CFStringCreateWithCString(std::ptr::null(), s.as_ptr(), K_CF_STRING_ENCODING_UTF8) })
    }

    /// Go's `cf_to_cstring`: the UTF-8 text of `s`, empty for a null string or one that does not
    /// fit `cap` bytes.
    fn to_text(s: CFStringRef, cap: usize) -> String {
        if s.is_null() {
            return String::new();
        }
        let mut buf = vec![0u8; cap];
        // SAFETY: `s` is a CFString the framework returned; `buf` has `cap` writable bytes, the
        // size passed.
        let ok = unsafe { CFStringGetCString(s, buf.as_mut_ptr().cast::<c_char>(), cap as CFIndex, K_CF_STRING_ENCODING_UTF8) };
        if ok == 0 {
            return String::new();
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    }

    /// Go's `extract_delta`: the "Energy Model" channels of a delta, with an energy unit.
    fn extract_delta(api: &Api, delta: CFDictionaryRef, out: &mut Sample) {
        let Some(key) = cf_string(c"IOReportChannels") else { return };
        // SAFETY: `delta` is a live CFDictionary and `key` a live CFString.
        let channels = unsafe { CFDictionaryGetValue(delta, key.0) };
        // SAFETY: a null check precedes the type check, and CFGetTypeID accepts any CF object.
        if channels.is_null() || unsafe { CFGetTypeID(channels) != CFArrayGetTypeID() } {
            return;
        }
        // SAFETY: `channels` is a CFArray (checked above).
        let count = unsafe { CFArrayGetCount(channels) };
        for i in 0..count {
            // SAFETY: `i` is within the array's count; the item is owned by the array.
            let item = unsafe { CFArrayGetValueAtIndex(channels, i) };
            if item.is_null() {
                continue;
            }
            // SAFETY: `item` is an IOReport channel dictionary, which every accessor takes.
            let (group, unit) = unsafe { (to_text((api.get_group)(item), 64), to_text((api.get_unit)(item), 16)) };
            if group != "Energy Model" {
                continue;
            }
            let mult = unit_to_nj(&unit);
            if mult == 0 {
                continue;
            }
            // SAFETY: as above.
            let (name, v) = unsafe { (to_text((api.get_name)(item), 128), (api.get_int)(item, 0)) };
            classify_and_add(out, &name, v.wrapping_mul(mult));
        }
    }

    fn monotonic_us() -> i64 {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: `ts` is a valid, writable timespec; CLOCK_MONOTONIC is always available.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        ts.tv_sec * 1_000_000 + ts.tv_nsec / 1000
    }

    fn pause(us: u64) {
        let mut req = libc::timespec { tv_sec: (us / 1_000_000) as libc::time_t, tv_nsec: ((us % 1_000_000) * 1000) as libc::c_long };
        let mut rem = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: both pointers are valid timespecs; an interrupted sleep resumes with what is left.
        while unsafe { libc::nanosleep(&req, &mut rem) } != 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            req = rem;
        }
    }

    pub fn sample(interval: Duration) -> Result<Sample, Error> {
        let api = load()?;
        let group = cf_string(c"Energy Model").ok_or(Error::Failed(3))?;
        // SAFETY: `group` is a live CFString; a null subgroup and zero flags select every channel.
        let chans = Owned::new(unsafe { (api.copy_channels)(group.0, std::ptr::null(), 0, 0, 0) }.cast_const()).ok_or(Error::Failed(3))?;
        let mut sub_chans: CFMutableDictionaryRef = std::ptr::null_mut();
        // SAFETY: `chans` is a live mutable channel dictionary; `sub_chans` is a valid out-pointer.
        let sub = unsafe { (api.create_subscription)(std::ptr::null_mut(), chans.0.cast_mut(), &mut sub_chans, 0, std::ptr::null()) };
        let sub_chans = Owned::new(sub_chans.cast_const());
        if sub.is_null() {
            return Err(Error::Failed(4));
        }
        let sample_chans = sub_chans.as_ref().map_or(chans.0, |c| c.0).cast_mut();
        // SAFETY: `sub` is the live subscription and `sample_chans` a channel dictionary it owns.
        let s1 = Owned::new(unsafe { (api.create_samples)(sub, sample_chans, std::ptr::null()) }).ok_or(Error::Failed(5))?;
        let t0 = monotonic_us();
        pause(u64::try_from(interval.as_micros()).unwrap_or(u64::MAX));
        // SAFETY: as for the first sample.
        let s2 = Owned::new(unsafe { (api.create_samples)(sub, sample_chans, std::ptr::null()) }).ok_or(Error::Failed(5))?;
        let mut out = Sample { actual_interval_us: monotonic_us() - t0, ..Sample::default() };
        // SAFETY: both samples are live CFDictionaries from the same subscription.
        if let Some(delta) = Owned::new(unsafe { (api.create_delta)(s1.0, s2.0, std::ptr::null()) }) {
            extract_delta(&api, delta.0, &mut out);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classified(name: &str, nj: i64) -> Sample {
        let mut s = Sample::default();
        classify_and_add(&mut s, name, nj);
        s
    }

    #[test]
    fn units_convert_to_nanojoules_and_others_are_dropped() {
        assert_eq!(["nJ", "uJ", "mJ", "J", "mW", "", "count"].map(unit_to_nj), [1, 1_000, 1_000_000, 1_000_000_000, 0, 0, 0]);
    }

    #[test]
    fn rollup_channels_feed_their_subsystem_and_the_package() {
        assert_eq!(classified("CPU Energy", 5), Sample { package_nj: 5, ..Sample::default() });
        assert_eq!(classified("GPU Energy", 7), Sample { gpu_nj: 7, package_nj: 7, ..Sample::default() });
        assert_eq!(classified("ANE0", 3), Sample { ane_nj: 3, package_nj: 3, ..Sample::default() });
        assert_eq!(classified("DRAM0", 9), Sample { dram_nj: 9, package_nj: 9, ..Sample::default() });
    }

    #[test]
    fn cpu_splits_do_not_touch_the_package() {
        assert_eq!(classified("EACC_CPU", 4), Sample { cpu_e_nj: 4, ..Sample::default() });
        for name in ["PACC_CPU", "PACC0_CPU", "PACC1_CPU", "PACC12_CPU"] {
            assert_eq!(classified(name, 6), Sample { cpu_p_nj: 6, ..Sample::default() }, "{name}");
        }
    }

    #[test]
    fn detail_channels_are_not_counted() {
        for name in ["PACC0_CPM", "PACC0_CPU0", "PACC0_CPU_SRAM", "PACCX_CPU", "PCPUDTL0", "EACC_CPU0", "GPU0", "GPU SRAM0", "ACC"] {
            assert_eq!(classified(name, 6), Sample::default(), "{name}");
        }
    }

    #[test]
    fn non_positive_deltas_are_ignored() {
        assert_eq!(classified("CPU Energy", 0), Sample::default());
        assert_eq!(classified("CPU Energy", -3), Sample::default());
    }

    #[test]
    fn error_text_matches_go() {
        assert_eq!(Error::Unsupported.to_string(), "SoC power sampling not supported on this hardware");
        assert_eq!(Error::Failed(5).to_string(), "IOReport sampling failed (code=5)");
    }

    /// The one live smoke test: a real two-sample read on Apple Silicon hardware. Opt-in
    /// (`cargo test -p kae-spectra-sys -- --ignored`): on a macOS CI VM, IOReport's subscription
    /// traps inside the framework before any Rust code can see an error.
    #[cfg(target_arch = "aarch64")]
    #[test]
    #[ignore = "needs Apple Silicon hardware; IOReport traps on CI VMs"]
    fn live_sample_on_apple_silicon() {
        match sample(Duration::from_millis(100)) {
            Ok(s) => {
                assert!(s.actual_interval_us >= 90_000, "{s:?}");
                assert!(s.package_nj >= 0 && s.cpu_p_nj >= 0 && s.cpu_e_nj >= 0, "{s:?}");
            }
            Err(Error::Unsupported) => {}
            Err(e) => panic!("{e}"),
        }
    }
}
