//! A sample of system-wide energy per SoC subsystem (Go's `power_ioreport.go`) and where it comes
//! from: a [`SocSource`], which is the Apple Silicon IOReport sampler
//! (`spectra_sys::darwin::ioreport`) on a live Mac and a recorded answer under test.

use std::fmt;
use std::time::Duration;

use serde::Serialize;
use spectra_base::gojson::GoDuration;

/// Energy consumed by each SoC subsystem over `interval`; every joule field is non-negative.
/// `package_joules` is the sum of the per-subsystem joules of the IOReport "Energy Model" group
/// and approximates what `powermetrics` calls "Combined Power" on Apple Silicon.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct SocPower {
    #[serde(rename = "interval_ns")]
    pub interval: GoDuration,
    pub cpu_p_joules: f64,
    pub cpu_e_joules: f64,
    pub gpu_joules: f64,
    pub ane_joules: f64,
    pub dram_joules: f64,
    pub package_joules: f64,
}

impl SocPower {
    /// Go's `Watts`: the average package power across the sample window; 0 for a window that
    /// is not positive.
    pub fn watts(&self) -> f64 {
        if self.interval.0 <= 0 {
            return 0.0;
        }
        // Go's Duration.Seconds: whole seconds plus the remainder as a fraction.
        let (sec, nsec) = (self.interval.0 / 1_000_000_000, self.interval.0 % 1_000_000_000);
        self.package_joules / (sec as f64 + nsec as f64 / 1e9)
    }
}

/// Why no sample was taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SocError {
    /// Go's `ErrUnsupportedHardware`: not Apple Silicon, or IOReport is missing.
    UnsupportedHardware,
    /// Any other failure, with Go's text.
    Other(String),
}

impl fmt::Display for SocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SocError::UnsupportedHardware => f.write_str("SoC power sampling not supported on this hardware"),
            SocError::Other(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for SocError {}

/// Where SoC energy samples come from (Go's `sample` dependency of `spectra power`).
pub trait SocSource: Send + Sync {
    /// Two IOReport "Energy Model" samples `interval` apart, as joules per subsystem.
    fn sample(&self, interval: Duration) -> Result<SocPower, SocError>;
}

/// The live host: IOReport on Apple Silicon, [`SocError::UnsupportedHardware`] elsewhere (Go's
/// `SampleSoCPower`).
#[derive(Clone, Copy, Debug, Default)]
pub struct HostSoc;

impl SocSource for HostSoc {
    #[cfg(target_os = "macos")]
    fn sample(&self, interval: Duration) -> Result<SocPower, SocError> {
        use spectra_sys::darwin::{ioreport, sysctl_u32};
        sample_unless_vm(
            interval,
            || sysctl_u32("kern.hv_vmm_present"),
            |i| match ioreport::sample(i) {
                Ok(s) => Ok(from_nanojoules(&s)),
                Err(ioreport::Error::Unsupported) => Err(SocError::UnsupportedHardware),
                Err(e) => Err(SocError::Other(e.to_string())),
            },
        )
    }

    #[cfg(not(target_os = "macos"))]
    fn sample(&self, interval: Duration) -> Result<SocPower, SocError> {
        if interval.is_zero() {
            return Err(SocError::Other("interval must be positive, got 0s".to_string()));
        }
        Err(SocError::UnsupportedHardware)
    }
}

/// IOReport's subscription traps (SIGTRAP) inside Apple's framework on a macOS VM, so a VM is
/// reported as unsupported before IOReport is touched. `vm_present` reads `kern.hv_vmm_present`
/// (1 in a VM); a failed read (older macOS without the key) counts as hardware.
#[cfg(any(target_os = "macos", test))]
fn sample_unless_vm(
    interval: Duration,
    vm_present: impl FnOnce() -> std::io::Result<u32>,
    sample: impl FnOnce(Duration) -> Result<SocPower, SocError>,
) -> Result<SocPower, SocError> {
    if interval.is_zero() {
        return Err(SocError::Other("interval must be positive, got 0s".to_string()));
    }
    if matches!(vm_present(), Ok(v) if v != 0) {
        return Err(SocError::UnsupportedHardware);
    }
    sample(interval)
}

/// A recorded answer, replayed whatever interval is asked for.
#[derive(Clone, Debug, PartialEq)]
pub struct FixedSoc(pub Result<SocPower, SocError>);

impl SocSource for FixedSoc {
    fn sample(&self, _interval: Duration) -> Result<SocPower, SocError> {
        self.0.clone()
    }
}

/// Go's conversion of the C sample: nanojoules to joules, and the measured interval in
/// microseconds to a duration.
#[cfg(target_os = "macos")]
fn from_nanojoules(s: &spectra_sys::darwin::ioreport::Sample) -> SocPower {
    let joules = |nj: i64| nj as f64 / 1e9;
    SocPower {
        interval: GoDuration(s.actual_interval_us.wrapping_mul(1000)),
        cpu_p_joules: joules(s.cpu_p_nj),
        cpu_e_joules: joules(s.cpu_e_nj),
        gpu_joules: joules(s.gpu_nj),
        ane_joules: joules(s.ane_nj),
        dram_joules: joules(s.dram_nj),
        package_joules: joules(s.package_nj),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Go: TestSoCPowerWatts.
    #[test]
    fn watts_table() {
        let p = |joules, interval| SocPower { package_joules: joules, interval: GoDuration(interval), ..SocPower::default() };
        assert_eq!(p(8.6, 1_000_000_000).watts(), 8.6);
        assert_eq!(p(4.0, 500_000_000).watts(), 8.0);
        assert_eq!(p(1.0, 0).watts(), 0.0);
        assert_eq!(p(1.0, -5).watts(), 0.0);
    }

    // Go: TestSampleSoCPowerNegativeInterval.
    #[test]
    fn a_zero_interval_is_refused() {
        assert!(HostSoc.sample(Duration::ZERO).is_err());
    }

    #[test]
    fn fixed_replays_its_answer() {
        let p = SocPower { package_joules: 2.0, ..SocPower::default() };
        assert_eq!(FixedSoc(Ok(p)).sample(Duration::from_secs(3)), Ok(p));
        assert_eq!(FixedSoc(Err(SocError::UnsupportedHardware)).sample(Duration::from_secs(1)), Err(SocError::UnsupportedHardware));
    }

    #[test]
    fn a_vm_never_reaches_the_sampler() {
        let calls = std::cell::Cell::new(0);
        let sampler = |_| {
            calls.set(calls.get() + 1);
            Ok(SocPower::default())
        };
        let r = sample_unless_vm(Duration::from_secs(1), || Ok(1), sampler);
        assert_eq!(r, Err(SocError::UnsupportedHardware));
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn hardware_and_a_failed_probe_reach_the_sampler() {
        for probe in [Ok(0), Err(std::io::Error::from(std::io::ErrorKind::NotFound))] {
            let calls = std::cell::Cell::new(0);
            let p = SocPower { package_joules: 3.0, ..SocPower::default() };
            let r = sample_unless_vm(
                Duration::from_secs(1),
                || probe,
                |_| {
                    calls.set(calls.get() + 1);
                    Ok(p)
                },
            );
            assert_eq!(r, Ok(p));
            assert_eq!(calls.get(), 1);
        }
    }

    #[test]
    fn a_zero_interval_is_refused_before_the_probe() {
        let r = sample_unless_vm(Duration::ZERO, || panic!("probed"), |_| panic!("sampled"));
        assert!(matches!(r, Err(SocError::Other(_))));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn nanojoules_become_joules_and_microseconds_a_duration() {
        use spectra_sys::darwin::ioreport::Sample;
        let p = from_nanojoules(&Sample {
            cpu_p_nj: 1_500_000_000,
            package_nj: 2_000_000_000,
            actual_interval_us: 1_000_250,
            ..Sample::default()
        });
        assert_eq!((p.cpu_p_joules, p.package_joules, p.interval), (1.5, 2.0, GoDuration(1_000_250_000)));
    }
}
