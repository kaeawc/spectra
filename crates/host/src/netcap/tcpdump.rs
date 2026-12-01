//! The bounded `tcpdump` invocation the privileged helper runs (Go's `netcap/tcpdump.go`).

use std::time::Duration;

/// The capture length when none is asked for.
pub const DEFAULT_DURATION: Duration = Duration::from_secs(30);
/// The longest capture.
pub const MAX_DURATION: Duration = Duration::from_secs(60);
/// The default and largest snapshot length.
pub const DEFAULT_SNAP_LEN: u32 = 262_144;

/// One bounded capture.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub interface: String,
    pub output: String,
    /// Zero means [`DEFAULT_DURATION`].
    pub duration: Duration,
    /// Zero means [`DEFAULT_SNAP_LEN`].
    pub snap_len: i64,
    pub host: String,
    pub port: i64,
    pub proto: String,
}

/// Go's `BuildTCPDumpArgs`: validates `opts` and returns tcpdump's argv. The duration is
/// validated here and enforced by the caller.
pub fn build_tcpdump_args(opts: &Options) -> Result<Vec<String>, String> {
    if opts.interface.is_empty() {
        return Err("capture interface is required".into());
    }
    if !valid_token(&opts.interface) {
        return Err(format!("invalid capture interface {}", crate::goerr::quote(&opts.interface)));
    }
    if opts.output.is_empty() {
        return Err("capture output path is required".into());
    }
    let duration = if opts.duration.is_zero() { DEFAULT_DURATION } else { opts.duration };
    if duration > MAX_DURATION {
        return Err("capture duration must be >0 and <= 1m0s".into());
    }
    let snap = if opts.snap_len == 0 { i64::from(DEFAULT_SNAP_LEN) } else { opts.snap_len };
    if !(96..=i64::from(DEFAULT_SNAP_LEN)).contains(&snap) {
        return Err(format!("capture snap length must be between 96 and {DEFAULT_SNAP_LEN}"));
    }
    let filter = bpf_filter_args(opts)?;
    let mut args: Vec<String> = vec!["-i".into(), opts.interface.clone(), "-n".into(), "-s".into(), snap.to_string()];
    if opts.output == "-" {
        args.push("-U".into());
    }
    args.extend(["-w".to_string(), opts.output.clone()]);
    args.extend(filter);
    Ok(args)
}

fn bpf_filter_args(opts: &Options) -> Result<Vec<String>, String> {
    let mut parts: Vec<String> = Vec::new();
    if !opts.proto.is_empty() {
        let proto = opts.proto.to_lowercase();
        if proto != "tcp" && proto != "udp" {
            return Err(format!("invalid capture protocol {}", crate::goerr::quote(&opts.proto)));
        }
        parts.push(proto);
    }
    let and = |parts: &mut Vec<String>, next: [String; 2]| {
        if !parts.is_empty() {
            parts.push("and".into());
        }
        parts.extend(next);
    };
    if !opts.host.is_empty() {
        if !valid_host(&opts.host) {
            return Err(format!("invalid capture host {}", crate::goerr::quote(&opts.host)));
        }
        and(&mut parts, ["host".into(), opts.host.clone()]);
    }
    if opts.port > 0 {
        if opts.port > 65535 {
            return Err(format!("invalid capture port {}", opts.port));
        }
        and(&mut parts, ["port".into(), opts.port.to_string()]);
    }
    Ok(parts)
}

fn valid_token(s: &str) -> bool {
    s.chars().all(|r| r.is_ascii_alphanumeric() || matches!(r, '_' | '-' | '.'))
}

fn valid_host(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|r| r.is_ascii_alphanumeric() || matches!(r, '-' | '.' | ':'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(interface: &str, output: &str) -> Options {
        Options { interface: interface.into(), output: output.into(), ..Options::default() }
    }

    #[test]
    fn defaults() {
        assert_eq!(
            build_tcpdump_args(&opts("en0", "/tmp/spectra.pcap")).expect("args"),
            ["-i", "en0", "-n", "-s", "262144", "-w", "/tmp/spectra.pcap"]
        );
    }

    #[test]
    fn with_filter() {
        let o = Options {
            duration: Duration::from_secs(5),
            snap_len: 4096,
            proto: "TCP".into(),
            host: "api.example.com".into(),
            port: 443,
            ..opts("utun3", "/tmp/spectra.pcap")
        };
        let want =
            ["-i", "utun3", "-n", "-s", "4096", "-w", "/tmp/spectra.pcap", "tcp", "and", "host", "api.example.com", "and", "port", "443"];
        assert_eq!(build_tcpdump_args(&o).expect("args"), want);
    }

    #[test]
    fn stdout_is_packet_buffered() {
        assert_eq!(build_tcpdump_args(&opts("en0", "-")).expect("args"), ["-i", "en0", "-n", "-s", "262144", "-U", "-w", "-"]);
    }

    #[test]
    fn rejects_invalid_options() {
        let base = opts("en0", "/tmp/out.pcap");
        for o in [
            opts("", "/tmp/out.pcap"),
            opts("en0;rm", "/tmp/out.pcap"),
            opts("en0", ""),
            Options { duration: MAX_DURATION + Duration::from_millis(1), ..base.clone() },
            Options { snap_len: 64, ..base.clone() },
            Options { proto: "icmp".into(), ..base.clone() },
            Options { host: "example.com or port 22".into(), ..base.clone() },
            Options { port: 70000, ..base.clone() },
        ] {
            assert!(build_tcpdump_args(&o).is_err(), "{o:?}");
        }
    }
}
