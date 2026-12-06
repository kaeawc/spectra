// Go: internal/netdiag/{netdiag,truststore}_test.go. The certificate reader, given-roots
// verification and chain analysis tests are in kae-spectra-netcore. The certificates come from
// the recorded contract cases (minted by Go's encoder).

use std::net::TcpListener;
use std::time::Duration;

use jiff::Timestamp;
use jiff::tz::{Offset, TimeZone};
use spectra_base::clock::FakeClock;
use spectra_base::fs::Fs as _;
use spectra_base::hostos::Kind;
use spectra_base::proc::{FakeRunner, Output, match_exact};

use super::x509::{Certificate, pem_certificates};
use super::*;

/// The PEM certificates the recorded cases carry, by name.
fn certs() -> BTreeMap<String, String> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/cases/network-diagnose/json-sweep/case.json");
    let raw = spectra_base::fs::OsFs.read(&dir).expect("json-sweep case.json");
    let v: serde_json::Value = serde_json::from_slice(&raw).expect("case.json");
    v["certs"].as_object().expect("certs").iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string())).collect()
}

fn cert(name: &str) -> Certificate {
    let pem = certs().remove(name).unwrap_or_else(|| panic!("no certificate {name}"));
    Certificate::parse(&pem_certificates(pem.as_bytes())[0]).expect("parse")
}

fn now() -> Timestamp {
    "2026-11-23T10:00:00Z".parse().expect("now")
}

#[test]
fn dig_and_traceroute_parsing() {
    let dig = b";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; ANSWER SECTION:\nexample.test. 300 IN A 192.0.2.1\nexample.test. 300 IN AAAA 2001:db8::1\n;; Query time: 812 msec\n;; SERVER: 192.168.1.1#53(192.168.1.1)\n";
    let p = parse_dig(dig);
    assert_eq!((p.status.as_str(), p.query_ms, p.server.as_str()), ("NOERROR", 812, "192.168.1.1#53(192.168.1.1)"));
    assert_eq!(p.addresses, ["192.0.2.1", "2001:db8::1"]);
    let hops = parse_traceroute(b"traceroute to x (1.2.3.4), 12 hops max\n 1  192.168.1.1  1.2 ms  1.1 ms\n 2  * * *\n");
    assert_eq!(hops.len(), 2);
    // Go keeps the last field ending in "ms", which is the unit itself.
    assert_eq!((hops[0].hosts.clone(), hops[0].latency.as_str(), hops[1].timeout), (vec!["192.168.1.1".to_string()], "ms", true));
}

#[test]
fn targets_and_ports_split_like_go() {
    assert_eq!(split_host_port_loose("[2606:4700::1111]:443"), ("2606:4700::1111".into(), 443));
    assert_eq!(split_host_port_loose("example.test"), ("example.test".into(), 0));
    assert_eq!(split_host_port_loose("example.test:http"), ("example.test".into(), 0));
    assert_eq!(split_host_port_loose("fe80::1:22"), ("fe80::1".into(), 22));
    assert_eq!(parse_port_list(" 443, 8443,abc,-1,0,"), [443, 8443]);
    let explicit = ["b.test:80".to_string(), "a.test".to_string(), "*".to_string()];
    let t = endpoint_targets(&explicit, &[], &[]);
    assert_eq!(t, [Target { host: "a.test".into(), ports: vec![443] }, Target { host: "b.test".into(), ports: vec![80] }]);
}

#[test]
fn trust_store_backends_and_findings() {
    let runner = FakeRunner::new();
    let root_args = ["find-certificate", "-a", "-Z", DARWIN_SYSTEM_ROOTS];
    let emsign = "SHA-256 hash: 86A1ECBA089C4A8D3BBE2734C612BA341D813E043CF9E8A862CD5C57A36BBE6B\n";
    runner.on(match_exact("security", &root_args), Output { stdout: emsign.into(), stderr: Vec::new(), exit_code: 0 });
    runner.on(match_exact("security", &["find-certificate", "-a", "-Z"]), Output { stdout: Vec::new(), stderr: Vec::new(), exit_code: 1 });
    let fs = crate::testfs::MapFs::new([]);
    let res = check_trust_store(Kind::Darwin, &fs, &runner, &affected_cas()).expect("darwin");
    assert_eq!(res.skipped, ["default keychain search list"]);
    let f = trust_store_findings(&res);
    assert_eq!((f[0].severity.as_str(), f[1].title.as_str()), ("medium", "host trust store check was partial"));
    assert_eq!(
        check_trust_store(Kind::Linux, &fs, &runner, &[]),
        Err(TrustStoreError::Failed(format!("no CA bundle found among {}", LINUX_CA_BUNDLES.join(", "))))
    );
    assert!(host_trust_findings(Err(TrustStoreError::Unsupported)).is_empty());
}

#[test]
fn host_probes_dial_and_handshake_on_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = i64::from(listener.local_addr().expect("addr").port());
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((conn, _)) = listener.accept() {
                drop(conn);
            }
        }
    });
    let clock = FakeClock::new(now());
    assert_eq!(HostProbes.dial("127.0.0.1", port, Duration::from_secs(2), &clock), Ok(()));
    let h = HostProbes.handshake("127.0.0.1", port, Duration::from_secs(2), &clock);
    assert!(!h.error.is_empty() && h.chain.is_empty(), "{h:?}");
    let _ = server.join();
}

/// A filesystem where `denied` cannot be opened (`EACCES`) and the rest reads from `files`.
struct DeniedFs {
    files: crate::testfs::MapFs,
    denied: &'static str,
}

impl spectra_base::fs::Fs for DeniedFs {
    fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
        if path == std::path::Path::new(self.denied) {
            return Err(std::io::Error::from_raw_os_error(13));
        }
        self.files.read(path)
    }
    fn read_dir(&self, path: &std::path::Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
        self.files.read_dir(path)
    }
    fn metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.files.metadata(path)
    }
    fn symlink_metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
        self.files.symlink_metadata(path)
    }
    fn read_link(&self, path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
        self.files.read_link(path)
    }
}

fn pem(name: &str) -> String {
    certs().remove(name).unwrap_or_else(|| panic!("no certificate {name}"))
}

/// Go's `loadOnDiskRoots`: the first bundle that reads, then every file of every default
/// directory, in that order (a bundle inside a directory is read again; the pool dedupes).
#[test]
fn system_roots_take_the_first_bundle_then_the_directories() {
    let (root, edge, old) = (pem("root"), pem("edge-root"), pem("old-root"));
    let both = format!("{root}{edge}");
    let fs = crate::testfs::MapFs::new([
        ("/etc/pki/tls/certs/ca-bundle.crt", both.as_str()),
        ("/etc/ssl/cert.pem", old.as_str()),
        ("/etc/ssl/certs/a.pem", old.as_str()),
        ("/etc/ssl/certs/notes.txt", "not a certificate"),
    ]);
    let env = spectra_base::env::MapEnv::default();
    let want: Vec<Vec<u8>> = ["root", "edge-root", "old-root", "root", "edge-root"].iter().map(|n| cert(n).raw).collect();
    assert_eq!(sysroots::load(&fs, &env), Ok(want));
    // Nothing on disk is an empty pool, not an error, as in Go.
    assert_eq!(sysroots::load(&crate::testfs::MapFs::new([]), &env), Ok(Vec::new()));
}

#[test]
fn system_roots_skip_pem_blocks_with_headers() {
    // Go's AppendCertsFromPEM ignores a CERTIFICATE block that carries headers.
    let headered = pem("old-root").replacen("-----\n", "-----\nProc-Type: 4,ENCRYPTED\n\n", 1);
    let bundle = format!("{headered}{}", pem("root"));
    let fs = crate::testfs::MapFs::new([("/etc/ssl/cert.pem", bundle.as_str())]);
    assert_eq!(sysroots::load(&fs, &spectra_base::env::MapEnv::default()), Ok(vec![cert("root").raw]));
}

#[test]
fn system_roots_follow_ssl_cert_file_and_dir() {
    let (root, edge, old) = (pem("root"), pem("edge-root"), pem("old-root"));
    let fs = crate::testfs::MapFs::new([
        ("/etc/ssl/certs/ca-certificates.crt", root.as_str()),
        ("/custom/bundle.pem", edge.as_str()),
        ("/certs-a/x.pem", old.as_str()),
        ("/certs-b/y.pem", root.as_str()),
    ]);
    let env = spectra_base::env::MapEnv::new([("SSL_CERT_FILE", "/custom/bundle.pem"), ("SSL_CERT_DIR", "/certs-a::/certs-b")]);
    let want: Vec<Vec<u8>> = ["edge-root", "old-root", "root"].iter().map(|n| cert(n).raw).collect();
    assert_eq!(sysroots::load(&fs, &env), Ok(want));
    // SSL_CERT_FILE names the only bundle tried; the default directories still count.
    let env = spectra_base::env::MapEnv::new([("SSL_CERT_FILE", "/missing.pem")]);
    assert_eq!(sysroots::load(&fs, &env), Ok(vec![cert("root").raw]));
}

/// Go's `isSameDirSymlink`: a hashed link to a file in the same directory is not read twice; a
/// link elsewhere is followed.
#[test]
fn system_roots_skip_same_directory_symlinks() {
    struct FollowFs(crate::testfs::MapFs);
    impl spectra_base::fs::Fs for FollowFs {
        fn read(&self, path: &std::path::Path) -> std::io::Result<Vec<u8>> {
            match self.0.read_link(path) {
                Ok(t) => self.0.read(&path.parent().expect("parent").join(t)),
                Err(_) => self.0.read(path),
            }
        }
        fn read_dir(&self, path: &std::path::Path) -> std::io::Result<Vec<spectra_base::fs::DirEntry>> {
            self.0.read_dir(path)
        }
        fn metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
            self.0.metadata(path)
        }
        fn symlink_metadata(&self, path: &std::path::Path) -> std::io::Result<spectra_base::fs::FileInfo> {
            self.0.symlink_metadata(path)
        }
        fn read_link(&self, path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
            self.0.read_link(path)
        }
    }
    let (root, edge) = (pem("root"), pem("edge-root"));
    let files = crate::testfs::MapFs::new([("/certs/a.pem", root.as_str()), ("/elsewhere/edge.pem", edge.as_str())])
        .with_links([("/certs/h.0", "a.pem"), ("/certs/x.0", "/elsewhere/edge.pem")]);
    let env = spectra_base::env::MapEnv::new([("SSL_CERT_FILE", "/missing.pem"), ("SSL_CERT_DIR", "/certs")]);
    assert_eq!(sysroots::load(&FollowFs(files), &env), Ok(vec![cert("root").raw, cert("edge-root").raw]));
}

/// Go's `os.ReadDir` on a file opens it and fails listing it: `readdirent`, not `open`.
#[test]
#[allow(clippy::disallowed_methods)] // a real file, so the OS reports ENOTDIR
fn system_roots_name_readdirent_for_a_cert_dir_that_is_a_file() {
    let file = std::env::temp_dir().join(format!("spectra-sysroots-{}", std::process::id()));
    std::fs::write(&file, "not a directory").expect("write");
    let path = file.to_string_lossy().into_owned();
    let env = spectra_base::env::MapEnv::new([("SSL_CERT_FILE", "/nonexistent/bundle.pem"), ("SSL_CERT_DIR", path.as_str())]);
    let got = sysroots::load(&spectra_base::fs::OsFs, &env);
    let _ = std::fs::remove_file(&file);
    assert_eq!(got, Err(format!("readdirent {path}: not a directory")));
}

/// The load fails only when nothing loaded and a path failed for a reason other than absence.
#[test]
fn system_roots_fail_with_the_first_real_error() {
    let env = spectra_base::env::MapEnv::default();
    let denied = DeniedFs { files: crate::testfs::MapFs::new([]), denied: sysroots::CERT_FILES[0] };
    let err = "open /etc/ssl/certs/ca-certificates.crt: permission denied".to_string();
    assert_eq!(sysroots::load(&denied, &env), Err(err.clone()));
    let tz = TimeZone::fixed(Offset::from_seconds(-21600).expect("offset"));
    assert_eq!(
        probe::verify_system(&sysroots::load(&denied, &env), &[cert("api")], "api.example.test", now(), &tz),
        Err(format!("x509: failed to load system roots and no roots provided; {err}"))
    );
    let root = pem("root");
    let files = crate::testfs::MapFs::new([("/etc/pki/tls/certs/extra.pem", root.as_str())]);
    let partial = DeniedFs { files, denied: sysroots::CERT_FILES[0] };
    assert_eq!(sysroots::load(&partial, &env), Ok(vec![cert("root").raw]));
}

/// Live verification off macOS runs rustls-webpki over the on-disk roots: an expired root still
/// anchors (trust anchors carry no validity period) and a CA leaf is refused.
#[test]
fn live_linux_verification_uses_webpki_over_system_roots() {
    let bundle: String = ["root", "edge-root", "old-root"].iter().map(|n| pem(n)).collect();
    let fs = crate::testfs::MapFs::new([("/etc/ssl/cert.pem", bundle.as_str())]);
    let roots = sysroots::load(&fs, &spectra_base::env::MapEnv::default());
    let tz = TimeZone::fixed(Offset::from_seconds(-21600).expect("offset"));
    let check = |chain: &[&str], host: &str| {
        let chain: Vec<Certificate> = chain.iter().map(|n| cert(n)).collect();
        probe::verify_system(&roots, &chain, host, now(), &tz)
    };
    assert_eq!(check(&["old-leaf"], "oldroot.example.test"), Ok(()));
    assert_eq!(check(&["caleaf"], "caleaf.example.test"), Err("x509: a CA certificate is used as the leaf".into()));
    assert_eq!(check(&["api", "issuing"], "api.example.test"), Ok(()));
    assert_eq!(check(&[], "x.test"), Err("x509: no certificates to verify".into()));
    let empty = sysroots::load(&crate::testfs::MapFs::new([]), &spectra_base::env::MapEnv::default());
    let chain = [cert("api"), cert("issuing")];
    assert_eq!(
        probe::verify_system(&empty, &chain, "api.example.test", now(), &tz),
        Err("x509: certificate signed by unknown authority".into())
    );
}

/// macOS keeps Security.framework: an expired leaf reads as Go's `systemVerify` texts there
/// (no expiry detail), never webpki's.
#[cfg(target_os = "macos")]
#[test]
fn live_darwin_verification_stays_on_the_platform_verifier() {
    let tz = TimeZone::fixed(Offset::from_seconds(-21600).expect("offset"));
    let got = HostProbes.verify(Kind::Darwin, &[cert("old"), cert("issuing")], "old.example.test", now(), &tz);
    assert!(got.as_ref().is_err_and(|e| !e.contains("current time")), "{got:?}");
}
