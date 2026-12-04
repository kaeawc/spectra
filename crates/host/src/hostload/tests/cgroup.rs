use spectra_base::hostos::Kind;
use spectra_base::proc::FakeRunner;

use super::super::cgroup::*;
use super::super::collect::Host;
use super::super::verdict::Reading;
use crate::testfs::MapFs;

const SCOPE: &str = "/sys/fs/cgroup/agent.slice/work.scope";

fn files(pairs: &[(&str, &str)]) -> MapFs {
    MapFs::new(pairs.iter().copied())
}

fn cgroup_json(os: Kind, fs: &MapFs) -> String {
    let r = FakeRunner::new();
    let got = Host { os, runner: &r, fs, cpus: 1, cgroup_pid: 0 }.cgroup();
    String::from_utf8(spectra_base::gojson::to_vec(&got).expect("json")).expect("utf8")
}

type Case = (&'static str, Kind, Vec<(String, &'static str)>, &'static str);

// Go: TestHostCgroup.
#[test]
fn host_cgroup() {
    let p = |name: &str| format!("{SCOPE}/{name}");
    let cases: Vec<Case> = vec![
        (
            "v2 limit on ancestor, quota on scope, inactive cache excluded",
            Kind::Linux,
            vec![
                ("/proc/self/cgroup".into(), "0::/agent.slice/work.scope\n"),
                (p("cgroup.controllers"), "cpu memory\n"),
                (p("cpu.max"), "150000 100000\n"),
                (p("memory.max"), "max\n"),
                (p("cpu.pressure"), "some avg10=12.50 avg60=1.00 avg300=0.50 total=9\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"),
                (p("memory.pressure"), "some avg10=0.25 avg60=0.00 avg300=0.00 total=1\n"),
                ("/sys/fs/cgroup/agent.slice/memory.max".into(), "8589934592\n"),
                ("/sys/fs/cgroup/agent.slice/memory.high".into(), "max\n"),
                ("/sys/fs/cgroup/agent.slice/memory.current".into(), "6442450944\n"),
                ("/sys/fs/cgroup/agent.slice/memory.stat".into(), "anon 1\ninactive_file 2147483648\n"),
                ("/sys/fs/cgroup/agent.slice/cpu.max".into(), "max 100000\n"),
            ],
            r#"{"version":2,"path":"/agent.slice/work.scope","cpu_quota_cpus":1.5,"memory_limit_bytes":8589934592,"memory_used_bytes":4294967296,"memory_available_bytes":4294967296,"cpu_pressure":12.5,"memory_pressure":0.25}"#,
        ),
        (
            "v2 memory.high below memory.max is reported apart from the limit",
            Kind::Linux,
            vec![
                ("/proc/self/cgroup".into(), "0::/agent.slice/work.scope\n"),
                (p("cgroup.controllers"), "memory\n"),
                (p("memory.max"), "4096\n"),
                (p("memory.high"), "3072\n"),
                (p("memory.current"), "4000\n"),
            ],
            r#"{"version":2,"path":"/agent.slice/work.scope","memory_limit_bytes":4096,"memory_high_bytes":3072,"memory_used_bytes":4000,"memory_available_bytes":96}"#,
        ),
        (
            "v2 memory.high alone is a throttle, not a limit",
            Kind::Linux,
            vec![
                ("/proc/self/cgroup".into(), "0::/agent.slice/work.scope\n"),
                (p("cgroup.controllers"), "memory\n"),
                (p("memory.max"), "max\n"),
                (p("memory.high"), "1073741824\n"),
                (p("memory.current"), "4000\n"),
                ("/sys/fs/cgroup/agent.slice/memory.high".into(), "2147483648\n"),
            ],
            r#"{"version":2,"path":"/agent.slice/work.scope","memory_high_bytes":1073741824}"#,
        ),
        (
            "v2 path above the cgroup namespace root",
            Kind::Linux,
            vec![
                ("/proc/self/cgroup".into(), "0::/../../agent.slice/work.scope\n"),
                (p("cgroup.controllers"), "cpu memory\n"),
                (p("cpu.max"), "100000 100000\n"),
                (p("memory.max"), "4096\n"),
                ("/sys/fs/cgroup/cgroup.controllers".into(), "cpu memory\n"),
                ("/sys/fs/cgroup/memory.max".into(), "2048\n"),
            ],
            "null",
        ),
        (
            "v2 everything max",
            Kind::Linux,
            vec![
                ("/proc/self/cgroup".into(), "0::/agent.slice/work.scope\n"),
                (p("cgroup.controllers"), "cpu memory\n"),
                (p("cpu.max"), "max 100000\n"),
                (p("memory.max"), "max\n"),
                (p("memory.high"), "max\n"),
                (p("memory.current"), "1000\n"),
                (p("cpu.pressure"), "some avg10=1.00 avg60=1.00 avg300=1.00 total=1\n"),
            ],
            "null",
        ),
        (
            "v2 namespaced mount hides host path",
            Kind::Linux,
            vec![
                ("/proc/self/cgroup".into(), "0::/docker/abc\n"),
                ("/sys/fs/cgroup/cgroup.controllers".into(), "cpu memory\n"),
                ("/sys/fs/cgroup/cpu.max".into(), "200000 100000\n"),
                ("/sys/fs/cgroup/memory.max".into(), "2048\n"),
                ("/sys/fs/cgroup/memory.current".into(), "1024\n"),
                ("/sys/fs/cgroup/docker/abc/cpu.max".into(), "1 100000\n"),
                ("/sys/fs/cgroup/docker/memory.max".into(), "1\n"),
            ],
            r#"{"version":2,"path":"/docker/abc","cpu_quota_cpus":2,"memory_limit_bytes":2048,"memory_used_bytes":1024,"memory_available_bytes":1024}"#,
        ),
        (
            "v1 cpu and memory",
            Kind::Linux,
            vec![
                ("/proc/self/cgroup".into(), "12:memory:/ci/job\n4:cpu,cpuacct:/ci/job\n1:name=systemd:/ci/job\n"),
                ("/sys/fs/cgroup/cpu,cpuacct/ci/job/cpu.cfs_quota_us".into(), "200000\n"),
                ("/sys/fs/cgroup/cpu,cpuacct/ci/job/cpu.cfs_period_us".into(), "100000\n"),
                ("/sys/fs/cgroup/memory/ci/job/memory.limit_in_bytes".into(), "4096\n"),
                ("/sys/fs/cgroup/memory/ci/job/memory.usage_in_bytes".into(), "3000\n"),
                ("/sys/fs/cgroup/memory/ci/job/memory.stat".into(), "cache 5\ntotal_inactive_file 1000\n"),
            ],
            r#"{"version":1,"path":"/ci/job","cpu_quota_cpus":2,"memory_limit_bytes":4096,"memory_used_bytes":2000,"memory_available_bytes":2096}"#,
        ),
        (
            "v1 pod limit on an ancestor, unlimited sentinel on the container",
            Kind::Linux,
            vec![
                ("/proc/self/cgroup".into(), "12:memory:/kubepods/burstable/pod1/ctr\n"),
                ("/sys/fs/cgroup/memory/kubepods/burstable/pod1/ctr/memory.limit_in_bytes".into(), "9223372036854771712\n"),
                ("/sys/fs/cgroup/memory/kubepods/burstable/pod1/ctr/memory.usage_in_bytes".into(), "512\n"),
                ("/sys/fs/cgroup/memory/kubepods/burstable/pod1/memory.limit_in_bytes".into(), "2048\n"),
                ("/sys/fs/cgroup/memory/kubepods/burstable/pod1/memory.usage_in_bytes".into(), "1024\n"),
                ("/sys/fs/cgroup/memory/kubepods/burstable/memory.limit_in_bytes".into(), "9223372036854771712\n"),
                ("/sys/fs/cgroup/memory/kubepods/memory.limit_in_bytes".into(), "4096\n"),
                ("/sys/fs/cgroup/memory/memory.limit_in_bytes".into(), "9223372036854771712\n"),
            ],
            r#"{"version":1,"path":"/kubepods/burstable/pod1/ctr","memory_limit_bytes":2048,"memory_used_bytes":1024,"memory_available_bytes":1024}"#,
        ),
        (
            "v1 cpu quota on an ancestor is the tightest",
            Kind::Linux,
            vec![
                ("/proc/self/cgroup".into(), "4:cpu,cpuacct:/kubepods/pod1/ctr\n"),
                ("/sys/fs/cgroup/cpu,cpuacct/kubepods/pod1/ctr/cpu.cfs_quota_us".into(), "-1\n"),
                ("/sys/fs/cgroup/cpu,cpuacct/kubepods/pod1/ctr/cpu.cfs_period_us".into(), "100000\n"),
                ("/sys/fs/cgroup/cpu,cpuacct/kubepods/pod1/cpu.cfs_quota_us".into(), "50000\n"),
                ("/sys/fs/cgroup/cpu,cpuacct/kubepods/pod1/cpu.cfs_period_us".into(), "100000\n"),
                ("/sys/fs/cgroup/cpu,cpuacct/kubepods/cpu.cfs_quota_us".into(), "400000\n"),
                ("/sys/fs/cgroup/cpu,cpuacct/kubepods/cpu.cfs_period_us".into(), "100000\n"),
            ],
            r#"{"version":1,"path":"/kubepods/pod1/ctr","cpu_quota_cpus":0.5}"#,
        ),
        (
            "v1 path above the cgroup namespace root",
            Kind::Linux,
            vec![("/proc/self/cgroup".into(), "12:memory:/../x\n"), ("/sys/fs/cgroup/x/memory.limit_in_bytes".into(), "4096\n")],
            "null",
        ),
        (
            "v1 unlimited in a namespaced container",
            Kind::Linux,
            vec![
                ("/proc/self/cgroup".into(), "12:memory:/docker/abc\n4:cpu,cpuacct:/docker/abc\n"),
                ("/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_quota_us".into(), "-1\n"),
                ("/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_period_us".into(), "100000\n"),
                ("/sys/fs/cgroup/memory/memory.limit_in_bytes".into(), "9223372036854771712\n"),
            ],
            "null",
        ),
        (
            "v1 namespaced container with a memory limit",
            Kind::Linux,
            vec![("/proc/self/cgroup".into(), "12:memory:/docker/abc\n"), ("/sys/fs/cgroup/memory/memory.limit_in_bytes".into(), "4096\n")],
            r#"{"version":1,"path":"/docker/abc","memory_limit_bytes":4096}"#,
        ),
        ("missing /proc/self/cgroup", Kind::Linux, vec![], "null"),
        ("v2 path without cgroup files", Kind::Linux, vec![("/proc/self/cgroup".into(), "0::/agent.slice/work.scope\n")], "null"),
        (
            "not linux",
            Kind::Darwin,
            vec![
                ("/proc/self/cgroup".into(), "0::/agent.slice/work.scope\n"),
                (p("cgroup.controllers"), "cpu\n"),
                (p("cpu.max"), "100000 100000\n"),
            ],
            "null",
        ),
    ];
    for (name, os, pairs, want) in cases {
        let fs = files(&pairs.iter().map(|(k, v)| (k.as_str(), *v)).collect::<Vec<_>>());
        assert_eq!(cgroup_json(os, &fs), want, "{name}");
    }
}

#[test]
fn a_pid_reads_its_own_cgroup() {
    let r = FakeRunner::new();
    let fs = files(&[
        ("/proc/42/cgroup", "0::/job\n"),
        ("/sys/fs/cgroup/job/cgroup.controllers", "cpu\n"),
        ("/sys/fs/cgroup/job/cpu.max", "100000 100000\n"),
    ]);
    let cg = Host { os: Kind::Linux, runner: &r, fs: &fs, cpus: 1, cgroup_pid: 42 }.cgroup().expect("cgroup");
    assert_eq!((cg.version, cg.path.as_str(), cg.cpu_quota_cpus), (2, "/job", Some(1.0)));
    let own = Host { os: Kind::Linux, runner: &r, fs: &fs, cpus: 1, cgroup_pid: 0 };
    assert_eq!(own.cgroup(), None, "this process has no /proc/self/cgroup here");
}

// Go: TestEffectiveSlice.
// Available memory counts all page cache as reclaimable (v2 `file`, else active plus inactive);
// used stays the working set net of inactive cache only.
#[test]
fn active_page_cache_counts_as_available() {
    let cases = [
        ("v2 file total", "/sys/fs/cgroup/job/memory.stat", "anon 1\nfile 3000\nactive_file 2500\ninactive_file 500\n", 3500, 3096),
        ("v2 active plus inactive", "/sys/fs/cgroup/job/memory.stat", "active_file 2500\ninactive_file 500\n", 3500, 3096),
        ("v2 file above usage", "/sys/fs/cgroup/job/memory.stat", "file 9000\ninactive_file 500\n", 3500, 4096),
    ];
    for (name, stat, body, used, avail) in cases {
        let fs = files(&[
            ("/proc/self/cgroup", "0::/job\n"),
            ("/sys/fs/cgroup/job/cgroup.controllers", "memory\n"),
            ("/sys/fs/cgroup/job/memory.max", "4096\n"),
            ("/sys/fs/cgroup/job/memory.current", "4000\n"),
            (stat, body),
        ]);
        let want = format!(
            r#"{{"version":2,"path":"/job","memory_limit_bytes":4096,"memory_used_bytes":{used},"memory_available_bytes":{avail}}}"#
        );
        assert_eq!(cgroup_json(Kind::Linux, &fs), want, "{name}");
    }
    let fs = files(&[
        ("/proc/self/cgroup", "12:memory:/ci/job\n"),
        ("/sys/fs/cgroup/memory/ci/job/memory.limit_in_bytes", "4096\n"),
        ("/sys/fs/cgroup/memory/ci/job/memory.usage_in_bytes", "3000\n"),
        ("/sys/fs/cgroup/memory/ci/job/memory.stat", "total_active_file 1500\ntotal_inactive_file 1000\n"),
    ]);
    let want = r#"{"version":1,"path":"/ci/job","memory_limit_bytes":4096,"memory_used_bytes":2000,"memory_available_bytes":3596}"#;
    assert_eq!(cgroup_json(Kind::Linux, &fs), want, "v1 active plus inactive");
}

#[test]
fn effective_slice_is_the_tighter_of_host_and_cgroup() {
    let cg = |quota: Option<f64>, limit: Option<u64>, avail: Option<u64>| Cgroup {
        cpu_quota_cpus: quota,
        memory_limit_bytes: limit,
        memory_available_bytes: avail,
        ..Cgroup::default()
    };
    let r = |cpus, avail_bytes, mem_known| Reading { load1: 0.0, cpus, avail_bytes, mem_known, ..Reading::default() };
    let cases = [
        ("no cgroup", None, r(8, 100, true), None, None),
        ("quota below host", Some(cg(Some(2.5), None, None)), r(8, 0, false), Some(2.5), None),
        ("quota above host", Some(cg(Some(16.0), None, None)), r(8, 0, false), Some(8.0), None),
        ("cgroup memory tighter", Some(cg(None, Some(50), Some(40))), r(8, 100, true), None, Some(40)),
        ("host memory tighter", Some(cg(None, Some(500), Some(400))), r(8, 100, true), None, Some(100)),
        ("host memory unknown", Some(cg(None, Some(50), Some(40))), r(8, 0, false), None, None),
    ];
    for (name, cgroup, reading, want_cpus, want_avail) in cases {
        assert_eq!(effective_slice(cgroup.as_ref(), &reading), (want_cpus, want_avail), "{name}");
    }
}
