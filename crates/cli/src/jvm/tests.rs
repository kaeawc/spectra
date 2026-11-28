//! Go's `jvm_thread_dump_test.go` and `jvm_code_source_test.go`, and the list and detail text.

use spectra_jvm::jvm::threads::{parse_thread_dump, summarize_threads};

use super::*;

const SAMPLE: &str = "2024-01-01 00:00:00
Full thread dump OpenJDK 64-Bit Server VM:

\"worker-1\" #12 daemon prio=5 os_prio=0 tid=0x1 nid=0xa waiting for monitor entry [0x1]
   java.lang.Thread.State: BLOCKED (on object monitor)
\tat com.example.A.run(A.java:10)
\t- waiting to lock <0x0000000700000001> (a java.lang.Object)

\"worker-2\" #13 daemon prio=5 os_prio=0 tid=0x2 nid=0xb waiting for monitor entry [0x2]
   java.lang.Thread.State: BLOCKED (on object monitor)
\tat com.example.B.run(B.java:20)
\t- waiting to lock <0x0000000700000002> (a java.lang.Object)

Found one Java-level deadlock:
=============================
\"worker-1\":
  waiting to lock monitor 0x1 (object 0x0000000700000001, a java.lang.Object),
  which is held by \"worker-2\"
\"worker-2\":
  waiting to lock monitor 0x2 (object 0x0000000700000002, a java.lang.Object),
  which is held by \"worker-1\"
";

fn epoch() -> GoTime {
    GoTime::utc(jiff::Timestamp::UNIX_EPOCH)
}

#[test]
fn thread_dump_summary_renders_deadlock() {
    let dump = parse_thread_dump(SAMPLE, epoch());
    let sum = summarize_threads(&dump);
    assert!(!dump.deadlocks.is_empty());
    assert!(sum.total >= 2);
    let mut out = Vec::new();
    write_thread_summary(&mut out, 4012, &sum, &dump.deadlocks).expect("write");
    let out = String::from_utf8(out).expect("utf8");
    assert_eq!(
        out,
        "Thread dump for PID 4012
  Total:    2 threads (2 daemon, 0 virtual)
  By state:
    BLOCKED        2
  By category:
    monitor        2
  DEADLOCKS: 1 cycle(s) detected
    cycle 1: worker-1 -> worker-2
      locks: <0x0000000700000001> (a java.lang.Object), <0x0000000700000002> (a java.lang.Object)
"
    );
}

#[test]
fn thread_dump_report_json_byte_identical() {
    let dump = parse_thread_dump(SAMPLE, epoch());
    let report = ThreadDumpReport { summary: summarize_threads(&dump), dump, code_sources: None };
    let mut got = Vec::new();
    encode(&mut got, &report);
    let want = include_str!("../../../../cmd/spectra/testdata/thread_dump_report.golden.json");
    assert_eq!(String::from_utf8(got).expect("utf8"), want);
}

#[test]
fn list_and_detail_text() {
    let infos = vec![
        Info {
            pid: 720,
            jdk_version: "21.0.10+7-LTS-long".into(),
            thread_count: 14,
            main_class: "com.example.Server".into(),
            ..Info::default()
        },
        Info { pid: 71, ..Info::default() },
    ];
    let mut out = Vec::new();
    write_list(&mut out, &infos).expect("write");
    assert_eq!(
        String::from_utf8(out).expect("utf8"),
        format!(
            "PID      VERSION       THREADS   MAIN CLASS\n{}\n71       ?             -         (unknown)\n720      21.0.10+7-L…  14        com.example.Server\n",
            "-".repeat(70)
        )
    );
    let info = Info {
        pid: 71,
        diagnostics: spectra_jvm::jvm::diagnostics_matrix("17"),
        sys_props: [("java.home".to_string(), "/jdk".to_string())].into_iter().collect(),
        ..Info::default()
    };
    let mut out = Vec::new();
    write_detail(&mut out, &info).expect("write");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.starts_with("PID           71\nMain class    -\n"), "{text}");
    assert!(text.contains("\n\nDiagnostics:\n  jvm.jcmd "), "{text}");
    assert!(text.contains("\n  jvm.thread_dump.virtual      unavailable jcmd <pid> Thread.dump_to_file -format=json <path>\n"), "{text}");
    assert!(text.ends_with(&format!("\nSystem properties:\n  {:<30}  /jdk\n", "java.home")), "{text}");
}
