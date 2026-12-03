//! The JVM feed: every running JVM, from Spectra's daemon when it answers `jvm.list`, else read
//! in-process through the command layer ([`spectra_cli::jvm::collect`]), reduced to the numbers the
//! app tracks.

use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use spectra_cli::Ctx;

use crate::direct;
use crate::run::{self, Ended, RunError};

/// One running JVM, as the command layer reads it.
pub type Jvm = spectra_jvm::jvm::Info;
/// `jstat -gc` columns as Spectra reports them, in KiB and seconds.
pub type Gc = spectra_jvm::jvm::GcStats;
pub type Classes = spectra_jvm::jvm::ClassStats;

/// What the app works out from a JVM's reading.
pub trait JvmFigures {
    /// A short name: the class or jar without its package or folder.
    fn name(&self) -> String;
    /// Its pid as the process list has it.
    fn pid32(&self) -> u32;
    fn heap_used_kib(&self) -> f64;
    /// `-Xmx` when set, else what the heap has committed so far.
    fn heap_max_kib(&self) -> f64;
    fn sample(&self) -> Sample;
}

impl JvmFigures for Jvm {
    fn name(&self) -> String {
        let last = self
            .main_class
            .rsplit(['/', '.'])
            .find(|p| !p.is_empty() && *p != "jar");
        match last {
            Some(n) if self.main_class.ends_with(".jar") => format!("{n}.jar"),
            Some(n) => n.to_owned(),
            None => format!("pid {}", self.pid),
        }
    }

    fn pid32(&self) -> u32 {
        u32::try_from(self.pid).unwrap_or(0)
    }

    fn heap_used_kib(&self) -> f64 {
        self.gc
            .as_ref()
            .map_or(0.0, |g| g.eu + g.ou + g.s0u + g.s1u)
    }

    fn heap_max_kib(&self) -> f64 {
        flag_size_kib(&self.vm_args, "-Xmx").unwrap_or_else(|| {
            self.gc
                .as_ref()
                .map_or(0.0, |g| g.ec + g.oc + g.s0c + g.s1c)
        })
    }

    fn sample(&self) -> Sample {
        let g = self.gc.unwrap_or_default();
        let n = |v: i64| u64::try_from(v).unwrap_or(0);
        Sample {
            heap_used_kib: self.heap_used_kib(),
            heap_max_kib: self.heap_max_kib(),
            old_used_kib: g.ou,
            metaspace_kib: g.mu,
            gc_seconds: g.gct,
            gc_count: n(g.ygc) + n(g.fgc),
            classes: self.classes.map_or(0, |c| n(c.loaded)),
            threads: n(self.thread_count),
        }
    }
}

/// One reading of a JVM, kept in history and as a compare baseline.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Sample {
    pub heap_used_kib: f64,
    pub heap_max_kib: f64,
    pub old_used_kib: f64,
    pub metaspace_kib: f64,
    pub gc_seconds: f64,
    pub gc_count: u64,
    pub classes: u64,
    pub threads: u64,
}

/// The size after `prefix` in JVM arguments (`-Xmx5g`, `-XX:MaxMetaspaceSize=256m`), in KiB.
pub fn flag_size_kib(vm_args: &str, prefix: &str) -> Option<f64> {
    let raw = vm_args
        .split_whitespace()
        .rev()
        .find_map(|a| a.strip_prefix(prefix))?;
    let raw = raw.trim_start_matches('=');
    let digits = raw.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let n: f64 = digits.parse().ok()?;
    let kib = match raw[digits.len()..].to_ascii_lowercase().as_str() {
        "" => n / 1024.0,
        "k" => n,
        "m" => n * 1024.0,
        "g" => n * 1024.0 * 1024.0,
        _ => return None,
    };
    Some(kib)
}

/// The daemon's (or a remote host's) JVM list, as the CLI's `jvm -json` printed it.
pub fn parse(json: &str) -> Result<Vec<Jvm>, String> {
    crate::jvm_tools::read(json).map(settled)
}

/// The JVMs the app shows, by pid. The JDK tools Spectra runs to look are JVMs too; they're
/// gone by the next reading.
pub fn settled(mut jvms: Vec<Jvm>) -> Vec<Jvm> {
    jvms.retain(|j| !j.main_class.starts_with("jdk.jcmd/"));
    jvms.sort_by_key(|j| j.pid);
    jvms
}

/// How long a JVM reading may take before it's stopped; one usually takes about 17 s.
const JVM_DEADLINE: Duration = Duration::from_secs(90);

/// Where the feed's readings come from. Tests swap in a fake.
pub trait Source: Send + Sync {
    /// Every running JVM, stopped at `deadline` or once `cancel` is set.
    fn jvms(&self, deadline: Duration, cancel: &AtomicBool) -> Result<Vec<Jvm>, String>;
}

/// The daemon's cached list when it answers `jvm.list`, else the command layer in-process.
pub struct Direct(pub Arc<Ctx>);

impl Source for Direct {
    fn jvms(&self, deadline: Duration, cancel: &AtomicBool) -> Result<Vec<Jvm>, String> {
        let start = Instant::now();
        // Never run: the daemon routes by it.
        let mut cmd = Command::new("spectra");
        cmd.args(["jvm", "-json"]);
        if let Some(out) = run::ask_daemon(&cmd, deadline, crate::procs::MAX_OUTPUT, cancel) {
            let out = out.map_err(direct::ended)?;
            return parse(&String::from_utf8_lossy(&out.stdout));
        }
        let left = deadline.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(direct::ended(Ended::Failed(RunError::Timeout(deadline))));
        }
        match direct::call(&self.0, left, cancel, |ctx| {
            spectra_cli::jvm::collect(ctx, &spectra_cli::jvm::Options::default())
        }) {
            Err(e) => Err(direct::ended(e)),
            Ok(Err(e)) => Err(format!("spectra jvm failed: {e}")),
            Ok(Ok(jvms)) => Ok(settled(jvms)),
        }
    }
}

/// One reading from `source`, bounded by the feed's deadline.
pub fn read(source: &dyn Source) -> Result<Vec<Jvm>, String> {
    source.jvms(JVM_DEADLINE, &AtomicBool::new(false))
}

/// Takes one reading of this Mac's JVMs. Call it off the UI thread.
pub fn fetch() -> Result<Vec<Jvm>, String> {
    read(&Direct(direct::host()))
}

pub fn fmt_kib(kib: f64) -> String {
    // Where the rounded MB figure would reach 1024.
    if kib >= 1023.5 * 1024.0 {
        format!("{:.1} GB", kib / 1024.0 / 1024.0)
    } else {
        format!("{:.0} MB", kib / 1024.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_flag_sizes() {
        assert_eq!(
            flag_size_kib("-Xms512m -Xmx5g", "-Xmx"),
            Some(5.0 * 1024.0 * 1024.0)
        );
        assert_eq!(
            flag_size_kib("-XX:MaxMetaspaceSize=256m", "-XX:MaxMetaspaceSize"),
            Some(256.0 * 1024.0)
        );
        assert_eq!(
            flag_size_kib("-Xmx1g -Xmx2g", "-Xmx"),
            Some(2.0 * 1024.0 * 1024.0)
        );
        assert_eq!(flag_size_kib("-Dfoo=bar", "-Xmx"), None);
    }

    #[test]
    fn a_size_just_under_a_gb_reads_as_one() {
        assert_eq!(fmt_kib(1023.96 * 1024.0), "1.0 GB");
        assert_eq!(fmt_kib(512.0 * 1024.0), "512 MB");
    }

    #[test]
    fn names_classes_and_jars() {
        let j = |m: &str| Jvm {
            pid: 7,
            main_class: m.into(),
            ..Jvm::default()
        };
        assert_eq!(
            j("org.gradle.launcher.daemon.bootstrap.GradleDaemon").name(),
            "GradleDaemon"
        );
        assert_eq!(
            j("/opt/app/gradle-wrapper.jar").name(),
            "gradle-wrapper.jar"
        );
        assert_eq!(j("").name(), "pid 7");
    }

    #[test]
    fn parses_and_drops_jdk_tools() {
        let src = r#"[{"pid":2,"main_class":"jdk.jcmd/sun.tools.jps.Jps"},
            {"pid":1,"main_class":"a.B","vm_args":"-Xmx1g","gc":{"eu":1024,"ou":2048}}]"#;
        let jvms = parse(src).unwrap();
        assert_eq!(jvms.len(), 1);
        assert_eq!(jvms[0].heap_used_kib(), 3072.0);
        assert_eq!(jvms[0].heap_max_kib(), 1024.0 * 1024.0);
    }

    /// A source that answers a fixed list, as the daemon or a reading would.
    struct Fixed(Vec<Jvm>);

    impl Source for Fixed {
        fn jvms(&self, _: Duration, _: &AtomicBool) -> Result<Vec<Jvm>, String> {
            Ok(settled(self.0.clone()))
        }
    }

    #[test]
    fn a_reading_comes_from_its_source() {
        let j = |pid, main: &str| Jvm {
            pid,
            main_class: main.into(),
            ..Jvm::default()
        };
        let jvms = read(&Fixed(vec![j(9, "b.C"), j(3, "jdk.jcmd/x.Y"), j(2, "a.B")])).unwrap();
        assert_eq!(jvms.iter().map(|j| j.pid).collect::<Vec<_>>(), [2, 9]);
    }

    /// The feed's real source, in-process on fixed sources: a scripted `jps` and `jstat`.
    /// Nothing on this Mac is run.
    #[test]
    fn the_feed_reads_jvms_in_process() {
        use crate::direct::fixed;
        use spectra_base::proc::match_exact;

        let root = fixed::root("jvm-feed");
        let runner = fixed::runner();
        runner.on_stdout(
            match_exact("jps", &["-l"]),
            "4242 com.example.Server\n4300 jdk.jcmd/sun.tools.jps.Jps\n",
        );
        runner.on_stdout(
            match_exact("jstat", &["-gc", "4242"]),
            " S0C    S1C    S0U    S1U      EC       EU        OC         OU       MC     MU    CCSC   CCSU   YGC     YGCT    FGC    FGCT     GCT\n 0.0    0.0    0.0    0.0   32768.0  1024.0    131072.0   14388.6   384.0  202.8  128.0  12.7      3    0.010     1    0.006    0.016\n",
        );
        let jvms = Direct(fixed::ctx(&root, runner.clone()))
            .jvms(Duration::from_secs(30), &AtomicBool::new(false))
            .expect("the JVMs read");
        assert_eq!(jvms.len(), 1, "the JDK's own tool is left out: {jvms:?}");
        let j = &jvms[0];
        assert_eq!((j.pid, j.name().as_str()), (4242, "Server"));
        let gc = j.gc.expect("its GC counters");
        assert_eq!((gc.ygc, gc.fgc), (3, 1));
        assert_eq!(j.sample().gc_count, 4);
        assert!(j.heap_used_kib() > 15_000.0);
        assert!(
            runner.calls().iter().all(|c| c.name != "spectra"),
            "no Spectra run"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Reads this Mac's JVMs in-process: `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn fetches_the_live_feed() {
        let jvms = fetch().unwrap();
        for j in &jvms {
            println!(
                "{} {} heap {} of {}",
                j.pid,
                j.name(),
                fmt_kib(j.heap_used_kib()),
                fmt_kib(j.heap_max_kib())
            );
        }
    }
}
