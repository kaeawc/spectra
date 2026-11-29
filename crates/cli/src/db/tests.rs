//! `spectra db` beyond the recorded cases: DSN precedence, engines without a built-in
//! connector, and the sample's manifest record.

use std::sync::Arc;

use spectra_base::env::MapEnv;
use spectra_host::artifact::MemWriter;
use spectra_store::dbinspect::{Engine, SampleReport};

use super::*;
use crate::api::Ctx;

fn with_env(vars: &[(&str, &str)]) -> Ctx {
    Ctx { env: Arc::new(MapEnv(vars.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect())), ..Ctx::system("test") }
}

fn spectra(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run(&args, ctx, &mut out, &mut err);
    (code, String::from_utf8(out).expect("utf8"), String::from_utf8(err).expect("utf8"))
}

#[test]
fn dsn_comes_from_the_flag_then_the_environment() {
    let both = with_env(&[("SPECTRA_DB_DSN", "a"), ("DATABASE_URL", "b")]);
    assert_eq!(resolve_dsn(&both, "flag"), "flag");
    assert_eq!(resolve_dsn(&both, ""), "a");
    assert_eq!(resolve_dsn(&with_env(&[("SPECTRA_DB_DSN", ""), ("DATABASE_URL", "b")]), ""), "b");
    assert_eq!(resolve_dsn(&with_env(&[]), ""), "");
}

/// A connector with nothing built in: what a build without the store's `db` feature has for
/// every engine but SQLite.
struct NothingBuiltIn;

impl spectra_store::dbinspect::SqlitePaths for NothingBuiltIn {
    fn host_path(&self, path: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(path)
    }
}

impl spectra_store::dbinspect::Connector for NothingBuiltIn {
    fn connect(&self, engine: Engine, _: &str, _: std::time::Duration) -> Result<Box<dyn spectra_store::dbinspect::Conn>, Error> {
        Err(Error::NotPorted(engine))
    }
}

#[test]
fn engines_without_a_connector_take_the_not_ported_path() {
    let ctx = Ctx { db: Arc::new(NothingBuiltIn), ..with_env(&[]) };
    for (dsn, engine) in [
        ("mysql://u@h/db", "mysql"),
        ("redis://h", "redis"),
        ("mongodb://h", "mongodb"),
        ("u@tcp(h)/db", "mysql"),
        ("postgres://h/db", "postgres"),
    ] {
        let (code, out, err) = spectra(&ctx, &["db", "overview", "--dsn", dsn]);
        assert_eq!((code, out.as_str()), (crate::dispatch::EXIT_NOT_PORTED, ""), "{dsn}");
        assert!(err.starts_with(&format!("spectra db overview ({engine}): not yet ported")), "{err}");
    }
}

#[test]
fn a_sample_is_filed_in_the_artifact_manifest() {
    let writer = Arc::new(MemWriter::default());
    let ctx = Ctx {
        artifacts: writer.clone(),
        fs: Arc::new(spectra_base::fs::RootedFs::new("/nonexistent-spectra-fixture")),
        clock: Arc::new(spectra_base::clock::FakeClock::new("2026-11-29T00:00:00Z".parse().expect("now"))),
        ..with_env(&[("HOME", "/home/u")])
    };
    let r = SampleReport { engine: Engine::Postgres, schema: "public".into(), table: "orders".into(), ..SampleReport::default() };
    assert_eq!(record_sample(&ctx, &r), None);
    let manifest = String::from_utf8(writer.file("/home/u/.spectra/artifacts.json").expect("manifest")).expect("utf8");
    assert!(manifest.contains("\"kind\": \"db_sample\"") || manifest.contains("\"kind\":\"db_sample\""), "{manifest}");
    assert!(manifest.contains("public.orders"), "{manifest}");
    assert!(manifest.contains("spectra db sample"), "{manifest}");
}
