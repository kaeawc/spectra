//! Replays the Go tool's recorded runs (`testdata/go-cli-cases.json`, from
//! `spectra-protocol/cmd/spectra-release@v0.3.0`; see `testdata/gen_cli_cases.py`): the same
//! exit status, stdout, stderr and output files, byte for byte, for every case.

mod support;

use std::collections::BTreeMap;

use serde::Deserialize;
use support::{Scratch, files, run};

#[derive(Deserialize)]
struct Case {
    name: String,
    args: Vec<String>,
    files: BTreeMap<String, String>,
    env: BTreeMap<String, String>,
    code: i32,
    stdout: String,
    stderr: String,
    outputs: BTreeMap<String, String>,
}

#[test]
fn rust_port_matches_every_recorded_go_run() {
    let cases: Vec<Case> = serde_json::from_str(include_str!("../testdata/go-cli-cases.json")).expect("cases");
    assert_eq!(cases.len(), 142);
    let mut failures = Vec::new();
    for case in &cases {
        let dir = Scratch::new("case");
        let root = dir.0.to_string_lossy().into_owned();
        for (rel, content) in &case.files {
            dir.write(rel, content.as_bytes());
        }
        let args: Vec<String> = case.args.iter().map(|a| a.replace("$D", &root)).collect();
        let env: Vec<(&str, &str)> = case.env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let got = run(&args, &env, [0; 32]);
        let outputs: BTreeMap<String, String> = files(&dir.0)
            .into_iter()
            .filter(|f| !case.files.contains_key(f))
            .map(|f| {
                let data = String::from_utf8(dir.read(&f)).expect("utf8 output");
                (f, data)
            })
            .collect();
        let got = (got.code, got.stdout.replace(&root, "$D"), got.stderr.replace(&root, "$D"), outputs);
        let want = (case.code, case.stdout.clone(), case.stderr.clone(), case.outputs.clone());
        if got != want {
            failures.push(format!("{}:\n  got  {got:?}\n  want {want:?}", case.name));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}
