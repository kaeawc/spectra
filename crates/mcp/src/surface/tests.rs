use spectra_base::fs::{Fs, OsFs};

use super::*;

#[test]
fn schemas_are_one_file_per_tool_sorted_by_name() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas");
    let mut files: Vec<String> = OsFs.read_dir(&dir).expect("schemas dir").into_iter().map(|e| e.name).collect();
    files.sort();
    let want: Vec<String> = tool_names().iter().map(|n| format!("{n}.json")).collect();
    assert_eq!(files, want, "each schemas/<name>.json defines the tool <name>");
    let mut sorted = tool_names().to_vec();
    sorted.dedup();
    assert_eq!(sorted, tool_names(), "tool names are unique");
}

#[test]
fn darwin_only_tools_are_sorted_listed_and_gated() {
    let tools: Vec<&str> = DARWIN_ONLY_TOOLS.iter().map(|(t, _)| *t).collect();
    let mut sorted = tools.clone();
    sorted.sort_unstable();
    assert_eq!(tools, sorted, "DARWIN_ONLY_TOOLS is sorted by tool");
    for (tool, cmd) in DARWIN_ONLY_TOOLS {
        assert!(is_tool(tool), "{tool} is not in schemas/*.json");
        assert!(cmd.darwin_gate().is_some(), "{tool}: `spectra {}` runs off macOS; drop it from DARWIN_ONLY_TOOLS", cmd.name);
    }
}

#[test]
fn linux_lists_every_tool_but_the_macos_only_ones() {
    assert_eq!(tool_names_for(Kind::Darwin), tool_names());
    let linux = tool_names_for(Kind::Linux);
    let want: Vec<&String> = tool_names().iter().filter(|n| !["inspect_app", "timemachine", "updates"].contains(&n.as_str())).collect();
    assert_eq!(linux.iter().collect::<Vec<_>>(), want);
    let listed: Vec<serde_json::Value> = serde_json::from_str(tools_for(Kind::Linux).get()).expect("json");
    let names: Vec<&str> = listed.iter().map(|t| t["name"].as_str().expect("name")).collect();
    assert_eq!(names, linux.iter().map(String::as_str).collect::<Vec<_>>());
    // The schemas are Go's bytes: filtering keeps each one as it is.
    for (schema, name) in SCHEMAS.iter().zip(tool_names()) {
        if !darwin_only(name) {
            assert!(tools_for(Kind::Linux).get().contains(schema.trim_end()), "{name} changed when filtered");
        }
    }
}
