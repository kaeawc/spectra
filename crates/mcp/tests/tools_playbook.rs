//! Replays the `tool-playbook-*` cases of `contract/cases/mcp/` (`internal/mcp/contract_triage_test.go`):
//! the built-in diagnostic playbooks, listed and fetched, and the arguments that are refused.
//! The catalog needs no host, so the replay runs on the recording's clock alone.

mod common;

use common::{assert_case, fixture_ctx, tool_cases};
use spectra_base::hostos::Kind;

#[test]
fn playbook_tool_matches_go() {
    let cases = tool_cases("playbook");
    let names: Vec<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["tool-playbook-catalog"]);
    for case in &cases {
        assert_case(case, spectra_mcp::tools::registry(fixture_ctx(case, Kind::Linux)));
    }
}
