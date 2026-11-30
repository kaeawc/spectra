use super::*;
use crate::params::{self, decode};

fn get(raw: &str, complete: bool) -> Result<String, RpcError> {
    let fields = decode("prompts/get", "GetPromptParams", raw, params::GET_PROMPT).expect("params");
    super::get(&fields, complete).map(|r| r.get().to_string())
}

#[test]
fn prompts_are_listed_by_name() {
    let names: Vec<&str> = PROMPTS.iter().map(|p| p.name).collect();
    assert_eq!(names, ["baseline-diff-review", "incident-triage", "jvm-memory-debug"]);
    let fields = decode("prompts/list", "ListPromptsParams", "{}", params::LIST).expect("params");
    let listed = list(&fields).expect("list");
    assert!(listed.get().starts_with(
        r#"{"ttlMs":0,"cacheScope":"public","prompts":[{"arguments":[{"name":"id_a","description":"Baseline snapshot ID.","required":true}"#
    ));
    assert!(!listed.get().contains("instructions"));
}

#[test]
fn arguments_follow_the_instruction_as_indented_json() {
    let text = get(r#"{"name":"jvm-memory-debug","arguments":{"pid":"20","a":"<&>"}}"#, false).expect("get");
    assert!(text.contains(r#"Context:\n{\n  \"a\": \"\\u003c\\u0026\\u003e\",\n  \"pid\": \"20\"\n}"#), "{text}");
    assert!(get(r#"{"name":"jvm-memory-debug"}"#, false).expect("get").contains(r#"Context:\nnull"#));
    assert!(get(r#"{"name":"jvm-memory-debug","arguments":{}}"#, false).expect("get").contains(r#"Context:\n{}"#));
    assert!(get(r#"{"name":"incident-triage"}"#, true).expect("get").ends_with(r#""resultType":"complete"}"#));
}

#[test]
fn an_unknown_prompt_is_named() {
    let e = get(r#"{"name":"Incident-Triage"}"#, false).expect_err("unknown");
    assert_eq!((e.code, e.message.as_str()), (-32602, r#"unknown prompt "Incident-Triage""#));
}
