use super::*;

fn raw(s: &str) -> Box<RawValue> {
    RawValue::from_string(s.to_string()).expect("valid JSON")
}

#[test]
fn flamegraph_ext_follows_the_final_path_element() {
    assert_eq!(flamegraph_ext(""), ".html");
    assert_eq!(flamegraph_ext("/tmp/out.HTML"), ".html");
    assert_eq!(flamegraph_ext("/tmp/out.folded"), ".folded");
    assert_eq!(flamegraph_ext("/tmp/.svg"), ".svg");
    assert_eq!(flamegraph_ext("/tmp/dir.html/out"), "");
    assert_eq!(flamegraph_ext("out.exe"), "");
    assert_eq!(flamegraph_ext("/tmp/out.tar.txt"), ".txt");
}

#[test]
fn params_report_go_type_errors_by_struct_name() {
    assert_eq!(
        params(Some(&raw(r#"{"pid":"x"}"#))).expect_err("pid"),
        "invalid params: json: cannot unmarshal string into Go struct field jvmParams.pid of type int"
    );
    assert_eq!(
        params(Some(&raw(r#"{"auto_attach":"no"}"#))).expect_err("auto_attach"),
        "invalid params: json: cannot unmarshal string into Go struct field jvmParams.auto_attach of type bool"
    );
    assert_eq!(
        params(Some(&raw("[1]"))).expect_err("array"),
        "invalid params: json: cannot unmarshal array into Go value of type mcp.jvmParams"
    );
    let p = params(Some(&raw(r#"{"Operation":"probe","PID":7,"auto_attach":false,"include_raw":true}"#))).expect("params");
    assert_eq!((p.operation.as_str(), p.pid, p.auto_attach, p.include_raw), ("probe", 7, Some(false), true));
    assert_eq!(params(Some(&raw(r#"{"auto_attach":false,"auto_attach":null}"#))).expect("params").auto_attach, None);
    assert_eq!(params(None).expect("none").pid, 0);
}
