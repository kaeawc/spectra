//! Error texts and values Go 1.26.6's `json.Unmarshal` gives for the same inputs into the agent's
//! types (recorded with a copy of them).

use super::*;

fn enc<T: serde::Serialize>(v: &T) -> String {
    String::from_utf8(spectra_base::gojson::to_vec(v).expect("json")).expect("utf8")
}

#[test]
fn mbeans_errors_match_go() {
    for (input, want) in [
        ("", "unexpected end of JSON input"),
        ("nope", "invalid character 'o' in literal null (expecting 'u')"),
        ("[]", "json: cannot unmarshal array into Go value of type jvm.MBeansResult"),
        ("\"x\"", "json: cannot unmarshal string into Go value of type jvm.MBeansResult"),
        (r#"{"mbeans":5}"#, "json: cannot unmarshal number into Go struct field MBeansResult.mbeans of type []jvm.MBean"),
        (r#"{"mbeans":[5]}"#, "json: cannot unmarshal number into Go struct field MBeansResult.mbeans of type jvm.MBean"),
        (r#"{"mbeans":[{"name":5}]}"#, "json: cannot unmarshal number into Go struct field MBean.mbeans.name of type string"),
        (
            r#"{"mbeans":[{"attributes":[5]}]}"#,
            "json: cannot unmarshal number into Go struct field MBean.mbeans.attributes of type jvm.MBeanAttribute",
        ),
        (
            r#"{"mbeans":[{"attributes":[{"readable":"y"}]}]}"#,
            "json: cannot unmarshal string into Go struct field MBeanAttribute.mbeans.attributes.readable of type bool",
        ),
        (
            r#"{"mbeans":[{"operations":[{"impact":1.5}]}]}"#,
            "json: cannot unmarshal number 1.5 into Go struct field MBeanOperation.mbeans.operations.impact of type int",
        ),
        (
            r#"{"mbeans":[{"operations":[{"parameters":[{"type":true}]}]}]}"#,
            "json: cannot unmarshal bool into Go struct field MBeanParameter.mbeans.operations.parameters.type of type string",
        ),
        (r#"{"mbeans":[{"name":"a"},{"name":"b"}]} x"#, "invalid character 'x' after top-level value"),
    ] {
        assert_eq!(mbeans(input.as_bytes()), Err(format!("decode agent response: {want}")), "{input}");
    }
}

#[test]
fn mbeans_values_match_go() {
    for (input, want) in [
        ("null", r#"{"mbeans":null}"#),
        ("{}", r#"{"mbeans":null}"#),
        (r#"{"MBEANS":[{"NAME":"a","Class":"c"}],"extra":1}"#, r#"{"mbeans":[{"name":"a","class":"c"}]}"#),
        (r#"{"mbeans":[{"name":"a","class":"x"}],"mbeans":[{"name":"b"}]}"#, r#"{"mbeans":[{"name":"b","class":"x"}]}"#),
    ] {
        assert_eq!(enc(&mbeans(input.as_bytes()).expect(input)), want, "{input}");
    }
}

#[test]
fn probes_errors_match_go() {
    for (input, want) in [
        (
            r#"{"runtime":5}"#,
            "json: cannot unmarshal number into Go struct field AgentProbes.runtime of type struct { AvailableProcessors int \"json:\\\"available_processors\\\"\"; FreeMemory int64 \"json:\\\"free_memory\\\"\"; TotalMemory int64 \"json:\\\"total_memory\\\"\"; MaxMemory int64 \"json:\\\"max_memory\\\"\" }",
        ),
        (r#"{"runtime":{"free_memory":"x"}}"#, "json: cannot unmarshal string into Go struct field .runtime.free_memory of type int64"),
        (r#"{"threads":{"live":1e3}}"#, "json: cannot unmarshal number 1e3 into Go struct field .threads.live of type int"),
        (
            r#"{"threads":[]}"#,
            "json: cannot unmarshal array into Go struct field AgentProbes.threads of type struct { Live int \"json:\\\"live\\\"\" }",
        ),
        (
            r#"{"counters":[{"value":1e400}]}"#,
            "json: cannot unmarshal number 1e400 into Go struct field AgentCounter.counters.value of type float64",
        ),
        (r#"{"counters":[{"name":7}]}"#, "json: cannot unmarshal number into Go struct field AgentCounter.counters.name of type string"),
        (
            r#"{"workflows":[{"counters":[5]}]}"#,
            "json: cannot unmarshal number into Go struct field WorkflowProbe.workflows.counters of type jvm.AgentCounter",
        ),
        (
            r#"{"workflows":[{"counters":[{"error":false}]}]}"#,
            "json: cannot unmarshal bool into Go struct field AgentCounter.workflows.counters.error of type string",
        ),
    ] {
        assert_eq!(probes(input.as_bytes()), Err(format!("decode agent response: {want}")), "{input}");
    }
}

#[test]
fn probe_values_keep_any_as_go_float64() {
    let input = r#"{"runtime":{"available_processors":8,"free_memory":1,"total_memory":2,"max_memory":3},"threads":{"live":4},"counters":[{"name":"heap","mbean":"m","attribute":"a","value":{"b":[1,2.5,"s",null,true],"a":1234567}}]}"#;
    assert_eq!(
        enc(&probes(input.as_bytes()).expect("probes")),
        r#"{"runtime":{"available_processors":8,"free_memory":1,"total_memory":2,"max_memory":3},"threads":{"live":4},"counters":[{"name":"heap","mbean":"m","attribute":"a","value":{"a":1234567,"b":[1,2.5,"s",null,true]}}]}"#
    );
}

#[test]
fn attribute_and_invocation_values_match_go() {
    for (input, want) in [
        (
            r#"{"mbean":"m","attribute":"a","type":"long","value":12345678901234567890}"#,
            r#"{"mbean":"m","attribute":"a","type":"long","value":12345678901234567000}"#,
        ),
        (r#"{"mbean":"m","attribute":"a","value":null}"#, r#"{"mbean":"m","attribute":"a"}"#),
        (r#"{"mbean":"m","attribute":"a","value":0.000001}"#, r#"{"mbean":"m","attribute":"a","value":0.000001}"#),
        (r#"{"mbean":"m","attribute":"a","value":1e21}"#, r#"{"mbean":"m","attribute":"a","value":1e+21}"#),
    ] {
        assert_eq!(enc(&attribute_value(input.as_bytes()).expect(input)), want, "{input}");
    }
    assert_eq!(
        enc(&invocation(br#"{"mbean":"m","operation":"gc","type":"null"}"#).expect("invoke")),
        r#"{"mbean":"m","operation":"gc","type":"null"}"#
    );
    assert_eq!(
        invocation(br#"{"mbean":["x"]}"#),
        Err("decode agent response: json: cannot unmarshal array into Go struct field MBeanInvocation.mbean of type string".into())
    );
}
