use super::*;

const SPEC: &[Arg] = &[
    Arg::new("pid", "PID", Ty::Int),
    Arg::new("roots", "Roots", Ty::Strs),
    Arg::new("max_cpu", "MaxCPU", Ty::PtrFloat),
    Arg::new("top", "Top", Ty::PtrInt),
    Arg::new("pids", "PIDs", Ty::Ints),
    Arg::new("deep", "Deep", Ty::Bool),
    Arg::new("name", "Name", Ty::Str),
];

fn raw(s: &str) -> Box<RawValue> {
    RawValue::from_string(s.to_string()).expect("valid JSON")
}

fn run(s: &str) -> Result<Args, String> {
    decode_args(Some(&raw(s)), SPEC)
}

#[test]
fn absent_empty_and_null_arguments_are_the_zero_struct() {
    let a = decode_args(None, SPEC).expect("absent");
    assert_eq!((a.int("pid"), a.string("name"), a.opt_int("top")), (0, String::new(), None));
    assert!(run("null").is_ok());
}

#[test]
fn fields_decode_as_go_does() {
    let a =
        run(r#"{"PID":7,"roots":["/a","/b"],"max_cpu":2.5,"top":3,"pids":[1,2],"deep":true,"name":"x","extra":1,"pid":9}"#).expect("ok");
    assert_eq!(a.int("pid"), 9, "the last duplicate wins, and keys fold case");
    assert_eq!(a.strings("roots"), ["/a", "/b"]);
    assert_eq!(a.opt_float("max_cpu"), Some(2.5));
    assert_eq!(a.opt_int("top"), Some(3));
    assert_eq!(a.ints("pids"), [1, 2]);
    assert!(a.bool("deep"));
    assert_eq!(a.string("name"), "x");
    let a = run(r#"{"top":3,"top":null,"roots":null,"name":null}"#).expect("ok");
    assert_eq!(a.opt_int("top"), None);
    assert!(a.strings("roots").is_empty());
}

#[test]
fn type_errors_name_the_field_and_report_the_first() {
    assert_eq!(
        run(r#"{"pid":"x"}"#).expect_err("string"),
        "invalid params: json: cannot unmarshal string into Go struct field .pid of type int"
    );
    assert_eq!(
        run(r#"{"pid":1.5}"#).expect_err("float"),
        "invalid params: json: cannot unmarshal number 1.5 into Go struct field .pid of type int"
    );
    assert_eq!(
        run(r#"{"deep":1,"pid":"x"}"#).expect_err("first"),
        "invalid params: json: cannot unmarshal number into Go struct field .deep of type bool"
    );
    assert_eq!(
        run(r#"{"roots":[1]}"#).expect_err("element"),
        "invalid params: json: cannot unmarshal number into Go struct field .roots of type string"
    );
    assert_eq!(
        run(r#"{"roots":"a"}"#).expect_err("not an array"),
        "invalid params: json: cannot unmarshal string into Go struct field .roots of type []string"
    );
    assert_eq!(
        run(r#"{"max_cpu":"a"}"#).expect_err("float"),
        "invalid params: json: cannot unmarshal string into Go struct field .max_cpu of type float64"
    );
    assert_eq!(
        run(r#"{"pids":[1,true]}"#).expect_err("int element"),
        "invalid params: json: cannot unmarshal bool into Go struct field .pids of type int"
    );
}

#[test]
fn a_non_object_names_the_whole_struct() {
    assert_eq!(
        run("[1]").expect_err("array"),
        r#"invalid params: json: cannot unmarshal array into Go value of type struct { PID int "json:\"pid\""; Roots []string "json:\"roots\""; MaxCPU *float64 "json:\"max_cpu\""; Top *int "json:\"top\""; PIDs []int "json:\"pids\""; Deep bool "json:\"deep\""; Name string "json:\"name\"" }"#
    );
    assert_eq!(
        decode_args(Some(&raw("5")), &[]).expect_err("number"),
        "invalid params: json: cannot unmarshal number into Go value of type struct {}"
    );
}
