//! The text/template subset (decision 3): rendering, Go's `fmt` formatting, and the constructs
//! refused at parse time. Expected texts are what Go's text/template prints (the cross-check
//! replays more of them through rule files).

use std::collections::BTreeMap;

use crate::rules::data::Data;
use crate::rules::printf::sprintf;
use crate::rules::template::Template;

fn data() -> Data {
    let mut item = BTreeMap::new();
    item.insert("pid".to_string(), Data::Int(101));
    item.insert("rss_kib".to_string(), Data::Int64(9_437_184));
    item.insert("cpu_pct".to_string(), Data::Double(12.5));
    item.insert("command".to_string(), Data::str("java"));
    item.insert("ports".to_string(), Data::List(vec![Data::Int(8080), Data::Int(8443)], "int"));
    item.insert("props".to_string(), Data::Map(BTreeMap::from([("user.dir".to_string(), Data::str("/w"))]), "string"));
    item.insert("gc".to_string(), Data::Null);
    item.insert("raw".to_string(), Data::Opaque("netstate.State"));
    let mut top = BTreeMap::new();
    top.insert("item".to_string(), Data::Map(item, "interface {}"));
    top.insert("ram".to_string(), Data::Uint(8192));
    top.insert("list".to_string(), Data::List(vec![Data::str("a"), Data::str("b")], "string"));
    top.insert("empty".to_string(), Data::List(Vec::new(), "interface {}"));
    Data::Map(top, "interface {}")
}

fn render(src: &str) -> Option<String> {
    Template::parse("message", src).expect("parse").execute(&data())
}

#[test]
fn renders_fields_and_printf() {
    let cases = [
        ("{{ .item.pid }} {{ .item.command }}", "101 java"),
        (
            "{{ printf \"%s uses %d KiB (%.1f%% cpu) ports=%v\" .item.command .item.rss_kib .item.cpu_pct .item.ports }}",
            "java uses 9437184 KiB (12.5% cpu) ports=[8080 8443]",
        ),
        ("{{ .item.ports }} {{ .list }} {{ .item.props }}", "[8080 8443] [a b] map[user.dir:/w]"),
        ("{{ .nope }}|{{ .item.gc }}|{{ printf \"%v\" .nope }}|{{ .item.props.missing }}", "<no value>|<no value>|<nil>|"),
        ("{{ index .item.props \"user.dir\" }}{{ index .list 1 }}", "/wb"),
        ("{{ len .list }} {{ len .item.command }} {{ len .item.props }}", "2 4 1"),
        ("{{ if .item.gc }}gc{{ else if .item.ports }}ports{{ else }}none{{ end }}", "ports"),
        ("{{ with .item }}{{ .pid }}{{ end }}{{ with .item.gc }}x{{ else }}nil{{ end }}", "101nil"),
        ("{{ range .list }}[{{ . }}]{{ end }}{{ range .empty }}x{{ else }}empty{{ end }}", "[a][b]empty"),
        ("a  {{- \" b \" -}}  c", "a b c"),
        ("{{/* gone */}}x {{- /* also */ -}} y", "xy"),
        (
            "{{ eq .item.pid 101 }} {{ ne .item.pid 1 }} {{ lt .ram 9000 }} {{ ge .ram 8192 }} {{ eq .item.command \"java\" \"x\" }}",
            "true true true true true",
        ),
        ("{{ and .list .empty }}|{{ or .empty .list }}|{{ not .empty }}", "[]|[a b]|true"),
        ("{{ .item.pid | printf \"%05d\" }} {{ (index .list 0) }}", "00101 a"),
        ("{{ printf \"%x %X %o %b %c %q %t\" 255 255 8 5 65 \"q\" true }}", "ff FF 10 101 A \"q\" true"),
        ("{{ printf \"%e %g %.3g %v %v %v\" 1234.5 0.0001 3.33333 1e6 100000.0 2.5 }}", "1.234500e+03 0.0001 3.33 1e+06 100000 2.5"),
        ("{{ printf \"%-5s|%5s|%.2s|%+d|% d\" \"ab\" \"ab\" \"abc\" 5 5 }}", "ab   |   ab|ab|+5| 5"),
        ("{{ printf \"%d %s\" \"x\" 1 }}", "%!d(string=x) %!s(int=1)"),
        ("{{ printf \"%d\" }} {{ printf \"%d\" 1 2 }}", "%!d(MISSING) 1%!(EXTRA int=2)"),
    ];
    for (src, want) in cases {
        assert_eq!(render(src).as_deref(), Some(want), "{src}");
    }
}

#[test]
fn execution_errors_render_nothing() {
    // Go's renderer prints "" when Execute fails.
    for src in [
        "{{ .item.gc.ygc }}",
        "{{ .item.pid.x }}",
        "{{ .item.raw }}",
        "{{ .item.raw.VPNActive }}",
        "{{ index .list 5 }}",
        "{{ lt .item.command 1 }}",
        "{{ eq .list .list }}",
        "{{ len .item.pid }}",
    ] {
        assert_eq!(render(src), None, "{src}");
    }
}

#[test]
fn unsupported_constructs_are_parse_errors_that_name_them() {
    let cases = [
        ("{{ $x := .item }}", "template variables ($x) are not supported by this build"),
        ("{{ range $i, $e := .list }}{{ end }}", "template variables ($x) are not supported by this build"),
        ("{{ define \"t\" }}x{{ end }}", "{{define}} is not supported by this build"),
        ("{{ template \"t\" }}", "{{template}} is not supported by this build"),
        ("{{ block \"t\" . }}x{{ end }}", "{{block}} is not supported by this build"),
        ("{{ range .list }}{{ break }}{{ end }}", "{{break}} is not supported by this build"),
        ("{{ html .x }}", "function \"html\" is not supported by this build"),
        ("{{ println .x }}", "function \"println\" is not supported by this build"),
        ("{{ foo .x }}", "function \"foo\" not defined"),
        ("{{ .x ", "unclosed action"),
        ("{{ end }}", "unexpected {{end}}"),
        ("{{ if .x }}yes", "unexpected EOF"),
    ];
    for (src, want) in cases {
        let err = Template::parse("message", src).expect_err(src);
        assert!(err.starts_with("template: message:1: ") && err.ends_with(want), "{src}: {err}");
    }
}

#[test]
fn sprintf_matches_go() {
    let cases: [(&str, Vec<Data>, &str); 6] = [
        ("%v|%v|%v", vec![Data::Null, Data::Bool(false), Data::Uint(7)], "<nil>|false|7"),
        ("%6.2f|%-8.3f|%08.3f", vec![Data::Double(3.33333), Data::Double(2.0), Data::Double(-1.5)], "  3.33|2.000   |-001.500"),
        ("%s", vec![Data::strings(&["a".into(), "b".into()])], "[a b]"),
        ("%d", vec![Data::List(vec![Data::Int(1), Data::str("x")], "interface {}")], "[1 %!d(string=x)]"),
        ("100%%", vec![], "100%"),
        ("%", vec![], "%!(NOVERB)"),
    ];
    for (f, args, want) in cases {
        assert_eq!(sprintf(f, &args).as_deref(), Some(want), "{f}");
    }
    assert_eq!(sprintf("%v", &[Data::Opaque("netstate.State")]), None, "raw structs cannot be printed");
}
