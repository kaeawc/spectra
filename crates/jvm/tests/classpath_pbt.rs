//! java launch arguments and thread-dump frames: class paths come out in order, parsing stops
//! at the main class, and frame classes never carry loader prefixes.

use spectra_jvm::jvm::classpath::{self, LaunchClassPath};
use tear_pbt::prelude::*;

fn arg() -> Gen<String> {
    gens::constant_from([
        "-Xmx1g",
        "-cp",
        "-classpath",
        "--class-path",
        "--class-path=a:b",
        "-jar",
        "-m",
        "--module",
        "--module=x",
        "@args",
        "-p",
        "--add-modules",
        "com.Main",
        "app.jar",
        "a:b",
        "/x:/y::",
        "-Dk=v",
        "",
    ])
    .map(String::from)
}

fn argv() -> Gen<Vec<String>> {
    gens::tuple((
        gens::constant_from(["java", "/usr/bin/java", "javaw.exe", "idea", "/opt/jb/bin/idea64"]).map(String::from),
        gens::vec(arg(), 0..=6),
    ))
    .map(|(a0, rest)| std::iter::once(a0).chain(rest).collect())
}

#[tear_pbt::test]
fn parsing_never_panics_and_keeps_its_invariants() {
    property(gens::frequency([(5, argv()), (1, gens::constant(Vec::new()))]), |cx, argv| {
        let l: LaunchClassPath = classpath::parse_launch_args(&argv);
        cx.collect(if l.unknown {
            "unknown"
        } else if l.explicit {
            "explicit"
        } else {
            "implicit"
        });
        prop_assert!(l.class_path.iter().all(|e| !e.is_empty() && e == e.trim() && !e.contains(':')));
        if !l.jar.is_empty() {
            prop_assert!(l.explicit && l.class_path.is_empty() && !l.unknown);
        }
        if argv.is_empty() {
            prop_assert!(l.unknown);
        }
        if !l.explicit && !l.unknown {
            prop_assert!(l.class_path.is_empty() && l.jar.is_empty());
        }
        let _ = l.needs_cwd();
    })
    .check();
}

#[tear_pbt::test]
fn an_explicit_class_path_before_the_main_class_is_split_on_colons() {
    property(
        (
            gens::vec(gens::constant_from(["a", "/b", "c.jar", "d/*", ""]), 0..=4),
            gens::constant_from(["-cp", "-classpath", "--class-path"]),
            gens::vec(gens::constant_from(["-Xmx1g", "-Dk=v"]), 0..=2),
        ),
        |_cx, (parts, flag, opts)| {
            let joined = parts.join(":");
            let mut argv: Vec<String> = vec!["java".into()];
            argv.extend(opts.iter().map(|s| (*s).to_string()));
            argv.extend([flag.to_string(), joined, "com.Main".into(), "-cp".into(), "ignored".into()]);
            let l = classpath::parse_launch_args(&argv);
            let want: Vec<String> = parts.iter().filter(|p| !p.is_empty()).map(|p| (*p).to_string()).collect();
            prop_assert_eq!(l.class_path.clone(), want);
            prop_assert!(l.explicit && !l.unknown);
            prop_assert_eq!(l.needs_cwd(), l.class_path.iter().any(|e| !e.starts_with('/')));
        },
    )
    .check();
}

#[tear_pbt::test]
fn frame_classes_drop_loader_prefixes_and_hidden_classes() {
    property(
        (
            gens::constant_from(["", "app//", "jdk.internal.loader.ClassLoaders$AppClassLoader@1b/", "java.base@21/"]),
            gens::constant_from(["com.x.Foo", "com.x.Foo$Bar", "a.B"]),
            gens::constant_from(["", "$$Lambda/0x1234", "/0x0000"]),
        ),
        |_cx, (loader, class, hidden)| {
            let frame = format!("at {loader}{class}{hidden}.run(Foo.java:12)");
            let got = classpath::frame_class(&frame);
            if hidden.is_empty() {
                prop_assert_eq!(got.clone(), Some(class.to_string()), "{frame}");
                prop_assert_eq!(classpath::class_resource(class), format!("{}.class", class.replace('.', "/")));
            } else {
                prop_assert_eq!(got, None, "{frame}");
            }
        },
    )
    .check();
}

#[tear_pbt::test]
fn frame_class_never_panics_on_arbitrary_text() {
    property(
        gens::string_of(gens::constant_from(['a', '.', '/', '@', '$', ' ', '(', ')', '0', 'x', 'a', 't', '\t', '\u{e9}']), 0..=16),
        |_cx, s| {
            if let Some(c) = classpath::frame_class(&s) {
                prop_assert!(!c.is_empty() && !c.starts_with('.') && !c.contains(char::is_whitespace), "{c:?}");
            }
        },
    )
    .check();
}
