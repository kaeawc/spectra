//! A catalog of inspectable components grouped by namespace, their watchable attributes and how
//! safe their operations are to invoke (Go's `internal/appinspect`). The JVM's MBean catalog is
//! the first user; any runtime that can describe its components fits.

use std::collections::BTreeMap;

use serde::Serialize;
use spectra_base::gojson;

/// An operation's impact, as JMX reports it (`MBeanOperationInfo.INFO` and friends).
pub const OPERATION_IMPACT_INFO: i64 = 0;
pub const OPERATION_IMPACT_ACTION: i64 = 1;
pub const OPERATION_IMPACT_ACTION_INFO: i64 = 2;
pub const OPERATION_IMPACT_UNKNOWN: i64 = 3;

/// A component a runtime exposes for inspection.
pub trait ComponentDescriptor {
    fn inspect_id(&self) -> String;
    fn inspect_group(&self) -> String;
    fn inspect_kind(&self) -> String;
    fn inspect_attributes(&self) -> Vec<Attribute>;
    fn inspect_operations(&self) -> Vec<Operation>;
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Catalog {
    pub groups: Vec<Group>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Group {
    pub name: String,
    pub components: Vec<Component>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Component {
    pub id: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub kind: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub attributes: Vec<Attribute>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub operations: Vec<Operation>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Attribute {
    pub name: String,
    #[serde(rename = "type", skip_serializing_if = "gojson::is_empty")]
    pub type_name: String,
    pub readable: bool,
    pub writable: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Operation {
    pub name: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub return_type: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub impact: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub parameters: Vec<Parameter>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Parameter {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub name: String,
    #[serde(rename = "type", skip_serializing_if = "gojson::is_empty")]
    pub type_name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct WatchSpec {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub name: String,
    pub component: String,
    pub attribute: String,
    #[serde(rename = "type", skip_serializing_if = "gojson::is_empty")]
    pub type_name: String,
}

/// Names a watched attribute from its group and attribute name.
pub type WatchNameFn<'a> = &'a dyn Fn(&str, &str) -> String;

/// How [`watchable_attributes_with_options`] picks and names attributes; `None` uses
/// [`is_scalar_metric_type`] and [`default_watch_name`].
#[derive(Default)]
pub struct WatchOptions<'a> {
    pub is_metric_type: Option<&'a dyn Fn(&str) -> bool>,
    pub watch_name: Option<WatchNameFn<'a>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct OperationSafety {
    pub invokable: bool,
    pub level: String,
    pub reason: String,
}

/// Groups `components` by group name (sorted), each group's components by ID, and each
/// component's attributes and operations by name.
pub fn build_catalog(components: &[&dyn ComponentDescriptor]) -> Catalog {
    let mut by_group: BTreeMap<String, Vec<Component>> = BTreeMap::new();
    for desc in components {
        let component = Component {
            id: desc.inspect_id(),
            kind: desc.inspect_kind(),
            attributes: sorted_attributes(desc.inspect_attributes()),
            operations: sorted_operations(desc.inspect_operations()),
        };
        by_group.entry(desc.inspect_group()).or_default().push(component);
    }
    let groups = by_group
        .into_iter()
        .map(|(name, mut components)| {
            components.sort_by(|a, b| a.id.cmp(&b.id));
            Group { name, components }
        })
        .collect();
    Catalog { groups }
}

/// The readable scalar attributes of `components`, by component and attribute.
pub fn watchable_attributes(components: &[&dyn ComponentDescriptor]) -> Vec<WatchSpec> {
    watchable_attributes_with_options(components, &WatchOptions::default())
}

pub fn watchable_attributes_with_options(components: &[&dyn ComponentDescriptor], opts: &WatchOptions<'_>) -> Vec<WatchSpec> {
    let is_metric = |t: &str| opts.is_metric_type.map_or_else(|| is_scalar_metric_type(t), |f| f(t));
    let name_of = |g: &str, a: &str| opts.watch_name.map_or_else(|| default_watch_name(g, a), |f| f(g, a));
    let mut specs = Vec::new();
    for component in components {
        for attr in component.inspect_attributes() {
            if !attr.readable || !is_metric(&attr.type_name) {
                continue;
            }
            specs.push(WatchSpec {
                name: name_of(&component.inspect_group(), &attr.name),
                component: component.inspect_id(),
                attribute: attr.name,
                type_name: attr.type_name,
            });
        }
    }
    specs.sort_by(|a, b| a.component.cmp(&b.component).then_with(|| a.attribute.cmp(&b.attribute)));
    specs
}

/// Whether `op` may be invoked without arguments, and at what risk.
pub fn operation_safety_for(op: &Operation) -> OperationSafety {
    let safety = |invokable: bool, level: &str, reason: &str| OperationSafety { invokable, level: level.into(), reason: reason.into() };
    if !op.parameters.is_empty() {
        return safety(false, "blocked", "operation requires parameters");
    }
    match op.impact {
        OPERATION_IMPACT_INFO => safety(true, "read", "zero-argument informational operation"),
        OPERATION_IMPACT_ACTION => safety(true, "mutating", "zero-argument action operation"),
        OPERATION_IMPACT_ACTION_INFO => safety(true, "mutating", "zero-argument action with informational return"),
        _ => safety(true, "unknown", "zero-argument operation with unknown impact"),
    }
}

/// Whether an attribute of this type is a number or a boolean worth sampling.
pub fn is_scalar_metric_type(type_name: &str) -> bool {
    matches!(
        type_name,
        "byte"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "java.lang.Byte"
            | "java.lang.Short"
            | "java.lang.Integer"
            | "java.lang.Long"
            | "java.lang.Float"
            | "java.lang.Double"
            | "boolean"
            | "java.lang.Boolean"
    )
}

/// `<group>.<attribute>` sanitized; an empty group is `component`.
pub fn default_watch_name(group: &str, attribute: &str) -> String {
    let group = if group.is_empty() { "component" } else { group };
    sanitize_name(&format!("{group}.{attribute}"))
}

/// Lowercase ASCII letters and digits, every other run of characters one `-`, trimmed of `-`.
pub fn sanitize_name(input: &str) -> String {
    let mut b = String::with_capacity(input.len());
    let mut last_dash = false;
    for c in input.chars() {
        // Go's unicode.ToLower maps U+0130 to a plain 'i'; Rust's lowercase adds a combining dot.
        let r = if c == '\u{130}' { 'i' } else { c.to_lowercase().next().unwrap_or(c) };
        if r.is_ascii_lowercase() || r.is_ascii_digit() {
            b.push(r);
            last_dash = false;
        } else if !last_dash {
            b.push('-');
            last_dash = true;
        }
    }
    b.trim_matches('-').to_string()
}

fn sorted_attributes(mut attrs: Vec<Attribute>) -> Vec<Attribute> {
    attrs.sort_by(|a, b| a.name.cmp(&b.name));
    attrs
}

fn sorted_operations(mut ops: Vec<Operation>) -> Vec<Operation> {
    ops.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.parameters.len().cmp(&b.parameters.len())));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        id: &'static str,
        group: &'static str,
        kind: &'static str,
        attributes: Vec<Attribute>,
        operations: Vec<Operation>,
    }

    impl ComponentDescriptor for Fake {
        fn inspect_id(&self) -> String {
            self.id.into()
        }
        fn inspect_group(&self) -> String {
            self.group.into()
        }
        fn inspect_kind(&self) -> String {
            self.kind.into()
        }
        fn inspect_attributes(&self) -> Vec<Attribute> {
            self.attributes.clone()
        }
        fn inspect_operations(&self) -> Vec<Operation> {
            self.operations.clone()
        }
    }

    fn attr(name: &str, type_name: &str, readable: bool) -> Attribute {
        Attribute { name: name.into(), type_name: type_name.into(), readable, writable: false }
    }

    // Go: TestBuildCatalogGroupsAnyComponentDescriptor.
    #[test]
    fn build_catalog_groups_any_component_descriptor() {
        let a = Fake { id: "swift.scene.lifecycle", group: "swift", kind: "runtime", ..Fake::default() };
        let b = Fake { id: "java.lang:type=Memory", group: "java.lang", kind: "mbean", ..Fake::default() };
        let c = Fake {
            id: "java.lang:type=Threading",
            group: "java.lang",
            kind: "mbean",
            attributes: vec![attr("ThreadCount", "", false), attr("DaemonThreadCount", "", false)],
            ..Fake::default()
        };
        let got = build_catalog(&[&a, &b, &c]);
        let names: Vec<&str> = got.groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, ["java.lang", "swift"]);
        assert_eq!(got.groups[0].components[1].attributes[0].name, "DaemonThreadCount", "attributes sorted");
        let json = String::from_utf8(gojson::to_vec(&got.groups[1]).expect("json")).expect("utf8");
        assert_eq!(json, r#"{"name":"swift","components":[{"id":"swift.scene.lifecycle","kind":"runtime"}]}"#);
    }

    // Go: TestWatchableAttributesKeepsReadableScalarsAcrossComponents.
    #[test]
    fn watchable_attributes_keeps_readable_scalars() {
        let c = Fake {
            id: "java.lang:type=Threading",
            group: "java.lang",
            attributes: vec![
                attr("ThreadCount", "int", true),
                attr("ThreadIds", "[J", true),
                attr("PeakThreadCount", "java.lang.Integer", false),
                attr("Verbose", "boolean", true),
            ],
            ..Fake::default()
        };
        let got = watchable_attributes(&[&c]);
        let names: Vec<&str> = got.iter().map(|w| w.name.as_str()).collect();
        assert_eq!(names, ["java-lang-threadcount", "java-lang-verbose"]);
    }

    // Go: TestWatchableAttributesAcceptsArchitectureSpecificTypeClassifier.
    #[test]
    fn watchable_attributes_accepts_custom_classifier() {
        let c = Fake {
            id: "electron.process",
            group: "electron",
            attributes: vec![attr("RSS", "number", true), attr("Command", "string", true)],
            ..Fake::default()
        };
        let is_metric = |t: &str| t == "number";
        let watch_name = |g: &str, a: &str| format!("{g}.{a}");
        let got =
            watchable_attributes_with_options(&[&c], &WatchOptions { is_metric_type: Some(&is_metric), watch_name: Some(&watch_name) });
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].name.as_str(), got[0].component.as_str()), ("electron.RSS", "electron.process"));
    }

    // Go: TestOperationSafetyClassifiesZeroArgAndParameterizedOps.
    #[test]
    fn operation_safety_classifies_ops() {
        let gc = operation_safety_for(&Operation { name: "gc".into(), impact: OPERATION_IMPACT_ACTION, ..Operation::default() });
        assert!(gc.invokable && gc.level == "mutating");
        let find = operation_safety_for(&Operation {
            name: "find".into(),
            parameters: vec![Parameter { type_name: "java.lang.String".into(), ..Parameter::default() }],
            ..Operation::default()
        });
        assert!(!find.invokable && find.level == "blocked");
        assert_eq!(operation_safety_for(&Operation { impact: OPERATION_IMPACT_UNKNOWN, ..Operation::default() }).level, "unknown");
        assert_eq!(operation_safety_for(&Operation::default()).level, "read");
    }

    #[test]
    fn sanitize_name_matches_go() {
        assert_eq!(sanitize_name("--Java.Lang::Type=Memory--"), "java-lang-type-memory");
        assert_eq!(sanitize_name("İd"), "id");
        assert_eq!(default_watch_name("", "X"), "component-x");
    }
}
