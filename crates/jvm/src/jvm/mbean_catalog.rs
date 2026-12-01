//! The agent's MBeans as an [`appinspect`] catalog (Go's `mbean_catalog.go`): grouped by JMX
//! domain, their watchable scalar attributes, and how safe each operation is to invoke.

use spectra_macos::appinspect::{self, Attribute, Catalog, ComponentDescriptor, Operation, OperationSafety, Parameter, WatchSpec};

use super::agent::client::{MBean, MBeanOperation, MBeansResult};

/// Go's `MBeanDomainName`: the object name's domain, before the first `:`.
pub fn mbean_domain_name(object_name: &str) -> &str {
    match object_name.find(':') {
        Some(i) if i > 0 => &object_name[..i],
        _ => object_name,
    }
}

fn inspect_operation(op: &MBeanOperation) -> Operation {
    Operation {
        name: op.name.clone(),
        return_type: op.return_type.clone(),
        impact: op.impact,
        parameters: op.parameters.iter().flatten().map(|p| Parameter { name: p.name.clone(), type_name: p.param_type.clone() }).collect(),
    }
}

impl ComponentDescriptor for MBean {
    fn inspect_id(&self) -> String {
        self.name.clone()
    }

    fn inspect_group(&self) -> String {
        mbean_domain_name(&self.name).to_string()
    }

    fn inspect_kind(&self) -> String {
        "mbean".into()
    }

    fn inspect_attributes(&self) -> Vec<Attribute> {
        self.attributes
            .iter()
            .flatten()
            .map(|a| Attribute { name: a.name.clone(), type_name: a.attr_type.clone(), readable: a.readable, writable: a.writable })
            .collect()
    }

    fn inspect_operations(&self) -> Vec<Operation> {
        self.operations.iter().flatten().map(inspect_operation).collect()
    }
}

fn descriptors(result: &MBeansResult) -> Vec<&dyn ComponentDescriptor> {
    result.mbeans.iter().flatten().map(|m| m as &dyn ComponentDescriptor).collect()
}

/// Go's `CatalogMBeans`.
pub fn catalog_mbeans(result: &MBeansResult) -> Catalog {
    appinspect::build_catalog(&descriptors(result))
}

/// Go's `WatchableMBeanAttributes`.
pub fn watchable_mbean_attributes(result: &MBeansResult) -> Vec<WatchSpec> {
    appinspect::watchable_attributes(&descriptors(result))
}

/// Go's `OperationSafety`.
pub fn operation_safety(op: &MBeanOperation) -> OperationSafety {
    appinspect::operation_safety_for(&inspect_operation(op))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jvm::agent::client::{MBeanAttribute, MBeanParameter};

    fn attr(name: &str, t: &str, readable: bool) -> MBeanAttribute {
        MBeanAttribute { name: name.into(), attr_type: t.into(), readable, writable: false }
    }

    #[test]
    fn catalog_groups_and_sorts_by_domain() {
        let got = catalog_mbeans(&MBeansResult {
            mbeans: Some(vec![
                MBean {
                    name: "java.lang:type=Threading".into(),
                    attributes: Some(vec![attr("ThreadCount", "", false), attr("DaemonThreadCount", "", false)]),
                    ..MBean::default()
                },
                MBean {
                    name: "com.example:name=Cache".into(),
                    operations: Some(vec![MBeanOperation { name: "reset".into(), impact: 1, ..MBeanOperation::default() }]),
                    ..MBean::default()
                },
                MBean { name: "java.lang:type=Memory".into(), ..MBean::default() },
            ]),
        });
        let names: Vec<&str> = got.groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, ["com.example", "java.lang"]);
        assert_eq!(got.groups[1].components[1].attributes[0].name, "DaemonThreadCount");
        assert_eq!(got.groups[1].components[0].kind, "mbean");
    }

    #[test]
    fn watchable_attributes_keep_readable_scalars() {
        let got = watchable_mbean_attributes(&MBeansResult {
            mbeans: Some(vec![MBean {
                name: "java.lang:type=Threading".into(),
                attributes: Some(vec![
                    attr("ThreadCount", "int", true),
                    attr("ThreadIds", "[J", true),
                    attr("PeakThreadCount", "java.lang.Integer", false),
                    attr("Verbose", "boolean", true),
                ]),
                ..MBean::default()
            }]),
        });
        let names: Vec<&str> = got.iter().map(|w| w.name.as_str()).collect();
        assert_eq!(names, ["java-lang-threadcount", "java-lang-verbose"]);
        assert_eq!(got[0].component, "java.lang:type=Threading");
    }

    #[test]
    fn operation_safety_classifies_zero_arg_and_parameterized_ops() {
        let gc = operation_safety(&MBeanOperation { name: "gc".into(), impact: 1, ..MBeanOperation::default() });
        assert!(gc.invokable);
        assert_eq!(gc.level, "mutating");
        let find = operation_safety(&MBeanOperation {
            name: "find".into(),
            parameters: Some(vec![MBeanParameter { param_type: "java.lang.String".into(), ..MBeanParameter::default() }]),
            ..MBeanOperation::default()
        });
        assert!(!find.invokable);
        assert_eq!(find.level, "blocked");
    }

    #[test]
    fn domain_name() {
        assert_eq!(mbean_domain_name("java.lang:type=Memory"), "java.lang");
        assert_eq!(mbean_domain_name(":type=x"), ":type=x");
        assert_eq!(mbean_domain_name("plain"), "plain");
    }
}
