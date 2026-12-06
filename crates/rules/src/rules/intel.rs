//! Tracker intelligence for rules (kae-spectra-intel): the facts a rule needs to say "this app
//! talks to 4 ad networks", from the hostnames an app contacts and, for an Android APK, the class
//! names it ships.
//!
//! Not yet called by a shipped rule or projected into the CEL activation: the snapshot records no
//! per-app hostnames or classes, so wiring it in waits on where those come from. Once they exist,
//! the projection can put [`tracker_facts`] under an app (`item.trackers`), and a YAML rule can
//! match `item.trackers.categories["Advertisement"] >= 4`.

use std::collections::BTreeMap;

use spectra_intel::Dataset;

use super::data::Data;

/// The trackers behind `hosts` and `classes`, as rule data:
///
/// - `count`: distinct trackers (Go `int`).
/// - `names`: their names, in Exodus id order.
/// - `categories`: Exodus category to distinct-tracker count (`Advertisement`: the ad networks).
/// - `dataset_version`: the tracker list's version, for the finding's evidence.
pub fn tracker_facts<'a, 'b>(
    dataset: &Dataset,
    hosts: impl IntoIterator<Item = &'a str>,
    classes: impl IntoIterator<Item = &'b str>,
) -> Data {
    let summary = dataset.summarize(hosts, classes);
    let names = summary.trackers.iter().map(|t| Data::str(&t.name)).collect();
    let categories = summary.category_counts().into_iter().map(|(k, n)| (k.to_string(), Data::Int(n as i64))).collect::<BTreeMap<_, _>>();
    let mut m = BTreeMap::new();
    m.insert("count".to_string(), Data::Int(summary.trackers.len() as i64));
    m.insert("names".to_string(), Data::List(names, "string"));
    m.insert("categories".to_string(), Data::Map(categories, "int"));
    m.insert("dataset_version".to_string(), Data::str(dataset.version()));
    Data::Map(m, "interface {}")
}

/// Whether `hosts` reach at least `min` distinct trackers in `category` (Exodus spelling, see
/// [`spectra_intel::category`]).
pub fn contacts_at_least(dataset: &Dataset, hosts: &[&str], category: &str, min: usize) -> bool {
    dataset.summarize(hosts.iter().copied(), std::iter::empty()).count(category) >= min
}

#[cfg(test)]
mod tests;
