//! Per-app totals and tracker contacts, folded from flow records. Finished flows are folded
//! once when they leave the table; live ones are folded on each query, so nothing is counted
//! twice.

use std::collections::{BTreeMap, BTreeSet};

use crate::types::{
    AppMetadata, AppSummary, CategoryCount, FlowRecord, LOCATION_PERMISSIONS, MAX_FINDING_HOSTS, Severity, TRACKER_CONTACT_RULE,
    TRACKER_WITHOUT_PERMISSION_RULE, TrackerRef,
};
use crate::types::{Finding, Stats};

/// Categories whose contact is a warning rather than information.
const WARNING_CATEGORIES: [&str; 4] = ["Advertisement", "Identification", LOCATION_CATEGORY, "Profiling"];

#[derive(Clone, Debug)]
struct Contact {
    tracker: TrackerRef,
    hosts: BTreeSet<String>,
    flows: u64,
    bytes_sent: u64,
    bytes_received: u64,
    first_seen: u64,
    last_seen: u64,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct AppAgg {
    flows: u64,
    bytes_sent: u64,
    bytes_received: u64,
    contacts: BTreeMap<u32, Contact>,
}

/// Aggregates keyed by app uid; `None` is unattributed traffic.
#[derive(Clone, Debug, Default)]
pub(crate) struct Aggregates(BTreeMap<Option<u32>, AppAgg>);

impl Aggregates {
    pub(crate) fn add(&mut self, r: &FlowRecord) {
        let agg = self.0.entry(r.app_uid).or_default();
        agg.flows += 1;
        agg.bytes_sent += r.bytes_sent;
        agg.bytes_received += r.bytes_received;
        for t in &r.trackers {
            let c = agg.contacts.entry(t.id).or_insert_with(|| Contact {
                tracker: t.clone(),
                hosts: BTreeSet::new(),
                flows: 0,
                bytes_sent: 0,
                bytes_received: 0,
                first_seen: r.first_seen_micros,
                last_seen: r.last_seen_micros,
            });
            c.flows += 1;
            c.bytes_sent += r.bytes_sent;
            c.bytes_received += r.bytes_received;
            c.first_seen = c.first_seen.min(r.first_seen_micros);
            c.last_seen = c.last_seen.max(r.last_seen_micros);
            if let Some(h) = &r.display_name
                && c.hosts.len() < MAX_FINDING_HOSTS
            {
                c.hosts.insert(h.clone());
            }
        }
    }

    /// Attributed apps by uid, then unattributed traffic.
    fn ordered(&self) -> impl Iterator<Item = (&Option<u32>, &AppAgg)> {
        let attributed = self.0.iter().filter(|(k, _)| k.is_some());
        attributed.chain(self.0.iter().filter(|(k, _)| k.is_none()))
    }

    pub(crate) fn findings(&self, apps: &BTreeMap<u32, AppMetadata>) -> Vec<Finding> {
        let mut out = Vec::new();
        for (uid, agg) in self.ordered() {
            let meta = uid.and_then(|u| apps.get(&u));
            for c in agg.contacts.values() {
                let contact = finding(*uid, meta, c);
                let undeclared = meta.and_then(|m| without_permission(m, &contact));
                out.push(contact);
                out.extend(undeclared);
            }
        }
        out
    }

    pub(crate) fn summaries(&self, apps: &BTreeMap<u32, AppMetadata>) -> Vec<AppSummary> {
        self.ordered()
            .map(|(uid, agg)| {
                let meta = uid.and_then(|u| apps.get(&u));
                let mut categories: BTreeMap<&str, u64> = BTreeMap::new();
                for c in agg.contacts.values() {
                    for cat in &c.tracker.categories {
                        *categories.entry(cat.as_str()).or_default() += 1;
                    }
                }
                AppSummary {
                    app_uid: *uid,
                    app_id: meta.map(|m| m.app_id.clone()),
                    label: meta.map(|m| m.label.clone()),
                    flows: agg.flows,
                    bytes_sent: agg.bytes_sent,
                    bytes_received: agg.bytes_received,
                    trackers: agg.contacts.len() as u64,
                    categories: categories.into_iter().map(|(k, n)| CategoryCount { category: k.to_string(), trackers: n }).collect(),
                    declared_permissions: meta.map(|m| m.declared_permissions.clone()).unwrap_or_default(),
                    declared_hosts: meta.map(|m| m.declared_hosts.clone()).unwrap_or_default(),
                }
            })
            .collect()
    }
}

fn finding(uid: Option<u32>, meta: Option<&AppMetadata>, c: &Contact) -> Finding {
    let severity =
        if c.tracker.categories.iter().any(|k| WARNING_CATEGORIES.contains(&k.as_str())) { Severity::Warning } else { Severity::Info };
    let who = match (meta, uid) {
        (Some(m), _) => m.app_id.clone(),
        (None, Some(u)) => format!("uid {u}"),
        (None, None) => "unattributed traffic".to_string(),
    };
    let cats = if c.tracker.categories.is_empty() { "uncategorised".to_string() } else { c.tracker.categories.join(", ") };
    let plural = if c.flows == 1 { "" } else { "s" };
    Finding {
        rule_id: TRACKER_CONTACT_RULE.to_string(),
        severity,
        app_uid: uid,
        app_id: meta.map(|m| m.app_id.clone()),
        tracker: c.tracker.clone(),
        hosts: c.hosts.iter().cloned().collect(),
        flows: c.flows,
        bytes_sent: c.bytes_sent,
        bytes_received: c.bytes_received,
        first_seen_micros: c.first_seen,
        last_seen_micros: c.last_seen,
        message: format!("{who} contacted {} ({cats}) over {} flow{plural}", c.tracker.name, c.flows),
    }
}

/// The [`TRACKER_WITHOUT_PERMISSION_RULE`] finding for `contact`: a Location tracker reached by
/// an app whose metadata declares no location permission. An app without metadata is unknown,
/// not undeclared, so the caller only asks with metadata in hand.
fn without_permission(meta: &AppMetadata, contact: &Finding) -> Option<Finding> {
    let location = contact.tracker.categories.iter().any(|k| k == LOCATION_CATEGORY);
    let declared = meta.declared_permissions.iter().any(|p| LOCATION_PERMISSIONS.contains(&p.as_str()));
    if !location || declared {
        return None;
    }
    Some(Finding {
        rule_id: TRACKER_WITHOUT_PERMISSION_RULE.to_string(),
        severity: Severity::Warning,
        message: format!("{} contacted the location tracker {} without declaring a location permission", meta.app_id, contact.tracker.name),
        ..contact.clone()
    })
}

#[cfg(feature = "intel")]
const LOCATION_CATEGORY: &str = spectra_intel::category::LOCATION;
#[cfg(not(feature = "intel"))]
const LOCATION_CATEGORY: &str = "Location";

/// The engine's totals from the flow table's.
pub(crate) fn stats(t: spectra_flow::TableStats, active: usize) -> Stats {
    Stats {
        packets: t.packets,
        decode_errors: t.decode_errors,
        fragments: t.fragments,
        flows_active: active as u64,
        flows_created: t.flows_created,
        flows_evicted: t.flows_evicted,
        flows_expired: t.flows_expired,
        dns_responses: t.dns_responses,
        tls_client_hellos: t.tls_client_hellos,
        quic_client_hellos: t.quic_client_hellos,
    }
}
