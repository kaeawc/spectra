//! Go's `Certificate.Verify` over given roots, for the server-auth usage and no requested
//! certificate policies: `isValid`, `buildChains` with its candidate order and the hint behind "possibly
//! because of", the extended-key-usage nesting rule and name constraints. Chain building is
//! Go's own, not WebPKI's, because the two disagree on verdicts and texts: an expired root is
//! rejected here and has no validity in a WebPKI trust anchor, a CA certificate may be the leaf,
//! and a candidate issuer with the right name and the wrong key is named in the error.
//!
//! Certificate policies are checked as Go's `policiesValid` does with no requested policies
//! (the RFC 9618 policy graph, mappings and the explicit-policy, policy-mapping and
//! inhibit-anyPolicy constraints); a chain that fails them is dropped and counted in "no valid
//! chains built".
//!
//! Not mapped: the re-escaping `URL.String` applies to a URI SAN quoted in a constraint error
//! (only its scheme is lowercased).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use jiff::tz::TimeZone;

use super::verify::{error_host, hostname_error, rfc3339, verify_hostname};
use super::x509::{Certificate, ExtKeyUsage, IpNet, PolicyMapping, PublicKey, Written, ip_string};
use crate::goerr::quote;

/// Go's `maxChainSignatureChecks`.
const MAX_SIGNATURE_CHECKS: usize = 100;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Leaf,
    Intermediate,
    Root,
}

/// What `buildChains` returns as its error.
#[derive(Clone, Debug, PartialEq, Eq)]
enum BuildError {
    /// Go's `UnknownAuthorityError`: the text of the hint error and the name of its certificate.
    UnknownAuthority(Option<(String, String)>),
    /// Any other error, as text.
    Text(String),
    SignatureLimit,
}

impl BuildError {
    fn text(&self) -> String {
        match self {
            BuildError::UnknownAuthority(None) => "x509: certificate signed by unknown authority".into(),
            BuildError::UnknownAuthority(Some((hint, cert))) => format!(
                "x509: certificate signed by unknown authority (possibly because of {} while trying to verify candidate authority certificate {})",
                quote(hint),
                quote(cert)
            ),
            BuildError::Text(t) => t.clone(),
            BuildError::SignatureLimit => "x509: signature check attempts limit reached while verifying certificate chain".into(),
        }
    }
}

type Chain<'a> = Vec<&'a Certificate>;

struct Verifier<'a> {
    roots: Vec<&'a Certificate>,
    intermediates: Vec<&'a Certificate>,
    now: Timestamp,
    tz: &'a TimeZone,
    signature_checks: usize,
}

/// Go's `Certificate.Verify` of `chain` (leaf first, the rest the presented intermediates) for
/// `host` at `now` against `roots` (DER); times in errors show in `tz`. `Err` is Go's text.
pub fn verify(roots: &[Vec<u8>], chain: &[Certificate], host: &str, now: Timestamp, tz: &TimeZone) -> Result<(), String> {
    let Some(leaf) = chain.first() else { return Err("x509: missing ASN.1 contents; use ParseCertificate".into()) };
    let parsed: Vec<Certificate> = roots.iter().filter_map(|der| Certificate::parse(der).ok()).collect();
    let mut v = Verifier { roots: dedupe(parsed.iter()), intermediates: dedupe(chain[1..].iter()), now, tz, signature_checks: 0 };

    v.is_valid(leaf, Kind::Leaf, &[]).map_err(|e| e.text())?;
    if !host.is_empty() && !verify_hostname(leaf, host) {
        return Err(hostname_error(leaf, error_host(host)));
    }

    let mut candidates: Vec<Chain<'_>> = if v.roots.iter().any(|r| r.raw == leaf.raw) {
        vec![vec![leaf]]
    } else {
        let (chains, err) = v.build_chains(leaf, &[leaf]);
        match err {
            Some(e) if chains.is_empty() => return Err(e.text()),
            _ => chains,
        }
    };

    let (mut invalid_policies, mut incompatible) = (0, 0);
    let mut constraints_hint: Option<String> = None;
    candidates.retain(|chain| {
        if !policies_valid(chain) {
            invalid_policies += 1;
            return false;
        }
        if !check_chain_for_key_usage(chain) {
            incompatible += 1;
            return false;
        }
        if let Err(e) = check_chain_constraints(chain) {
            constraints_hint
                .get_or_insert(format!("x509: a root or intermediate certificate is not authorized to sign for this name: {e}"));
            return false;
        }
        true
    });
    if candidates.is_empty() {
        if let Some(hint) = constraints_hint {
            return Err(hint);
        }
        return Err(no_valid_chains(incompatible, invalid_policies));
    }
    Ok(())
}

/// The error `Verify` returns when every candidate chain failed its key usage or its policies.
fn no_valid_chains(incompatible: usize, invalid_policies: usize) -> String {
    if incompatible > 0 && invalid_policies == 0 {
        return "x509: certificate specifies an incompatible key usage".into();
    }
    let mut details = Vec::new();
    if incompatible > 0 {
        details.push(format!("{incompatible} candidate chains with incompatible key usage"));
    }
    if invalid_policies > 0 {
        details.push(format!("{invalid_policies} candidate chains with invalid policies"));
    }
    if details.is_empty() {
        return "x509: no valid chains built".into();
    }
    format!("x509: no valid chains built: {}", details.join(", "))
}

/// The certificates of a pool: each once, in order (Go's `CertPool` keeps one per SHA-224).
fn dedupe<'a>(certs: impl Iterator<Item = &'a Certificate>) -> Vec<&'a Certificate> {
    let mut out: Vec<&Certificate> = Vec::new();
    for c in certs {
        if !out.iter().any(|o| o.raw == c.raw) {
            out.push(c);
        }
    }
    out
}

impl<'a> Verifier<'a> {
    fn expired(&self, bound: &Written, after: bool) -> BuildError {
        let rel = if after { "after" } else { "before" };
        BuildError::Text(format!(
            "x509: certificate has expired or is not yet valid: current time {} is {rel} {}",
            rfc3339(self.now, self.tz),
            bound.rfc3339()
        ))
    }

    /// Go's `isValid` for `c` as a candidate to append to `current`.
    fn is_valid(&self, c: &Certificate, kind: Kind, current: &[&Certificate]) -> Result<(), BuildError> {
        if c.unhandled_critical {
            return Err(BuildError::Text("x509: unhandled critical extension".into()));
        }
        if let Some(child) = current.last()
            && child.raw_issuer != c.raw_subject
        {
            return Err(BuildError::Text("x509: issuer name does not match subject from issuing certificate".into()));
        }
        if self.now < c.not_before {
            return Err(self.expired(&c.not_before_written, false));
        }
        if self.now > c.not_after {
            return Err(self.expired(&c.not_after_written, true));
        }
        if kind == Kind::Intermediate && (!c.basic_constraints_valid || !c.is_ca) {
            return Err(BuildError::Text("x509: certificate is not authorized to sign other certificates".into()));
        }
        if c.basic_constraints_valid && c.max_path_len >= 0 {
            let intermediates = current.len() as i64 - 1;
            if intermediates > c.max_path_len {
                return Err(BuildError::Text("x509: too many intermediates for path length constraint".into()));
            }
        }
        Ok(())
    }

    /// Go's `buildChains`: every chain from `c` (the last of `current`) to a root, and the error
    /// the search ended with.
    fn build_chains(&mut self, c: &'a Certificate, current: &[&'a Certificate]) -> (Vec<Chain<'a>>, Option<BuildError>) {
        let mut chains: Vec<Chain<'a>> = Vec::new();
        let mut err: Option<BuildError> = None;
        let mut hint: Option<(String, &Certificate)> = None;

        let pools = [(Kind::Root, potential_parents(&self.roots, c)), (Kind::Intermediate, potential_parents(&self.intermediates, c))];
        'pools: for (kind, candidates) in pools {
            for candidate in candidates {
                self.signature_checks += 1;
                if self.signature_checks > MAX_SIGNATURE_CHECKS {
                    err = Some(BuildError::SignatureLimit);
                    break 'pools;
                }
                if candidate.public_key == PublicKey::Unknown || already_in_chain(candidate, current) {
                    continue;
                }
                if let Err(e) = c.check_signature_from(candidate) {
                    hint.get_or_insert((e, candidate));
                    continue;
                }
                err = self.is_valid(candidate, kind, current).err();
                if let Some(e) = &err {
                    hint.get_or_insert((e.text(), candidate));
                    continue;
                }
                let mut next = current.to_vec();
                next.push(candidate);
                match kind {
                    Kind::Root => chains.push(next),
                    Kind::Intermediate => {
                        let (child, child_err) = self.build_chains(candidate, &next);
                        err = child_err;
                        chains.extend(child);
                    }
                    Kind::Leaf => {}
                }
            }
        }

        if !chains.is_empty() {
            err = None;
        }
        if chains.is_empty() && err.is_none() {
            err = Some(BuildError::UnknownAuthority(hint.map(|(e, cert)| (e, candidate_name(cert)))));
        }
        (chains, err)
    }
}

/// How `UnknownAuthorityError` names the hint certificate.
fn candidate_name(c: &Certificate) -> String {
    if !c.subject.common_name.is_empty() {
        c.subject.common_name.clone()
    } else if let Some(org) = c.subject.organization.first() {
        org.clone()
    } else {
        format!("serial:{}", c.serial)
    }
}

/// Go's `findPotentialParents`: the pool's certificates whose subject is `cert`'s issuer, those
/// with a matching key identifier first, then those with only one of the two, then the rest.
fn potential_parents<'a>(pool: &[&'a Certificate], cert: &Certificate) -> Vec<&'a Certificate> {
    let (mut matching, mut one, mut mismatch) = (Vec::new(), Vec::new(), Vec::new());
    for &candidate in pool.iter().filter(|c| c.raw_subject == cert.raw_issuer) {
        if candidate.subject_key_id == cert.authority_key_id {
            matching.push(candidate);
        } else if candidate.subject_key_id.is_empty() != cert.authority_key_id.is_empty() {
            one.push(candidate);
        } else {
            mismatch.push(candidate);
        }
    }
    matching.into_iter().chain(one).chain(mismatch).collect()
}

/// Go's `alreadyInChain`: a certificate with the same subject, key and SAN as one already in the
/// chain.
fn already_in_chain(candidate: &Certificate, chain: &[&Certificate]) -> bool {
    fn san(c: &Certificate) -> Option<&[u8]> {
        c.has_san.then_some(c.san_value.as_slice())
    }
    for cert in chain {
        if candidate.raw_subject != cert.raw_subject || candidate.raw_spki != cert.raw_spki {
            continue;
        }
        match (san(candidate), san(cert)) {
            (None, None) => return true,
            (Some(a), Some(b)) if a == b => return true,
            (Some(_), Some(_)) => {}
            _ => return false,
        }
    }
    false
}

/// Go's `checkChainForKeyUsage` for the one usage `Verify` asks for, server authentication: every
/// certificate that lists usages must list it (or any usage).
fn check_chain_for_key_usage(chain: &[&Certificate]) -> bool {
    chain.iter().rev().all(|cert| {
        (cert.ext_key_usage.is_empty() && cert.unknown_ext_key_usage == 0)
            || cert.ext_key_usage.iter().any(|u| matches!(u, ExtKeyUsage::Any | ExtKeyUsage::ServerAuth))
    })
}

// ---- certificate policies --------------------------------------------------------------------

/// anyPolicy (2.5.29.32.0), as OID content octets.
const ANY_POLICY: &[u8] = &[0x55, 0x1d, 0x20, 0x00];

/// A node of Go's `policyGraph` (RFC 9618), held in [`PolicyGraph::nodes`] by index.
struct PolicyNode {
    valid: Vec<u8>,
    expected: Vec<Vec<u8>>,
    parents: BTreeSet<usize>,
    children: BTreeSet<usize>,
}

/// Go's `policyGraph`: nodes by depth, each depth keyed by valid policy.
struct PolicyGraph {
    nodes: Vec<PolicyNode>,
    strata: Vec<BTreeMap<Vec<u8>, usize>>,
    /// Policy to the nodes one depth up with it in their expected set.
    parent_index: BTreeMap<Vec<u8>, Vec<usize>>,
    depth: usize,
}

impl PolicyGraph {
    fn new() -> PolicyGraph {
        let mut pg = PolicyGraph { nodes: Vec::new(), strata: vec![BTreeMap::new()], parent_index: BTreeMap::new(), depth: 0 };
        let root = pg.node(ANY_POLICY.to_vec(), &[]);
        pg.insert(root);
        pg
    }

    /// Go's `newPolicyGraphNode`: a node expecting its own policy, linked to `parents`.
    fn node(&mut self, valid: Vec<u8>, parents: &[usize]) -> usize {
        let id = self.nodes.len();
        for &p in parents {
            self.nodes[p].children.insert(id);
        }
        self.nodes.push(PolicyNode {
            expected: vec![valid.clone()],
            valid,
            parents: parents.iter().copied().collect(),
            children: BTreeSet::new(),
        });
        id
    }

    fn insert(&mut self, id: usize) {
        let key = self.nodes[id].valid.clone();
        self.strata[self.depth].insert(key, id);
    }

    fn parents_with_expected(&self, expected: &[u8]) -> Vec<usize> {
        if self.depth == 0 {
            return Vec::new();
        }
        self.parent_index.get(expected).cloned().unwrap_or_default()
    }

    fn parent_with_any_policy(&self) -> Option<usize> {
        if self.depth == 0 {
            return None;
        }
        self.strata[self.depth - 1].get(ANY_POLICY).copied()
    }

    fn leaf_with_policy(&self, policy: &[u8]) -> Option<usize> {
        self.strata[self.depth].get(policy).copied()
    }

    fn delete_leaf(&mut self, policy: &[u8]) {
        let Some(id) = self.strata[self.depth].remove(policy) else { return };
        for p in std::mem::take(&mut self.nodes[id].parents) {
            self.nodes[p].children.remove(&id);
        }
        for c in std::mem::take(&mut self.nodes[id].children) {
            self.nodes[c].parents.remove(&id);
        }
    }

    /// The nodes, other than anyPolicy ones, whose one parent is an anyPolicy node.
    fn valid_policy_nodes(&self) -> Vec<usize> {
        let is_any = |id: &usize| self.nodes[*id].valid == ANY_POLICY;
        self.strata
            .iter()
            .rev()
            .flat_map(|stratum| stratum.values().copied())
            .filter(|id| !is_any(id))
            .filter(|&id| self.nodes[id].parents.len() == 1 && self.nodes[id].parents.iter().all(is_any))
            .collect()
    }

    /// Drops childless nodes below the leaves, deepest first, keeping the root.
    fn prune(&mut self) {
        for i in (1..self.depth).rev() {
            let childless: Vec<(Vec<u8>, usize)> =
                self.strata[i].iter().filter(|(_, id)| self.nodes[**id].children.is_empty()).map(|(k, id)| (k.clone(), *id)).collect();
            for (key, id) in childless {
                for p in self.nodes[id].parents.clone() {
                    self.nodes[p].children.remove(&id);
                }
                self.strata[i].remove(&key);
            }
        }
    }

    fn incr_depth(&mut self) {
        self.parent_index.clear();
        for &id in self.strata[self.depth].values() {
            for e in &self.nodes[id].expected {
                self.parent_index.entry(e.clone()).or_default().push(id);
            }
        }
        self.depth += 1;
        self.strata.push(BTreeMap::new());
    }

    /// 6.1.3 (d) (1): a node for each of the certificate's policies that has a parent.
    fn add_policies(&mut self, policies: &[Vec<u8>]) {
        for policy in policies.iter().filter(|p| p.as_slice() != ANY_POLICY) {
            let mut parents = self.parents_with_expected(policy);
            if parents.is_empty()
                && let Some(any) = self.parent_with_any_policy()
            {
                parents = vec![any];
            }
            if !parents.is_empty() {
                let id = self.node(policy.clone(), &parents);
                self.insert(id);
            }
        }
    }

    /// 6.1.3 (d) (2): for anyPolicy, a leaf for every expected policy one depth up that has none.
    fn add_any_policy_children(&mut self) {
        let mut missing: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
        for &p in self.strata[self.depth - 1].values() {
            for expected in &self.nodes[p].expected {
                if !self.strata[self.depth].contains_key(expected) {
                    missing.entry(expected.clone()).or_default().push(p);
                }
            }
        }
        for (policy, parents) in missing {
            let id = self.node(policy, &parents);
            self.insert(id);
        }
    }

    /// 6.1.4 (b): the certificate's policy mappings; false for a mapping to or from anyPolicy
    /// while mapping is allowed.
    fn apply_mappings(&mut self, mappings: &[PolicyMapping], allowed: bool) -> bool {
        let mut by_issuer: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
        for m in mappings {
            if !allowed {
                self.delete_leaf(&m.issuer_domain_policy);
            } else if m.issuer_domain_policy == ANY_POLICY || m.subject_domain_policy == ANY_POLICY {
                return false;
            } else {
                by_issuer.entry(m.issuer_domain_policy.clone()).or_default().push(m.subject_domain_policy.clone());
            }
        }
        self.prune();
        for (issuer, subjects) in by_issuer {
            if let Some(id) = self.leaf_with_policy(&issuer) {
                self.nodes[id].expected = subjects;
            } else if let Some(any) = self.leaf_with_policy(ANY_POLICY) {
                let id = self.node(issuer, &[any]);
                self.nodes[id].expected = subjects;
                self.insert(id);
            }
        }
        true
    }
}

/// The explicit-policy, policy-mapping and inhibit-anyPolicy counters of RFC 5280 6.1.
struct PolicyCounters {
    explicit: i64,
    mapping: i64,
    any: i64,
}

impl PolicyCounters {
    /// 6.1.4 (h), (i) and (j) for the non-leaf certificate `cert`.
    fn step(&mut self, cert: &Certificate) {
        if cert.raw_issuer != cert.raw_subject {
            for counter in [&mut self.explicit, &mut self.mapping, &mut self.any] {
                if *counter > 0 {
                    *counter -= 1;
                }
            }
        }
        lower(&mut self.explicit, cert.require_explicit_policy, cert.require_explicit_policy_zero);
        lower(&mut self.mapping, cert.inhibit_policy_mapping, cert.inhibit_policy_mapping_zero);
        lower(&mut self.any, cert.inhibit_any_policy, cert.inhibit_any_policy_zero);
    }
}

/// Lowers `counter` to a constraint that is present (positive, or zero as written).
fn lower(counter: &mut i64, value: i64, zero: bool) {
    if (value > 0 || zero) && value < *counter {
        *counter = value;
    }
}

/// One certificate's step through the policy graph (6.1.3 (d) and 6.1.4 (b)); false when a
/// policy mapping is invalid.
fn policy_graph_step(pg: &mut PolicyGraph, cert: &Certificate, counters: &PolicyCounters, leaf: bool) -> bool {
    pg.incr_depth();
    pg.add_policies(&cert.policies);
    let self_issued = cert.raw_issuer == cert.raw_subject;
    if cert.policies.iter().any(|p| p == ANY_POLICY) && (counters.any > 0 || (!leaf && self_issued)) {
        pg.add_any_policy_children();
    }
    pg.prune();
    leaf || cert.policy_mappings.is_empty() || pg.apply_mappings(&cert.policy_mappings, counters.mapping > 0)
}

/// Go's `policiesValid` (RFC 5280 6.1 as updated by RFC 9618) with no requested policies, so
/// the initial user policy set is anyPolicy: `chain` (leaf first) fails only on an invalid
/// mapping, or when an explicit policy is required and no policy is valid.
fn policies_valid(chain: &[&Certificate]) -> bool {
    if chain.len() == 1 {
        return true;
    }
    let n = chain.len() - 1;
    let start = n as i64 + 1;
    let mut counters = PolicyCounters { explicit: start, mapping: start, any: start };
    let mut graph = Some(PolicyGraph::new());
    for i in (0..n).rev() {
        let cert = chain[i];
        if cert.policies.is_empty() {
            graph = None;
        }
        if counters.explicit == 0 && graph.is_none() {
            return false;
        }
        if let Some(pg) = graph.as_mut()
            && !policy_graph_step(pg, cert, &counters, i == 0)
        {
            return false;
        }
        if i != 0 {
            counters.step(cert);
        }
    }
    if counters.explicit > 0 {
        counters.explicit -= 1;
    }
    if chain[0].require_explicit_policy_zero {
        counters.explicit = 0;
    }
    let any_valid = graph.is_some_and(|pg| !pg.valid_policy_nodes().is_empty() || pg.leaf_with_policy(ANY_POLICY).is_some());
    counters.explicit != 0 || any_valid
}

// ---- name constraints ------------------------------------------------------------------------

/// Go's `dnsCompare`: case-insensitive, from the end, with `.` sorting below every other byte.
fn dns_compare(a: &str, b: &str) -> Ordering {
    let key = |c: u8| if c == b'.' { 0 } else { c.to_ascii_lowercase() };
    let (a, b) = (a.as_bytes(), b.as_bytes());
    for (x, y) in a.iter().rev().zip(b.iter().rev()) {
        match key(*x).cmp(&key(*y)) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    // The shorter name, with all of its bytes equal, sorts first.
    a.len().cmp(&b.len())
}

/// Go's `dnsHasSuffix(a, b)`: whether `a` is a label-aligned, case-insensitive suffix of `b`.
fn dns_has_suffix(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() > b.len() {
        return false;
    }
    if !a.iter().rev().zip(b.iter().rev()).all(|(x, y)| x.eq_ignore_ascii_case(y)) {
        return false;
    }
    !(a.first() != Some(&b'.') && b.len() > a.len() && b[b.len() - a.len() - 1] != b'.')
}

/// A sorted, pruned constraint set (Go's `nameConstraintsSet`).
fn sort_and_prune<T: Clone>(mut set: Vec<T>, cmp: impl Fn(&T, &T) -> Ordering, subset: impl Fn(&T, &T) -> bool) -> Vec<T> {
    if set.len() < 2 {
        return set;
    }
    set.sort_by(&cmp);
    let mut kept: Vec<T> = vec![set[0].clone()];
    for item in set.into_iter().skip(1) {
        if !subset(kept.last().expect("one kept"), &item) {
            kept.push(item);
        }
    }
    kept
}

/// Go's `nameConstraintsSet.search`: the constraint matching `s`, by binary search for the
/// nearest preceding entry.
fn search<'a, T, V: ?Sized>(set: &'a [T], s: &V, cmp: impl Fn(&T, &V) -> Ordering, matches: impl Fn(&T, &V) -> bool) -> Option<&'a T> {
    if set.is_empty() {
        return None;
    }
    let i = set.partition_point(|c| cmp(c, s) == Ordering::Less);
    if i < set.len() && cmp(&set[i], s) == Ordering::Equal {
        return Some(&set[i]);
    }
    let constraint = if i == 0 { &set[0] } else { &set[i - 1] };
    matches(constraint, s).then_some(constraint)
}

/// Go's `dnsConstraints`.
struct DnsConstraints {
    all: bool,
    permitted: bool,
    set: Vec<String>,
    /// For excluded sets: each constraint without its first label, to match wildcard SANs.
    parents: BTreeMap<String, String>,
}

impl DnsConstraints {
    fn new(list: &[String], permitted: bool) -> Option<DnsConstraints> {
        if list.is_empty() {
            return None;
        }
        if list.iter().any(String::is_empty) {
            return Some(DnsConstraints { all: true, permitted, set: Vec::new(), parents: BTreeMap::new() });
        }
        let set = sort_and_prune(list.to_vec(), |a, b| dns_compare(a, b), |a, b| dns_has_suffix(a, b));
        let mut parents = BTreeMap::new();
        if !permitted {
            for name in &set {
                let name = name.to_lowercase();
                let trimmed = trim_first_label(&name);
                if !trimmed.is_empty() {
                    parents.insert(trimmed.to_string(), name);
                }
            }
        }
        Some(DnsConstraints { all: false, permitted, set, parents })
    }

    /// The constraint `s` falls under.
    fn query(&self, s: &str) -> Option<String> {
        if self.all {
            return Some(String::new());
        }
        if let Some(c) = search(&self.set, s, |c, s| dns_compare(c, s), |c, s| dns_has_suffix(c, s)) {
            return Some(c.clone());
        }
        if !self.permitted && s.starts_with('*') {
            return self.parents.get(trim_first_label(&s.to_lowercase())).cloned();
        }
        None
    }
}

/// Everything from the first dot, or nothing for a single label.
fn trim_first_label(name: &str) -> &str {
    name.find('.').map_or("", |i| &name[i..])
}

/// Go's `ipConstraints`: one set per address family.
struct IpConstraints {
    v4: Vec<IpNet>,
    v6: Vec<IpNet>,
}

impl IpConstraints {
    fn new(list: &[IpNet]) -> Option<IpConstraints> {
        if list.is_empty() {
            return None;
        }
        let (v4, v6): (Vec<IpNet>, Vec<IpNet>) = list.iter().cloned().partition(|n| n.ip.len() == 4);
        let prune = |set: Vec<IpNet>| {
            sort_and_prune(
                set,
                |a, b| a.ip.cmp(&b.ip).then_with(|| a.mask.cmp(&b.mask)),
                |a, b| {
                    let broadcast: Vec<u8> = b.ip.iter().zip(&b.mask).map(|(i, m)| i | !m).collect();
                    a.contains(&b.ip) && a.contains(&broadcast)
                },
            )
        };
        Some(IpConstraints { v4: prune(v4), v6: prune(v6) })
    }

    fn query(&self, ip: &[u8]) -> Option<&IpNet> {
        let set = if ip.len() == 4 { &self.v4 } else { &self.v6 };
        search(set, ip, |c, ip| c.ip.as_slice().cmp(ip), |c, ip| c.contains(ip))
    }
}

/// Go's `rfc2821Mailbox`: the local part and the domain.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Mailbox {
    local: String,
    domain: String,
}

impl Mailbox {
    fn text(&self) -> String {
        format!("{}@{}", self.local, self.domain)
    }
}

/// Go's `emailConstraints`: exact mailboxes (domain lowercased) and the domain constraints.
struct EmailConstraints {
    full: BTreeSet<Mailbox>,
    dns: Option<DnsConstraints>,
}

impl EmailConstraints {
    fn new(list: &[String], permitted: bool) -> Option<EmailConstraints> {
        if list.is_empty() {
            return None;
        }
        let mut full = BTreeSet::new();
        let mut domains = Vec::new();
        for c in list {
            if !c.contains('@') {
                domains.push(c.clone());
            } else if let Some((local, domain)) = super::x509::parse_rfc2821_mailbox(c.as_bytes()) {
                full.insert(Mailbox { local, domain: domain.to_lowercase() });
            }
        }
        Some(EmailConstraints { full, dns: DnsConstraints::new(&domains, permitted) })
    }

    fn query(&self, m: &Mailbox) -> Option<String> {
        if self.full.contains(m) {
            return Some(m.text());
        }
        self.dns.as_ref()?.query(&m.domain)
    }
}

/// Go's `parsedURI`: the URI as `URL.String` prints it and the host the constraints match.
struct ParsedUri {
    text: String,
    domain: String,
}

/// Go's `parseURIs`.
fn parse_uris(uris: &[String]) -> Result<Vec<ParsedUri>, String> {
    uris.iter().map(|raw| parse_uri(raw)).collect()
}

fn parse_uri(raw: &str) -> Result<ParsedUri, String> {
    let text = super::gourl::uri_string(raw);
    let host_bytes = super::gourl::uri_host(raw)?;
    let uri_host = String::from_utf8_lossy(&host_bytes).into_owned();
    let mut host = uri_host.to_lowercase();
    if host.is_empty() {
        return Err(format!("URI with empty host ({}) cannot be matched against constraints", quote(&text)));
    }
    if host.contains(':') && !host.ends_with(']') {
        // Go splits the host as written, not the lowercased one.
        host =
            super::gourl::split_host_port(&uri_host).map_err(|e| format!("cannot parse URI host {}: {e}", quote(&uri_host)))?.to_string();
    }
    if super::gourl::is_ip_addr(&host) || (host.starts_with('[') && host.ends_with(']')) {
        return Err(format!("URI with IP ({}) cannot be matched against constraints", quote(&text)));
    }
    Ok(ParsedUri { text, domain: host })
}

/// Go's `parseMailboxes`.
fn parse_mailboxes(emails: &[String]) -> Result<Vec<Mailbox>, String> {
    emails
        .iter()
        .map(|e| match super::x509::parse_rfc2821_mailbox(e.as_bytes()) {
            Some((local, domain)) => Ok(Mailbox { local, domain: domain.to_lowercase() }),
            None => Err(format!("cannot parse rfc822Name {}", quote(e))),
        })
        .collect()
}

/// Go's `checkConstraints` once the sets are queried: `permitted` is the permitted set's match
/// (`None` without a set), `excluded` the excluded one's.
fn check_constraints(kind: &str, shown: &str, permitted: Option<Option<String>>, excluded: Option<Option<String>>) -> Result<(), String> {
    if let Some(None) = permitted {
        return Err(format!("{kind} {} is not permitted by any constraint", quote(shown)));
    }
    if let Some(Some(c)) = excluded {
        return Err(format!("{kind} {} is excluded by constraint {}", quote(shown), quote(&c)));
    }
    Ok(())
}

/// One CA's constraints and its position in the chain.
struct ChainConstraints {
    index: usize,
    ip_permitted: Option<IpConstraints>,
    ip_excluded: Option<IpConstraints>,
    dns_permitted: Option<DnsConstraints>,
    dns_excluded: Option<DnsConstraints>,
    uri_permitted: Option<DnsConstraints>,
    uri_excluded: Option<DnsConstraints>,
    email_permitted: Option<EmailConstraints>,
    email_excluded: Option<EmailConstraints>,
}

/// One certificate's names as `chainConstraints.check` takes them.
struct Names<'a> {
    dns: &'a [String],
    uris: &'a [ParsedUri],
    emails: &'a [Mailbox],
    ips: &'a [std::net::IpAddr],
}

impl ChainConstraints {
    fn new(index: usize, c: &Certificate) -> ChainConstraints {
        ChainConstraints {
            index,
            ip_permitted: IpConstraints::new(&c.permitted_ip_ranges),
            ip_excluded: IpConstraints::new(&c.excluded_ip_ranges),
            dns_permitted: DnsConstraints::new(&c.permitted_dns_domains, true),
            dns_excluded: DnsConstraints::new(&c.excluded_dns_domains, false),
            uri_permitted: DnsConstraints::new(&c.permitted_uri_domains, true),
            uri_excluded: DnsConstraints::new(&c.excluded_uri_domains, false),
            email_permitted: EmailConstraints::new(&c.permitted_email_addresses, true),
            email_excluded: EmailConstraints::new(&c.excluded_email_addresses, false),
        }
    }

    /// Go's `chainConstraints.check`: addresses, DNS names, URIs, then email addresses.
    fn check(&self, names: &Names<'_>) -> Result<(), String> {
        self.check_ips(names.ips)?;
        self.check_dns(names.dns)?;
        self.check_uris(names.uris)?;
        self.check_emails(names.emails)
    }

    fn check_uris(&self, uris: &[ParsedUri]) -> Result<(), String> {
        for u in uris {
            if !super::x509::domain_name_valid(&u.domain, false) {
                return Err(format!("x509: internal error: URI SAN {} failed to parse", quote(&u.text)));
            }
            let permitted = self.uri_permitted.as_ref().map(|s| s.query(&u.domain));
            let excluded = self.uri_excluded.as_ref().map(|s| s.query(&u.domain));
            check_constraints("URI", &u.text, permitted, excluded)?;
        }
        Ok(())
    }

    fn check_emails(&self, emails: &[Mailbox]) -> Result<(), String> {
        for e in emails {
            if !super::x509::domain_name_valid(&e.domain, false) {
                return Err(format!("x509: cannot parse rfc822Name {}", quote(&e.text())));
            }
            let permitted = self.email_permitted.as_ref().map(|s| s.query(e));
            let excluded = self.email_excluded.as_ref().map(|s| s.query(e));
            check_constraints("email address", &e.text(), permitted, excluded)?;
        }
        Ok(())
    }

    fn check_ips(&self, ips: &[std::net::IpAddr]) -> Result<(), String> {
        for ip in ips {
            let bytes = match ip {
                std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
                std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            let name = quote(&ip_string(ip));
            if let Some(set) = &self.ip_permitted
                && set.query(&bytes).is_none()
            {
                return Err(format!("IP address {name} is not permitted by any constraint"));
            }
            if let Some(set) = &self.ip_excluded
                && let Some(c) = set.query(&bytes)
            {
                return Err(format!("IP address {name} is excluded by constraint {}", quote(&c.go_string())));
            }
        }
        Ok(())
    }

    fn check_dns(&self, dns: &[String]) -> Result<(), String> {
        for d in dns {
            if !super::x509::domain_name_valid(d, false) {
                return Err(format!("x509: cannot parse dnsName {}", quote(d)));
            }
            if let Some(set) = &self.dns_permitted
                && set.query(d).is_none()
            {
                return Err(format!("DNS name {} is not permitted by any constraint", quote(d)));
            }
            if let Some(set) = &self.dns_excluded
                && let Some(c) = set.query(d)
            {
                return Err(format!("DNS name {} is excluded by constraint {}", quote(d), quote(&c)));
            }
        }
        Ok(())
    }
}

/// Go's `checkChainConstraints`: the names of each certificate against the constraints of the
/// CAs above it.
fn check_chain_constraints(chain: &[&Certificate]) -> Result<(), String> {
    let all: Vec<ChainConstraints> =
        chain.iter().enumerate().filter(|(_, c)| c.has_name_constraints).map(|(index, c)| ChainConstraints::new(index, c)).collect();
    if all.is_empty() {
        return Ok(());
    }

    let mut current = 0;
    for (i, c) in chain.iter().enumerate() {
        if !c.has_san {
            continue;
        }
        if i >= all[current].index {
            while all[current].index <= i {
                if current + 1 == all.len() {
                    return Ok(());
                }
                current += 1;
            }
        }
        let uris = parse_uris(&c.uris)?;
        let emails = parse_mailboxes(&c.email_addresses)?;
        let names = Names { dns: &c.dns_names, uris: &uris, emails: &emails, ips: &c.ip_addresses };
        for n in &all[current..] {
            n.check(&names)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(cidr: &str) -> IpNet {
        let (ip, bits) = cidr.split_once('/').expect("cidr");
        let ip: std::net::IpAddr = ip.parse().expect("ip");
        let (ip, len) = match ip {
            std::net::IpAddr::V4(v4) => (v4.octets().to_vec(), 4),
            std::net::IpAddr::V6(v6) => (v6.octets().to_vec(), 16),
        };
        let bits: usize = bits.parse().expect("bits");
        let mask = (0..len).map(|i| (0..8).fold(0u8, |m, b| if i * 8 + b < bits { m | 0x80 >> b } else { m })).collect();
        IpNet { ip, mask }
    }

    /// One CA's constraints, as `checkChainConstraints` builds them.
    fn constraints(permitted_dns: &[&str], excluded_dns: &[&str], permitted_ips: &[&str], excluded_ips: &[&str]) -> ChainConstraints {
        let strings = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let nets = |l: &[&str]| l.iter().map(|s| net(s)).collect::<Vec<_>>();
        ChainConstraints {
            index: 1,
            ip_permitted: IpConstraints::new(&nets(permitted_ips)),
            ip_excluded: IpConstraints::new(&nets(excluded_ips)),
            dns_permitted: DnsConstraints::new(&strings(permitted_dns), true),
            dns_excluded: DnsConstraints::new(&strings(excluded_dns), false),
            uri_permitted: None,
            uri_excluded: None,
            email_permitted: None,
            email_excluded: None,
        }
    }

    fn check(c: &ChainConstraints, dns: &[&str], ips: &[&str]) -> Result<(), String> {
        let dns: Vec<String> = dns.iter().map(|s| s.to_string()).collect();
        let ips: Vec<std::net::IpAddr> = ips.iter().map(|s| s.parse().expect("ip")).collect();
        c.check(&Names { dns: &dns, uris: &[], emails: &[], ips: &ips })
    }

    /// The expected results are what Go's `Certificate.Verify` returned for a CA with these
    /// constraints and a leaf with these SANs (without the "not authorized to sign" prefix).
    #[test]
    fn dns_constraints_match_gos() {
        let permitted = constraints(&["example.test"], &[], &[], &[]);
        for ok in ["a.example.test", "example.test", "EXAMPLE.TEST", "a.b.example.test", "*.example.test"] {
            assert_eq!(check(&permitted, &[ok], &[]), Ok(()), "{ok}");
        }
        assert_eq!(
            check(&permitted, &["badexample.test"], &[]),
            Err("DNS name \"badexample.test\" is not permitted by any constraint".into())
        );
        assert_eq!(
            check(&permitted, &["a.example.test", "other.test"], &[]),
            Err("DNS name \"other.test\" is not permitted by any constraint".into())
        );

        let dotted = constraints(&[".example.test"], &[], &[], &[]);
        assert_eq!(check(&dotted, &["example.test"], &[]), Err("DNS name \"example.test\" is not permitted by any constraint".into()));
        assert_eq!(check(&dotted, &["a.example.test"], &[]), Ok(()));
        assert_eq!(check(&constraints(&["example.test", "a.example.test"], &[], &[], &[]), &["b.example.test"], &[]), Ok(()));
        assert_eq!(check(&constraints(&[""], &[], &[], &[]), &["anything.test"], &[]), Ok(()));
    }

    #[test]
    fn excluded_dns_constraints_name_the_matching_constraint() {
        let excluded = |name: &str, constraint: &str| Err(format!("DNS name \"{name}\" is excluded by constraint \"{constraint}\""));
        let c = constraints(&[], &["blocked.example.test"], &[], &[]);
        assert_eq!(check(&c, &["blocked.example.test"], &[]), excluded("blocked.example.test", "blocked.example.test"));
        assert_eq!(check(&c, &["x.blocked.example.test"], &[]), excluded("x.blocked.example.test", "blocked.example.test"));
        // A wildcard SAN covers the excluded name.
        assert_eq!(check(&c, &["*.example.test"], &[]), excluded("*.example.test", "blocked.example.test"));
        assert_eq!(check(&c, &["*.blocked.example.test"], &[]), excluded("*.blocked.example.test", "blocked.example.test"));
        assert_eq!(check(&c, &["ok.example.test"], &[]), Ok(()));

        let dotted = constraints(&[], &[".blocked.example.test"], &[], &[]);
        assert_eq!(check(&dotted, &["blocked.example.test"], &[]), Ok(()));
        assert_eq!(check(&dotted, &["x.blocked.example.test"], &[]), excluded("x.blocked.example.test", ".blocked.example.test"));

        // The broader of two overlapping constraints survives pruning and is the one named.
        let overlapping = constraints(&[], &["example.test", "a.example.test"], &[], &[]);
        assert_eq!(check(&overlapping, &["a.example.test"], &[]), excluded("a.example.test", "example.test"));
        // The constraint keeps the case it was written in.
        let mixed = constraints(&[], &["Blocked.Example.Test"], &[], &[]);
        assert_eq!(check(&mixed, &["blocked.example.test"], &[]), excluded("blocked.example.test", "Blocked.Example.Test"));
    }

    #[test]
    fn ip_constraints_match_gos() {
        let permitted = constraints(&[], &[], &["10.0.0.0/8", "2001:db8::/32"], &[]);
        let not_permitted = |ip: &str| Err(format!("IP address \"{ip}\" is not permitted by any constraint"));
        assert_eq!(check(&permitted, &[], &["10.1.2.3"]), Ok(()));
        assert_eq!(check(&permitted, &[], &["2001:db8::1"]), Ok(()));
        assert_eq!(check(&permitted, &[], &["11.0.0.1"]), not_permitted("11.0.0.1"));
        assert_eq!(check(&permitted, &[], &["2001:db9::1"]), not_permitted("2001:db9::1"));
        assert_eq!(check(&permitted, &[], &["10.0.0.1", "192.0.2.1"]), not_permitted("192.0.2.1"));
        // IP constraints do not apply to DNS names.
        assert_eq!(check(&permitted, &["anything.test"], &[]), Ok(()));
        assert_eq!(check(&constraints(&[], &[], &["10.0.0.0/8", "10.1.0.0/16"], &[]), &[], &["11.0.0.1"]), not_permitted("11.0.0.1"));

        let excluded = constraints(&[], &[], &[], &["192.0.2.0/24", "2001:db8::/32"]);
        let is_excluded = |ip: &str, net: &str| Err(format!("IP address \"{ip}\" is excluded by constraint \"{net}\""));
        assert_eq!(check(&excluded, &[], &["192.0.2.7"]), is_excluded("192.0.2.7", "192.0.2.0/24"));
        assert_eq!(check(&excluded, &[], &["2001:db8::5"]), is_excluded("2001:db8::5", "2001:db8::/32"));
        assert_eq!(check(&excluded, &[], &["192.0.3.1"]), Ok(()));

        let both = constraints(&["example.test"], &[], &["10.0.0.0/8"], &[]);
        assert_eq!(check(&both, &["a.example.test"], &["11.1.1.1"]), not_permitted("11.1.1.1"));
    }

    #[test]
    fn unparseable_dns_names_are_an_error() {
        let c = constraints(&["example.test"], &[], &[], &[]);
        assert_eq!(check(&c, &["a.example.test."], &[]), Err("x509: cannot parse dnsName \"a.example.test.\"".into()));
    }

    #[test]
    fn the_hint_names_a_certificate_by_common_name_organization_or_serial() {
        let err = |hint: &str, cert: &str| BuildError::UnknownAuthority(Some((hint.into(), cert.into()))).text();
        assert_eq!(
            err("x509: ECDSA verification failure", "Spectra Edge CA"),
            "x509: certificate signed by unknown authority (possibly because of \"x509: ECDSA verification failure\" while trying to verify candidate authority certificate \"Spectra Edge CA\")"
        );
        assert_eq!(BuildError::UnknownAuthority(None).text(), "x509: certificate signed by unknown authority");
    }

    #[test]
    fn dns_order_puts_the_dot_below_every_label_byte() {
        assert_eq!(dns_compare("a.com", "a-a.com"), Ordering::Less);
        assert_eq!(dns_compare("A.com", "a.com"), Ordering::Equal);
        assert_eq!(dns_compare("com", "a.com"), Ordering::Less);
        assert!(dns_has_suffix("example.test", "a.EXAMPLE.test"));
        assert!(!dns_has_suffix("example.test", "badexample.test"));
        assert!(!dns_has_suffix(".example.test", "example.test"));
        assert!(dns_has_suffix(".example.test", "a.example.test"));
    }
}
