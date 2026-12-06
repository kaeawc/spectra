//! A bounded address-to-name cache filled from DNS answers.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use crate::dns::{DnsData, DnsMessage, DnsRecord};

/// Maps an address to the name that was asked for when it was answered. Full means the oldest
/// insertion goes (first in, first out); answering an address again updates its name in place.
/// TTLs are not tracked: a flow often outlives its record's TTL and should keep its name.
#[derive(Debug, Clone)]
pub struct NameCache {
    names: HashMap<IpAddr, String>,
    order: VecDeque<IpAddr>,
    capacity: usize,
}

impl NameCache {
    pub fn new(capacity: usize) -> Self {
        Self { names: HashMap::new(), order: VecDeque::new(), capacity }
    }

    pub fn get(&self, addr: &IpAddr) -> Option<&str> {
        self.names.get(addr).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    pub fn insert(&mut self, addr: IpAddr, name: &str) {
        if self.capacity == 0 {
            return;
        }
        if let Some(existing) = self.names.get_mut(&addr) {
            name.clone_into(existing);
            return;
        }
        while self.names.len() >= self.capacity {
            let Some(old) = self.order.pop_front() else { break };
            self.names.remove(&old);
        }
        self.names.insert(addr, name.to_string());
        self.order.push_back(addr);
    }

    /// Records the A and AAAA answers for the first question's name, or for a name its CNAME
    /// chain reaches, under the question's name, so an address reached through a CNAME is
    /// labelled with the name the client asked for. Answers for other owners (an AXFR's zone
    /// records, say) are skipped. Returns how many addresses were recorded.
    pub fn record(&mut self, msg: &DnsMessage) -> usize {
        let Some(asked) = msg.questions.first().filter(|_| msg.is_response && msg.rcode == 0) else {
            return 0;
        };
        let owners = cname_chain(&asked.name, &msg.answers);
        let mut n = 0;
        for answer in msg.answers.iter().filter(|a| owners.contains(a.name.as_str())) {
            let addr: IpAddr = match answer.data {
                DnsData::A(a) => a.into(),
                DnsData::Aaaa(a) => a.into(),
                DnsData::Cname(_) | DnsData::Other => continue,
            };
            self.insert(addr, &asked.name);
            n += 1;
        }
        n
    }
}

/// `asked` and every name its CNAME records reach, in any answer order.
fn cname_chain<'a>(asked: &'a str, answers: &'a [DnsRecord]) -> HashSet<&'a str> {
    let mut targets: HashMap<&str, Vec<&str>> = HashMap::new();
    for a in answers {
        if let DnsData::Cname(t) = &a.data {
            targets.entry(a.name.as_str()).or_default().push(t.as_str());
        }
    }
    let mut seen = HashSet::from([asked]);
    let mut todo = vec![asked];
    while let Some(name) = todo.pop() {
        for &t in targets.get(name).into_iter().flatten() {
            if seen.insert(t) {
                todo.push(t);
            }
        }
    }
    seen
}

#[cfg(test)]
mod tests;
