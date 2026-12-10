//! The engine: the one stateful object a shell holds.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use spectra_flow::{Endpoint, Flow, FlowConfig, FlowKey, FlowName, FlowTable};

use crate::agg::{self, Aggregates};
use crate::sync::{Mutex, MutexGuard, PoisonError};
#[cfg(feature = "persist")]
use crate::types::StoredIssue;
use crate::types::{AppMetadata, Capabilities, EngineConfig, Finding, FlowKeyRecord, FlowRecord, MobileError, NameSource, Report};

/// Packets and app metadata in; flows, findings and reports out. Every method takes `&self`
/// (state sits behind one mutex), so a binding can share one handle across threads.
#[derive(Debug)]
#[cfg_attr(feature = "ffi", derive(uniffi::Object))]
pub struct Engine {
    state: Mutex<State>,
    /// Serializes [`Engine::persist`] calls from report capture through the save, so snapshots
    /// commit in timestamp order; holds the last persisted timestamp. Taken before `state`,
    /// never while holding it.
    #[cfg(feature = "persist")]
    persisted: Mutex<Option<u64>>,
    /// The store's clock, set to each persist's `now_micros` while `persisted` is held.
    #[cfg(feature = "persist")]
    store_clock: std::sync::Arc<crate::persist::PersistClock>,
}

#[derive(Debug)]
struct State {
    config: EngineConfig,
    table: FlowTable,
    /// The shell's app uid per live flow.
    attribution: HashMap<FlowKey, u32>,
    apps: BTreeMap<u32, AppMetadata>,
    /// Flows that left the table (expired or evicted), folded.
    finished: Aggregates,
    #[cfg(feature = "intel")]
    trackers: crate::trackers::TrackerCache,
    #[cfg(feature = "tier-developer")]
    capture: crate::capture::Capture,
    #[cfg(feature = "persist")]
    db: Option<std::sync::Arc<spectra_store::store::Db>>,
}

// The binding's surface (`ffi`): every call here is exported as written.
#[cfg_attr(feature = "ffi", uniffi::export)]
impl Engine {
    /// An engine with `config`. Fails when the config asks for something this build left out
    /// (a store path without `persist`, a capture without `tier-developer`) or the store does
    /// not open.
    #[cfg_attr(feature = "ffi", uniffi::constructor)]
    pub fn new(config: EngineConfig) -> Result<Engine, MobileError> {
        #[cfg(feature = "persist")]
        {
            Engine::with_store_options(config, spectra_store::store::Options::default())
        }
        #[cfg(not(feature = "persist"))]
        {
            if config.store_path.is_some() {
                return Err(MobileError::NotCompiled("store_path needs the persist feature".to_string()));
            }
            Engine::build(config)
        }
    }

    /// What this build compiled in.
    pub fn capabilities(&self) -> Capabilities {
        Capabilities::current()
    }

    /// One raw IP packet (what the tun interface yields), at the shell's timestamp in
    /// microseconds, from the app `app_uid` when the shell knows it. Returns whether the packet
    /// decoded; one that did not is counted in [`Report::stats`] and otherwise ignored.
    pub fn ingest_packet(&self, packet: Vec<u8>, timestamp_micros: u64, app_uid: Option<u32>) -> bool {
        let mut s = self.lock();
        #[cfg(feature = "tier-developer")]
        s.capture.push(timestamp_micros, &packet);
        let Ok(ingested) = s.table.ingest(&packet, timestamp_micros) else {
            return false;
        };
        if let Some(flow) = ingested.evicted {
            s.finish(flow);
        }
        if let (Some(key), Some(uid)) = (ingested.key, app_uid) {
            s.attribution.entry(key).or_insert(uid);
        }
        true
    }

    /// Adds or replaces what the shell knows about the app `meta.uid`. Its declared
    /// permissions and hosts are kept sorted and deduplicated.
    pub fn set_app_metadata(&self, mut meta: AppMetadata) {
        meta.declared_permissions.sort();
        meta.declared_permissions.dedup();
        meta.declared_hosts.sort();
        meta.declared_hosts.dedup();
        self.lock().apps.insert(meta.uid, meta);
    }

    /// Attributes a live flow to `app_uid`, for a shell that learns the owner after the first
    /// packet (Android's `getConnectionOwnerUid`, an iOS app proxy's flow metadata). Replaces an
    /// earlier attribution. Returns whether the flow is live.
    pub fn attribute_flow(&self, key: FlowKeyRecord, app_uid: u32) -> Result<bool, MobileError> {
        let local = Endpoint { addr: parse_addr(&key.local_addr)?, port: key.local_port };
        let remote = Endpoint { addr: parse_addr(&key.remote_addr)?, port: key.remote_port };
        let key = FlowKey::new(key.protocol, local, remote);
        let mut s = self.lock();
        if s.table.get(&key).is_none() {
            return Ok(false);
        }
        s.attribution.insert(key, app_uid);
        Ok(true)
    }

    /// The live flows, oldest first.
    pub fn flows(&self) -> Vec<FlowRecord> {
        let mut s = self.lock();
        s.live_records()
    }

    /// Finishes the flows idle for at least the configured timeout at `now_micros` and returns
    /// them, oldest first. Their totals stay in findings and reports.
    pub fn expire(&self, now_micros: u64) -> Vec<FlowRecord> {
        let mut s = self.lock();
        let timeout = s.config.idle_timeout_micros;
        let flows = s.table.expire(now_micros, timeout);
        flows.into_iter().map(|f| s.finish(f)).collect()
    }

    /// Tracker contacts per app, over every flow seen: attributed apps by uid, then unattributed
    /// traffic; within an app, by tracker id. Empty without the `intel` feature.
    pub fn findings(&self) -> Vec<Finding> {
        let mut s = self.lock();
        let all = s.aggregates();
        all.findings(&s.apps)
    }

    /// The summary at `now_micros` (the shell's clock; it only stamps the report).
    pub fn report(&self, now_micros: u64) -> Report {
        let mut s = self.lock();
        s.report(now_micros)
    }

    /// [`Engine::report`] as JSON.
    pub fn report_json(&self, now_micros: u64) -> Result<String, MobileError> {
        serde_json::to_string(&self.report(now_micros)).map_err(|e| MobileError::Serialize(e.to_string()))
    }
}

// The `cfg` sits on the block, not the method: UniFFI's export macro sees methods before `cfg`
// strips them, so each feature-gated call gets its own exported block.
#[cfg(feature = "persist")]
#[cfg_attr(feature = "ffi", uniffi::export)]
impl Engine {
    /// Writes the report at `now_micros` to the store as a `mobile` snapshot and reconciles its
    /// findings with the store's issues; returns the touched issue ids. Fails when no store path
    /// was configured, or with [`MobileError::InvalidTimestamp`] (writing nothing) when
    /// `now_micros` is not later than this engine's last successful persist, or when this device's `mobile`
    /// snapshot at `now_micros` is already stored. With
    /// [`EngineConfig::keep_snapshots`], then deletes this device's older `mobile` snapshots; a
    /// failure there is a [`MobileError::Store`] after the snapshot was saved, and the next
    /// persist prunes again.
    pub fn persist(&self, now_micros: u64) -> Result<Vec<String>, MobileError> {
        // Held from capture through the save, so two calls cannot commit out of order. The state
        // lock covers only building the report; the SQLite transaction runs after it drops, so
        // ingest is not blocked by the disk.
        let mut last = self.persisted.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(prev) = *last
            && now_micros <= prev
        {
            return Err(MobileError::InvalidTimestamp(format!("persist at {now_micros} µs is not after the last one at {prev} µs")));
        }
        let (db, device_id, keep, apps, report, json) = {
            let mut s = self.lock();
            let db = s.db.clone().ok_or_else(|| MobileError::InvalidConfig("no store_path configured".to_string()))?;
            let report = s.report(now_micros);
            let json = serde_json::to_string(&report).map_err(|e| MobileError::Serialize(e.to_string()))?;
            (db, s.config.device_id.clone(), s.config.keep_snapshots, s.apps.clone(), report, json)
        };
        self.store_clock.set(now_micros);
        let ids = crate::persist::save(&db, &device_id, &apps, &report, &json)?;
        *last = Some(now_micros);
        if let Some(keep) = keep {
            crate::persist::prune(&db, &device_id, keep, &crate::persist::snapshot_id(&device_id, now_micros))?;
        }
        Ok(ids)
    }

    /// The store's open and acknowledged issues for this device, newest-updated first: what
    /// earlier persists found, including those of an engine before a restart. Fails when no
    /// store path was configured.
    pub fn stored_issues(&self) -> Result<Vec<StoredIssue>, MobileError> {
        let (db, device_id) = self.store()?;
        crate::persist::stored_issues(&db, &device_id)
    }

    /// The reports this device persisted with `now_micros` from `since_micros` through
    /// `until_micros` (inclusive), oldest first; those pruned by
    /// [`EngineConfig::keep_snapshots`] are gone. Fails when no store path was configured, or
    /// with [`MobileError::Serialize`] when a stored report no longer reads.
    pub fn stored_reports(&self, since_micros: u64, until_micros: u64) -> Result<Vec<Report>, MobileError> {
        let (db, device_id) = self.store()?;
        crate::persist::stored_reports(&db, &device_id, since_micros, until_micros)
    }
}

#[cfg(feature = "persist")]
impl Engine {
    /// The store and this device's id, taken under the state lock and used after it drops.
    fn store(&self) -> Result<(std::sync::Arc<spectra_store::store::Db>, String), MobileError> {
        let s = self.lock();
        let db = s.db.clone().ok_or_else(|| MobileError::InvalidConfig("no store_path configured".to_string()))?;
        Ok((db, s.config.device_id.clone()))
    }
}

#[cfg(feature = "tier-developer")]
#[cfg_attr(feature = "ffi", uniffi::export)]
impl Engine {
    /// The packets the capture ring holds, as a pcap (raw IP link type). Developer builds only:
    /// the packets carry payload. Fails with [`MobileError::InvalidTimestamp`] when a held
    /// packet's timestamp is past pcap's 32-bit seconds.
    pub fn export_pcap(&self) -> Result<Vec<u8>, MobileError> {
        self.lock().capture.pcap()
    }
}

// Not exported. `with_store_options` stays out of the binding because `store::Options` holds an
// `Arc<dyn Clock>`, which UniFFI cannot carry.
impl Engine {
    fn build(config: EngineConfig) -> Result<Engine, MobileError> {
        if config.max_flows == 0 {
            return Err(MobileError::InvalidConfig("max_flows must be at least 1".to_string()));
        }
        if config.keep_snapshots == Some(0) {
            return Err(MobileError::InvalidConfig("keep_snapshots must be at least 1".to_string()));
        }
        if !cfg!(feature = "tier-developer") && config.capture_max_bytes != 0 {
            return Err(MobileError::NotCompiled("packet capture needs tier-developer".to_string()));
        }
        let table = FlowTable::new(FlowConfig {
            max_flows: config.max_flows as usize,
            max_names: config.max_names as usize,
            max_hello_bytes: config.max_hello_bytes as usize,
        });
        Ok(Engine {
            state: Mutex::new(State {
                #[cfg(feature = "tier-developer")]
                capture: crate::capture::Capture::new(config.capture_max_bytes),
                config,
                table,
                attribution: HashMap::new(),
                apps: BTreeMap::new(),
                finished: Aggregates::default(),
                #[cfg(feature = "intel")]
                trackers: crate::trackers::TrackerCache::default(),
                #[cfg(feature = "persist")]
                db: None,
            }),
            #[cfg(feature = "persist")]
            persisted: Mutex::new(None),
            #[cfg(feature = "persist")]
            store_clock: std::sync::Arc::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A panic mid-call leaves plain data behind; carrying on beats poisoning the shell.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// [`Engine::new`] with the store's clock and id seams (tests; not part of the binding).
    #[cfg(feature = "persist")]
    #[doc(hidden)]
    pub fn with_store_options(config: EngineConfig, mut opts: spectra_store::store::Options) -> Result<Engine, MobileError> {
        // The store's time is always the shell's `now_micros` (see `persist`), so a caller's
        // clock is replaced; its id generator stays.
        let clock = std::sync::Arc::new(crate::persist::PersistClock::default());
        opts.clock = Some(clock.clone());
        let db = config.store_path.as_deref().map(|p| crate::persist::open(p, opts)).transpose()?;
        let mut engine = Engine::build(config)?;
        engine.store_clock = clock;
        engine.lock().db = db.map(std::sync::Arc::new);
        Ok(engine)
    }
}

impl State {
    /// Folds a flow that left the table and forgets its attribution.
    fn finish(&mut self, flow: Flow) -> FlowRecord {
        let r = self.record(&flow);
        self.attribution.remove(&flow.key);
        self.finished.add(&r);
        r
    }

    fn live_records(&mut self) -> Vec<FlowRecord> {
        let mut flows: Vec<Flow> = self.table.flows().cloned().collect();
        flows.sort_by_key(|f| (f.first_seen, f.key));
        flows.iter().map(|f| self.record(f)).collect()
    }

    /// Finished aggregates plus the live flows.
    fn aggregates(&mut self) -> Aggregates {
        let mut all = self.finished.clone();
        for r in self.live_records() {
            all.add(&r);
        }
        all
    }

    fn report(&mut self, now_micros: u64) -> Report {
        let all = self.aggregates();
        let intel = intel_info();
        Report {
            generated_at_micros: now_micros,
            capabilities: Capabilities::with_intel(intel.as_ref()),
            stats: agg::stats(self.table.stats(), self.table.len()),
            apps: all.summaries(&self.apps),
            findings: all.findings(&self.apps),
            intel,
        }
    }

    fn record(&mut self, f: &Flow) -> FlowRecord {
        let app_uid = self.attribution.get(&f.key).copied();
        let display_name = f.display_name().map(str::to_string);
        let trackers = self.trackers_for(display_name.as_deref());
        let tls = f.tls.as_ref();
        FlowRecord {
            protocol: f.key.protocol,
            initiator_addr: f.initiator.addr.to_string(),
            initiator_port: f.initiator.port,
            responder_addr: f.responder.addr.to_string(),
            responder_port: f.responder.port,
            packets_sent: f.from_initiator.packets,
            bytes_sent: f.from_initiator.bytes,
            packets_received: f.from_responder.packets,
            bytes_received: f.from_responder.bytes,
            first_seen_micros: f.first_seen,
            last_seen_micros: f.last_seen,
            display_name,
            name_source: name_source(&f.name),
            dns_name: f.dns_name.clone(),
            sni: tls.and_then(|t| t.sni.clone()),
            alpn: tls.map(|t| t.alpn.clone()).unwrap_or_default(),
            ja4: tls.map(|t| t.ja4.clone()),
            ech: tls.is_some_and(|t| t.ech),
            app_uid,
            app_id: app_uid.and_then(|u| self.apps.get(&u)).map(|m| m.app_id.clone()),
            trackers,
        }
    }

    #[cfg(feature = "intel")]
    fn trackers_for(&mut self, host: Option<&str>) -> Vec<crate::types::TrackerRef> {
        host.map(|h| self.trackers.lookup(h)).unwrap_or_default()
    }

    #[cfg(not(feature = "intel"))]
    fn trackers_for(&mut self, _host: Option<&str>) -> Vec<crate::types::TrackerRef> {
        Vec::new()
    }
}

#[cfg(feature = "intel")]
pub(crate) fn intel_info() -> Option<crate::types::IntelInfo> {
    Some(crate::trackers::intel_info())
}

#[cfg(not(feature = "intel"))]
pub(crate) fn intel_info() -> Option<crate::types::IntelInfo> {
    None
}

fn name_source(n: &FlowName) -> NameSource {
    match n {
        FlowName::Unknown => NameSource::Unknown,
        FlowName::Dns(_) => NameSource::Dns,
        FlowName::Sni(_) => NameSource::Sni,
        FlowName::EchIpOnly => NameSource::EchIpOnly,
    }
}

fn parse_addr(s: &str) -> Result<IpAddr, MobileError> {
    s.trim().parse().map_err(|_| MobileError::InvalidAddress(s.to_string()))
}
