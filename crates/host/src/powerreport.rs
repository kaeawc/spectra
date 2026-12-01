//! The `spectra power --json` envelope and the pieces of its baseline assembly that the CLI and
//! the daemon share, so both emit the same JSON (Go's `internal/powerreport`).

use serde::{Deserialize, Serialize};
use spectra_base::gojson::{self, GoTime};

use crate::sysinfo::energy_impact::ImpactBreakdown;
use crate::sysinfo::power::{EnergyUser, PowerAssertion, PowerState};

/// The stable JSON envelope emitted by `spectra power --json`. Field names match across modes;
/// backends fill what they can and missing data is omitted rather than zeroed. It reads back from
/// that JSON (the Go daemon's `power.current` answers in it), a missing field at its zero value.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub interval_ms: i64,
    pub mode: String,
    pub sampled_at: GoTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub battery: Option<BatteryInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thermal: Option<ThermalInfo>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub assertions: Vec<PowerAssertion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<PackageEnergy>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub processes: Vec<ProcessEnergy>,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub skipped: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BatteryInfo {
    pub on_battery: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pct: i64,
    /// False on a machine with no battery (desktop, server, VM); absent when that could not be
    /// read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub present: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ThermalInfo {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pressure: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub throttled: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cpu_speed_limit_pct: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub lowest_cpu_speed_limit_pct: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub average_cpu_speed_limit_pct: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub percent_thermal_throttled: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PackageEnergy {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub joules: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub cpu_joules: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub gpu_joules: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub ane_joules: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub dram_joules: f64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub interval_ns: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProcessWakeups {
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub interrupt: u64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub pkg_idle: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProcessEnergy {
    pub pid: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub command: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub billed_energy_nj: u64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub gpu_time_ns: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wakeups: Option<ProcessWakeups>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact: Option<ImpactBreakdown>,
    pub source: String,
}

/// Go's `FillState`: the battery, thermal and assertion sections of a power state, each only
/// when the state has something to say.
pub fn fill_state(r: &mut Report, s: &PowerState) {
    if s.on_battery || s.battery_pct > 0 || s.has_battery.is_some() {
        r.battery = Some(BatteryInfo { on_battery: s.on_battery, pct: s.battery_pct, present: s.has_battery });
    }
    if !s.thermal_pressure.is_empty() || s.thermal_throttled || s.cpu_speed_limit_pct > 0 {
        r.thermal = Some(ThermalInfo {
            pressure: s.thermal_pressure.clone(),
            throttled: s.thermal_throttled,
            cpu_speed_limit_pct: s.cpu_speed_limit_pct,
            lowest_cpu_speed_limit_pct: s.lowest_cpu_speed_limit_pct,
            average_cpu_speed_limit_pct: s.average_cpu_speed_limit_pct,
            percent_thermal_throttled: s.percent_thermal_throttled,
        });
    }
    if !s.assertions.is_empty() {
        r.assertions = s.assertions.clone();
    }
}

/// Go's `ProcessesFromEnergyTopUsers`: `top`'s power column as rows with no breakdown beyond
/// the score.
pub fn processes_from_energy_top_users(users: &[EnergyUser]) -> Vec<ProcessEnergy> {
    users
        .iter()
        .map(|u| ProcessEnergy {
            pid: u.pid,
            command: u.command.clone(),
            impact: Some(ImpactBreakdown { total: u.energy_impact, from_energy: u.energy_impact, ..ImpactBreakdown::default() }),
            source: "top".to_string(),
            ..ProcessEnergy::default()
        })
        .collect()
}

/// The `interval_ms` the CLI reports when `--interval` is unset.
pub const DEFAULT_INTERVAL_MS: i64 = 1000;

/// Go's `Baseline`: the report for the no-flag (`pmset` and `top`) mode.
pub fn baseline(state: &PowerState, now: GoTime, interval_ms: i64) -> Report {
    let mut r = Report { interval_ms, mode: "baseline".to_string(), sampled_at: now, ..Report::default() };
    fill_state(&mut r, state);
    r.processes = processes_from_energy_top_users(&state.energy_top_users);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    // Go: TestFillStateReportsMissingBattery.
    #[test]
    fn fill_state_reports_missing_battery() {
        let mut r = Report::default();
        fill_state(&mut r, &PowerState { has_battery: Some(false), ..PowerState::default() });
        let b = r.battery.expect("battery");
        assert_eq!(b.present, Some(false));
        assert!(String::from_utf8(gojson::to_vec(&b).expect("json")).expect("utf8").contains(r#""present":false"#));

        let mut unknown = Report::default();
        fill_state(&mut unknown, &PowerState::default());
        assert_eq!(unknown.battery, None, "unknown battery is omitted");
    }

    #[test]
    fn fill_state_sections_follow_their_conditions() {
        let mut r = Report::default();
        let state = PowerState {
            thermal_pressure: "fair".into(),
            assertions: vec![PowerAssertion { kind: "PreventSystemSleep".into(), pid: 7, name: String::new() }],
            ..PowerState::default()
        };
        fill_state(&mut r, &state);
        assert_eq!(r.battery, None);
        assert_eq!(r.thermal.as_ref().map(|t| t.pressure.as_str()), Some("fair"));
        assert_eq!(r.assertions.len(), 1);
    }

    #[test]
    fn baseline_ranks_top_users_with_their_score() {
        let state = PowerState {
            energy_top_users: vec![EnergyUser { pid: 4, energy_impact: 12.5, command: "a b".into() }],
            ..PowerState::default()
        };
        let r = baseline(&state, GoTime::zero(), DEFAULT_INTERVAL_MS);
        assert_eq!((r.mode.as_str(), r.interval_ms), ("baseline", 1000));
        assert_eq!(r.processes[0].source, "top");
        assert_eq!(r.processes[0].impact.map(|i| (i.total, i.from_energy)), Some((12.5, 12.5)));
    }
}
