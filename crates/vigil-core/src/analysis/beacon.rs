//! Beaconing detector (`docs/03 §6`, `docs/24`): a pure function over connection timestamps,
//! plus a bounded tracker that feeds it from a stream of new outbound connections.

use std::collections::HashMap;
use std::hash::Hash;

/// Detector thresholds (`[beaconing]` in `config/default-policy.toml`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BeaconConfig {
    pub window_ms: u64,
    pub min_samples: usize,
    pub max_cv: f64,
    pub min_interval_ms: f64,
    /// Jittered beacons (sleep ± random %) fail the CV test; they are caught by a robust rule
    /// that needs more samples: interquartile range of the intervals over their median at most
    /// `jitter_max_spread` (a uniform ± j jitter gives about j).
    pub jitter_min_samples: usize,
    pub jitter_max_spread: f64,
}

impl Default for BeaconConfig {
    fn default() -> Self {
        Self {
            window_ms: 30 * 60 * 1000,
            min_samples: 6,
            max_cv: 0.15,
            min_interval_ms: 5_000.0,
            jitter_min_samples: 12,
            jitter_max_spread: 0.6,
        }
    }
}

/// `timestamps_ms`: new-connection times for one `(identity, dest_ip, dest_port)`, ascending.
/// Only samples within `window_ms` of the newest one are considered.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn is_beaconing(timestamps_ms: &[u64], cfg: &BeaconConfig) -> bool {
    let Some(&newest) = timestamps_ms.last() else {
        return false;
    };
    let window: Vec<u64> = timestamps_ms
        .iter()
        .copied()
        .filter(|t| newest - t <= cfg.window_ms)
        .collect();
    if window.len() < cfg.min_samples {
        return false;
    }
    let intervals: Vec<f64> = window.windows(2).map(|w| (w[1] - w[0]) as f64).collect();
    is_regular(&intervals, cfg)
        || (window.len() >= cfg.jitter_min_samples && is_jittered(intervals, cfg))
}

/// Coefficient of variation below `max_cv` (a fixed sleep).
#[allow(clippy::cast_precision_loss)]
fn is_regular(intervals: &[f64], cfg: &BeaconConfig) -> bool {
    let mean = intervals.iter().sum::<f64>() / intervals.len() as f64;
    if mean < cfg.min_interval_ms {
        return false;
    }
    let var = intervals.iter().map(|i| (i - mean).powi(2)).sum::<f64>() / intervals.len() as f64;
    var.sqrt() / mean < cfg.max_cv
}

/// Tight interquartile spread around the median (a randomised sleep). Quartiles ignore the odd
/// missed or extra connection, which would wreck a mean-based test.
fn is_jittered(mut intervals: Vec<f64>, cfg: &BeaconConfig) -> bool {
    intervals.sort_by(f64::total_cmp);
    let n = intervals.len();
    let median = intervals[n / 2];
    median >= cfg.min_interval_ms
        && (intervals[3 * n / 4] - intervals[n / 4]) / median <= cfg.jitter_max_spread
}

/// Flows tracked at once; beyond this the stalest flow is dropped (bounded memory).
pub const MAX_FLOWS: usize = 4096;

#[derive(Debug, Default)]
struct Flow {
    times: Vec<u64>,
    reported: bool,
}

/// New-connection times per flow (`K` = identity, destination, port). Reports a flow once, when
/// it first looks like beaconing; a flow silent for a whole window is forgotten and may report again.
#[derive(Debug)]
pub struct BeaconTracker<K> {
    cfg: BeaconConfig,
    flows: HashMap<K, Flow>,
}

impl<K: Eq + Hash + Clone> BeaconTracker<K> {
    #[must_use]
    pub fn new(cfg: BeaconConfig) -> Self {
        Self {
            cfg,
            flows: HashMap::new(),
        }
    }

    /// Record a new connection of `key` at `at_ms` (non-decreasing). `Some(mean interval ms)` the
    /// first time the flow is beaconing.
    #[allow(clippy::cast_precision_loss)]
    pub fn observe(&mut self, key: K, at_ms: u64) -> Option<u64> {
        self.forget_older_than(at_ms);
        if !self.flows.contains_key(&key) && self.flows.len() >= MAX_FLOWS {
            self.evict_stalest();
        }
        let window = self.cfg.window_ms;
        let flow = self.flows.entry(key).or_default();
        flow.times.retain(|t| at_ms.saturating_sub(*t) <= window);
        flow.times.push(at_ms);
        if flow.reported || !is_beaconing(&flow.times, &self.cfg) {
            return None;
        }
        flow.reported = true;
        let (first, last) = (flow.times[0], at_ms);
        Some((last - first) / (flow.times.len() as u64 - 1))
    }

    fn forget_older_than(&mut self, now_ms: u64) {
        let window = self.cfg.window_ms;
        self.flows.retain(|_, f| {
            f.times
                .last()
                .is_some_and(|t| now_ms.saturating_sub(*t) <= window)
        });
    }

    fn evict_stalest(&mut self) {
        let stalest = self
            .flows
            .iter()
            .min_by_key(|(_, f)| f.times.last().copied().unwrap_or(0))
            .map(|(k, _)| k.clone());
        if let Some(k) = stalest {
            self.flows.remove(&k);
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }
}
