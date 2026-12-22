//! Shared-view targets. Different published views do not guarantee a hard cap.
use std::num::NonZeroU32;
use std::time::Duration;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Share {
    pub milli_rps: u32,
    pub burst: NonZeroU32,
}

/// Demand and result use the same member order. Round only once per quantity.
pub fn allocate(demand: &[u32], milli_rps: u32, burst: u32, floor_bps: u16) -> Option<Vec<Share>> {
    let n = demand.len() as u128;
    if !(1..=32).contains(&n) || u128::from(burst) < n || !(1..=10000).contains(&floor_bps) {
        return None;
    }
    let sum: u128 = demand.iter().copied().map(u128::from).sum();
    let floor = u128::from(floor_bps);
    let shares = demand
        .iter()
        .map(|&sample| {
            let (weight, denominator) = if sum == 0 {
                (1, n)
            } else {
                (
                    floor * sum + (10000 - floor) * n * u128::from(sample),
                    10000 * n * sum,
                )
            };
            let rate = u128::from(milli_rps) * weight / denominator;
            let capacity = 1 + (u128::from(burst) - n) * weight / denominator;
            // Weight is at most the denominator. Each result fits its u32 fleet bound.
            Share {
                milli_rps: rate as u32,
                burst: NonZeroU32::new(capacity as u32).expect("positive capacity"),
            }
        })
        .collect();
    Some(shares)
}

/// Apply once per actual tick, even when several scheduled ticks were missed.
pub fn approach(current: u32, target: u32) -> u32 {
    if target <= current {
        return target;
    }
    current + ((target - current) / 4).max(1)
}

pub struct Demand {
    offered: u64,
    average: f64,
    published: u32,
    ceiling: NonZeroU32,
}
impl Demand {
    pub fn new(ceiling: NonZeroU32) -> Self {
        Self {
            offered: 0,
            average: 0.0,
            published: 0,
            ceiling,
        }
    }
    /// Called once per eligible offer, before the queue capacity check.
    pub fn offer(&mut self) {
        self.offered = self.offered.saturating_add(1)
    }
    pub fn published(&self) -> u32 {
        self.published
    }
    /// Publish milli-requests per second with a one-second smoothing constant.
    pub fn publish(&mut self, elapsed: Duration, ready: u32) -> u32 {
        if elapsed.is_zero() {
            return self.published;
        }
        let seconds = elapsed.as_secs_f64();
        let observed = (self.offered as f64 / seconds).max(f64::from(ready)) * 1000.;
        let bounded = observed.min(f64::from(self.ceiling.get()));
        self.average += (bounded - self.average) * (-(-seconds).exp_m1());
        self.offered = 0;
        self.published = self.average.round() as u32;
        self.published
    }
}
