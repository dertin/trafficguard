use super::{Engine, Instant};
use crate::metrics::Latency;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Metrics {
    #[cfg(feature = "lab-observer")]
    pub peak_network: usize,
    #[cfg(feature = "lab-observer")]
    pub late_dispatch: u64,
    #[cfg(feature = "lab-observer")]
    pub paused_confirmations: u64,
    pub operations: u64,
    pub offered: u64,
    pub confirmed: u64,
    /// Confirmed attempts between the quota debit and first transport poll.
    pub pending_dispatch: u64,
    /// Confirmed attempts that expired or were cancelled before the first transport poll.
    pub confirmed_not_sent: u64,
    pub transport_started: u64,
    pub retries: u64,
    pub responses: u64,
    /// Recognized fresh quota samples. No policy text or partition is exported.
    pub quota_samples: u64,
    pub upstream_429: u64,
    pub abnormal_usage: u64,
    pub reported_violations: u64,
    pub upstream_5xx: u64,
    pub failed: u64,
    pub cancelled: u64,
    pub finished_after_close: u64,
    pub operation_latency: Latency,
    pub admission_latency: Latency,
    pub attempt_latency: Latency,
    pub backoff_latency: Latency,
}
pub(super) struct Operation<'a> {
    pub engine: &'a Engine,
    pub start: Instant,
    pub complete: Option<bool>,
}
impl Drop for Operation<'_> {
    fn drop(&mut self) {
        self.engine.record(|m| {
            m.operation_latency.record(self.start.elapsed());
            match self.complete {
                None => m.cancelled += 1,
                Some(false) => m.failed += 1,
                Some(true) => {}
            }
        });
        #[cfg(feature = "tracing")]
        if self.complete.is_none() {
            tracing::debug!(
                target: "traffic_guard::outbound",
                destination = self.engine.destination.as_str(),
                coalesced = self.engine.coalesce_dns,
                outcome = "cancelled",
                duration_us = self.start.elapsed().as_micros() as u64,
                "operation"
            );
        }
    }
}

#[cfg(feature = "tracing")]
pub(super) fn outcome(error: Option<&super::Error>) -> &'static str {
    use super::Error;
    match error {
        None => "response",
        Some(Error::DeadlineExceeded) => "deadline",
        Some(Error::Connection) => "connection",
        Some(Error::Transport { timeout: true, .. }) => "timeout",
        Some(Error::Transport { .. }) => "transport",
        Some(Error::QuotaDeferred) => "quota_deferred",
        Some(Error::QueueFull) => "queue_full",
        Some(_) => "rejected",
    }
}

impl Engine {
    pub(super) fn record(&self, update: impl FnOnce(&mut Metrics)) {
        if let Ok(mut state) = self.state.lock() {
            update(&mut state.metrics);
        }
    }
}

/// Evaluate deltas from two snapshots taken five minutes apart. A process
/// restart invalidates the window. Use integer cross-products at the boundary.
impl Metrics {
    pub fn quota_alert(&self, baseline: &Self) -> Option<bool> {
        let attempts = self
            .transport_started
            .checked_sub(baseline.transport_started)?;
        let limited = self.upstream_429.checked_sub(baseline.upstream_429)?;
        Some(attempts >= 100 && u128::from(limited) * 100 > u128::from(attempts))
    }
}
