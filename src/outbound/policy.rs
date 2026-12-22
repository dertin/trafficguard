use super::{Bucket, Client, Duration, Error, Hint, Pause, Quota};
use std::{collections::BTreeMap, num::NonZeroU32};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseState {
    Ready,
    Remaining(Duration),
    ReviewRequired,
}
fn remaining(pause: &Pause, now: Duration) -> PauseState {
    match pause.active(now) {
        Some(Hint::TooLong) => PauseState::ReviewRequired,
        Some(Hint::Until(end)) => PauseState::Remaining(end.saturating_sub(now)),
        _ => PauseState::Ready,
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct ScopeSnapshot {
    pub local_quota: Option<Quota>,
    pub pause: PauseState,
    pub retries_enabled: bool,
    /// Fixed point units, one retry costs 10,000.
    pub retry_credit: u64,
    pub would_reject: u64,
    pub observing: bool,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub metrics: super::Metrics,
    pub outstanding: usize,
    pub in_flight: usize,
    #[cfg(feature = "keyed-cluster")]
    pub wasted_identity: u64,
    pub generation: u64,
    pub draining: bool,
    pub destination: PauseState,
    pub scopes: BTreeMap<String, ScopeSnapshot>,
}

impl Client {
    /// Observe a proposed local quota on confirmed attempts. Removing it
    /// leaves the live policy and cumulative observation counter intact.
    pub fn observe(&self, scope: &str, quota: Option<Quota>) -> Result<u64, Error> {
        let shadow =
            crate::credit::shadow(quota, self.0.start.elapsed()).ok_or(Error::InvalidConfig)?;
        let mut state = self.0.state.lock().map_err(|_| Error::ShuttingDown)?;
        if state.closed {
            return Err(Error::ShuttingDown);
        }
        let next = state
            .generation
            .checked_add(1)
            .ok_or(Error::InvalidConfig)?;
        state
            .groups
            .get_mut(scope)
            .ok_or(Error::InvalidConfig)?
            .2
            .shadow = shadow;
        state.generation = next;
        Ok(next)
    }

    /// The snapshot contains configured scope aliases only. All durations
    /// use one sample taken under the admission lock.
    pub fn snapshot(&self) -> Result<Snapshot, Error> {
        let state = self.0.state.lock().map_err(|_| Error::ShuttingDown)?;
        let now = self.0.start.elapsed();
        let scopes = state
            .groups
            .iter()
            .map(|(name, (bucket, pause, budget))| {
                let local_quota = match bucket {
                    Bucket::Local(local) => {
                        let (requests, period, burst) = local.limits();
                        Some(Quota::Local {
                            requests,
                            period,
                            burst,
                        })
                    }
                    _ => None,
                };
                (
                    name.clone(),
                    ScopeSnapshot {
                        local_quota,
                        pause: remaining(pause, now),
                        retries_enabled: budget.enabled,
                        retry_credit: budget.balance,
                        would_reject: budget.would_reject,
                        observing: budget.shadow.is_some(),
                    },
                )
            })
            .collect();
        Ok(Snapshot {
            metrics: state.metrics,
            outstanding: self.0.limits.process - self.0.process.available_permits(),
            in_flight: self.0.pool - self.0.network.available_permits(),
            #[cfg(feature = "keyed-cluster")]
            wasted_identity: self.0.wasted.load(std::sync::atomic::Ordering::Relaxed),
            generation: state.generation,
            draining: state.closed,
            destination: remaining(&state.destination, now),
            scopes,
        })
    }

    /// Stop new retry confirmations in every scope of this destination.
    /// Initial attempts and already confirmed attempts retain their original
    /// accounting. Re-enabling requires a controlled transition.
    pub fn disable_retries(&self) -> Result<u64, Error> {
        let mut state = self.0.state.lock().map_err(|_| Error::ShuttingDown)?;
        if state.closed {
            return Err(Error::ShuttingDown);
        }
        if state.groups.values().all(|(_, _, budget)| !budget.enabled) {
            return Ok(state.generation);
        }
        let next = state
            .generation
            .checked_add(1)
            .ok_or(Error::InvalidConfig)?;
        for (_, _, budget) in state.groups.values_mut() {
            budget.enabled = false;
        }
        state.generation = next;
        drop(state);
        self.0.changes.send_modify(|v| *v = v.wrapping_add(1));
        Ok(next)
    }

    /// Restrict one local scope atomically. Strategies, time units and
    /// concurrency limits cannot be changed by a live update.
    pub fn restrict(&self, scope: &str, quota: Quota, disable_retries: bool) -> Result<u64, Error> {
        let Quota::Local {
            requests,
            period,
            burst,
        } = quota
        else {
            return Err(Error::InvalidConfig);
        };
        let burst = NonZeroU32::new(burst).ok_or(Error::InvalidConfig)?;
        let mut state = self.0.state.lock().map_err(|_| Error::ShuttingDown)?;
        if state.closed {
            return Err(Error::ShuttingDown);
        }
        let next = state
            .generation
            .checked_add(1)
            .ok_or(Error::InvalidConfig)?;
        let Some((Bucket::Local(local), _, budget)) = state.groups.get_mut(scope) else {
            return Err(Error::InvalidConfig);
        };
        let (rate, unit, cap) = local.limits();
        if requests == 0 || requests > rate || period != unit || burst.get() > cap {
            return Err(Error::InvalidConfig);
        }
        local.resize(self.0.start.elapsed(), requests, burst);
        budget.enabled &= !disable_retries;
        state.generation = next;
        drop(state);
        self.0.changes.send_modify(|v| *v = v.wrapping_add(1));
        Ok(next)
    }
}
