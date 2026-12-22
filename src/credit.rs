//! Unit-cost bucket. A token costs one period in nanoseconds. Elapsed
//! nanoseconds earn numerator units each, so polling never loses fractions.
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Allowed,
    Wait(Duration),
    Suspended,
}

pub struct Credit {
    rate: u32,
    cost: u64,
    capacity: u128,
    balance: u128,
    last: Duration,
    paused_until: Duration,
    #[cfg(feature = "lab-observer")]
    unexpected_grants: u64,
}

impl Credit {
    pub fn new(rate: u32, period: Duration, burst: u32, now: Duration, full: bool) -> Option<Self> {
        let cost = u64::try_from(period.as_nanos()).ok()?;
        if cost == 0 || burst == 0 {
            return None;
        }
        let capacity = u128::from(burst) * u128::from(cost);
        Some(Self {
            rate,
            cost,
            capacity,
            balance: if full { capacity } else { 0 },
            last: now,
            paused_until: Duration::ZERO,
            #[cfg(feature = "lab-observer")]
            unexpected_grants: u64::from(full),
        })
    }

    fn update(&mut self, now: Duration) {
        let elapsed = now.saturating_sub(self.last.max(self.paused_until));
        // Saturation here implies earned credit exceeds even the largest
        // capacity (u32 * u64). Never carry the excess into the next period.
        let earned = elapsed.as_nanos().saturating_mul(u128::from(self.rate));
        self.balance = self.balance.saturating_add(earned).min(self.capacity);
        self.last = self.last.max(now);
    }

    pub fn resize(&mut self, now: Duration, rate: u32, burst: std::num::NonZeroU32) {
        self.update(now);
        #[cfg(feature = "lab-observer")]
        let prior = self.balance;
        self.rate = rate;
        self.capacity = u128::from(burst.get()) * u128::from(self.cost);
        self.balance = self.balance.min(self.capacity);
        #[cfg(feature = "lab-observer")]
        if self.balance > prior {
            self.unexpected_grants += 1;
        }
    }

    #[cfg(all(
        feature = "lab-observer",
        any(feature = "outbound", feature = "inbound")
    ))]
    pub(crate) fn lab_limits(&self) -> (u32, u64) {
        (
            (self.capacity / u128::from(self.cost)) as u32,
            self.unexpected_grants,
        )
    }

    pub fn pause(&mut self, now: Duration, until: Duration) {
        self.update(now);
        if until > self.last {
            self.paused_until = self.paused_until.max(until);
            self.balance = 0;
        }
    }

    pub fn admit(&mut self, now: Duration) -> Admission {
        self.update(now);
        if self.rate == 0 {
            return Admission::Suspended;
        }
        if self.paused_until > now {
            return Admission::Wait(self.paused_until - now);
        }
        let cost = u128::from(self.cost);
        if self.balance < cost {
            let nanos = (cost - self.balance).div_ceil(u128::from(self.rate));
            // Deficit cannot exceed cost, a u64.
            return Admission::Wait(Duration::from_nanos(nanos as u64));
        }
        self.balance -= cost;
        Admission::Allowed
    }
}

#[cfg(feature = "inbound")]
impl Credit {
    // A u32 burst times a u64 cost fits in u128, even at one credit per period.
    pub(crate) fn full_at_ns(&self) -> u128 {
        if self.rate == 0 {
            return u128::MAX;
        }
        let refill = (self.capacity - self.balance).div_ceil(u128::from(self.rate));
        self.last.max(self.paused_until).as_nanos() + refill
    }
}

#[cfg(feature = "outbound")]
impl Credit {
    pub(crate) fn limits(&self) -> (u32, Duration, u32) {
        (
            self.rate,
            Duration::from_nanos(self.cost),
            (self.capacity / u128::from(self.cost)) as u32,
        )
    }
    /// Upper bound on local confirmations strictly before the admission deadline.
    /// No reservation or debit. A later cancellation may free a place.
    pub(crate) fn fits(&mut self, now: Duration, remaining: Duration, ahead: usize) -> bool {
        self.update(now);
        let delay = self.paused_until.saturating_sub(now);
        if self.rate == 0 || remaining <= delay {
            return false;
        }
        let nanos = (remaining - delay).as_nanos() - 1;
        let earned = nanos.saturating_mul(u128::from(self.rate));
        let needed = (ahead as u128 + 1) * u128::from(self.cost);
        self.balance.saturating_add(earned) >= needed
    }

    pub(crate) fn wait(&mut self, now: Duration) -> Option<Duration> {
        self.update(now);
        if self.rate == 0 {
            return None;
        }
        let wait = u128::from(self.cost)
            .saturating_sub(self.balance)
            .div_ceil(u128::from(self.rate));
        Some(
            self.paused_until
                .saturating_sub(now)
                .saturating_add(Duration::from_nanos(wait as u64)),
        )
    }
}

#[cfg(any(feature = "inbound", feature = "outbound"))]
pub(crate) fn shadow(quota: Option<crate::Quota>, now: Duration) -> Option<Option<Credit>> {
    match quota {
        None => Some(None),
        Some(crate::Quota::Local {
            requests,
            period,
            burst,
        }) if requests > 0 => Credit::new(requests, period, burst, now, true).map(Some),
        _ => None,
    }
}
