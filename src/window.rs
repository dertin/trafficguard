use crate::{ConfigError, Quota};
use std::collections::VecDeque;
use std::time::Duration;

struct Ring {
    period: Duration,
    capacity: usize,
    history: VecDeque<Duration>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Allowed,
    Warming(Duration),
    Exhausted(Duration),
    SenderBoundViolated,
    Drained,
}

pub struct Window {
    rings: Vec<Ring>,
    max_senders: u32,
    last: Duration,
    warmup: Duration,
    started: Duration,
    violated: bool,
    drained: bool,
}

impl Window {
    /// The caller must account for all senders, including draining processes.
    /// An unknown maximum is rejected. An observed violation latches closed.
    pub fn new(quota: &Quota, now: Duration, verified_max: u32) -> Result<Self, ConfigError> {
        quota.validate(None)?;
        let Quota::StaticWindow {
            windows,
            max_senders,
            headroom_bps,
        } = quota
        else {
            return Err(ConfigError::Invalid("static_window"));
        };
        if verified_max == 0 || verified_max > *max_senders {
            return Err(ConfigError::Invalid("sender bound"));
        }
        let mut rings = Vec::new();
        let mut warmup = Duration::ZERO;
        for &(limit, period) in windows {
            warmup = warmup.max(period);
            let capacity = u64::from(limit) * u64::from(10000 - headroom_bps)
                / 10000
                / u64::from(*max_senders);
            rings.push(Ring {
                period,
                capacity: capacity as usize,
                history: VecDeque::new(),
            });
        }
        Ok(Self {
            rings,
            max_senders: *max_senders,
            last: now,
            warmup,
            started: now,
            violated: false,
            drained: false,
        })
    }
    pub fn drain(&mut self) {
        self.drained = true
    }
    /// Only after external confirmation that the entire old fleet has drained.
    pub fn migrate_after_drain(
        &mut self,
        quota: &Quota,
        now: Duration,
        verified_max: u32,
    ) -> Result<(), ConfigError> {
        if !self.drained || now < self.last {
            return Err(ConfigError::Invalid("drain required"));
        }
        let mut next = Self::new(quota, now, verified_max)?;
        next.warmup = next.warmup.max(self.warmup);
        *self = next;
        Ok(())
    }
    pub fn admit(&mut self, now: Duration, known_senders: u32) -> Outcome {
        self.last = self.last.max(now);
        if known_senders > self.max_senders || known_senders == 0 {
            self.violated = true
        }
        if self.violated {
            return Outcome::SenderBoundViolated;
        }
        if self.drained {
            return Outcome::Drained;
        }
        let elapsed = self.last - self.started;
        if elapsed < self.warmup {
            return Outcome::Warming(self.warmup - elapsed);
        }
        let mut wait = Duration::ZERO;
        for ring in &mut self.rings {
            while ring
                .history
                .front()
                .is_some_and(|stamp| self.last - *stamp >= ring.period)
            {
                ring.history.pop_front();
            }
            if ring.history.len() == ring.capacity {
                wait = wait.max(ring.period - (self.last - ring.history[0]));
            }
        }
        if !wait.is_zero() {
            return Outcome::Exhausted(wait);
        }
        for ring in &mut self.rings {
            ring.history.push_back(self.last)
        }
        Outcome::Allowed
    }
}
