use super::{ConfigError, Invalid, MissingFeature, check_id};
use std::time::Duration;

#[derive(Debug, PartialEq, Eq)]
pub struct DestinationLimits {
    pub connect: Duration,
    pub attempt: Duration,
    pub response_bytes: u32,
    pub breaker: Option<(u32, Duration)>,
}
impl DestinationLimits {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        if self.connect.is_zero() || self.connect > self.attempt || self.response_bytes == 0 {
            return Err(Invalid("destination limits"));
        }
        if let Some((failures, open)) = self.breaker {
            if !cfg!(feature = "breaker") {
                return Err(MissingFeature("breaker"));
            }
            if failures == 0 || open.is_zero() {
                return Err(Invalid("breaker"));
            }
        }
        Ok(())
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct ScopeLimits {
    pub floor_bps: u16,
    pub outstanding: u32,
    pub admission_wait: Duration,
    pub total: Duration,
    pub request_bytes: u32,
    pub feedback: Duration,
    pub policies: Vec<String>,
    pub budget_bps: u16,
    pub budget_capacity: u32,
    pub budget_initial: u32,
}
impl ScopeLimits {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        if !(1..=10000).contains(&self.floor_bps) {
            return Err(Invalid("floor_bps"));
        }
        if self.outstanding == 0
            || self.request_bytes == 0
            || self.total.is_zero()
            || self.admission_wait > self.total
        {
            return Err(Invalid("scope limits"));
        }
        if self.budget_bps > 10000 || self.budget_initial > self.budget_capacity {
            return Err(Invalid("retry budget"));
        }
        if !cfg!(feature = "quota-headers") {
            return Err(MissingFeature("quota-headers"));
        }
        if self.feedback.is_zero() || self.policies.is_empty() || self.policies.len() > 16 {
            return Err(Invalid("feedback"));
        }
        for (i, id) in self.policies.iter().enumerate() {
            check_id(id)?;
            if self.policies[..i].contains(id) {
                return Err(Invalid("known_policies"));
            }
        }
        Ok(())
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum ReplayContract {
    Head,
    IdempotentPut,
    IdempotentDelete,
    DeduplicatedPost { retention: Duration },
    DeduplicatedPatch { retention: Duration },
}
#[derive(Debug, PartialEq, Eq)]
pub enum OperationKind {
    Patch,
    Put,
    Delete,
    Head,
    Replay {
        contract: ReplayContract,
        min: Duration,
        max: Duration,
    },
    Get,
    Post,
    SafeRead {
        min: Duration,
        max: Duration,
    },
}
#[derive(Debug, PartialEq, Eq)]
pub struct HttpOperation {
    pub scope: String,
    pub name: String,
    pub path: String,
    pub kind: OperationKind,
}
