//! Provider-specific quota headers. Reset units are configured per profile.
use super::{Hint, Receipt, ows, quota::number};
use sfv::{Dictionary, List, ListEntry, Parser};
use std::time::Duration;

#[derive(Clone, Copy)]
pub enum Unit {
    Delta,
    UnixSeconds,
    UnixMillis,
    HttpDate,
}
pub enum Profile<'a> {
    Draft09(&'a str),
    Draft07(&'a str),
    Triplet {
        limits: &'a str,
        remaining: &'a str,
        reset: &'a str,
        unit: Unit,
    },
}
fn decimal(input: &str) -> Option<u64> {
    let value = ows(input);
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}
fn resolve(r: Receipt, profile: Profile<'_>) -> Option<Hint> {
    let delta = match profile {
        Profile::Draft09(field) => {
            if field.len() > 8192 {
                return None;
            }
            let list: List = Parser::new(field).parse().ok()?;
            if list.len() > 16 {
                return None;
            }
            let mut wait = None;
            for entry in list {
                let ListEntry::Item(item) = entry else {
                    return None;
                };
                if !matches!(
                    item.bare_item,
                    sfv::BareItem::String(_) | sfv::BareItem::Token(_)
                ) {
                    return None;
                }
                if number(item.params.get("r")).ok()? == 0 {
                    let delay = number(item.params.get("t")).ok()?;
                    wait = Some(delay.max(wait.unwrap_or_default()));
                }
            }
            wait?
        }
        Profile::Draft07(field) => {
            if field.len() > 8192 {
                return None;
            }
            let dict: Dictionary = Parser::new(field).parse().ok()?;
            let read = |key: &str| {
                let ListEntry::Item(item) = dict.get(key)? else {
                    return None;
                };
                number(Some(&item.bare_item)).ok()
            };
            read("limit")?;
            if read("remaining")? != 0 {
                return None;
            }
            read("reset")?
        }
        Profile::Triplet {
            limits,
            remaining,
            reset,
            unit,
        } => {
            if limits.len() > 8192
                || remaining.len() > 64
                || reset.len() > 128
                || decimal(remaining)? != 0
            {
                return None;
            }
            let list: List = Parser::new(limits).parse().ok()?;
            if list.is_empty() || list.len() > 16 {
                return None;
            }
            for entry in list {
                let ListEntry::Item(item) = entry else {
                    return None;
                };
                number(Some(&item.bare_item)).ok()?;
                if let Some(w) = item.params.get("w")
                    && number(Some(w)).ok()? == 0
                {
                    return None;
                }
            }
            match unit {
                Unit::Delta => {
                    if !ows(reset).bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    return Some(r.retry_after(&[reset], None).0);
                }
                Unit::HttpDate => {
                    super::date(ows(reset), r.utc)?;
                    return Some(r.retry_after(&[reset], None).0);
                }
                Unit::UnixSeconds | Unit::UnixMillis => {
                    let value = decimal(reset)?;
                    let epoch = if matches!(unit, Unit::UnixSeconds) {
                        Duration::from_secs(value)
                    } else {
                        Duration::from_millis(value)
                    };
                    let now =
                        std::time::Duration::try_from(r.utc - time::OffsetDateTime::UNIX_EPOCH)
                            .ok()?;
                    return Some(r.deadline(epoch.saturating_sub(now)));
                }
            }
        }
    };
    Some(r.deadline(Duration::from_secs(delta)))
}
pub fn exhausted_reset(r: Receipt, profile: Profile<'_>) -> Hint {
    resolve(r, profile).unwrap_or(Hint::Invalid)
}

#[derive(Clone, Copy)]
pub enum Provider {
    Draft09,
    Draft07,
    Triplet(Unit),
    XRateLimit(Unit),
    GitHub,
}

impl Provider {
    pub(crate) fn reset(
        self,
        receipt: Receipt,
        headers: &reqwest::header::HeaderMap,
    ) -> Option<Hint> {
        let one = |name: &str| {
            let mut values = headers.get_all(name).iter();
            let value = values.next()?.to_str().ok()?;
            values.next().is_none().then_some(value)
        };
        let profile = match self {
            Self::Draft09 => Profile::Draft09(one("ratelimit")?),
            Self::Draft07 => Profile::Draft07(one("ratelimit")?),
            Self::Triplet(unit) => Profile::Triplet {
                limits: one("ratelimit-limit")?,
                remaining: one("ratelimit-remaining")?,
                reset: one("ratelimit-reset")?,
                unit,
            },
            Self::XRateLimit(_) | Self::GitHub => Profile::Triplet {
                limits: one("x-ratelimit-limit")?,
                remaining: one("x-ratelimit-remaining")?,
                reset: one("x-ratelimit-reset")?,
                unit: if let Self::XRateLimit(unit) = self {
                    unit
                } else {
                    Unit::UnixSeconds
                },
            },
        };
        resolve(receipt, profile)
    }
}
