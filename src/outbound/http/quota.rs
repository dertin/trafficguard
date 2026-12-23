//! Bounded HTTPAPI draft 12 observations. No dynamic policy creation.
use sfv::{BareItem, Item, List, ListEntry, Parser};
use std::collections::BTreeSet;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Discard {
    Stale,
    Trailer,
    Size,
    Syntax,
    Partition,
    Cost,
    Units,
    Unknown,
    Duplicate,
    Window,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Sample {
    pub available: u64,
    pub window: Duration,
    pub policy: String,
}
pub struct Fields<'a> {
    pub policy: &'a [&'a str],
    pub remaining: &'a [&'a str],
    pub partition: &'a [&'a str],
    pub age: Duration,
    pub trailer: bool,
}
pub(super) fn number(v: Option<&BareItem>) -> Result<u64, Discard> {
    let Some(BareItem::Integer(n)) = v else {
        return Err(Discard::Syntax);
    };
    u64::try_from(i64::from(*n)).map_err(|_| Discard::Syntax)
}
fn parse(lines: &[&str]) -> Result<Vec<(String, Item)>, Discard> {
    if lines.is_empty() {
        return Ok(Vec::new());
    }
    let joined = lines.join(", ");
    let items: List = Parser::new(&joined).parse().map_err(|_| Discard::Syntax)?;
    if items.len() > 16 {
        return Err(Discard::Size);
    }
    let mut ids = BTreeSet::new();
    items
        .into_iter()
        .map(|entry| {
            let ListEntry::Item(item) = entry else {
                return Err(Discard::Syntax);
            };
            let name = match &item.bare_item {
                BareItem::Token(t) => t.as_str(),
                BareItem::String(s) => s.as_str(),
                _ => return Err(Discard::Syntax),
            };
            if name.is_empty() || name.len() > 64 || item.params.len() > 16 {
                return Err(Discard::Size);
            }
            let id = name.to_ascii_lowercase();
            if !ids.insert(id.clone()) {
                return Err(Discard::Duplicate);
            }
            Ok((id, item))
        })
        .collect()
}
impl Fields<'_> {
    pub fn samples(&self, known: &[&str]) -> Result<Vec<Sample>, Discard> {
        if self.trailer {
            return Err(Discard::Trailer);
        }
        if !self.age.is_zero() {
            return Err(Discard::Stale);
        }
        let mut bytes = 0;
        for line in self
            .policy
            .iter()
            .chain(self.remaining)
            .chain(self.partition)
        {
            if line.len() > 8192 {
                return Err(Discard::Size);
            }
            bytes += line.len() + 2;
            if bytes > 8192 {
                return Err(Discard::Size);
            }
        }
        if !self.partition.is_empty() {
            return Err(Discard::Partition);
        }
        let policies = parse(self.policy)?;
        let mut result = Vec::new();
        for (id, item) in parse(self.remaining)? {
            if !known.iter().any(|name| name.eq_ignore_ascii_case(&id)) {
                return Err(Discard::Unknown);
            }
            if item.params.contains_key("pk") {
                return Err(Discard::Partition);
            }
            if let Some(cost) = item.params.get("c")
                && number(Some(cost))? != 1
            {
                return Err(Discard::Cost);
            }
            if let Some((_, p)) = policies.iter().find(|(key, _)| key == &id) {
                number(p.params.get("q"))?;
                if let Some(w) = p.params.get("w")
                    && number(Some(w))? == 0
                {
                    return Err(Discard::Window);
                }
                if let Some(unit) = p.params.get("qu")
                    && !matches!(unit,BareItem::String(s) if s.as_str()=="requests")
                {
                    return Err(Discard::Units);
                }
            }
            let available = number(item.params.get("a"))?;
            let seconds = number(item.params.get("w")).map_err(|_| Discard::Window)?;
            if seconds == 0 {
                return Err(Discard::Window);
            }
            result.push(Sample {
                available,
                window: Duration::from_secs(seconds),
                policy: id,
            });
        }
        Ok(result)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Problem {
    Exceeded,
    Reduced,
    Abnormal,
}
pub fn problem(content_type: &str, body: &[u8]) -> Option<Problem> {
    details(content_type, body).map(|(kind, _)| kind)
}

/// Retain only the number of violations, never provider-controlled labels.
pub(in crate::outbound) fn details(content_type: &str, body: &[u8]) -> Option<(Problem, usize)> {
    if body.len() > 8192
        || !content_type
            .split(';')
            .next()?
            .trim()
            .eq_ignore_ascii_case("application/problem+json")
    {
        return None;
    }
    let json: serde_json::Value = serde_json::from_slice(body).ok()?;
    let kind = json
        .get("type")?
        .as_str()?
        .strip_prefix("https://iana.org/assignments/http-problem-types#")?;
    let problem = match kind {
        "quota-exceeded" => Some(Problem::Exceeded),
        "temporary-reduced-capacity" => Some(Problem::Reduced),
        "abnormal-usage-detected" => Some(Problem::Abnormal),
        _ => None,
    }?;
    let count = json
        .get("violated-policies")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    Some((problem, count))
}

#[derive(Clone, Copy)]
struct Ceiling {
    rate: u64,
    until: Duration,
}
#[derive(Default)]
pub struct Feedback {
    pub pause: super::Pause,
    limits: Vec<Ceiling>,
    pub merges: u64,
}
impl Feedback {
    pub fn milli_rps(&self, now: Duration) -> Option<u64> {
        self.limits
            .iter()
            .filter(|limit| limit.until > now)
            .map(|limit| limit.rate)
            .min()
    }
    fn add(&mut self, mut incoming: Ceiling) {
        if self
            .limits
            .iter()
            .any(|c| c.rate <= incoming.rate && c.until >= incoming.until)
        {
            return;
        }
        self.limits
            .retain(|c| c.rate < incoming.rate || c.until > incoming.until);
        if self.limits.len() >= 16
            && let Some(other) = self.limits.pop()
        {
            incoming.rate = incoming.rate.min(other.rate);
            incoming.until = incoming.until.max(other.until);
            self.merges = self.merges.saturating_add(1);
        }
        self.limits.push(incoming);
    }
    /// Only call for fresh, authenticated, unambiguous group observations.
    pub fn observe(
        &mut self,
        receipt: super::Receipt,
        hint: super::Hint,
        exceeded: bool,
        samples: &[Sample],
        senders: std::num::NonZeroU32,
    ) {
        let now = receipt.monotonic;
        self.limits.retain(|c| c.until > now);
        let mut reset = None;
        for sample in samples {
            if sample.window.is_zero() {
                continue;
            }
            let depleted = sample.available < u64::from(senders.get());
            if depleted && matches!(hint, super::Hint::Until(_)) {
                continue;
            }
            let super::Hint::Until(until) = receipt.deadline(sample.window) else {
                if depleted {
                    self.pause.apply(now, super::Hint::TooLong, None, true)
                }
                continue;
            };
            if depleted {
                reset = Some(until.max(reset.unwrap_or_default()))
            } else {
                let rate = (u128::from(sample.available) * 1_000_000_000_000
                    / sample.window.as_nanos())
                .min(u128::from(u64::MAX)) as u64;
                self.add(Ceiling { rate, until });
            }
        }
        let signal = if exceeded
            || samples
                .iter()
                .any(|s| s.available < u64::from(senders.get()))
        {
            hint
        } else {
            super::Hint::Missing
        };
        self.pause.apply(now, signal, reset, exceeded);
    }
}

pub(crate) fn samples(
    headers: &reqwest::header::HeaderMap,
    known: &[String],
) -> Option<Vec<Sample>> {
    let lines = |name: &str| {
        headers
            .get_all(name)
            .iter()
            .map(|v| v.to_str().ok())
            .collect::<Option<Vec<_>>>()
    };
    let fields = Fields {
        remaining: &lines("ratelimit")?,
        policy: &lines("ratelimit-policy")?,
        partition: &lines("ratelimit-partition")?,
        age: Duration::ZERO,
        trailer: false,
    };
    let ids = known.iter().map(String::as_str).collect::<Vec<_>>();
    fields.samples(&ids).ok()
}
impl Feedback {
    pub fn current(&self, now: Duration) -> Option<(u64, Duration)> {
        self.limits
            .iter()
            .filter(|c| c.until > now)
            .min_by_key(|c| c.rate)
            .map(|c| (c.rate, c.until))
    }
}
