//! Admission decisions for shared and per-identity quotas.
//! Clones of a policy handle draw from the same budget.
use crate::credit::{Admission, Credit};
use crate::{Config, ConfigError, Quota};
use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
pub enum Decision<'a> {
    Allow,
    Reject {
        retry_after: Duration,
        policy: &'a str,
    },
    Unavailable,
}

/// A scoped opaque pseudonym supplied by trusted authentication. Never pass raw credentials.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Identity(pub [u8; 32]);
struct Entry {
    bucket: Credit,
    last: Duration,
}
enum Aggregate {
    Static {
        started: Duration,
        windows: Vec<(u32, Duration)>,
        max: u32,
        headroom: u16,
        entries: BTreeMap<Identity, (crate::window::Window, Duration)>,
    },
    #[cfg(feature = "keyed-cluster")]
    Owner(Arc<crate::cluster::owner::Service>, crate::cluster::Id),
    Local(Credit),
    #[cfg(feature = "cluster")]
    Peer(Arc<crate::cluster::Control>, crate::cluster::Id),
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Metrics {
    pub allowed: u64,
    pub rejected: u64,
    pub unavailable: u64,
    pub would_reject: u64,
    pub keys_active: usize,
    pub key_overflow: u64,
    pub check_latency: crate::metrics::Latency,
}
// Keep one cursor per policy, not a second index of all identities.
// Hits can only postpone eviction. A reload can shorten recovery and resets the hint.
#[derive(Default)]
struct Eviction {
    not_before_ns: u128,
    after: Option<Identity>,
}

impl Eviction {
    fn victim<T>(
        &mut self,
        entries: &BTreeMap<Identity, T>,
        now: Duration,
        eligible_at: impl Fn(&T) -> u128,
    ) -> Option<Identity> {
        use std::ops::Bound::{Excluded, Unbounded};
        let now = now.as_nanos();
        if now < self.not_before_ns {
            return None;
        }
        let mut earliest = u128::MAX;
        let mut consider = |(&key, value): (&Identity, &T)| {
            let at = eligible_at(value);
            earliest = earliest.min(at);
            (at <= now).then_some(key)
        };
        let found = match self.after {
            Some(key) => entries
                .range((Excluded(key), Unbounded))
                .chain(entries.range(..=key))
                .find_map(consider),
            None => entries.iter().find_map(&mut consider),
        };
        if found.is_none() {
            self.not_before_ns = earliest;
        }
        self.after = found;
        found
    }
}

struct PolicyState {
    metrics: Metrics,
    shadow: Option<Credit>,
    rate: u32,
    period: Duration,
    burst: NonZeroU32,
    idle: Option<(usize, Duration)>,
    observe: bool,
    aggregate: Aggregate,
    entries: BTreeMap<Identity, Entry>,
    eviction: Eviction,
    would_reject: u64,
}
struct State {
    closed: bool,
    generation: u64,
    config: Config,
    buckets: Vec<PolicyState>,
}
#[derive(Clone)]
pub struct InboundHandle {
    indices: Arc<BTreeMap<Arc<str>, usize>>,
    state: Arc<Mutex<State>>,
    clock: Arc<dyn Fn() -> Duration + Send + Sync>,
}

/// Resolved at startup. Reload accepts only an unchanged set of policy names,
/// so the sorted slot remains valid across all generations.
#[derive(Clone)]
pub struct PolicyHandle {
    guard: InboundHandle,
    id: Arc<str>,
    index: usize,
    tail: Arc<[PolicyHandle]>,
    remote: bool,
    keyed: bool,
    timeout: Duration,
}
/// Trusted per-policy pseudonyms, supplied after authentication.
#[derive(Default, Clone)]
pub struct VerifiedIdentities(
    BTreeMap<String, Identity>,
    Option<Instant>,
    #[cfg(all(test, feature = "keyed-cluster"))] Option<&'static str>,
);
impl VerifiedIdentities {
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.1 = Some(deadline);
        self
    }
    pub fn insert(&mut self, policy: &PolicyHandle, identity: Identity) {
        self.0.insert(policy.id.to_string(), identity);
    }
}

impl PolicyHandle {
    #[cfg(any(feature = "axum", feature = "actix-web"))]
    fn pending(&self, done: &[Arc<str>]) -> Option<Self> {
        let mut remaining = self
            .checks()
            .filter(|p| !done.iter().any(|id| Arc::ptr_eq(id, &p.id)));
        let mut first = remaining.next()?.clone();
        first.tail = remaining.cloned().collect();
        Some(first)
    }
    pub fn deferred(&self) -> bool {
        self.remote || !self.tail.is_empty()
    }
    pub fn checks(&self) -> impl Iterator<Item = &PolicyHandle> {
        std::iter::once(self).chain(self.tail.iter())
    }
    pub async fn check_chain(
        &self,
        identities: &VerifiedIdentities,
        deadline: Instant,
    ) -> Decision<'_> {
        let deadline = deadline
            .min(Instant::now() + self.timeout)
            .min(identities.1.unwrap_or(deadline));
        if self
            .checks()
            .any(|p| p.keyed && !identities.0.contains_key(p.id.as_ref()))
        {
            return Decision::Unavailable;
        }
        for policy in self.checks() {
            let key = identities.0.get(policy.id.as_ref()).copied();
            let decision = policy.single(key, deadline).await;
            #[cfg(all(test, feature = "keyed-cluster"))]
            if identities.2 == Some(policy.id.as_ref()) {
                tokio::time::sleep_until(deadline.into()).await;
            }
            if decision != Decision::Allow {
                return decision;
            }
        }
        Decision::Allow
    }
    pub async fn check_async(&self, identity: Option<Identity>, deadline: Instant) -> Decision<'_> {
        if !self.tail.is_empty() {
            return Decision::Unavailable;
        }
        self.single(identity, deadline).await
    }
    async fn single(&self, identity: Option<Identity>, deadline: Instant) -> Decision<'_> {
        if Instant::now() >= deadline {
            return Decision::Unavailable;
        }
        #[cfg(feature = "keyed-cluster")]
        {
            let owner = {
                let Ok(state) = self.guard.state.lock() else {
                    return Decision::Unavailable;
                };
                if state.closed {
                    return Decision::Unavailable;
                }
                match &state.buckets[self.index].aggregate {
                    Aggregate::Owner(service, id) => {
                        Some((service.clone(), *id, state.buckets[self.index].observe))
                    }
                    _ => None,
                }
            };
            if let Some((service, id, observe)) = owner {
                use crate::cluster::owner::{Decision as Remote, Pseudonym};
                let Some(identity) = identity else {
                    return Decision::Unavailable;
                };
                let start = Instant::now();
                let result = service
                    .check_async(id, Pseudonym::from_bytes(identity.0), deadline.into())
                    .await;
                let decision = match result {
                    Remote::Allow => Decision::Allow,
                    Remote::Exhausted(_) if observe => {
                        if let Ok(mut state) = self.guard.state.lock() {
                            let count = &mut state.buckets[self.index].would_reject;
                            *count = count.saturating_add(1);
                        }
                        Decision::Allow
                    }
                    Remote::Unavailable if observe => Decision::Allow,
                    Remote::Exhausted(retry_after) => Decision::Reject {
                        retry_after,
                        policy: &self.id,
                    },
                    Remote::Unavailable => Decision::Unavailable,
                };
                self.guard.record(self.index, start, &decision);
                return decision;
            }
        }
        self.guard.check_at(self.index, &self.id, identity)
    }
    pub fn check(&self, identity: Option<Identity>) -> Decision<'_> {
        if self.deferred() {
            return Decision::Unavailable;
        }
        self.guard.check_at(self.index, &self.id, identity)
    }
}
fn local(config: &Config, name: &str) -> Result<(u32, Duration, NonZeroU32), ConfigError> {
    let Some(Quota::Local {
        requests,
        period,
        burst,
    }) = config.inbound_quota(name)
    else {
        return Err(ConfigError::Invalid("local policy"));
    };
    Ok((
        *requests,
        *period,
        NonZeroU32::new(*burst).ok_or(ConfigError::Invalid("burst"))?,
    ))
}

impl InboundHandle {
    pub fn new(config: Config) -> Result<Self, ConfigError> {
        let start = Instant::now();
        Self::with_clock(config, move || start.elapsed())
    }
    /// The supplied clock must be monotonic, nonblocking and non-reentrant.
    pub fn with_clock(
        config: Config,
        clock: impl Fn() -> Duration + Send + Sync + 'static,
    ) -> Result<Self, ConfigError> {
        Self::build(
            config,
            clock,
            #[cfg(feature = "cluster")]
            None,
            #[cfg(feature = "keyed-cluster")]
            None,
        )
    }
    #[cfg(feature = "cluster")]
    pub(crate) fn distributed(
        config: Config,
        control: Arc<crate::cluster::Control>,
        #[cfg(feature = "keyed-cluster")] owner: Option<Arc<crate::cluster::owner::Service>>,
    ) -> Result<Self, ConfigError> {
        let start = Instant::now();
        Self::build(
            config,
            move || start.elapsed(),
            Some(control),
            #[cfg(feature = "keyed-cluster")]
            owner,
        )
    }
    fn build(
        config: Config,
        clock: impl Fn() -> Duration + Send + Sync + 'static,
        #[cfg(feature = "cluster")] control: Option<Arc<crate::cluster::Control>>,
        #[cfg(feature = "keyed-cluster")] owner: Option<Arc<crate::cluster::owner::Service>>,
    ) -> Result<Self, ConfigError> {
        if !config.outbound.is_empty() {
            return Err(ConfigError::Invalid("outbound in local guard"));
        }
        let now = clock();
        let mut buckets = Vec::new();
        let mut indices = BTreeMap::new();
        for name in config.inbound.keys() {
            let (rate, period, burst, bucket) = match config.inbound_quota(name) {
                #[cfg(feature = "keyed-cluster")]
                Some(Quota::KeyedOwner { requests, period }) => (
                    *requests,
                    *period,
                    NonZeroU32::MIN,
                    Aggregate::Owner(
                        owner
                            .clone()
                            .ok_or(ConfigError::Invalid("owner required"))?,
                        crate::cluster::policy_id(1, name),
                    ),
                ),
                Some(Quota::StaticWindow {
                    windows,
                    max_senders,
                    headroom_bps,
                }) => (
                    windows[0].0,
                    windows[0].1,
                    NonZeroU32::MIN,
                    Aggregate::Static {
                        started: now,
                        windows: windows.clone(),
                        max: *max_senders,
                        headroom: *headroom_bps,
                        entries: BTreeMap::new(),
                    },
                ),
                #[cfg(feature = "cluster")]
                Some(Quota::Peer {
                    requests, period, ..
                }) => (
                    *requests,
                    *period,
                    NonZeroU32::MIN,
                    Aggregate::Peer(
                        control
                            .clone()
                            .ok_or(ConfigError::Invalid("cluster required"))?,
                        crate::cluster::policy_id(1, name),
                    ),
                ),
                _ => {
                    let (rate, period, burst) = local(&config, name)?;
                    let bucket = Credit::new(rate, period, burst.get(), now, true)
                        .ok_or(ConfigError::Invalid("quota"))?;
                    (rate, period, burst, Aggregate::Local(bucket))
                }
            };
            indices.insert(Arc::from(name.as_str()), buckets.len());
            let definition = &config.inbound[name];
            buckets.push(PolicyState {
                metrics: Metrics::default(),
                shadow: None,
                rate,
                period,
                burst,
                idle: definition.keys.as_ref().map(|k| (k.max_keys, k.idle)),
                observe: definition.observe,
                aggregate: bucket,
                eviction: Eviction {
                    not_before_ns: definition
                        .keys
                        .as_ref()
                        .map_or(0, |limits| now.as_nanos() + limits.idle.as_nanos()),
                    after: None,
                },
                entries: BTreeMap::new(),
                would_reject: 0,
            });
        }
        let state = State {
            closed: false,
            config,
            buckets,
            generation: 1,
        };
        Ok(Self {
            indices: Arc::new(indices),
            state: Arc::new(Mutex::new(state)),
            clock: Arc::new(clock),
        })
    }
    pub fn close(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.closed = true;
        }
    }
    /// Resolve a configured policy name once when mounting routes.
    pub fn policy(&self, id: &str) -> Result<PolicyHandle, ConfigError> {
        let (name, &index) = self
            .indices
            .get_key_value(id)
            .ok_or(ConfigError::Invalid("unknown inbound policy"))?;
        let state = self
            .state
            .lock()
            .map_err(|_| ConfigError::Invalid("state unavailable"))?;
        Ok(PolicyHandle {
            keyed: state.buckets[index].idle.is_some(),
            remote: matches!(
                state.config.inbound_quota(id),
                Some(Quota::KeyedOwner { .. })
            ),
            timeout: state
                .config
                .owner
                .as_ref()
                .map_or(Duration::from_secs(1), |s| s.timeout),
            tail: Arc::default(),
            guard: self.clone(),
            id: name.clone(),
            index,
        })
    }
    pub fn chain<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<PolicyHandle, ConfigError> {
        let mut names = names.into_iter();
        let mut first = self.policy(names.next().ok_or(ConfigError::Invalid("empty chain"))?)?;
        let mut others = Vec::<PolicyHandle>::new();
        for name in names {
            let p = self.policy(name)?;
            if p.index == first.index || others.iter().any(|item| item.index == p.index) {
                return Err(ConfigError::Invalid("duplicate in chain"));
            }
            others.push(p);
        }
        first.tail = others.into();
        Ok(first)
    }
    pub fn check<'a>(&self, policy: &'a str) -> Decision<'a> {
        self.check_identity(policy, None)
    }
    /// Add a trial aggregate limit without changing the enforced policy.
    pub fn observe(&self, policy: &str, quota: Option<Quota>) -> Result<u64, ConfigError> {
        let invalid = || ConfigError::Invalid("aggregate observation");
        let index = *self.indices.get(policy).ok_or_else(invalid)?;
        let shadow = crate::credit::shadow(quota, (self.clock)()).ok_or_else(invalid)?;
        let mut state = self.state.lock().map_err(|_| invalid())?;
        let next = state.generation.checked_add(1).ok_or_else(invalid)?;
        let runtime = &state.buckets[index];
        if state.closed || runtime.observe || runtime.idle.is_some() {
            return Err(invalid());
        }
        state.buckets[index].shadow = shadow;
        state.generation = next;
        Ok(next)
    }
    pub fn metrics(&self, policy: &str) -> Option<Metrics> {
        let state = self.state.lock().ok()?;
        let p = &state.buckets[*self.indices.get(policy)?];
        let keys_active = match &p.aggregate {
            Aggregate::Static { entries, .. } => entries.len(),
            _ => p.entries.len(),
        };
        Some(Metrics {
            keys_active,
            would_reject: p.would_reject,
            ..p.metrics
        })
    }
    fn record(&self, index: usize, start: Instant, result: &Decision<'_>) {
        if let Ok(mut state) = self.state.lock() {
            let m = &mut state.buckets[index].metrics;
            match result {
                Decision::Allow => m.allowed += 1,
                Decision::Reject { .. } => m.rejected += 1,
                Decision::Unavailable => m.unavailable += 1,
            }
            m.check_latency.record(start.elapsed());
        }
    }
    pub fn would_reject(&self, policy: &str) -> Option<u64> {
        Some(
            self.state
                .lock()
                .ok()?
                .buckets
                .get(*self.indices.get(policy)?)?
                .would_reject,
        )
    }
    pub fn check_identity<'a>(&self, policy: &'a str, identity: Option<Identity>) -> Decision<'a> {
        let Some(&index) = self.indices.get(policy) else {
            return Decision::Unavailable;
        };
        self.check_at(index, policy, identity)
    }
    fn check_at<'a>(
        &self,
        index: usize,
        policy: &'a str,
        identity: Option<Identity>,
    ) -> Decision<'a> {
        let start = Instant::now();
        let result = self.admit(index, policy, identity);
        self.record(index, start, &result);
        result
    }
    fn admit<'a>(&self, index: usize, policy: &'a str, identity: Option<Identity>) -> Decision<'a> {
        let Ok(mut state) = self.state.lock() else {
            return Decision::Unavailable;
        };
        if state.closed {
            return Decision::Unavailable;
        }
        let runtime = &mut state.buckets[index];
        let now = (self.clock)();
        #[cfg(feature = "keyed-cluster")]
        if matches!(runtime.aggregate, Aggregate::Owner(..)) {
            return Decision::Unavailable;
        }
        let result = if let Aggregate::Static {
            started,
            windows,
            max,
            headroom,
            entries,
        } = &mut runtime.aggregate
        {
            let (Some(key), Some((capacity, idle))) = (identity, runtime.idle) else {
                return Decision::Unavailable;
            };
            if !entries.contains_key(&key) {
                if entries.len() >= capacity {
                    let Some(victim) = runtime
                        .eviction
                        .victim(entries, now, |(_, last)| last.as_nanos() + idle.as_nanos())
                    else {
                        runtime.metrics.key_overflow += 1;
                        return Decision::Unavailable;
                    };
                    entries.remove(&victim);
                }
                let q = Quota::StaticWindow {
                    windows: windows.clone(),
                    max_senders: *max,
                    headroom_bps: *headroom,
                };
                let Ok(window) = crate::window::Window::new(&q, *started, *max) else {
                    return Decision::Unavailable;
                };
                entries.insert(key, (window, now));
            }
            let (window, last) = entries.get_mut(&key).expect("present key");
            *last = now;
            use crate::window::Outcome;
            match window.admit(now, *max) {
                Outcome::Allowed => Admission::Allowed,
                Outcome::Warming(d) | Outcome::Exhausted(d) => Admission::Wait(d),
                _ => Admission::Suspended,
            }
        } else if let Some((max_keys, idle)) = runtime.idle {
            let Some(key) = identity else {
                return Decision::Unavailable;
            };
            if !runtime.entries.contains_key(&key) {
                if runtime.entries.len() >= max_keys {
                    let victim = runtime.eviction.victim(&runtime.entries, now, |entry| {
                        (entry.last.as_nanos() + idle.as_nanos()).max(entry.bucket.full_at_ns())
                    });
                    let Some(id) = victim else {
                        runtime.metrics.key_overflow += 1;
                        return Decision::Unavailable;
                    };
                    runtime.entries.remove(&id);
                }
                let Some(bucket) =
                    Credit::new(runtime.rate, runtime.period, runtime.burst.get(), now, true)
                else {
                    return Decision::Unavailable;
                };
                runtime.entries.insert(key, Entry { bucket, last: now });
            }
            let Some(entry) = runtime.entries.get_mut(&key) else {
                return Decision::Unavailable;
            };
            entry.last = now;
            entry.bucket.admit(now)
        } else {
            match &mut runtime.aggregate {
                Aggregate::Static { .. } => unreachable!("handled static window"),
                #[cfg(feature = "keyed-cluster")]
                Aggregate::Owner(..) => return Decision::Unavailable,
                Aggregate::Local(bucket) => bucket.admit(now),
                #[cfg(feature = "cluster")]
                Aggregate::Peer(control, id) => control.admit_with_demand(*id),
            }
        };
        if let Some(shadow) = &mut runtime.shadow
            && shadow.admit(now) != Admission::Allowed
        {
            runtime.would_reject = runtime.would_reject.saturating_add(1);
        }
        if runtime.observe && matches!(result, Admission::Wait(_)) {
            runtime.would_reject = runtime.would_reject.saturating_add(1);
            return Decision::Allow;
        }
        match result {
            Admission::Allowed => Decision::Allow,
            Admission::Wait(retry_after) => Decision::Reject {
                retry_after,
                policy,
            },
            Admission::Suspended => Decision::Unavailable,
        }
    }
    pub fn generation(&self) -> Option<u64> {
        self.state.lock().ok().map(|s| s.generation)
    }
    /// Apply reductions only. All fallible checks precede the first mutation.
    pub fn reload(&self, next: Config) -> Result<u64, ConfigError> {
        let changes = next
            .inbound
            .keys()
            .map(|name| Ok((name, local(&next, name)?)))
            .collect::<Result<Vec<_>, ConfigError>>()?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| ConfigError::Invalid("state unavailable"))?;
        let generation = state
            .generation
            .checked_add(1)
            .ok_or(ConfigError::Invalid("generation"))?;
        if !next.outbound.is_empty() || changes.len() != state.buckets.len() {
            return Err(ConfigError::Invalid("drain required"));
        }
        for (name, (rate, period, burst)) in &changes {
            let (old_rate, old_period, old_burst) = local(&state.config, name)?;
            let previous = &state.config.inbound[*name];
            let proposed = &next.inbound[*name];
            if previous.schema != proposed.schema
                || previous.keys != proposed.keys
                || previous.observe != proposed.observe
                || *rate > old_rate
                || *period != old_period
                || *burst > old_burst
            {
                return Err(ConfigError::Invalid("drain required"));
            }
        }
        let now = (self.clock)();
        // Both ordered maps have the same keys after the validation above.
        for (bucket, (_, (rate, _, burst))) in state.buckets.iter_mut().zip(changes) {
            bucket.eviction = Eviction::default();
            bucket.rate = rate;
            bucket.burst = burst;
            match &mut bucket.aggregate {
                Aggregate::Local(local) => local.resize(now, rate, burst),
                _ => unreachable!("validated local reload"),
            }
            for entry in bucket.entries.values_mut() {
                entry.bucket.resize(now, rate, burst)
            }
        }
        state.config = next;
        state.generation = generation;
        Ok(generation)
    }
}

#[cfg(feature = "axum")]
pub mod axum;

#[cfg(all(
    feature = "quota-headers",
    any(feature = "axum", feature = "actix-web")
))]
impl PolicyHandle {
    fn public_rate(&self, alias: &str) -> Option<String> {
        let state = self.guard.state.lock().ok()?;
        let policy = &state.buckets[self.index];
        if policy.observe {
            return None;
        }
        let (period, requests) = (policy.period, policy.rate);
        if period.subsec_nanos() != 0 {
            return None;
        }
        Some(format!("\"{alias}\";q={requests};w={}", period.as_secs()))
    }
}

#[cfg(feature = "actix-web")]
pub mod actix;

#[cfg(all(
    test,
    feature = "keyed-cluster",
    any(feature = "axum", feature = "actix-web")
))]
mod chains;
