#[cfg(feature = "breaker")]
mod breaker;
mod dispatch;
mod dns;
pub mod http;
mod metrics;
mod policy;
pub use metrics::Metrics;
pub use policy::{PauseState, ScopeSnapshot, Snapshot};
#[cfg(test)]
mod memory_test;
#[cfg(feature = "retry")]
mod retry;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidConfig,
    UnknownOperation,
    IdentityUnavailable {
        missing_identity: bool,
        would_block: bool,
    },
    InvalidOrigin,
    QueueFull,
    BudgetExhausted,
    QuotaDeferred,
    ShuttingDown,
    DeadlineExceeded,
    BodyTooLarge,
    Transport {
        timeout: bool,
        status: Option<u16>,
    },
    Connection,
    CircuitOpen,
}

use crate::{
    Config, HttpOperation, OperationKind, Quota, ReplayContract,
    credit::{Admission, Credit},
    window::{Outcome, Window},
};
use bytes::Bytes;
use http::{Hint, Pause, Receipt, Transport};
use reqwest::{
    Method,
    header::{DATE, HeaderMap, RETRY_AFTER},
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    time::{Instant, timeout_at},
};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Phase {
    Preparation,
    Turn,
    Quota,
    Network,
    Send,
    Read,
}
pub struct Failure {
    pub received_headers: Option<Box<HeaderMap>>,
    pub previous_headers: Option<Box<HeaderMap>>,
    pub confirmed: u8,
    pub previous_status: Option<u16>,
    pub kind: Error,
    pub phase: Phase,
    pub attempts_sent: u8,
    pub possible_remote_effect: bool,
    pub status: Option<u16>,
    pub wait: Option<Duration>,
    pub retry_after: Hint,
}
#[derive(Clone, Copy)]
pub struct Limits {
    #[cfg(feature = "legacy-headers")]
    pub provider: Option<http::legacy::Provider>,
    pub process: usize,
    pub per_group: usize,
    pub request_bytes: usize,
    pub total_body_bytes: usize,
    pub total: Duration,
    pub admission: Duration,
    #[cfg(feature = "retry")]
    pub progressive_recovery: bool,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            #[cfg(feature = "legacy-headers")]
            provider: None,
            process: 96,
            per_group: 96,
            request_bytes: 262144,
            total_body_bytes: 128 * 1024 * 1024,
            total: Duration::from_secs(2),
            admission: Duration::from_millis(500),
            #[cfg(feature = "retry")]
            progressive_recovery: false,
        }
    }
}

/// A signer may only replace the Authorization value. The payload, method,
/// URL and idempotency key are read-only even on a second attempt.
pub trait Signer: Sync {
    fn authorize(&self, attempt: u8, call: &Call<'_>) -> Result<String, Error>;
}

/// Only bounded, replayable bodies can be submitted.
///
/// ```compile_fail
/// use traffic_guard::outbound::Call;
/// let mut call = Call::new("write", "/orders");
/// call.body = std::io::stdin();
/// ```
/// ```compile_fail
/// use traffic_guard::outbound::Call;
/// fn change_payload(call: &Call<'_>) { call.body = "other".into(); }
/// ```
/// ```compile_fail
/// use traffic_guard::outbound::Call;
/// fn rotate_key(call: &Call<'_>) { call.headers.remove("idempotency-key"); }
/// ```
pub struct Call<'a> {
    #[cfg(feature = "keyed-cluster")]
    identity: Option<crate::cluster::owner::Pseudonym>,
    pub signer: Option<&'a dyn Signer>,
    pub operation: &'a str,
    pub path: &'a str,
    pub headers: HeaderMap,
    pub authorization: Option<&'a str>,
    pub body: Bytes,
}
impl<'a> Call<'a> {
    #[cfg(feature = "keyed-cluster")]
    pub fn with_identity(mut self, key: crate::cluster::owner::Pseudonym) -> Self {
        self.identity = Some(key);
        self
    }
    pub fn new(operation: &'a str, path: &'a str) -> Self {
        Self {
            operation,
            path,
            headers: HeaderMap::new(),
            authorization: None,
            signer: None,
            #[cfg(feature = "keyed-cluster")]
            identity: None,
            body: Bytes::new(),
        }
    }
}
pub struct Response {
    pub confirmed: u8,
    pub stop_reason: StopReason,
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub attempts_sent: u8,
    pub waited: Duration,
    pub retry_after: Hint,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    Complete,
    ConfirmedNotSent,
    IdentityUnavailable,
    IdentityExhausted,
    NotReplayable,
    Budget,
    Deadline,
    AttemptsExhausted,
    Unavailable,
    CircuitOpen,
}
struct Budget {
    shadow: Option<Credit>,
    would_reject: u64,
    enabled: bool,
    #[cfg(feature = "retry")]
    episodes: Option<retry::Episodes>,
    balance: u64,
    capacity: u64,
    earn: u64,
}
impl Budget {
    fn confirm(&mut self, repeated: bool) {
        if repeated {
            self.balance -= 10000
        } else {
            self.balance = (self.balance + self.earn).min(self.capacity)
        }
    }
}
enum Bucket {
    #[cfg(feature = "cluster")]
    Peer(Arc<crate::cluster::Control>, crate::cluster::Id),
    Local(Credit),
    Static(Window, u32),
}
struct Group {
    #[cfg(all(feature = "precise-timers", target_os = "linux"))]
    peer: bool,
    total: Duration,
    admission: Duration,
    request_bytes: usize,
    feedback: Duration,
    capacity: usize,
    adaptive_queue: bool,
    #[cfg(feature = "cluster")]
    peer_queue_percent: u8,
    outstanding: Arc<Semaphore>,
    turn: Arc<Semaphore>,
}
// milli-requests/s × ns × percent. The semaphore enforces the hard cap.
#[cfg(feature = "cluster")]
fn peer_slots(milli_rps: u32, window: Duration, percent: u8) -> u128 {
    let capacity = window
        .as_nanos()
        .saturating_mul(u128::from(milli_rps) * u128::from(percent));
    (capacity / (1_000 * 1_000_000_000 * 100)).max(1)
}

#[derive(Default)]
struct Confirmation {
    #[cfg(feature = "keyed-cluster")]
    authorization: Option<Arc<crate::cluster::owner::Grant>>,
    #[cfg(feature = "breaker")]
    ticket: Option<breaker::Ticket>,
}
#[cfg(feature = "quota-headers")]
#[derive(Default)]
struct StaticFeedback {
    samples: http::quota::Feedback,
    pace: Option<Credit>,
    rate: Option<u32>,
}
#[cfg(feature = "quota-headers")]
impl StaticFeedback {
    fn refresh(&mut self, now: Duration, m: u32) {
        let rate = self
            .samples
            .milli_rps(now)
            .map(|v| (v / u64::from(m)).min(u64::from(u32::MAX)) as u32);
        if rate == self.rate {
            return;
        }
        self.rate = rate;
        match (&mut self.pace, rate) {
            (_, None) => self.pace = None,
            (Some(pace), Some(r)) => pace.resize(now, r, std::num::NonZeroU32::MIN),
            (None, Some(r)) => self.pace = Credit::new(r, Duration::from_secs(1000), 1, now, false),
        }
    }
}
struct State {
    metrics: Metrics,
    generation: u64,
    #[cfg(feature = "quota-headers")]
    feedback: BTreeMap<String, StaticFeedback>,
    #[cfg(feature = "breaker")]
    breaker: Option<breaker::Breaker>,
    closed: bool,
    destination: Pause,
    groups: BTreeMap<String, (Bucket, Pause, Budget)>,
}
#[cfg(feature = "cluster")]
impl State {
    fn record_peer_demand(&self, scope: &str, now: Duration) -> Option<u32> {
        let (Bucket::Peer(control, id), pause, budget) = self.groups.get(scope)? else {
            return None;
        };
        if pause.active(now).is_some() || self.destination.active(now).is_some() {
            return None;
        }
        control.record_demand(*id).filter(|_| budget.enabled)
    }
}
#[cfg(feature = "keyed-cluster")]
struct PendingGrant<'a> {
    grant: Arc<crate::cluster::owner::Grant>,
    wasted: &'a std::sync::atomic::AtomicU64,
    used: bool,
}
#[cfg(feature = "keyed-cluster")]
impl Drop for PendingGrant<'_> {
    fn drop(&mut self) {
        if !self.used {
            self.wasted
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}
// A confirmed debit is final even when dispatch never gets polled.
struct Dispatch<'a> {
    engine: &'a Engine,
    started: bool,
}
impl Drop for Dispatch<'_> {
    fn drop(&mut self) {
        if !self.started {
            self.engine.record(|m| {
                m.pending_dispatch -= 1;
                m.confirmed_not_sent += 1;
            });
        }
    }
}
struct Engine {
    #[cfg(test)]
    suspend_dispatch: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    suspend_wait: std::sync::atomic::AtomicBool,
    #[cfg(feature = "keyed-cluster")]
    wasted: std::sync::atomic::AtomicU64,
    #[cfg(feature = "keyed-cluster")]
    owner: Option<Arc<crate::cluster::owner::Service>>,
    #[cfg(feature = "keyed-cluster")]
    bindings: BTreeMap<String, String>,
    #[cfg(test)]
    bodies: Arc<memory_test::Meter>,
    #[cfg(test)]
    abort_after_confirmation: std::sync::atomic::AtomicBool,
    #[cfg(feature = "tracing")]
    destination: String,
    #[cfg(feature = "tracing")]
    coalesce_dns: bool,
    transport: Transport,
    start: Instant,
    state: Mutex<State>,
    // Each dispatch owns one receiver until all of its permits are dropped.
    drain: watch::Sender<Option<Instant>>,
    changes: watch::Sender<u64>,
    #[cfg(feature = "quota-headers")]
    observed_quotas: BTreeMap<String, Vec<String>>,
    #[cfg(feature = "quota-headers")]
    exhaustion: BTreeMap<String, Vec<String>>,
    operations: Vec<HttpOperation>,
    groups: BTreeMap<String, Group>,
    network: Arc<Semaphore>,
    pool: usize,
    process: Arc<Semaphore>,
    limits: Limits,
    response_limit: usize,
    attempt: Duration,
}
#[derive(Clone)]
pub struct Client(Arc<Engine>);
impl Client {
    /// A single destination per engine. Supply the verified external sender
    /// bound for static windows. Clone this handle for workers.
    pub fn new(config: Config, verified_max: Option<u32>) -> Result<Self, Error> {
        Self::with_limits(config, verified_max, Limits::default())
    }
    pub fn with_limits(
        config: Config,
        verified_max: Option<u32>,
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::build(config, verified_max, limits, Transport::build)
    }
    fn build(
        config: Config,
        verified_max: Option<u32>,
        limits: Limits,
        make: impl FnOnce(&str, reqwest::ClientBuilder) -> Result<Transport, Error>,
    ) -> Result<Self, Error> {
        Self::build_inner(
            config,
            verified_max,
            limits,
            make,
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
        max: u32,
        #[cfg(feature = "keyed-cluster")] owner: Option<Arc<crate::cluster::owner::Service>>,
    ) -> Result<Self, Error> {
        Self::build_inner(
            config,
            Some(max),
            Limits::default(),
            Transport::build,
            Some(control),
            #[cfg(feature = "keyed-cluster")]
            owner,
        )
    }
    fn build_inner(
        config: Config,
        verified_max: Option<u32>,
        limits: Limits,
        make: impl FnOnce(&str, reqwest::ClientBuilder) -> Result<Transport, Error>,
        #[cfg(feature = "cluster")] control: Option<Arc<crate::cluster::Control>>,
        #[cfg(feature = "keyed-cluster")] owner: Option<Arc<crate::cluster::owner::Service>>,
    ) -> Result<Self, Error> {
        if limits.process == 0
            || limits.process > Semaphore::MAX_PERMITS
            || limits.per_group == 0
            || limits.per_group > limits.process
            || limits.request_bytes == 0
            || limits.admission.is_zero()
            || limits.admission > limits.total
            || Instant::now().checked_add(limits.total).is_none()
        {
            return Err(Error::InvalidConfig);
        }
        if !config.inbound.is_empty() || config.outbound.len() != 1 {
            return Err(Error::InvalidConfig);
        }
        let policy = config
            .outbound
            .into_values()
            .next()
            .ok_or(Error::InvalidConfig)?;
        #[cfg(feature = "breaker")]
        let breaker = policy
            .limits
            .as_ref()
            .and_then(|l| l.breaker)
            .map(breaker::Breaker::new)
            .transpose()?;
        #[cfg(not(feature = "breaker"))]
        if policy.limits.as_ref().is_some_and(|l| l.breaker.is_some()) {
            return Err(Error::InvalidConfig);
        }
        #[cfg(feature = "legacy-headers")]
        if (!policy.observed_quotas.is_empty()
            || !policy.exhaustion.is_empty()
            || !policy.scope_limits.is_empty())
            && limits.provider.is_some()
        {
            return Err(Error::InvalidConfig);
        }
        #[cfg(feature = "keyed-cluster")]
        if !policy.bindings.is_empty() && owner.is_none() {
            return Err(Error::InvalidConfig);
        }
        #[cfg(feature = "quota-headers")]
        let mut exhaustion = policy.exhaustion;
        let mut groups = BTreeMap::new();
        let mut buckets = BTreeMap::new();
        for (name, q) in policy.scopes {
            let scope = policy.scope_limits.get(&name);
            #[cfg(feature = "quota-headers")]
            if let Some(scope) = scope
                && exhaustion
                    .insert(name.clone(), scope.policies.clone())
                    .is_some()
            {
                return Err(Error::InvalidConfig);
            }
            let bucket = match q {
                Quota::KeyedOwner { .. } => return Err(Error::InvalidConfig),
                Quota::Local {
                    requests,
                    period,
                    burst,
                } => Bucket::Local(
                    Credit::new(requests, period, burst, Duration::ZERO, true)
                        .ok_or(Error::InvalidConfig)?,
                ),
                Quota::StaticWindow { max_senders, .. } => {
                    let m = verified_max.ok_or(Error::InvalidConfig)?;
                    Bucket::Static(
                        Window::new(&q, Duration::ZERO, m).map_err(|_| Error::InvalidConfig)?,
                        max_senders,
                    )
                }
                #[cfg(feature = "cluster")]
                Quota::Peer { .. } => Bucket::Peer(
                    control.clone().ok_or(Error::InvalidConfig)?,
                    crate::cluster::policy_id(2, &name),
                ),
                #[cfg(not(feature = "cluster"))]
                Quota::Peer { .. } => return Err(Error::InvalidConfig),
            };
            let capacity = scope.map_or(limits.per_group, |s| {
                limits.per_group.min(s.outstanding as usize)
            });
            groups.insert(
                name.clone(),
                Group {
                    #[cfg(all(feature = "precise-timers", target_os = "linux"))]
                    peer: matches!(q, Quota::Peer { .. }),
                    total: scope.map_or(limits.total, |s| s.total.min(limits.total)),
                    admission: scope
                        .map_or(limits.admission, |s| s.admission_wait.min(limits.admission)),
                    request_bytes: scope.map_or(limits.request_bytes, |s| {
                        limits.request_bytes.min(s.request_bytes as usize)
                    }),
                    feedback: scope.map_or(Duration::from_secs(86400), |s| s.feedback),
                    capacity,
                    adaptive_queue: policy.adaptive_queue,
                    #[cfg(feature = "cluster")]
                    peer_queue_percent: policy.peer_queue_percent,
                    outstanding: Arc::new(Semaphore::new(capacity)),
                    turn: Arc::new(Semaphore::new(1)),
                },
            );
            buckets.insert(
                name,
                (
                    bucket,
                    Pause::default(),
                    Budget {
                        shadow: None,
                        would_reject: 0,
                        enabled: cfg!(feature = "retry"),
                        balance: scope.map_or(10000, |s| u64::from(s.budget_initial) * 10000),
                        capacity: scope.map_or(50000, |s| u64::from(s.budget_capacity) * 10000),
                        earn: scope.map_or(1000, |s| u64::from(s.budget_bps)),
                        #[cfg(feature = "retry")]
                        episodes: limits.progressive_recovery.then(retry::Episodes::default),
                    },
                ),
            );
        }
        let pool = policy.max_in_flight as usize;
        if pool > Semaphore::MAX_PERMITS {
            return Err(Error::InvalidConfig);
        }
        let (connect, attempt, response_limit) = policy
            .limits
            .map(|l| (l.connect, l.attempt, l.response_bytes as usize))
            .unwrap_or((
                Duration::from_millis(250),
                Duration::from_millis(900),
                1048576,
            ));
        let body_budget = limits
            .request_bytes
            .checked_add(response_limit)
            .and_then(|bytes| bytes.checked_mul(limits.process))
            .ok_or(Error::InvalidConfig)?;
        if body_budget > limits.total_body_bytes || Instant::now().checked_add(attempt).is_none() {
            return Err(Error::InvalidConfig);
        }
        let mut builder = Transport::builder(connect, attempt, pool);
        if let Some(root) = policy.trust_root {
            let cert = reqwest::Certificate::from_der(&root.0).map_err(|_| Error::InvalidConfig)?;
            builder = builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(cert);
        }
        if policy.coalesce_dns || cfg!(feature = "tracing") {
            let resolver = dns::Resolver::new(&policy.name, policy.coalesce_dns);
            builder = builder.dns_resolver(Arc::new(resolver));
        }
        let transport = make(&policy.origin, builder)?;
        let state = State {
            metrics: Metrics::default(),
            generation: 1,
            #[cfg(feature = "quota-headers")]
            feedback: exhaustion
                .keys()
                .map(|id| (id.clone(), StaticFeedback::default()))
                .collect(),
            #[cfg(feature = "breaker")]
            breaker,
            closed: false,
            destination: Pause::default(),
            groups: buckets,
        };
        Ok(Self(Arc::new(Engine {
            #[cfg(feature = "keyed-cluster")]
            wasted: Default::default(),
            #[cfg(feature = "keyed-cluster")]
            owner,
            #[cfg(feature = "keyed-cluster")]
            bindings: policy.bindings,
            #[cfg(test)]
            suspend_dispatch: Default::default(),
            #[cfg(test)]
            suspend_wait: Default::default(),
            #[cfg(test)]
            abort_after_confirmation: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            bodies: Arc::default(),
            #[cfg(feature = "tracing")]
            destination: policy.name,
            #[cfg(feature = "tracing")]
            coalesce_dns: policy.coalesce_dns,
            transport,
            start: Instant::now(),
            state: Mutex::new(state),
            drain: watch::channel(None).0,
            changes: watch::channel(0).0,
            #[cfg(feature = "quota-headers")]
            observed_quotas: policy.observed_quotas,
            #[cfg(feature = "quota-headers")]
            exhaustion,
            operations: policy.operations,
            groups,
            network: Arc::new(Semaphore::new(pool)),
            pool,
            process: Arc::new(Semaphore::new(limits.process)),
            limits,
            response_limit,
            attempt,
        })))
    }
    /// Apply a reviewed configuration generation. None selects the destination.
    /// A review never shortens a finite Retry-After deadline.
    pub fn apply_review(&self, scope: Option<&str>, generation: u64) -> Result<(), Error> {
        let mut state = self.0.state.lock().map_err(|_| Error::ShuttingDown)?;
        match scope {
            Some(name) => {
                let (_bucket, pause, _) = state.groups.get_mut(name).ok_or(Error::InvalidConfig)?;
                #[cfg(feature = "cluster")]
                if let Bucket::Peer(control, id) = _bucket {
                    control
                        .review(Some(*id), generation)
                        .map_err(|_| Error::InvalidConfig)?;
                }
                pause.reviewed(generation)?;
            }
            None => {
                #[cfg(feature = "cluster")]
                if let Some(control) = state.groups.values().find_map(|(b, _, _)| match b {
                    Bucket::Peer(c, _) => Some(c),
                    _ => None,
                }) {
                    control
                        .review(None, generation)
                        .map_err(|_| Error::InvalidConfig)?;
                }
                state.destination.reviewed(generation)?;
            }
        }
        drop(state);
        self.0.changes.send_modify(|v| *v = v.wrapping_add(1));
        Ok(())
    }
    /// Wait for quota and run the operation within the caller's deadline.
    /// A complete HTTP response, including a 429 or 503, is returned as `Ok`.
    pub async fn execute(&self, call: Call<'_>, deadline: Instant) -> Result<Response, Failure> {
        self.run(call, deadline, false).await
    }
    /// Request immediate admission for a single attempt. An admitted call
    /// still waits for the HTTP response within the deadline.
    pub async fn try_execute(
        &self,
        call: Call<'_>,
        deadline: Instant,
    ) -> Result<Response, Failure> {
        self.run(call, deadline, true).await
    }
    pub fn close(&self) {
        self.begin_drain(Duration::ZERO);
    }
    /// The first caller fixes the grace period for all handles. A false
    /// result means an application-owned future still needs polling or dropping.
    pub async fn shutdown(&self, grace: Duration) -> bool {
        let end = self.begin_drain(grace);
        timeout_at(end, self.0.drain.closed()).await.is_ok()
    }
    fn begin_drain(&self, grace: Duration) -> Instant {
        let engine = &self.0;
        let mut state = engine.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(end) = *engine.drain.borrow() {
            return end;
        }
        state.closed = true;
        let now = Instant::now();
        let end = now.checked_add(grace).unwrap_or(now);
        engine.drain.send_replace(Some(end));
        engine.process.close();
        engine.network.close();
        for group in engine.groups.values() {
            group.turn.close();
            group.outstanding.close()
        }
        engine.changes.send_modify(|v| *v = v.wrapping_add(1));
        end
    }
}
fn reserve(semaphore: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, Error> {
    semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|err| match err {
            tokio::sync::TryAcquireError::Closed => Error::ShuttingDown,
            tokio::sync::TryAcquireError::NoPermits => Error::QueueFull,
        })
}
impl Engine {
    async fn wait_for_retry(
        &self,
        id: &str,
        hint: Hint,
        delay: Duration,
        deadline: Instant,
    ) -> Result<(), StopReason> {
        let start = Instant::now();
        let result = self.retry_ready(id, hint, delay, deadline).await;
        self.record(|m| m.backoff_latency.record(start.elapsed()));
        result
    }
    async fn retry_ready(
        &self,
        id: &str,
        hint: Hint,
        delay: Duration,
        deadline: Instant,
    ) -> Result<(), StopReason> {
        let mut updates = self.changes.subscribe();
        let mut minimum = Instant::now();
        loop {
            updates.borrow_and_update();
            {
                let state = self.state.lock().map_err(|_| StopReason::Unavailable)?;
                if state.closed {
                    return Err(StopReason::Unavailable);
                }
                let (_, group, budget) = state.groups.get(id).ok_or(StopReason::Unavailable)?;
                if !budget.enabled || budget.balance < 10000 {
                    return Err(StopReason::Budget);
                }
                let now = self.start.elapsed();
                for constraint in [Some(hint), group.active(now), state.destination.active(now)] {
                    match constraint {
                        Some(Hint::TooLong) => return Err(StopReason::Unavailable),
                        Some(Hint::Until(t)) => {
                            minimum =
                                minimum.max(self.start.checked_add(t).ok_or(StopReason::Deadline)?)
                        }
                        _ => {}
                    }
                }
            }
            // Preserve the original finish time and sample across notifications.
            let next = minimum
                .checked_add(delay)
                .filter(|t| *t < deadline)
                .ok_or(StopReason::Deadline)?;
            if Instant::now() >= next {
                return Ok(());
            }
            tokio::select! { _=updates.changed()=>{}, _=tokio::time::sleep_until(next)=>{} }
        }
    }
    fn admission(
        &self,
        id: &str,
        deadline: Instant,
        confirmation: Option<&mut Confirmation>,
        repeated: bool,
    ) -> Result<Duration, Error> {
        let mut state = self.state.lock().map_err(|_| Error::ShuttingDown)?;
        if state.closed {
            return Err(Error::ShuttingDown);
        }
        let instant = Instant::now();
        if instant >= deadline {
            return Err(Error::DeadlineExceeded);
        }
        let now = instant - self.start;
        let mut wait = Duration::ZERO;
        let commit = confirmation.is_some();
        let dest = state.destination.active(now);
        let State {
            groups,
            #[cfg(feature = "quota-headers")]
            feedback,
            #[cfg(feature = "breaker")]
            breaker,
            ..
        } = &mut *state;
        let (bucket, pause, budget) = groups.get_mut(id).ok_or(Error::InvalidConfig)?;
        for signal in [dest, pause.active(now)] {
            match signal {
                Some(Hint::TooLong) => return Err(Error::QuotaDeferred),
                Some(Hint::Until(t)) => wait = wait.max(t.saturating_sub(now)),
                _ => {}
            }
        }
        #[cfg(feature = "quota-headers")]
        let mut pace = if let (Bucket::Static(_, m), Some(f)) = (&*bucket, feedback.get_mut(id)) {
            f.refresh(now, *m);
            f.pace.as_mut()
        } else {
            None
        };
        #[cfg(feature = "quota-headers")]
        if let Some(p) = pace.as_deref_mut() {
            wait = wait.max(p.wait(now).ok_or(Error::QuotaDeferred)?);
        }
        if !wait.is_zero() {
            return Ok(wait);
        }
        if repeated && (!budget.enabled || budget.balance < 10000) {
            return Err(Error::BudgetExhausted);
        }
        #[cfg(feature = "keyed-cluster")]
        if let Some(grant) = confirmation.as_ref().and_then(|c| c.authorization.as_ref())
            && !self
                .owner
                .as_ref()
                .is_some_and(|service| service.current(grant))
        {
            return Err(Error::IdentityUnavailable {
                missing_identity: false,
                would_block: false,
            });
        }
        #[cfg(feature = "breaker")]
        if let (Some(target), Some(circuit)) = (confirmation, breaker) {
            target.ticket = Some(circuit.permit()?);
        }
        let delay = match bucket {
            Bucket::Local(bucket) => {
                let delay = bucket.wait(now).ok_or(Error::QuotaDeferred)?;
                if commit && delay.is_zero() && bucket.admit(now) != Admission::Allowed {
                    return Err(Error::QuotaDeferred);
                }
                Ok(delay)
            }
            Bucket::Static(window, m) if commit => match window.admit(now, *m) {
                Outcome::Allowed => Ok(Duration::ZERO),
                Outcome::Warming(d) | Outcome::Exhausted(d) => Ok(d),
                _ => Err(Error::QuotaDeferred),
            },
            Bucket::Static(..) => Ok(Duration::ZERO),
            #[cfg(feature = "cluster")]
            Bucket::Peer(control, id) => {
                let decision = if commit {
                    control.confirm_admission(*id)
                } else {
                    control.check_admission(*id)
                };
                match decision {
                    Admission::Allowed => Ok(Duration::ZERO),
                    Admission::Wait(d) => Ok(d),
                    Admission::Suspended => Err(Error::QuotaDeferred),
                }
            }
        }?;
        if commit && delay.is_zero() {
            #[cfg(feature = "quota-headers")]
            if let Some(p) = pace {
                let result = p.admit(now);
                debug_assert_eq!(result, Admission::Allowed);
            }
            if let Some(shadow) = &mut budget.shadow
                && shadow.admit(now) != Admission::Allowed
            {
                budget.would_reject = budget.would_reject.saturating_add(1);
            }
            budget.confirm(repeated);
            #[cfg(feature = "lab-observer")]
            {
                if state.destination.active(now).is_some()
                    || state.groups[id].1.active(now).is_some()
                {
                    state.metrics.paused_confirmations += 1;
                }
                state.metrics.peak_network = state
                    .metrics
                    .peak_network
                    .max(self.pool - self.network.available_permits());
            }
            state.metrics.confirmed += 1;
            state.metrics.pending_dispatch += 1;
        }
        Ok(delay)
    }
    fn headers(
        &self,
        id: &str,
        status: u16,
        headers: &HeaderMap,
    ) -> Result<(Hint, http::Classification), Error> {
        let now = self.start.elapsed();
        let receipt = Receipt {
            monotonic: now,
            utc: std::time::SystemTime::now().into(),
            horizon: self.groups.get(id).ok_or(Error::InvalidConfig)?.feedback,
        };
        let mut lines = headers.get_all(RETRY_AFTER).iter();
        let mut dates = headers.get_all(DATE).iter();
        let fresh = headers
            .get_all("age")
            .iter()
            .all(|age| age.as_bytes() == b"0");
        let date = match (dates.next(), dates.next()) {
            (Some(value), None) if fresh => value.to_str().ok(),
            _ => None,
        };
        let hint = match (lines.next(), lines.next()) {
            (None, _) => Hint::Missing,
            (Some(h), None) => h
                .to_str()
                .map_or(Hint::Invalid, |text| receipt.retry_after(&[text], date).0),
            _ => Hint::Invalid,
        };
        #[cfg(feature = "legacy-headers")]
        let (reset, github) = (
            self.limits.provider.and_then(|p| p.reset(receipt, headers)),
            matches!(self.limits.provider, Some(http::legacy::Provider::GitHub)),
        );
        #[cfg(not(feature = "legacy-headers"))]
        let (reset, github): (Option<Hint>, bool) = (None, false);
        let quota403 = status == 403 && github && reset.is_some();
        let mut state = self.state.lock().map_err(|_| Error::ShuttingDown)?;
        #[cfg(feature = "quota-headers")]
        let samples = if fresh && (status == 429 || (200..300).contains(&status)) {
            self.exhaustion
                .get(id)
                .or_else(|| self.observed_quotas.get(id))
                .and_then(|known| http::quota::samples(headers, known))
        } else {
            None
        };
        #[cfg(feature = "quota-headers")]
        if let Some(samples) = &samples {
            state.metrics.quota_samples = state
                .metrics
                .quota_samples
                .saturating_add(samples.len() as u64);
        }
        #[cfg(feature = "quota-headers")]
        let reset = if let Some(samples) = samples
            && self.exhaustion.contains_key(id)
        {
            let State {
                groups, feedback, ..
            } = &mut *state;
            let (bucket, _, _) = groups.get_mut(id).ok_or(Error::InvalidConfig)?;
            let senders = match bucket {
                Bucket::Static(_, m) => *m,
                Bucket::Local(_) => 1,
                #[cfg(feature = "cluster")]
                Bucket::Peer(control, group) => {
                    control.feedback(*group, hint, status == 429, &samples, receipt.horizon)?
                }
            };
            if let Bucket::Static(_, m) = bucket
                && let Some(f) = feedback.get_mut(id)
            {
                f.samples.observe(
                    receipt,
                    hint,
                    status == 429,
                    &samples,
                    std::num::NonZeroU32::new(*m).ok_or(Error::InvalidConfig)?,
                );
                f.refresh(now, *m);
            }
            samples
                .iter()
                .filter(|s| s.available < u64::from(senders))
                .map(|s| s.window)
                .max()
                .map(|d| receipt.deadline(d))
                .or(reset)
        } else {
            reset
        };
        let reset = if fresh { reset } else { None };
        let quota403 = quota403 && fresh;
        let exhausted = (200..300).contains(&status) && reset.is_some();
        let effective = if matches!(hint, Hint::Missing | Hint::Invalid)
            && (status == 429 || quota403 || exhausted)
        {
            reset.unwrap_or(hint)
        } else {
            hint
        };
        let decision = http::classify(status, quota403, effective, false);
        #[cfg(feature = "retry")]
        let alternative = {
            let (_, pause, budget) = state.groups.get_mut(id).ok_or(Error::InvalidConfig)?;
            let unpaused =
                pause.active(now).is_none() && matches!(effective, Hint::Missing | Hint::Invalid);
            budget
                .episodes
                .as_mut()
                .and_then(|e| e.observe(now, if quota403 { 429 } else { status }, unpaused))
                .and_then(|d| now.checked_add(d))
        };
        #[cfg(not(feature = "retry"))]
        let alternative = None;
        match if exhausted {
            http::Scope::Group
        } else {
            decision.scope
        } {
            http::Scope::Destination => state.destination.apply(now, hint, None, false),
            http::Scope::Group => {
                let (bucket, pause, _) = state.groups.get_mut(id).ok_or(Error::InvalidConfig)?;
                pause.apply(now, effective, alternative, true);
                if let (Bucket::Local(bucket), Some(Hint::Until(end))) = (bucket, pause.active(now))
                {
                    bucket.pause(now, end)
                }
            }
            _ => return Ok((hint, decision)),
        }
        #[cfg(feature = "cluster")]
        if let Some((Bucket::Peer(control, group), pause, _)) = state.groups.get(id) {
            let (scope, signal) = if decision.scope == http::Scope::Destination {
                (None, state.destination.active(now))
            } else {
                (Some(*group), pause.active(now))
            };
            match signal {
                Some(Hint::Until(t)) => control.publish_pause(
                    scope,
                    Some(t.saturating_sub(self.start.elapsed())),
                    || self.pool - self.network.available_permits(),
                ),
                Some(Hint::TooLong) => control
                    .publish_pause(scope, None, || self.pool - self.network.available_permits()),
                _ => {}
            }
        }
        drop(state);
        self.changes.send_modify(|v| *v = v.wrapping_add(1));
        Ok((hint, decision))
    }
}
impl Client {
    #[cfg_attr(feature = "tracing", tracing::instrument(
        name = "outbound_operation", target = "traffic_guard::outbound",
        level = "debug", skip_all,
        fields(destination = self.0.destination.as_str(), coalesced = self.0.coalesce_dns)
    ))]
    async fn run(
        &self,
        call: Call<'_>,
        deadline: Instant,
        immediate: bool,
    ) -> Result<Response, Failure> {
        let mut trace = Failure {
            confirmed: 0,
            received_headers: None,
            previous_headers: None,
            previous_status: None,
            kind: Error::InvalidConfig,
            phase: Phase::Preparation,
            attempts_sent: 0,
            possible_remote_effect: false,
            status: None,
            wait: None,
            retry_after: Hint::Missing,
        };
        self.0.record(|m| m.operations += 1);
        let mut operation = metrics::Operation {
            engine: &self.0,
            start: Instant::now(),
            complete: None,
        };
        let result = self.dispatch(call, deadline, immediate, &mut trace).await;
        operation.complete = Some(result.is_ok());
        #[cfg(feature = "tracing")]
        tracing::debug!(
            target: "traffic_guard::outbound",
            destination = self.0.destination.as_str(),
            coalesced = self.0.coalesce_dns,
            outcome = metrics::outcome(result.as_ref().err()),
            attempts = trace.attempts_sent,
            status = result.as_ref().ok().map(|r| r.status).or(trace.status),
            duration_us = operation.start.elapsed().as_micros() as u64,
            "operation"
        );
        result.map_err(|kind| Failure { kind, ..trace })
    }
}
fn abnormal_usage(engine: &Engine, response: &Response) -> bool {
    #[cfg(feature = "quota-headers")]
    {
        let mime = response
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let Some((kind, count)) = http::quota::details(mime, &response.body) else {
            return false;
        };
        let abnormal = kind == http::quota::Problem::Abnormal;
        engine.record(|m| {
            m.abnormal_usage += u64::from(abnormal);
            m.reported_violations = m.reported_violations.saturating_add(count as u64);
        });
        abnormal
    }
    #[cfg(not(feature = "quota-headers"))]
    {
        let _ = (engine, response);
        false
    }
}
fn retry_delay(kind: &OperationKind) -> Option<Duration> {
    #[cfg(feature = "retry")]
    if let OperationKind::SafeRead { min, max } | OperationKind::Replay { min, max, .. } = kind {
        return Some(retry::delay(*min, *max, None));
    }
    let _ = kind;
    None
}

impl std::fmt::Debug for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Failure")
            .field("kind", &self.kind)
            .field("phase", &self.phase)
            .field("status", &self.status)
            .field("previous_status", &self.previous_status)
            .field("attempts_sent", &self.attempts_sent)
            .field("confirmed", &self.confirmed)
            .finish_non_exhaustive()
    }
}
impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("stop_reason", &self.stop_reason)
            .field("attempts_sent", &self.attempts_sent)
            .field("confirmed", &self.confirmed)
            .finish_non_exhaustive()
    }
}
