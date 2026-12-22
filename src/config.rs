mod limits;
pub use limits::{DestinationLimits, HttpOperation, OperationKind, ReplayContract, ScopeLimits};
mod peer;
pub use peer::{Credentials, OwnerConfig, PeerConfig};
use std::collections::BTreeMap;
use std::time::Duration;

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    Invalid(&'static str),
    MissingFeature(&'static str),
    Io(std::io::ErrorKind),
    Syntax(Option<usize>),
}
impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "configuration: {self:?}")
    }
}
impl std::error::Error for ConfigError {}
use ConfigError::{Invalid, MissingFeature};

#[derive(Debug, PartialEq, Eq)]
pub struct Config {
    pub(crate) owner: Option<OwnerConfig>,
    pub(crate) cluster: Option<PeerConfig>,
    pub(crate) inbound: BTreeMap<String, InboundPolicy>,
    pub(crate) outbound: BTreeMap<String, OutboundPolicy>,
}
#[derive(Default)]
pub struct Builder {
    owner: Option<OwnerConfig>,
    cluster: Option<PeerConfig>,
    inbound: Vec<InboundPolicy>,
    outbound: Vec<OutboundPolicy>,
}
#[derive(Debug, PartialEq, Eq)]
pub struct KeyLimits {
    pub max_keys: usize,
    pub idle: Duration,
}
#[derive(Debug, PartialEq, Eq)]
pub struct InboundPolicy {
    pub(crate) schema: Option<String>,
    pub(crate) keys: Option<KeyLimits>,
    pub(crate) observe: bool,
    pub(crate) name: String,
    pub(crate) quota: Option<Quota>,
}
#[derive(Debug, PartialEq, Eq)]
pub struct OutboundPolicy {
    pub(crate) defer_peer_start: bool,
    #[cfg(feature = "outbound")]
    pub(crate) coalesce_dns: bool,
    #[cfg(feature = "outbound")]
    pub(crate) adaptive_queue: bool,
    #[cfg(feature = "outbound")]
    pub(crate) peer_queue_percent: u8,
    #[cfg(feature = "outbound")]
    pub(crate) trust_root: Option<PrivateRoot>,
    pub(crate) identities: Vec<InboundPolicy>,
    pub(crate) bindings: BTreeMap<String, String>,
    pub(crate) name: String,
    pub(crate) origin: String,
    pub(crate) max_in_flight: u32,
    pub(crate) scopes: Vec<(String, Quota)>,
    pub(crate) limits: Option<DestinationLimits>,
    pub(crate) observed_quotas: BTreeMap<String, Vec<String>>,
    pub(crate) exhaustion: BTreeMap<String, Vec<String>>,
    pub(crate) scope_limits: BTreeMap<String, ScopeLimits>,
    pub(crate) operations: Vec<HttpOperation>,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Quota {
    KeyedOwner {
        requests: u32,
        period: Duration,
    },
    Peer {
        requests: u32,
        period: Duration,
        fleet_burst: u32,
        headroom_bps: u16,
    },
    Local {
        requests: u32,
        period: Duration,
        burst: u32,
    },
    StaticWindow {
        windows: Vec<(u32, Duration)>,
        max_senders: u32,
        headroom_bps: u16,
    },
}
impl Quota {
    pub fn keyed_owner(requests: u32, period: Duration) -> Self {
        Self::KeyedOwner { requests, period }
    }
    /// Refill at the given rate with room for one permit. To allow an
    /// immediate burst, construct [`Quota::Local`] with a larger `burst`.
    pub fn local_per_second(requests: u32) -> Self {
        Self::Local {
            requests,
            period: Duration::from_secs(1),
            burst: 1,
        }
    }
    /// Create a window with an unset sender bound. Set `max_senders` to a
    /// verified positive bound in [`Quota::StaticWindow`] before validation.
    pub fn static_window(requests: u32, period: Duration) -> Self {
        Self::StaticWindow {
            windows: vec![(requests, period)],
            max_senders: 0,
            headroom_bps: 0,
        }
    }
    pub(crate) fn validate(&self, cluster: Option<&PeerConfig>) -> Result<(), ConfigError> {
        match self {
            Self::KeyedOwner { requests, period } => {
                if !cfg!(feature = "keyed-cluster") {
                    return Err(MissingFeature("keyed-cluster"));
                }
                if *requests == 0 || cluster.is_none() {
                    return Err(Invalid("keyed owner"));
                }
                check_period(*period)?;
            }
            Self::Peer {
                requests,
                period,
                fleet_burst,
                headroom_bps,
            } => {
                if !cfg!(feature = "cluster") {
                    return Err(MissingFeature("cluster"));
                }
                let peers = cluster.ok_or(Invalid("cluster"))?;
                if *fleet_burst < peers.max_senders {
                    return Err(Invalid("fleet_burst"));
                }
                if *headroom_bps >= 10000 {
                    return Err(Invalid("headroom_bps"));
                }
                if *requests == 0 {
                    return Err(Invalid("requests"));
                }
                check_period(*period)?;
            }
            Self::Local {
                requests,
                period,
                burst,
            } => {
                if *requests == 0 {
                    return Err(Invalid("requests"));
                }
                check_period(*period)?;
                if *burst == 0 {
                    return Err(Invalid("burst"));
                }
            }
            Self::StaticWindow {
                windows,
                max_senders,
                headroom_bps,
            } => {
                if *max_senders == 0 {
                    return Err(Invalid("max_senders"));
                }
                if *headroom_bps >= 10000 {
                    return Err(Invalid("headroom_bps"));
                }
                if windows.is_empty() {
                    return Err(Invalid("windows"));
                }
                for &(limit, period) in windows {
                    check_period(period)?;
                    let capacity = u64::from(limit) * u64::from(10000 - headroom_bps)
                        / 10000
                        / u64::from(*max_senders);
                    if !(1..=1_000_000).contains(&capacity) {
                        return Err(Invalid("windows.capacity"));
                    }
                }
            }
        }
        Ok(())
    }
}
fn check_period(period: Duration) -> Result<(), ConfigError> {
    if period.is_zero() || period.as_nanos() > u128::from(u64::MAX) {
        return Err(Invalid("period"));
    }
    Ok(())
}
fn check_id(id: &str) -> Result<(), ConfigError> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(Invalid("id"));
    }
    Ok(())
}
impl InboundPolicy {
    pub fn key_by(mut self, schema: impl Into<String>, limits: KeyLimits) -> Self {
        self.schema = Some(schema.into());
        self.by_identity(limits)
    }

    pub fn by_identity(mut self, limits: KeyLimits) -> Self {
        self.keys = Some(limits);
        self
    }
    pub fn observe_only(mut self) -> Self {
        self.observe = true;
        self
    }

    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            quota: None,
            schema: None,
            keys: None,
            observe: false,
        }
    }
    pub fn quota(mut self, quota: Quota) -> Self {
        self.quota = Some(quota);
        self
    }
}
pub struct BoundOperation(HttpOperation, Option<String>);
impl HttpOperation {
    pub fn identity_policy(self, name: impl Into<String>) -> BoundOperation {
        BoundOperation(self, Some(name.into()))
    }
}
impl From<HttpOperation> for BoundOperation {
    fn from(op: HttpOperation) -> Self {
        Self(op, None)
    }
}
impl OutboundPolicy {
    pub fn identity(mut self, p: InboundPolicy) -> Self {
        self.identities.push(p);
        self
    }

    /// Count valid HTTPAPI quota samples without changing the group's rate.
    /// HTTP status codes and Retry-After keep their normal semantics.
    pub fn observe_quota(mut self, scope: impl Into<String>, policy: impl Into<String>) -> Self {
        self.observed_quotas
            .entry(scope.into())
            .or_default()
            .push(policy.into());
        self
    }

    /// Enforce exhausted HTTPAPI draft 12 policies only for this scope.
    pub fn enforce_exhaustion(
        mut self,
        scope: impl Into<String>,
        policy: impl Into<String>,
    ) -> Self {
        self.exhaustion
            .entry(scope.into())
            .or_default()
            .push(policy.into());
        self
    }
    pub fn limits(mut self, limits: DestinationLimits) -> Self {
        self.limits = Some(limits);
        self
    }
    pub fn peer_scope(mut self, name: String, quota: Quota, limits: ScopeLimits) -> Self {
        self.scope_limits.insert(name.clone(), limits);
        self.shared_quota(name, quota)
    }
    pub fn operation(mut self, op: impl Into<BoundOperation>) -> Self {
        let BoundOperation(op, identity) = op.into();
        if let Some(id) = identity {
            self.bindings.insert(op.name.clone(), id);
        }
        self.operations.push(op);
        self
    }
    pub fn new(name: impl Into<String>, origin: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            origin: origin.into(),
            #[cfg(feature = "outbound")]
            trust_root: None,
            defer_peer_start: false,
            #[cfg(feature = "outbound")]
            coalesce_dns: false,
            #[cfg(feature = "outbound")]
            adaptive_queue: true,
            #[cfg(feature = "outbound")]
            peer_queue_percent: 35,
            max_in_flight: 0,
            scopes: Vec::new(),
            limits: None,
            scope_limits: BTreeMap::new(),
            observed_quotas: BTreeMap::new(),
            exhaustion: BTreeMap::new(),
            operations: Vec::new(),
            identities: Vec::new(),
            bindings: BTreeMap::new(),
        }
    }
    /// Keep outbound peer buckets empty for the first stability interval.
    /// This gives existing senders time to observe the DNS change. It cannot
    /// guarantee a shared view during partitions or slow DNS propagation.
    pub fn defer_peer_start(mut self) -> Self {
        self.defer_peer_start = true;
        self
    }
    /// Share an in-progress system DNS lookup among connections to this destination.
    /// Disabled by default. Concurrent callers share delays and failures, but
    /// retain their own deadlines. Completed answers are not cached.
    #[cfg(feature = "outbound")]
    pub fn coalesce_dns(mut self, enabled: bool) -> Self {
        self.coalesce_dns = enabled;
        self
    }

    /// Limit new local waiters by forecast credit and new retryable Peer reads
    /// by the sender's current share. Does not change the hard limits.
    /// Enabled by default. Disable to wait up to the fixed limits even if earlier
    /// requests would have to cancel for this request to fit.
    #[cfg(feature = "outbound")]
    pub fn adaptive_queue(mut self, enabled: bool) -> Self {
        self.adaptive_queue = enabled;
        self
    }

    /// Percentage of a Peer's admission window used to size the soft limit
    /// for SafeRead operations without remote identity checks (1..=100, default 35).
    /// Counts occupied slots including transport and backoff. At least one
    /// slot remains usable. Disable the estimate with `adaptive_queue(false)`.
    #[cfg(feature = "outbound")]
    pub fn peer_queue_percent(mut self, percent: u8) -> Self {
        self.peer_queue_percent = percent;
        self
    }

    pub fn max_in_flight(mut self, n: u32) -> Self {
        self.max_in_flight = n;
        self
    }
    pub fn shared_quota(mut self, id: impl Into<String>, quota: Quota) -> Self {
        self.scopes.push((id.into(), quota));
        self
    }
    pub fn get(
        mut self,
        scope: impl Into<String>,
        id: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        self.operations.push(HttpOperation {
            scope: scope.into(),
            name: id.into(),
            path: path.into(),
            kind: OperationKind::Get,
        });
        self
    }
}
impl Config {
    pub fn builder() -> Builder {
        Builder::default()
    }
    pub fn inbound_quota(&self, id: &str) -> Option<&Quota> {
        self.inbound.get(id)?.quota.as_ref()
    }
}
impl Builder {
    pub fn owner(mut self, owner: OwnerConfig) -> Self {
        self.owner = Some(owner);
        self
    }
    pub fn cluster(mut self, peer: PeerConfig) -> Self {
        self.cluster = Some(peer);
        self
    }
    pub fn inbound(mut self, policy: InboundPolicy) -> Self {
        self.inbound.push(policy);
        self
    }
    pub fn outbound(mut self, policy: OutboundPolicy) -> Self {
        self.outbound.push(policy);
        self
    }
    pub fn build(self) -> Result<Config, ConfigError> {
        if self.inbound.is_empty() && self.outbound.is_empty() {
            return Err(Invalid("policies"));
        }
        if let Some(peer) = &self.cluster {
            if !cfg!(feature = "cluster") {
                return Err(MissingFeature("cluster"));
            }
            peer.validate()?;
        }
        if self.outbound.len() > 8 {
            return Err(Invalid("destinations"));
        }
        if let Some(owner) = &self.owner {
            if !cfg!(feature = "keyed-cluster") {
                return Err(MissingFeature("keyed-cluster"));
            }
            owner.validate(self.cluster.as_ref().ok_or(Invalid("owner cluster"))?)?;
        }
        let mut config = Config {
            owner: self.owner,
            cluster: self.cluster,
            inbound: BTreeMap::new(),
            outbound: BTreeMap::new(),
        };
        for p in self.inbound {
            if !cfg!(feature = "inbound") {
                return Err(MissingFeature("inbound"));
            }
            check_id(&p.name)?;
            if let Some(schema) = &p.schema {
                check_id(schema)?;
            }
            if matches!(p.quota, Some(Quota::KeyedOwner { .. }))
                && (p.schema.is_none() || config.owner.is_none())
            {
                return Err(Invalid("owner or extractor"));
            }
            if matches!(
                p.quota,
                Some(Quota::KeyedOwner { .. } | Quota::StaticWindow { .. })
            ) && p.keys.is_none()
            {
                return Err(Invalid("identity required"));
            }
            if let Some(limits) = &p.keys {
                let longest = match &p.quota {
                    Some(Quota::KeyedOwner { period, .. }) => *period,
                    Some(Quota::StaticWindow { windows, .. }) => {
                        windows.iter().map(|(_, d)| *d).max().unwrap_or_default()
                    }
                    _ => Duration::ZERO,
                };
                if limits.idle < longest {
                    return Err(Invalid("idle_ttl"));
                }
                if !(1..=1000000).contains(&limits.max_keys) || limits.idle.is_zero() {
                    return Err(Invalid("key limits"));
                }
                if matches!(p.quota, Some(Quota::Peer { .. })) {
                    return Err(Invalid("identity requires local, static or owner quota"));
                }
            }
            p.quota
                .as_ref()
                .ok_or(Invalid("quota"))?
                .validate(config.cluster.as_ref())?;
            if config.inbound.insert(p.name.clone(), p).is_some() {
                return Err(Invalid("duplicate policy"));
            }
        }
        let mut scopes = std::collections::BTreeSet::new();
        let mut operations = std::collections::BTreeSet::new();
        for p in self.outbound {
            if !cfg!(feature = "outbound") {
                return Err(MissingFeature("outbound"));
            }
            check_id(&p.name)?;
            if p.defer_peer_start
                && !p
                    .scopes
                    .iter()
                    .any(|(_, q)| matches!(q, Quota::Peer { .. }))
            {
                return Err(Invalid("deferred start requires peer quota"));
            }
            let host = p.origin.strip_prefix("https://").ok_or(Invalid("origin"))?;
            if host.len() > 253
                || host.split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return Err(Invalid("origin"));
            }
            #[cfg(feature = "outbound")]
            if !(1..=100).contains(&p.peer_queue_percent) {
                return Err(Invalid("peer_queue_percent"));
            }
            if p.max_in_flight == 0 {
                return Err(Invalid("max_in_flight"));
            }
            if let Some(limits) = &p.limits {
                limits.validate()?
            }
            if p.operations.is_empty() {
                return Err(Invalid("operations"));
            }
            for (id, q) in &p.scopes {
                check_id(id)?;
                if matches!(q, Quota::KeyedOwner { .. }) {
                    return Err(Invalid("aggregate scope"));
                }
                q.validate(config.cluster.as_ref())?;
                if let Some(limits) = p.scope_limits.get(id) {
                    if !matches!(q, Quota::Peer { .. }) {
                        return Err(Invalid("peer scope"));
                    }
                    limits.validate()?;
                }
                if !scopes.insert(id.clone()) {
                    return Err(Invalid("duplicate scope"));
                }
            }
            if p.observed_quotas
                .keys()
                .any(|id| p.exhaustion.contains_key(id) || p.scope_limits.contains_key(id))
            {
                return Err(Invalid("conflicting quota modes"));
            }
            for (scope, names) in p.exhaustion.iter().chain(&p.observed_quotas) {
                if !cfg!(feature = "quota-headers") {
                    return Err(MissingFeature("quota-headers"));
                }
                if !p.scopes.iter().any(|(id, _)| id == scope) || names.len() > 16 {
                    return Err(Invalid("quota profile"));
                }
                for (i, name) in names.iter().enumerate() {
                    check_id(name)?;
                    if names[..i]
                        .iter()
                        .any(|prior| prior.eq_ignore_ascii_case(name))
                    {
                        return Err(Invalid("duplicate policy"));
                    }
                }
            }
            let mut names = std::collections::BTreeSet::new();
            for rule in &p.identities {
                check_id(&rule.name)?;
                let Some(Quota::KeyedOwner { period, .. }) = &rule.quota else {
                    return Err(Invalid("outbound identity quota"));
                };
                if rule.observe
                    || !names.insert(&rule.name)
                    || config.owner.is_none()
                    || rule
                        .keys
                        .as_ref()
                        .is_none_or(|k| k.max_keys == 0 || k.idle < *period)
                {
                    return Err(Invalid("outbound identity"));
                }
                check_id(
                    rule.schema
                        .as_deref()
                        .ok_or(Invalid("outbound extractor"))?,
                )?;
                rule.quota
                    .as_ref()
                    .expect("owner policy")
                    .validate(config.cluster.as_ref())?;
            }
            if p.bindings.values().any(|id| !names.contains(id)) {
                return Err(Invalid("identity reference"));
            }
            for HttpOperation {
                scope,
                name: id,
                path,
                kind,
            } in &p.operations
            {
                if let OperationKind::SafeRead { min, max }
                | OperationKind::Replay { min, max, .. } = kind
                {
                    if !cfg!(feature = "retry") {
                        return Err(MissingFeature("retry"));
                    }
                    if min.is_zero() || min > max || *max > Duration::from_secs(86400) {
                        return Err(Invalid("backoff"));
                    }
                }
                check_id(id)?;
                if !operations.insert(id.clone()) {
                    return Err(Invalid("duplicate operation"));
                }
                if !p.scopes.iter().any(|(name, _)| name == scope) {
                    return Err(Invalid("scope"));
                }
                if !path.starts_with('/')
                    || path.contains("//")
                    || path.contains("..")
                    || !path
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"/_-{}".contains(&b))
                {
                    return Err(Invalid("path_template"));
                }
            }
            if config.outbound.insert(p.name.clone(), p).is_some() {
                return Err(Invalid("duplicate destination"));
            }
        }
        if scopes.len() + config.inbound.len() > 16 {
            return Err(Invalid("groups"));
        }
        Ok(config)
    }
}
#[cfg(feature = "config-toml")]
mod file;

#[cfg(feature = "outbound")]
#[derive(PartialEq, Eq)]
pub(crate) struct PrivateRoot(pub(crate) Vec<u8>);
#[cfg(feature = "outbound")]
impl std::fmt::Debug for PrivateRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateRoot([redacted])")
    }
}
#[cfg(feature = "outbound")]
impl OutboundPolicy {
    /// Use only the supplied private CA for this destination. The host name
    /// and the certificate chain must still validate.
    pub fn private_root_der(mut self, der: Vec<u8>) -> Result<Self, ConfigError> {
        if der.is_empty() || der.len() > 65536 || reqwest::Certificate::from_der(&der).is_err() {
            return Err(Invalid("private root"));
        }
        self.trust_root = Some(PrivateRoot(der));
        Ok(self)
    }
}
