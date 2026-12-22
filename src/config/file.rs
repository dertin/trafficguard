use super::{Credentials, PeerConfig};
use super::{DestinationLimits, HttpOperation, OperationKind, ScopeLimits};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    udp_port: u16,
    identity_key_file: String,
    identity_key_version: String,
    timeout_ms: u32,
    max_pending: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cluster {
    owner: Option<Owner>,
    mode: String,
    cluster_id: String,
    dns_name: String,
    confirmation_dns_name: Option<String>,
    udp_port: u16,
    max_senders: u32,
    min_expected: u32,
    tick_ms: u32,
    dns_refresh_ms: u32,
    peer_stale_ms: u32,
    stable_ms: u32,
    dns_stale_ms: u32,
    key_file: String,
    max_clock_skew_ms: u32,
}
use super::{
    BTreeMap, Config, ConfigError, Duration, InboundPolicy, Invalid, MissingFeature,
    OutboundPolicy, Quota,
};
use serde::Deserialize;
use std::io::Read;
use std::path::Path;

const MAX_BYTES: usize = 1024 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    inbound: Option<Input>,
    outbound: Option<Output>,
    cluster: Option<Cluster>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    policies: BTreeMap<String, Policy>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    mode: String,
    key: String,
    requests: u32,
    seconds: u64,
    burst: Option<u32>,
    fleet_burst: Option<u32>,
    headroom_bps: Option<u16>,
    on_exhausted: Option<String>,
    idle_ttl_seconds: Option<u64>,
    max_keys: Option<usize>,
    max_senders: Option<u32>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Output {
    identity_policies: Option<BTreeMap<String, Policy>>,
    destinations: BTreeMap<String, Destination>,
    scopes: BTreeMap<String, Scope>,
    operations: BTreeMap<String, Operation>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    #[serde(default)]
    defer_peer_start: bool,
    #[cfg(feature = "outbound")]
    #[serde(default)]
    coalesce_dns: bool,
    #[cfg(feature = "outbound")]
    adaptive_queue: Option<bool>,
    #[cfg(feature = "outbound")]
    peer_queue_percent: Option<u8>,
    origin: String,
    max_in_flight: u32,
    connect_timeout_ms: Option<u32>,
    attempt_timeout_ms: Option<u32>,
    breaker_failures: Option<u32>,
    breaker_open_ms: Option<u32>,
    max_response_bytes: Option<u32>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum Scope {
    StaticWindow {
        destination: String,
        windows: Vec<Window>,
        max_senders: u32,
        headroom_bps: u16,
    },
    Peer {
        destination: String,
        windows: Vec<Window>,
        headroom_bps: u16,
        fleet_burst: u32,
        floor_bps: u16,
        max_outstanding: u32,
        max_admission_wait_ms: u32,
        max_total_ms: u32,
        max_request_bytes: u32,
        max_feedback_seconds: u32,
        profile: String,
        feedback_mode: String,
        known_policies: Vec<String>,
        retry_budget_bps: u16,
        retry_budget_capacity: u32,
        retry_budget_initial: u32,
    },
}
fn ms(value: u32) -> Duration {
    Duration::from_millis(value.into())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Window {
    requests: u32,
    seconds: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    identity_policy: Option<String>,
    scope: String,
    method: String,
    path_template: String,
    max_attempts: u8,
    retry_mode: String,
    backoff_min_ms: Option<u32>,
    backoff_max_ms: Option<u32>,
}

impl Config {
    /// Read up to 1 MiB of UTF-8 TOML at startup. This call blocks.
    /// For Peer configurations, read the text and supply a credential resolver.
    pub fn from_toml_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let file = std::fs::File::open(path).map_err(|e| ConfigError::Io(e.kind()))?;
        let mut bytes = Vec::new();
        file.take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| ConfigError::Io(e.kind()))?;
        if bytes.len() > MAX_BYTES {
            return Err(Invalid("document size"));
        }
        Self::from_toml_str(
            std::str::from_utf8(&bytes).map_err(|e| ConfigError::Syntax(Some(e.valid_up_to())))?,
        )
    }
    /// Parse and validate a self-contained configuration without cluster secrets.
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        Self::from_toml_with_credentials(text, |_| None)
    }
    /// Resolve the cluster's `key_file` reference to this sender's credentials.
    pub fn from_toml_with_credentials(
        text: &str,
        resolve: impl FnOnce(&str) -> Option<Credentials>,
    ) -> Result<Self, ConfigError> {
        Self::from_toml_with_secrets(text, resolve, |_| None)
    }
    /// Resolve transport and identity keys separately for per-identity quotas.
    pub fn from_toml_with_secrets(
        text: &str,
        resolve: impl FnOnce(&str) -> Option<Credentials>,
        identity: impl FnOnce(&str) -> Option<Vec<u8>>,
    ) -> Result<Self, ConfigError> {
        if text.len() > MAX_BYTES {
            return Err(Invalid("document size"));
        }
        let doc: Document =
            toml::from_str(text).map_err(|e| ConfigError::Syntax(e.span().map(|s| s.start)))?;
        let mut builder = Self::builder();
        if let Some(c) = doc.cluster {
            if !cfg!(feature = "cluster") {
                return Err(MissingFeature("cluster"));
            }
            if c.mode != "peer" || c.key_file.is_empty() {
                return Err(Invalid("cluster reference"));
            }
            if let Some(owner) = c.owner {
                if owner.identity_key_file.is_empty() || owner.identity_key_file == c.key_file {
                    return Err(Invalid("identity_key_file"));
                }
                let secret = identity(&owner.identity_key_file).ok_or(Invalid("identity key"))?;
                builder = builder.owner(
                    super::OwnerConfig::new(secret, owner.identity_key_version)
                        .udp_port(owner.udp_port)
                        .timeout(ms(owner.timeout_ms))
                        .max_pending(owner.max_pending),
                );
            }
            builder = builder.cluster(PeerConfig {
                cluster_id: c.cluster_id,
                dns_name: c.dns_name,
                confirmation_dns_name: c.confirmation_dns_name,
                udp_port: c.udp_port,
                max_senders: c.max_senders,
                min_expected: c.min_expected,
                tick_ms: c.tick_ms,
                dns_refresh_ms: c.dns_refresh_ms,
                peer_stale_ms: c.peer_stale_ms,
                stable_ms: c.stable_ms,
                dns_stale_ms: c.dns_stale_ms,
                max_clock_skew_ms: c.max_clock_skew_ms,
                credentials: resolve(&c.key_file),
            });
        }
        if let Some(input) = doc.inbound {
            if !cfg!(feature = "inbound") {
                return Err(MissingFeature("inbound"));
            }
            if input.policies.is_empty() {
                return Err(Invalid("inbound.policies"));
            }
            for (name, p) in input.policies {
                let mut policy = InboundPolicy::new(name);
                if p.key != "policy" {
                    if !matches!(
                        p.key.as_str(),
                        "tenant" | "tenant_user" | "client_id" | "user" | "api_key_id" | "ip"
                    ) {
                        return Err(Invalid("key"));
                    }
                    policy = policy.key_by(
                        p.key,
                        super::KeyLimits {
                            max_keys: p.max_keys.ok_or(Invalid("max_keys"))?,
                            idle: Duration::from_secs(
                                p.idle_ttl_seconds.ok_or(Invalid("idle_ttl_seconds"))?,
                            ),
                        },
                    );
                } else if p.max_keys.is_some()
                    || p.idle_ttl_seconds.is_some()
                    || p.on_exhausted.is_none()
                {
                    return Err(Invalid("policy options"));
                }
                if p.max_senders.is_some() && p.mode != "static_window" {
                    return Err(Invalid("max_senders"));
                }
                if p.on_exhausted
                    .as_deref()
                    .is_some_and(|mode| mode != "reject")
                {
                    return Err(Invalid("on_exhausted"));
                }
                let period = Duration::from_secs(p.seconds);
                let quota = match p.mode.as_str() {
                    "keyed_owner"
                        if p.burst.is_none()
                            && p.fleet_burst.is_none()
                            && p.headroom_bps.is_none() =>
                    {
                        Quota::keyed_owner(p.requests, period)
                    }
                    "static_window" if p.burst.is_none() && p.fleet_burst.is_none() => {
                        Quota::StaticWindow {
                            windows: vec![(p.requests, period)],
                            max_senders: p.max_senders.ok_or(Invalid("max_senders"))?,
                            headroom_bps: p.headroom_bps.unwrap_or_default(),
                        }
                    }
                    "local" if p.fleet_burst.is_none() && p.headroom_bps.is_none() => {
                        Quota::Local {
                            requests: p.requests,
                            period,
                            burst: p.burst.ok_or(Invalid("burst"))?,
                        }
                    }
                    "peer" if p.burst.is_none() => Quota::Peer {
                        requests: p.requests,
                        period,
                        fleet_burst: p.fleet_burst.ok_or(Invalid("fleet_burst"))?,
                        headroom_bps: p.headroom_bps.unwrap_or(0),
                    },
                    _ => return Err(Invalid("mode")),
                };
                builder = builder.inbound(policy.quota(quota));
            }
        }
        if let Some(output) = doc.outbound {
            if !cfg!(feature = "outbound") {
                return Err(MissingFeature("outbound"));
            }
            if output.destinations.is_empty() {
                return Err(Invalid("outbound.destinations"));
            }
            let mut policies = BTreeMap::new();
            for (name, d) in output.destinations {
                let mut policy =
                    OutboundPolicy::new(&name, d.origin).max_in_flight(d.max_in_flight);
                #[cfg(feature = "outbound")]
                {
                    policy = policy.coalesce_dns(d.coalesce_dns);
                }
                #[cfg(feature = "outbound")]
                if let Some(enabled) = d.adaptive_queue {
                    policy = policy.adaptive_queue(enabled);
                }
                #[cfg(feature = "outbound")]
                if let Some(percent) = d.peer_queue_percent {
                    policy = policy.peer_queue_percent(percent);
                }
                if d.defer_peer_start {
                    policy = policy.defer_peer_start();
                }
                let breaker = match (d.breaker_failures, d.breaker_open_ms) {
                    (None, None) => None,
                    (Some(n), Some(t)) => Some((n, ms(t))),
                    _ => return Err(Invalid("breaker")),
                };
                match (
                    d.connect_timeout_ms,
                    d.attempt_timeout_ms,
                    d.max_response_bytes,
                ) {
                    (None, None, None) if breaker.is_none() => {}
                    (Some(c), Some(a), Some(bytes)) => {
                        policy = policy.limits(DestinationLimits {
                            connect: ms(c),
                            attempt: ms(a),
                            response_bytes: bytes,
                            breaker,
                        })
                    }
                    _ => return Err(Invalid("destination limits")),
                }
                policies.insert(name, policy);
            }
            let mut owners = BTreeMap::new();
            for (name, s) in output.scopes {
                let (destination, quota, limits) = match s {
                    Scope::StaticWindow {
                        destination,
                        windows,
                        max_senders,
                        headroom_bps,
                    } => (
                        destination,
                        Quota::StaticWindow {
                            windows: windows
                                .into_iter()
                                .map(|w| (w.requests, Duration::from_secs(w.seconds)))
                                .collect(),
                            max_senders,
                            headroom_bps,
                        },
                        None,
                    ),
                    Scope::Peer {
                        destination,
                        windows,
                        headroom_bps,
                        fleet_burst,
                        floor_bps,
                        max_outstanding,
                        max_admission_wait_ms,
                        max_total_ms,
                        max_request_bytes,
                        max_feedback_seconds,
                        profile,
                        feedback_mode,
                        known_policies,
                        retry_budget_bps,
                        retry_budget_capacity,
                        retry_budget_initial,
                    } => {
                        if profile != "ietf_12" || feedback_mode != "enforce" {
                            return Err(Invalid("feedback profile"));
                        }
                        let [window] = windows.as_slice() else {
                            return Err(Invalid("peer windows"));
                        };
                        let quota = Quota::Peer {
                            requests: window.requests,
                            period: Duration::from_secs(window.seconds),
                            headroom_bps,
                            fleet_burst,
                        };
                        let limits = ScopeLimits {
                            floor_bps,
                            outstanding: max_outstanding,
                            admission_wait: ms(max_admission_wait_ms),
                            total: ms(max_total_ms),
                            request_bytes: max_request_bytes,
                            feedback: Duration::from_secs(max_feedback_seconds.into()),
                            policies: known_policies,
                            budget_bps: retry_budget_bps,
                            budget_capacity: retry_budget_capacity,
                            budget_initial: retry_budget_initial,
                        };
                        (destination, quota, Some(limits))
                    }
                };
                let policy = policies
                    .get_mut(&destination)
                    .ok_or(Invalid("destination"))?;
                if let Some(limits) = limits {
                    policy.scope_limits.insert(name.clone(), limits);
                }
                policy.scopes.push((name.clone(), quota));
                owners.insert(name, destination);
            }
            for (name, op) in output.operations {
                let kind = match (
                    op.method.as_str(),
                    op.max_attempts,
                    op.retry_mode.as_str(),
                    op.backoff_min_ms,
                    op.backoff_max_ms,
                ) {
                    ("GET", 1, "never", None, None) => OperationKind::Get,
                    ("POST", 1, "never", None, None) => OperationKind::Post,
                    ("GET", 2, "safe_read", Some(a), Some(b)) => OperationKind::SafeRead {
                        min: ms(a),
                        max: ms(b),
                    },
                    _ => return Err(Invalid("operation")),
                };
                let owner = owners.get(&op.scope).ok_or(Invalid("scope"))?;
                let policy = policies.get_mut(owner).ok_or(Invalid("destination"))?;
                if let Some(id) = op.identity_policy {
                    policy.bindings.insert(name.clone(), id);
                }
                policy.operations.push(HttpOperation {
                    scope: op.scope,
                    name,
                    path: op.path_template,
                    kind,
                });
            }
            for (name, p) in output.identity_policies.unwrap_or_default() {
                if p.mode != "keyed_owner"
                    || p.key == "policy"
                    || p.burst.is_some()
                    || p.headroom_bps.is_some()
                    || p.max_senders.is_some()
                    || p.fleet_burst.is_some()
                    || p.on_exhausted.is_some()
                {
                    return Err(Invalid("identity options"));
                }
                let owner = policies
                    .values_mut()
                    .find(|dest| dest.bindings.values().any(|id| *id == name))
                    .ok_or(Invalid("identity reference"))?;
                owner.identities.push(
                    InboundPolicy::new(name)
                        .key_by(
                            p.key,
                            super::KeyLimits {
                                max_keys: p.max_keys.ok_or(Invalid("max_keys"))?,
                                idle: Duration::from_secs(
                                    p.idle_ttl_seconds.ok_or(Invalid("idle ttl"))?,
                                ),
                            },
                        )
                        .quota(Quota::keyed_owner(
                            p.requests,
                            Duration::from_secs(p.seconds),
                        )),
                );
            }
            for policy in policies.into_values() {
                builder = builder.outbound(policy)
            }
        }
        builder.build()
    }
}
