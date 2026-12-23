use super::{ConfigError, Invalid, check_id};
use std::net::IpAddr;

#[derive(PartialEq, Eq)]
pub struct Credentials {
    pub(crate) uid: String,
    pub(crate) address: IpAddr,
    pub(crate) key: Vec<u8>,
}
impl Credentials {
    pub fn new(uid: String, address: IpAddr, key: Vec<u8>) -> Result<Self, ConfigError> {
        check_id(&uid)?;
        if address.is_unspecified() || address.is_multicast() {
            return Err(Invalid("pod address"));
        }
        if key.len() < 32 {
            return Err(Invalid("cluster key"));
        }
        Ok(Self { uid, address, key })
    }
}
impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials([redacted])")
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct PeerConfig {
    pub cluster_id: String,
    pub dns_name: String,
    /// Optional second headless Service. Both address sets must agree for dynamic quotas.
    pub confirmation_dns_name: Option<String>,
    pub udp_port: u16,
    pub max_senders: u32,
    pub min_expected: u32,
    pub tick_ms: u32,
    pub dns_refresh_ms: u32,
    pub peer_stale_ms: u32,
    pub stable_ms: u32,
    pub dns_stale_ms: u32,
    pub max_clock_skew_ms: u32,
    pub credentials: Option<Credentials>,
}
fn validate_dns(name: &str, field: &'static str) -> Result<(), ConfigError> {
    let host = name.strip_suffix('.').ok_or(Invalid(field))?;
    if host.len() > 253
        || host.split('.').any(|part| {
            part.is_empty()
                || part.len() > 63
                || part.starts_with('-')
                || part.ends_with('-')
                || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Invalid(field));
    }
    Ok(())
}

impl PeerConfig {
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        check_id(&self.cluster_id)?;
        validate_dns(&self.dns_name, "dns_name")?;
        if let Some(name) = &self.confirmation_dns_name {
            validate_dns(name, "confirmation_dns_name")?;
            if name.eq_ignore_ascii_case(&self.dns_name) {
                return Err(Invalid("confirmation_dns_name"));
            }
        }
        if self.udp_port == 0 {
            return Err(Invalid("udp_port"));
        }
        if self.max_senders > 32 || self.min_expected == 0 || self.min_expected > self.max_senders {
            return Err(Invalid("min_expected"));
        }
        if self.tick_ms == 0
            || self.peer_stale_ms <= self.tick_ms
            || self.stable_ms < self.peer_stale_ms
            || self.dns_refresh_ms == 0
            || self.dns_stale_ms <= self.dns_refresh_ms
            || self.max_clock_skew_ms == 0
        {
            return Err(Invalid("cluster timers"));
        }
        if self.credentials.is_none() {
            return Err(Invalid("cluster credentials"));
        }
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
pub struct OwnerConfig {
    pub(crate) secret: Vec<u8>,
    pub(crate) version: String,
    pub(crate) port: u16,
    pub(crate) timeout: std::time::Duration,
    pub(crate) pending: usize,
}
impl std::fmt::Debug for OwnerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnerConfig([redacted])")
    }
}
impl OwnerConfig {
    pub fn new(secret: Vec<u8>, version: impl Into<String>) -> Self {
        Self {
            secret,
            version: version.into(),
            port: 7947,
            timeout: std::time::Duration::from_millis(15),
            pending: 512,
        }
    }
    pub fn udp_port(mut self, p: u16) -> Self {
        self.port = p;
        self
    }
    pub fn timeout(mut self, d: std::time::Duration) -> Self {
        self.timeout = d;
        self
    }
    pub fn max_pending(mut self, n: usize) -> Self {
        self.pending = n;
        self
    }
    pub(super) fn validate(&self, cluster: &PeerConfig) -> Result<(), ConfigError> {
        check_id(&self.version)?;
        if self.port == 0
            || self.port == cluster.udp_port
            || self.timeout.is_zero()
            || self.timeout > std::time::Duration::from_secs(60)
            || !(1..=65536).contains(&self.pending)
            || self.secret.len() < 32
            || cluster
                .credentials
                .as_ref()
                .is_none_or(|c| c.key == self.secret)
        {
            return Err(Invalid("owner config"));
        }
        Ok(())
    }
}
