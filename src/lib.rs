//! Rate limits for incoming HTTP requests and outbound HTTPS calls.
//!
//! Build a [`Config`] once for each set of shared quotas. Reuse its handles
//! across workers so requests draw from the same budget. Enable `inbound`
//! for local admission, `axum` or `actix-web` for middleware, and `outbound`
//! for the HTTP client.
#![forbid(unsafe_code)]
mod config;
pub use config::*;
#[cfg(feature = "cluster")]
pub mod cluster;
pub mod credit;
pub mod fleet;
#[cfg(feature = "inbound")]
pub mod inbound;
#[cfg(any(feature = "inbound", feature = "outbound", feature = "keyed-cluster"))]
pub mod metrics;
#[cfg(feature = "outbound")]
pub mod outbound;
pub mod window;

/// Entry point for constructing handles without installing global state.
pub struct Guard;
impl Guard {
    #[cfg(feature = "inbound")]
    pub fn local(config: Config) -> Result<inbound::InboundHandle, ConfigError> {
        if config.cluster.is_some() {
            return Err(ConfigError::Invalid("cluster requires async start"));
        }
        inbound::InboundHandle::new(config)
    }
    #[cfg(all(feature = "cluster", any(feature = "inbound", feature = "outbound")))]
    pub async fn start(config: Config, key_id: u32) -> Result<cluster::Guard, cluster::Error> {
        cluster::Guard::start(config, key_id).await
    }
}
