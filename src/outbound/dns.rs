use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::OnceCell;

type Answer = Result<Vec<SocketAddr>, Arc<io::Error>>;
type Lookup = OnceCell<Answer>;

// Each transport is restricted to one origin, without proxies or redirects.
// Only callers awaiting the same lookup own it. An empty slot holds no answer.
pub(super) struct Resolver {
    current: Option<Mutex<Weak<Lookup>>>,
    #[cfg(feature = "tracing")]
    destination: Arc<str>,
}

impl Resolver {
    pub(super) fn new(_destination: &str, coalesce: bool) -> Self {
        Self {
            current: coalesce.then(Mutex::default),
            #[cfg(feature = "tracing")]
            destination: Arc::from(_destination),
        }
    }

    fn in_progress(&self) -> Option<Arc<Lookup>> {
        let mut slot = self
            .current
            .as_ref()?
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(active) = slot.upgrade()
            && !active.initialized()
        {
            return Some(active);
        }
        let active = Arc::new(OnceCell::new());
        *slot = Arc::downgrade(&active);
        Some(active)
    }

    fn resolve_with(
        &self,
        lookup: impl Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
    ) -> Resolving {
        let active = self.in_progress();
        #[cfg(feature = "tracing")]
        let destination = self.destination.clone();
        Box::pin(async move {
            #[cfg(feature = "tracing")]
            let mut event = DnsEvent {
                destination,
                coalesced: active.is_some(),
                role: "waiter",
                outcome: "cancelled",
                start: std::time::Instant::now(),
            };
            let resolve = || async {
                #[cfg(feature = "tracing")]
                {
                    event.role = "lookup";
                }
                lookup.await.map_err(Arc::new)
            };
            // If the initializer is cancelled, a remaining caller takes over.
            // An error completes this group just like a successful answer.
            let result = match active {
                Some(cell) => cell.get_or_init(resolve).await.clone(),
                None => resolve().await,
            };
            #[cfg(feature = "tracing")]
            {
                event.outcome = if result.is_ok() { "ok" } else { "error" };
            }
            Ok(Box::new(result?.into_iter()) as Addrs)
        })
    }
}

impl Resolve for Resolver {
    fn resolve(&self, name: Name) -> Resolving {
        self.resolve_with(async move {
            tokio::net::lookup_host((name.as_str(), 0))
                .await
                .map(Iterator::collect)
        })
    }
}

#[cfg(feature = "tracing")]
struct DnsEvent {
    destination: Arc<str>,
    coalesced: bool,
    role: &'static str,
    outcome: &'static str,
    start: std::time::Instant,
}

#[cfg(feature = "tracing")]
impl Drop for DnsEvent {
    fn drop(&mut self) {
        tracing::debug!(
            target: "traffic_guard::dns",
            destination = self.destination.as_ref(),
            coalesced = self.coalesced,
            role = self.role,
            outcome = self.outcome,
            duration_us = self.start.elapsed().as_micros() as u64,
            "dns_resolution"
        );
    }
}

#[cfg(test)]
mod tests;
