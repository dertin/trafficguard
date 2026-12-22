//! Apply after authentication for identity policies. A missing trusted
//! extension fails closed. Only authenticated code should insert Identity.
use super::{Decision, Identity, PolicyHandle};
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tower::{Layer, Service};

pub type Extractor = fn(&axum::http::Extensions) -> Option<Identity>;
#[derive(Clone)]
pub struct RateLimitLayer {
    policy: PolicyHandle,
    #[cfg(feature = "quota-headers")]
    public: Option<Arc<str>>,
    extract: Option<Extractor>,
    exclude: Option<fn(&Request) -> bool>,
}
impl RateLimitLayer {
    /// Advertise only the configured sustainable rate, never a global balance.
    #[cfg(feature = "quota-headers")]
    pub fn publish_ietf12(mut self, alias: &str) -> Result<Self, crate::ConfigError> {
        if alias.is_empty()
            || alias.len() > 64
            || !alias
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(crate::ConfigError::Invalid("public policy"));
        }
        self.public = Some(alias.into());
        Ok(self)
    }
    #[cfg(feature = "quota-headers")]
    fn advertised(&self) -> Option<HeaderValue> {
        let text = self.policy.public_rate(self.public.as_deref()?)?;
        HeaderValue::from_str(&text).ok()
    }

    pub fn extractor(
        mut self,
        alias: &str,
        registry: &std::collections::BTreeMap<String, Extractor>,
    ) -> Result<Self, crate::ConfigError> {
        self.extract = Some(
            *registry
                .get(alias)
                .ok_or(crate::ConfigError::Invalid("extractor"))?,
        );
        Ok(self)
    }
    pub fn exclude(mut self, predicate: fn(&Request) -> bool) -> Self {
        self.exclude = Some(predicate);
        self
    }
    pub fn new(policy: PolicyHandle) -> Self {
        Self {
            policy,
            #[cfg(feature = "quota-headers")]
            public: None,
            extract: None,
            exclude: None,
        }
    }
}
impl<S> Layer<S> for RateLimitLayer {
    type Service = RateLimit<S>;
    fn layer(&self, inner: S) -> Self::Service {
        RateLimit {
            inner,
            layer: self.clone(),
        }
    }
}
#[derive(Clone)]
pub struct RateLimit<S> {
    inner: S,
    layer: RateLimitLayer,
}

#[derive(Clone, Default)]
struct Applied(Vec<Arc<str>>);

#[cfg(feature = "quota-headers")]
fn with_policy(mut response: Response, header: HeaderValue) -> Response {
    response
        .headers_mut()
        .entry("ratelimit-policy")
        .or_insert(header);
    response
}

fn denied(wait: Option<std::time::Duration>) -> Response {
    let (status, body) = if wait.is_some() {
        (
            StatusCode::TOO_MANY_REQUESTS,
            r#"{"type":"about:blank","title":"Too Many Requests","status":429}"#,
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"type":"about:blank","title":"Service Unavailable","status":503}"#,
        )
    };
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(delay) = wait {
        let seconds = delay
            .as_secs()
            .saturating_add(u64::from(delay.subsec_nanos() != 0))
            .max(1);
        headers.insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    }
    response
}
impl<S> Service<Request> for RateLimit<S>
where
    S: Service<Request, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send>>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.layer.policy.deferred() {
            Poll::Ready(Ok(()))
        } else {
            self.inner.poll_ready(cx)
        }
    }
    fn call(&mut self, mut req: Request) -> Self::Future {
        if self.layer.policy.deferred() {
            use tower::ServiceExt;
            let mut layer = self.layer.clone();
            let service = self.inner.clone();
            return Box::pin(async move {
                let excluded = layer.exclude.is_some_and(|skip| skip(&req));
                let applied = req
                    .extensions()
                    .get::<Applied>()
                    .map_or(&[][..], |a| a.0.as_slice());
                let single = layer.policy.tail.is_empty();
                if !excluded && let Some(policy) = layer.policy.pending(applied) {
                    layer.policy = policy;
                    let mut identities = req
                        .extensions()
                        .get::<super::VerifiedIdentities>()
                        .cloned()
                        .unwrap_or_default();
                    if single {
                        let key = match layer.extract {
                            Some(extract) => match extract(req.extensions()) {
                                Some(id) => Some(id),
                                None => return Ok(denied(None)),
                            },
                            None => req.extensions().get::<Identity>().copied(),
                        };
                        if let Some(id) = key {
                            identities.insert(&layer.policy, id);
                        }
                    }
                    let deadline = std::time::Instant::now() + layer.policy.timeout;
                    let response = match layer.policy.check_chain(&identities, deadline).await {
                        Decision::Allow => {
                            req.extensions_mut()
                                .get_or_insert_default::<Applied>()
                                .0
                                .extend(layer.policy.checks().map(|p| p.id.clone()));
                            service.oneshot(req).await?
                        }
                        Decision::Reject { retry_after, .. } => denied(Some(retry_after)),
                        Decision::Unavailable => return Ok(denied(None)),
                    };
                    #[cfg(feature = "quota-headers")]
                    if let Some(header) = layer.advertised() {
                        return Ok(with_policy(response, header));
                    }
                    return Ok(response);
                }
                service.oneshot(req).await
            });
        }
        let policy = &self.layer.policy.id;
        if self.layer.exclude.is_some_and(|skip| skip(&req))
            || req
                .extensions()
                .get::<Applied>()
                .is_some_and(|applied| applied.0.iter().any(|id| Arc::ptr_eq(id, policy)))
        {
            return Box::pin(self.inner.call(req));
        }
        let identity = match self.layer.extract {
            Some(extract) => match extract(req.extensions()) {
                Some(key) => Some(key),
                None => {
                    self.inner = self.inner.clone();
                    return Box::pin(async { Ok(denied(None)) });
                }
            },
            None => req.extensions().get::<Identity>().copied(),
        };
        let response = match self.layer.policy.check(identity) {
            Decision::Allow => {
                req.extensions_mut()
                    .get_or_insert_default::<Applied>()
                    .0
                    .push(policy.clone());
                let future = self.inner.call(req);
                #[cfg(feature = "quota-headers")]
                if let Some(header) = self.layer.advertised() {
                    return Box::pin(async move { Ok(with_policy(future.await?, header)) });
                }
                return Box::pin(future);
            }
            Decision::Reject { retry_after, .. } => {
                let response = denied(Some(retry_after));
                #[cfg(feature = "quota-headers")]
                let response = {
                    match self.layer.advertised() {
                        Some(header) => with_policy(response, header),
                        None => response,
                    }
                };
                response
            }
            Decision::Unavailable => denied(None),
        };
        // Drop the exact service that reserved capacity in poll_ready.
        self.inner = self.inner.clone();
        Box::pin(async move { Ok(response) })
    }
}
