use super::{Decision, Identity, PolicyHandle};
use actix_web::{
    Error, HttpMessage, HttpResponse,
    body::{EitherBody, MessageBody},
    dev::{Extensions, Service, ServiceRequest, ServiceResponse, Transform},
    http::header,
};
use std::{
    future::{Ready, poll_fn, ready},
    pin::Pin,
    rc::Rc,
    sync::Arc,
};

pub type Extractor = fn(&Extensions) -> Option<Identity>;
#[derive(Clone)]
pub struct RateLimit {
    policy: PolicyHandle,
    extract: Option<Extractor>,
    exclude: Option<fn(&ServiceRequest) -> bool>,
    #[cfg(feature = "quota-headers")]
    public: Option<Arc<str>>,
}
impl RateLimit {
    pub fn new(policy: PolicyHandle) -> Self {
        Self {
            policy,
            extract: None,
            exclude: None,
            #[cfg(feature = "quota-headers")]
            public: None,
        }
    }
    pub fn exclude(mut self, predicate: fn(&ServiceRequest) -> bool) -> Self {
        self.exclude = Some(predicate);
        self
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
    fn check(&self, req: &ServiceRequest) -> Decision<'_> {
        let key = match self.extract {
            Some(extract) => match extract(&req.extensions()) {
                Some(key) => Some(key),
                None => return Decision::Unavailable,
            },
            None => req.extensions().get::<Identity>().copied(),
        };
        self.policy.check(key)
    }
}

struct Applied(Vec<Arc<str>>);
pub struct Middleware<S> {
    service: Rc<S>,
    limit: RateLimit,
}
impl<S, B> Transform<S, ServiceRequest> for RateLimit
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type InitError = ();
    type Transform = Middleware<S>;
    type Future = Ready<Result<Self::Transform, ()>>;
    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(Middleware {
            service: Rc::new(service),
            limit: self.clone(),
        }))
    }
}
impl<S, B> Service<ServiceRequest> for Middleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Error>>>>;
    // Reserve inner capacity only for admitted requests. A rejection must
    // never leave a reservation on an Actix service shared through Rc.
    fn poll_ready(&self, _: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), Error>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn call(&self, req: ServiceRequest) -> Self::Future {
        let mut limit = self.limit.clone();
        let service = self.service.clone();
        Box::pin(async move {
            // The original chain determines where to look up identities, even
            // when an outer middleware leaves just one policy to check.
            let single = limit.policy.tail.is_empty();
            let deferred = limit.policy.deferred();
            let pending = {
                let ext = req.extensions();
                limit
                    .policy
                    .pending(ext.get::<Applied>().map_or(&[][..], |a| a.0.as_slice()))
            };
            let skip = limit.exclude.is_some_and(|f| f(&req)) || pending.is_none();
            if let Some(next) = pending {
                limit.policy = next;
            }
            let decision = if skip {
                Decision::Allow
            } else {
                if deferred {
                    let mut identities = req
                        .extensions()
                        .get::<super::VerifiedIdentities>()
                        .cloned()
                        .unwrap_or_default();
                    let mut invalid = false;
                    if single {
                        let key = match limit.extract {
                            Some(extract) => {
                                let key = extract(&req.extensions());
                                invalid = key.is_none();
                                key
                            }
                            None => req.extensions().get::<Identity>().copied(),
                        };
                        if let Some(id) = key {
                            identities.insert(&limit.policy, id);
                        }
                    }
                    if invalid {
                        Decision::Unavailable
                    } else {
                        limit
                            .policy
                            .check_chain(
                                &identities,
                                std::time::Instant::now() + limit.policy.timeout,
                            )
                            .await
                    }
                } else {
                    limit.check(&req)
                }
            };
            #[cfg(feature = "quota-headers")]
            let advertised = if skip || decision == Decision::Unavailable {
                None
            } else {
                limit
                    .public
                    .as_ref()
                    .and_then(|alias| limit.policy.public_rate(alias))
                    .and_then(|s| header::HeaderValue::from_str(&s).ok())
            };
            let rejection = match decision {
                Decision::Allow => {
                    if !skip {
                        let mut ext = req.extensions_mut();
                        if let Some(applied) = ext.get_mut::<Applied>() {
                            applied
                                .0
                                .extend(limit.policy.checks().map(|p| p.id.clone()))
                        } else {
                            ext.insert(Applied(
                                limit.policy.checks().map(|p| p.id.clone()).collect(),
                            ));
                        }
                    }
                    None
                }
                Decision::Reject { retry_after, .. } => {
                    let seconds = retry_after
                        .as_secs()
                        .saturating_add(u64::from(retry_after.subsec_nanos() != 0))
                        .max(1);
                    Some(
                    HttpResponse::TooManyRequests()
                        .insert_header((header::RETRY_AFTER, seconds.to_string()))
                        .insert_header((header::CACHE_CONTROL, "no-store"))
                        .content_type("application/problem+json")
                        .body(r#"{"type":"about:blank","title":"Too Many Requests","status":429}"#),
                )
                }
                Decision::Unavailable => Some(
                    HttpResponse::ServiceUnavailable()
                        .insert_header((header::CACHE_CONTROL, "no-store"))
                        .content_type("application/problem+json")
                        .body(
                            r#"{"type":"about:blank","title":"Service Unavailable","status":503}"#,
                        ),
                ),
            };
            let response = if let Some(rejection) = rejection {
                req.into_response(rejection).map_into_right_body()
            } else {
                poll_fn(|cx| service.poll_ready(cx)).await?;
                service.call(req).await?.map_into_left_body()
            };
            #[cfg(feature = "quota-headers")]
            let response = {
                let mut response = response;
                if let Some(header) =
                    advertised.filter(|_| !response.headers().contains_key("ratelimit-policy"))
                {
                    response
                        .headers_mut()
                        .insert(header::HeaderName::from_static("ratelimit-policy"), header);
                }
                response
            };
            Ok(response)
        })
    }
}
