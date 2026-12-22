//! A call holds its process and group slots across attempts. The FIFO turn
//! ends at confirmation, and the network permit ends before any backoff.
use super::*;

struct RequestPlan<'a> {
    engine: &'a Engine,
    operation: &'a HttpOperation,
    group: &'a Group,
    method: Method,
    deadline: Instant,
    immediate: bool,
    #[cfg(feature = "cluster")]
    identity_policy: Option<&'a str>,
}

struct AdmittedRequest {
    request: reqwest::Request,
    network: OwnedSemaphorePermit,
    confirmation: Confirmation,
}

impl Client {
    pub(super) async fn dispatch(
        &self,
        call: Call<'_>,
        deadline: Instant,
        immediate: bool,
        trace: &mut Failure,
    ) -> Result<Response, Error> {
        let engine = &self.0;
        let start = Instant::now();
        let deadline = deadline.min(start + engine.limits.total);

        if start >= deadline {
            return Err(Error::DeadlineExceeded);
        }
        let mut drain = {
            let state = engine.state.lock().map_err(|_| Error::ShuttingDown)?;
            if state.closed {
                return Err(Error::ShuttingDown);
            }
            engine.drain.subscribe()
        };
        let op = engine
            .operations
            .iter()
            .find(|op| op.name == call.operation)
            .ok_or(Error::UnknownOperation)?;
        let group = engine.groups.get(&op.scope).ok_or(Error::InvalidConfig)?;
        let deadline = deadline.min(start + group.total);

        let plan = RequestPlan {
            engine,
            operation: op,
            group,
            method: validate_request(op, group, &call)?,
            deadline,
            immediate,
            #[cfg(feature = "keyed-cluster")]
            identity_policy: engine.bindings.get(&op.name).map(String::as_str),
            #[cfg(all(feature = "cluster", not(feature = "keyed-cluster")))]
            identity_policy: None,
        };
        #[cfg(feature = "keyed-cluster")]
        if plan.identity_policy.is_some() && call.identity.is_none() {
            return Err(Error::IdentityUnavailable {
                missing_identity: true,
                would_block: false,
            });
        }
        let _slots = plan.reserve_slots().inspect_err(|error| {
            if *error == Error::QuotaDeferred {
                trace.phase = Phase::Quota;
            }
        })?;
        plan.execute(&call, &mut drain, trace).await
    }
}

fn validate_request(op: &HttpOperation, group: &Group, call: &Call<'_>) -> Result<Method, Error> {
    if call.body.len() > group.request_bytes {
        return Err(Error::BodyTooLarge);
    }
    let method = match op.kind {
        OperationKind::Post => Method::POST,
        OperationKind::Patch => Method::PATCH,
        OperationKind::Put => Method::PUT,
        OperationKind::Delete => Method::DELETE,
        OperationKind::Head => Method::HEAD,
        OperationKind::Get | OperationKind::SafeRead { .. } => Method::GET,
        OperationKind::Replay { ref contract, .. } => match contract {
            ReplayContract::Head => Method::HEAD,
            ReplayContract::IdempotentPut => Method::PUT,
            ReplayContract::IdempotentDelete => Method::DELETE,
            ReplayContract::DeduplicatedPost { retention }
            | ReplayContract::DeduplicatedPatch { retention } => {
                let mut keys = call.headers.get_all("idempotency-key").iter();
                let key = keys
                    .next()
                    .and_then(|v| v.to_str().ok())
                    .ok_or(Error::InvalidConfig)?;
                if *retention <= group.total
                    || keys.next().is_some()
                    || key.is_empty()
                    || key.len() > 256
                    || !key.bytes().all(|b| b.is_ascii_graphic())
                {
                    return Err(Error::InvalidConfig);
                }
                if matches!(contract, ReplayContract::DeduplicatedPost { .. }) {
                    Method::POST
                } else {
                    Method::PATCH
                }
            }
        },
    };

    Ok(method)
}

impl RequestPlan<'_> {
    fn reserve_slots(&self) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), Error> {
        let engine = self.engine;
        let group = self.group;
        #[cfg(feature = "cluster")]
        let op = self.operation;
        let mut state = engine.state.lock().map_err(|_| Error::ShuttingDown)?;
        // Include even rejected demand. Bound identities must be authorized first.
        #[cfg(feature = "cluster")]
        let share = if self.identity_policy.is_none() {
            state.record_peer_demand(&op.scope, engine.start.elapsed())
        } else {
            None
        };
        state.metrics.offered += 1;
        let process = reserve(&engine.process)?;
        let slot = reserve(&group.outstanding)?;

        if group.adaptive_queue && !self.immediate {
            let occupied = group.capacity - group.outstanding.available_permits();
            let now = Instant::now();
            let remaining = group
                .admission
                .min(self.deadline.saturating_duration_since(now));
            #[cfg(feature = "cluster")]
            if matches!(op.kind, OperationKind::SafeRead { .. })
                && let Some(rate) = share
            {
                // Reserve time for a second turn without evicting existing operations.
                if remaining.is_zero() {
                    return Err(Error::DeadlineExceeded);
                }
                if occupied as u128 > peer_slots(rate, remaining, group.peer_queue_percent) {
                    return Err(Error::QueueFull);
                }
                return Ok((process, slot));
            }
            if group.turn.available_permits() == 0
                && let Some((Bucket::Local(bucket), _, _)) =
                    state.groups.get_mut(&self.operation.scope)
            {
                if remaining.is_zero() {
                    return Err(Error::DeadlineExceeded);
                }
                // Subtracting all active transports can only relax this estimate.
                let active = engine.pool - engine.network.available_permits();
                let ahead = (occupied - 1).saturating_sub(active);
                if ahead > 0 && !bucket.fits(now - engine.start, remaining, ahead) {
                    return Err(Error::QuotaDeferred);
                }
            }
        }
        Ok((process, slot))
    }

    async fn execute(
        &self,
        call: &Call<'_>,
        drain: &mut watch::Receiver<Option<Instant>>,
        trace: &mut Failure,
    ) -> Result<Response, Error> {
        let engine = self.engine;
        let deadline = self.deadline;
        let op = self.operation;
        let immediate = self.immediate;
        let group = self.group;
        let mut previous: Option<Response> = None;
        let mut failed: Option<(Error, Phase)> = None;
        let mut accumulated = Duration::ZERO;
        loop {
            let repeated = previous.is_some() || failed.is_some();
            if repeated {
                let mut state = engine.state.lock().map_err(|_| Error::ShuttingDown)?;
                #[cfg(feature = "cluster")]
                if self.identity_policy.is_none() {
                    state.record_peer_demand(&op.scope, engine.start.elapsed());
                }
                state.metrics.offered += 1;
            }
            let admission_start = Instant::now();
            let admission_end =
                deadline.min(admission_start + group.admission.saturating_sub(accumulated));
            let admitted = match self
                .prepare(call, drain, admission_end, repeated, trace)
                .await
            {
                Ok(ready) => ready,
                Err(err) => {
                    if let Some((error, phase)) = failed {
                        trace.phase = phase;
                        return Err(error);
                    }
                    if let Some(mut last) = previous {
                        last.stop_reason = match err {
                            Error::IdentityUnavailable { .. } => StopReason::IdentityUnavailable,
                            Error::QuotaDeferred if trace.phase == Phase::Preparation => {
                                StopReason::IdentityExhausted
                            }
                            Error::BudgetExhausted => StopReason::Budget,
                            Error::CircuitOpen => StopReason::CircuitOpen,
                            Error::DeadlineExceeded => StopReason::Deadline,
                            _ => StopReason::Unavailable,
                        };
                        return Ok(last);
                    } else {
                        return Err(err);
                    }
                }
            };
            let mut dispatch = Dispatch {
                engine,
                started: false,
            };
            #[cfg(test)]
            if engine
                .suspend_dispatch
                .swap(false, std::sync::atomic::Ordering::Relaxed)
            {
                tokio::task::yield_now().await;
            }
            trace.confirmed += 1;
            engine.record(|m| m.admission_latency.record(admission_start.elapsed()));
            let expired = Instant::now() >= deadline;
            #[cfg(test)]
            let expired = expired
                || (repeated
                    && engine
                        .abort_after_confirmation
                        .load(std::sync::atomic::Ordering::Relaxed));
            if expired {
                if let Some(mut prior) = previous {
                    prior.confirmed = trace.confirmed;
                    prior.stop_reason = StopReason::ConfirmedNotSent;
                    return Ok(prior);
                }
                return Err(Error::DeadlineExceeded);
            }
            accumulated += admission_start.elapsed();

            let result = self
                .send_attempt(
                    admitted,
                    drain,
                    trace,
                    &mut previous,
                    accumulated,
                    &mut dispatch,
                )
                .await;
            let (mut response, classification) = match result {
                Ok(response) => response,
                Err(error) => {
                    if !immediate
                        && !repeated
                        && trace.phase == Phase::Send
                        && matches!(error, Error::Transport { .. })
                        && let Some(delay) = retry_delay(&op.kind)
                        && engine
                            .wait_for_retry(&op.scope, Hint::Missing, delay, deadline)
                            .await
                            .is_ok()
                    {
                        failed = Some((error, trace.phase));
                        continue;
                    }
                    return Err(error);
                }
            };
            if abnormal_usage(engine, &response) || !classification.candidate {
                return Ok(response);
            }
            if immediate || repeated {
                response.stop_reason = StopReason::AttemptsExhausted;
                return Ok(response);
            }
            let Some(delay) = retry_delay(&op.kind) else {
                response.stop_reason = StopReason::NotReplayable;
                return Ok(response);
            };
            if let Err(reason) = engine
                .wait_for_retry(&op.scope, response.retry_after, delay, deadline)
                .await
            {
                response.stop_reason = reason;
                return Ok(response);
            }
            previous = Some(response);
        }
    }
    async fn prepare(
        &self,
        call: &Call<'_>,
        drain: &mut watch::Receiver<Option<Instant>>,
        admission_end: Instant,
        repeated: bool,
        trace: &mut Failure,
    ) -> Result<AdmittedRequest, Error> {
        let engine = self.engine;
        let op = self.operation;
        let immediate = self.immediate;
        let group = self.group;
        #[cfg(not(feature = "keyed-cluster"))]
        let _ = drain;
        trace.phase = Phase::Preparation;
        let signed = match (call.signer, call.authorization) {
            (Some(_), Some(_)) => return Err(Error::InvalidConfig),
            (Some(signer), None) => Some(signer.authorize(trace.attempts_sent + 1, call)?),
            _ => None,
        };
        let request = engine.transport.prepare(
            self.method.clone(),
            &op.path,
            call.path,
            call.headers.clone(),
            signed.as_deref().or(call.authorization),
            call.body.clone(),
        )?;
        #[cfg(feature = "keyed-cluster")]
        let mut authorization = if let Some(name) = self.identity_policy {
            use crate::cluster::{owner::Decision, policy_id};
            let unavailable = || Error::IdentityUnavailable {
                missing_identity: false,
                would_block: false,
            };
            if immediate {
                return Err(Error::IdentityUnavailable {
                    missing_identity: false,
                    would_block: true,
                });
            }
            let service = engine.owner.as_ref().ok_or_else(unavailable)?;
            let id = policy_id(2, name);
            let grant = service
                .grant(id, Instant::now(), admission_end)
                .ok_or_else(unavailable)?;
            let decision = tokio::select! {
                biased;
                _=drain.changed()=>return Err(Error::ShuttingDown),
                decision=service.check_async(id, call.identity.ok_or_else(unavailable)?, admission_end)=>decision,
            };
            match decision {
                Decision::Allow => {
                    engine
                        .state
                        .lock()
                        .map_err(|_| Error::ShuttingDown)?
                        .record_peer_demand(&op.scope, engine.start.elapsed());
                    Some(PendingGrant {
                        grant: Arc::new(grant),
                        wasted: &engine.wasted,
                        used: false,
                    })
                }
                Decision::Exhausted(_) => return Err(Error::QuotaDeferred),
                Decision::Unavailable => return Err(unavailable()),
            }
        } else {
            None
        };
        trace.phase = Phase::Turn;
        let turn = if immediate {
            reserve(&group.turn)?
        } else {
            timeout_at(admission_end, group.turn.clone().acquire_owned())
                .await
                .map_err(|_| Error::DeadlineExceeded)?
                .map_err(|_| Error::ShuttingDown)?
        };

        let (network, confirmation) = self
            .confirm(
                admission_end,
                repeated,
                trace,
                #[cfg(feature = "keyed-cluster")]
                &mut authorization,
            )
            .await?;
        drop(turn);
        Ok(AdmittedRequest {
            request,
            network,
            confirmation,
        })
    }

    async fn confirm(
        &self,
        admission_end: Instant,
        repeated: bool,
        trace: &mut Failure,
        #[cfg(feature = "keyed-cluster")] authorization: &mut Option<PendingGrant<'_>>,
    ) -> Result<(OwnedSemaphorePermit, Confirmation), Error> {
        let engine = self.engine;
        let op = self.operation;
        let immediate = self.immediate;
        #[cfg(all(feature = "precise-timers", target_os = "linux"))]
        let group = self.group;
        let mut changes = engine.changes.subscribe();
        let (network, confirmation) = 'quota: loop {
            trace.phase = Phase::Quota;
            changes.borrow_and_update();
            let mut wait = engine.admission(&op.scope, admission_end, None, repeated)?;
            if wait.is_zero() {
                trace.phase = Phase::Network;
                let permit = if immediate {
                    reserve(&engine.network)?
                } else {
                    let acquire = timeout_at(admission_end, engine.network.clone().acquire_owned());
                    tokio::pin!(acquire);
                    loop {
                        tokio::select! {
                            result=&mut acquire=>break result.map_err(|_|Error::DeadlineExceeded)?.map_err(|_|Error::ShuttingDown)?,
                            _=changes.changed()=>{
                                if !engine.admission(&op.scope,admission_end,None,repeated)?.is_zero() {
                                    continue 'quota;
                                }
                            },
                        }
                    }
                };
                let mut confirmation = Confirmation {
                    #[cfg(feature = "keyed-cluster")]
                    authorization: authorization.as_ref().map(|pending| pending.grant.clone()),
                    #[cfg(feature = "breaker")]
                    ticket: None,
                };
                wait = engine.admission(
                    &op.scope,
                    admission_end,
                    Some(&mut confirmation),
                    repeated,
                )?;
                if wait.is_zero() {
                    #[cfg(feature = "keyed-cluster")]
                    if let Some(authorized) = authorization.as_mut() {
                        authorized.used = true;
                    }
                    break (permit, confirmation);
                }
            }
            trace.phase = Phase::Quota;
            trace.wait = Some(wait);
            if immediate || wait >= admission_end.saturating_duration_since(Instant::now()) {
                return Err(Error::QuotaDeferred);
            }
            #[cfg(test)]
            if engine
                .suspend_wait
                .swap(false, std::sync::atomic::Ordering::Relaxed)
            {
                tokio::task::yield_now().await;
            }
            // Only the FIFO head waits. Drop the fd after the first tick or
            // policy change. A wake never grants credit. On I/O error use Tokio.
            #[cfg(all(feature = "precise-timers", target_os = "linux"))]
            if group.peer
                && wait <= Duration::from_millis(25)
                && let Ok(mut timer) =
                    tokio_osinterval::PeriodicInterval::new(wait.max(Duration::from_micros(50)))
            {
                tokio::select! {
                    _ = changes.changed() => continue,
                    result = timer.tick() => if result.is_ok() { continue },
                }
            }
            // Recheck one tick early to compensate for millisecond rounding.
            let tick = Duration::from_millis(1);
            let recheck = if wait >= tick * 2 { wait - tick } else { wait };
            tokio::select! {_=changes.changed()=>{},_=tokio::time::sleep(recheck)=>{}}
        };

        Ok((network, confirmation))
    }

    async fn send_attempt(
        &self,
        admitted: AdmittedRequest,
        drain: &mut watch::Receiver<Option<Instant>>,
        trace: &mut Failure,
        previous: &mut Option<Response>,
        waited: Duration,
        dispatch: &mut Dispatch<'_>,
    ) -> Result<(Response, http::Classification), Error> {
        let AdmittedRequest {
            request,
            network,
            confirmation: _confirmation,
        } = admitted;
        let engine = self.engine;
        let deadline = self.deadline;
        let op = self.operation;
        let repeated = trace.attempts_sent > 0;
        let finish = deadline.min(Instant::now() + engine.attempt);
        #[cfg(feature = "breaker")]
        let mut quota_response = false;
        let attempt_start = Instant::now();
        // Keep received headers across a timeout or cancellation during the body read.
        let mut headers = HeaderMap::new();
        let transfer = timeout_at(finish, async {
            engine.record(|m| {
                m.pending_dispatch -= 1;
                #[cfg(feature = "lab-observer")]
                if Instant::now() >= deadline {
                    m.late_dispatch += 1;
                }
                m.transport_started += 1;
                if repeated {
                    m.retries += 1;
                }
            });
            dispatch.started = true;
            trace.phase = Phase::Send;
            trace.wait = None;
            trace.attempts_sent += 1;
            trace.previous_status = previous.as_ref().map(|last| last.status);
            trace.previous_headers = previous
                .as_mut()
                .map(|last| Box::new(std::mem::take(&mut last.headers)));
            trace.status = None;
            trace.retry_after = Hint::Missing;
            trace.possible_remote_effect = true;
            let mut send = std::pin::pin!(engine.transport.send(request));
            let incoming = std::future::poll_fn(|cx| {
                let result = send.as_mut().poll(cx);
                drop(previous.take());
                result
            })
            .await;
            let mut response = incoming?;
            let status = response.status().as_u16();
            engine.record(|m| {
                m.responses += 1;
                if status == 429 {
                    m.upstream_429 += 1;
                }
                if (500..600).contains(&status) {
                    m.upstream_5xx += 1;
                }
            });
            trace.phase = Phase::Read;
            trace.status = Some(status);
            headers = std::mem::take(response.headers_mut());
            let (retry_after, classification) = engine.headers(&op.scope, status, &headers)?;
            trace.retry_after = retry_after;
            detach_headers(&mut headers);
            #[cfg(feature = "breaker")]
            {
                quota_response = classification.scope == http::Scope::Group;
            }

            #[cfg(test)]
            assert!(
                previous.is_none(),
                "retained response overlaps the next body"
            );
            let body = read_body(&mut response, engine.response_limit).await?;
            Ok((
                Response {
                    confirmed: trace.confirmed,
                    status,
                    headers: std::mem::take(&mut headers),
                    #[cfg(test)]
                    body: engine.bodies.track(body),
                    #[cfg(not(test))]
                    body,
                    attempts_sent: trace.attempts_sent,
                    stop_reason: StopReason::Complete,
                    waited,
                    retry_after,
                },
                classification,
            ))
        });
        let cancel = async {
            let end = *drain
                .wait_for(Option::is_some)
                .await
                .expect("client owns sender");
            tokio::time::sleep_until(end.expect("drain deadline")).await;
        };
        let result = tokio::select! {
            biased;
            _=cancel=>Ok(Err(Error::ShuttingDown)),
            result=transfer=>result,
        }
        .unwrap_or_else(|_| {
            Err(if finish < deadline {
                Error::Transport {
                    timeout: true,
                    status: trace.status,
                }
            } else {
                Error::DeadlineExceeded
            })
        });
        if result.is_err() && trace.status.is_some() {
            if let Some(last) = previous.take() {
                headers = last.headers;
            }
            trace.received_headers = Some(Box::new(headers));
        }
        #[cfg(feature = "breaker")]
        if let Some(ticket) = _confirmation.ticket {
            let effect = match &result {
                Ok((_, classification)) => classification.circuit,
                Err(Error::Transport { .. }) if !quota_response => http::Circuit::Failure,
                _ => http::Circuit::Neutral,
            };
            let state = engine.state.lock().map_err(|_| Error::ShuttingDown)?;
            if let Some(breaker) = &state.breaker {
                breaker.report(ticket, effect);
            }
        }
        if let Ok(mut state) = engine.state.lock() {
            state
                .metrics
                .attempt_latency
                .record(attempt_start.elapsed());
            if state.closed {
                state.metrics.finished_after_close += 1;
            }
        }
        drop(network);
        #[cfg(feature = "tracing")]
        tracing::debug!(
            target: "traffic_guard::outbound",
            destination = engine.destination.as_str(),
            coalesced = engine.coalesce_dns,
            attempt = trace.attempts_sent,
            status = trace.status,
            outcome = metrics::outcome(result.as_ref().err()),
            duration_us = attempt_start.elapsed().as_micros() as u64,
            "attempt"
        );
        result
    }
}

// A small header value can keep an entire HTTP receive buffer alive.
fn detach_headers(headers: &mut HeaderMap) {
    for value in headers.values_mut() {
        if let Ok(mut owned) = reqwest::header::HeaderValue::from_bytes(value.as_bytes()) {
            owned.set_sensitive(value.is_sensitive());
            *value = owned;
        }
    }
}

async fn read_body(response: &mut reqwest::Response, limit: usize) -> Result<Bytes, Error> {
    let status = response.status().as_u16();
    let expected = response.content_length().unwrap_or(limit as u64);
    if expected > limit as u64 {
        return Err(Error::BodyTooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| Error::Transport {
        timeout: e.is_timeout(),
        status: Some(status),
    })? {
        append_chunk(&mut body, &chunk, expected as usize, limit)?;
    }
    Ok(Bytes::from(body))
}

fn append_chunk(
    body: &mut Vec<u8>,
    chunk: &[u8],
    expected: usize,
    limit: usize,
) -> Result<(), Error> {
    if chunk.len() > limit - body.len() {
        return Err(Error::BodyTooLarge);
    }
    let needed = body.len() + chunk.len();
    if needed > body.capacity() {
        // Grow only on receipt. Content-Length can cap growth but never authorizes bytes.
        let bound = if needed <= expected { expected } else { limit };
        let next = body.capacity().saturating_mul(2).min(bound).max(needed);
        body.reserve_exact(next - body.len());
    }
    body.extend_from_slice(chunk);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderValue, SET_COOKIE};

    #[test]
    fn bounded_response_capacity() {
        let mut body = Vec::new();
        append_chunk(&mut body, b"a", 1 << 20, 1 << 20).unwrap();
        assert!(body.capacity() < 1 << 20);

        for (expected, limit) in [(97, 1024), (97, 97), (3, 97)] {
            let mut body = Vec::new();
            append_chunk(&mut body, &[1; 64], expected, limit).unwrap();
            append_chunk(&mut body, &[2; 33], expected, limit).unwrap();
            assert!(body.capacity() <= 97);
            assert_eq!(&body[..64], &[1; 64]);
            assert_eq!(&body[64..], &[2; 33]);
            assert!(matches!(
                append_chunk(&mut body, &[3; 928], expected, limit),
                Err(Error::BodyTooLarge)
            ));
            assert_eq!(body.len(), 97);
        }
    }

    #[test]
    fn detached_response_headers() {
        let buffer = Bytes::from(vec![b'a'; 8192]);
        let mut cookie = HeaderValue::from_maybe_shared(buffer.slice(..32)).unwrap();
        cookie.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.append(SET_COOKIE, cookie);
        headers.append(SET_COOKIE, HeaderValue::from_bytes(b"x\x80").unwrap());

        detach_headers(&mut headers);

        let mut values = headers.get_all(SET_COOKIE).iter();
        let first = values.next().unwrap();
        assert_ne!(first.as_bytes().as_ptr(), buffer.as_ptr());
        assert_eq!(first.as_bytes(), &buffer[..32]);
        assert!(first.is_sensitive());
        assert_eq!(values.next().unwrap().as_bytes(), b"x\x80");
        assert!(values.next().is_none());
    }
}
